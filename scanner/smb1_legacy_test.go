package scanner

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/TheManticoreProject/Manticore/crypto/lm"
	"github.com/TheManticoreProject/Manticore/crypto/ntlmv1"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/capabilities"
	smb1 "github.com/TheManticoreProject/Manticore/network/smb/smb_v10/client"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/securitymode"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/signing"
	"github.com/jfjallid/go-smb/ntlmssp"
	"github.com/jfjallid/go-smb/smb"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The answers to a challenge are those of the worked examples in MS-NLMP
// 4.2: the user "User" of "Domain", whose password is "Password".
func TestChallengeAnswers_KnownValues(t *testing.T) {
	challenge := unhex(t, "0123456789abcdef")
	nt := ntlmssp.Ntowfv1("Password")

	old, err := ntlmAnswer(nt, "Password", challenge)
	if err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string][2][]byte{
		"LM answer":   {old.insensitive, unhex(t, "98def7b87f88aa5dafe2df779688a172def11c7d5ccdef13")},
		"NTLM answer": {old.sensitive, unhex(t, "67c43011f30298a2ad35ece64f16331c44bdbed927841f94")},
		"NTLM key":    {old.key, unhex(t, "d87262b0cde4b1cb7499becccdf10784")},
	} {
		if !bytes.Equal(pair[0], pair[1]) {
			t.Errorf("%s = %x, want %x", name, pair[0], pair[1])
		}
	}

	// what the server says about itself, as in the example: its domain, its name
	info := unhex(t, "02000c00 44006f006d00610069006e00 01000c00 530065007200760065007200 00000000")
	clientChallenge := bytes.Repeat([]byte{0xaa}, 8)
	current := ntlmv2Answer(nt, "User", "Domain", challenge, clientChallenge, 0, info)
	blob := unhex(t, "0101000000000000 0000000000000000 aaaaaaaaaaaaaaaa 00000000")
	blob = append(append(blob, info...), 0, 0, 0, 0)
	for name, pair := range map[string][2][]byte{
		"LMv2 answer":   {current.insensitive, unhex(t, "86c35097ac9cec102554764a57cccc19 aaaaaaaaaaaaaaaa")},
		"NTLMv2 answer": {current.sensitive, append(unhex(t, "68cd0ab851e51c96aabc927bebef6a1c"), blob...)},
		"NTLMv2 key":    {current.key, unhex(t, "8de40ccadbc14a82f15cb0ad0de95ca3")},
	} {
		if !bytes.Equal(pair[0], pair[1]) {
			t.Errorf("%s = %x, want %x", name, pair[0], pair[1])
		}
	}
}

// A password has an LM answer only where Windows gives it an LM hash: up to
// 14 characters, all of them ASCII here, as the code page of a server is not
// known. Without one, and with a hash for a password, the NTLM answer fills
// both fields, as the clients of old servers sent it.
func TestNTLMAnswer_WithoutLMHash(t *testing.T) {
	challenge := unhex(t, "0123456789abcdef")
	// fourteen characters still have an LM hash
	if got, err := ntlmAnswer(ntlmssp.Ntowfv1("whatever"), "fourteen-chars", challenge); err != nil || bytes.Equal(got.insensitive, got.sensitive) || len(got.insensitive) != 24 {
		t.Errorf("a password of 14 characters: fields %x and %x (%v), want an LM answer of its own", got.insensitive, got.sensitive, err)
	}
	for _, password := range []string{"", "fifteen-chars-0", "пароль"} {
		got, err := ntlmAnswer(ntlmssp.Ntowfv1("whatever"), password, challenge)
		if err != nil || len(got.sensitive) != 24 || !bytes.Equal(got.insensitive, got.sensitive) {
			t.Errorf("password %q: fields %x and %x, want the NTLM answer in both", password, got.insensitive, got.sensitive)
		}
	}
}

// oldSetup is a session setup that answers a challenge, read off the wire.
type oldSetup struct {
	flags2                   uint16
	sessionKey, capabilities uint32
	insensitive, sensitive   []byte
	account, domain          string
}

func readOldSetup(request []byte) (oldSetup, error) {
	if len(request) < 61 || request[4] != 0x73 || request[32] != 13 {
		return oldSetup{}, fmt.Errorf("not a session setup with 13 parameter words: % x", request[:min(len(request), 40)])
	}
	words := request[33:59]
	first, second := int(binary.LittleEndian.Uint16(words[14:])), int(binary.LittleEndian.Uint16(words[16:]))
	if len(request) < 61+first+second {
		return oldSetup{}, fmt.Errorf("the answers are cut off: %d bytes for %d and %d", len(request)-61, first, second)
	}
	setup := oldSetup{
		flags2:       binary.LittleEndian.Uint16(request[10:]),
		sessionKey:   binary.LittleEndian.Uint32(words[10:]),
		capabilities: binary.LittleEndian.Uint32(words[22:]),
		insensitive:  request[61 : 61+first],
		sensitive:    request[61+first : 61+first+second],
	}
	offset := 61 + first + second
	text := func() string {
		if setup.flags2&0x8000 == 0 {
			s, _, _ := bytes.Cut(request[offset:], []byte{0})
			offset += len(s) + 1
			return string(s)
		}
		offset += offset % 2 // UTF-16 starts on an even offset of the message
		var units []uint16
		for ; offset+1 < len(request); offset += 2 {
			unit := binary.LittleEndian.Uint16(request[offset:])
			if unit == 0 {
				offset += 2
				break
			}
			units = append(units, unit)
		}
		return string(utf16.Decode(units))
	}
	setup.account = text()
	setup.domain = text()
	return setup, nil
}

// oldServer is a server without extended security that checks the answer to
// its challenge the way such a server does: against the password of its one
// account, in the forms of answer it knows.
type oldServer struct {
	password string
	knows    []answerForm
	// lmOnly: of the older answers it reads the LM one alone
	lmOnly bool
	// refusal is its status for an answer it does not take; logon failure
	// when zero
	refusal uint32
	// guests: it takes a failed logon for the Guest account's
	guests bool
	// signs: it requires message signing
	signs bool
	// narrow: it reads single-byte strings only
	narrow bool
	// forgedSignature: it signs with another key than the logon gives
	forgedSignature bool
	// system is the operating system it names in its answer to a logon;
	// "Unix" when empty, as Samba says
	system string

	mu        sync.Mutex
	challenge []byte
	setups    []oldSetup
	macKey    []byte // of the last logon it took
}

// seen returns the session setups the server got so far.
func (s *oldServer) seen() []oldSetup {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.setups)
}

// judge checks an answer and returns the key messages are signed with after
// it, or false.
func (s *oldServer) judge(setup oldSetup) ([]byte, bool) {
	nt := ntlmssp.Ntowfv1(s.password)
	if len(setup.sensitive) > 24 {
		if !containsForm(s.knows, answerNTLMv2) {
			return nil, false
		}
		v2 := hmac.New(md5.New, nt)
		v2.Write(wide(strings.ToUpper(setup.account) + setup.domain))
		proof := hmac.New(md5.New, v2.Sum(nil))
		proof.Write(s.challenge)
		proof.Write(setup.sensitive[16:])
		if !hmac.Equal(proof.Sum(nil), setup.sensitive[:16]) {
			return nil, false
		}
		key := hmac.New(md5.New, v2.Sum(nil))
		key.Write(setup.sensitive[:16])
		return append(key.Sum(nil), setup.sensitive...), true
	}
	if !containsForm(s.knows, answerNTLM) {
		return nil, false
	}
	ctx := &ntlmv1.NTLMv1Ctx{LMHash: lm.LMHash(s.password), ServerChallenge: [8]byte(s.challenge)}
	copy(ctx.NTHash[:], nt)
	if s.lmOnly {
		// the key of a logon the LM answer decided: half of the LM hash
		want, _ := ctx.ComputeLmChallengeResponse()
		key := append(append(make([]byte, 0, 16), ctx.LMHash[:8]...), make([]byte, 8)...)
		return append(key, setup.sensitive...), bytes.Equal(setup.insensitive, want[:])
	}
	want, _ := ctx.ComputeNtChallengeResponse()
	if !bytes.Equal(setup.sensitive, want[:]) {
		return nil, false
	}
	key := ctx.SessionBaseKey()
	return append(key[:], setup.sensitive...), true
}

// wide is s in UTF-16, as servers hash names.
func wide(s string) []byte {
	var out []byte
	for _, unit := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}

func containsForm(forms []answerForm, form answerForm) bool {
	for _, f := range forms {
		if f == form {
			return true
		}
	}
	return false
}

// reply answers one session setup.
func (s *oldServer) reply(request []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	setup, err := readOldSetup(request)
	if err != nil {
		return nil, err
	}
	s.setups = append(s.setups, setup)
	key, ok := s.judge(setup)
	action := byte(0)
	if !ok {
		if !s.guests {
			status := s.refusal
			if status == 0 {
				status = smb.StatusLogonFailure
			}
			return statusReply(status)(request)
		}
		action, key = 1, nil
	}
	s.macKey = key
	system := s.system
	if system == "" {
		system = "Unix"
	}
	raw := setupReplyBytes(0, []byte{0xff, 0, 0, 0, action, 0}, []byte(system+"\x00Samba 2.2.12\x00WORKGROUP\x00"))
	if s.signs && key != nil {
		if s.forgedSignature {
			key = append([]byte("another key12345"), setup.sensitive...)
		}
		raw[10] |= 0x04 // SMB_FLAGS2_SMB_SECURITY_SIGNATURE
		signing.Sign(key, raw, 1)
	}
	return raw, nil
}

// connect returns a negotiated, logged-off connection to the server.
func (s *oldServer) connect(t *testing.T) (*smb1Conn, *scriptedTransport) {
	t.Helper()
	s.challenge = []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	conn, wire := scriptedSMB1(s.reply)
	conn.engine.Session, conn.tree = nil, ""
	conn.challenge = s.challenge
	server := conn.engine.Connection.Server
	server.SecurityMode = securitymode.NEGOTIATE_USER_SECURITY | securitymode.NEGOTIATE_ENCRYPT_PASSWORDS
	server.Capabilities = capabilities.CAP_NT_SMBS | capabilities.CAP_STATUS32
	server.SessionKey = 0x1badcafe
	if !s.narrow {
		server.Capabilities |= capabilities.CAP_UNICODE
	}
	if s.signs {
		server.SigningState = smb1.SigningStateRequired
	}
	return conn, wire
}

// A server from before NTLMSSP gets an answer to its challenge. The first is
// the NTLMv2 answer with its LMv2 companion, which every server takes that a
// current domain controller stands behind.
func TestSMB1Conn_AnswersTheChallenge(t *testing.T) {
	srv := &oldServer{password: "secret", knows: []answerForm{answerNTLMv2, answerNTLM}}
	conn, wire := srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Domain: "CORP", Mode: AuthUser})
	var err error
	out := captureLog(t, func() { err = conn.SessionSetup() })
	if err != nil {
		t.Fatal(err)
	}
	if wire.sent != 1 || sessionTypeOf(conn) != SessionUser || conn.engine.Session.SessionUID != 0x0801 {
		t.Fatalf("%d request(s), session %s", wire.sent, sessionTypeOf(conn))
	}
	setup := srv.setups[0]
	if len(setup.insensitive) != 24 || len(setup.sensitive) <= 24 {
		t.Errorf("answers of %d and %d bytes, want an LMv2 and an NTLMv2 answer", len(setup.insensitive), len(setup.sensitive))
	}
	if setup.account != "jdoe" || setup.domain != "CORP" {
		t.Errorf("account %q of %q", setup.account, setup.domain)
	}
	// strings in UTF-16 for a server that reads them, and no extended
	// security, in the flags or among the capabilities
	if setup.flags2&0x8000 == 0 || setup.flags2&0x0800 != 0 || setup.capabilities&uint32(capabilities.CAP_EXTENDED_SECURITY) != 0 {
		t.Errorf("flags2 %#04x, capabilities %#08x", setup.flags2, setup.capabilities)
	}
	// the session key of the negotiation comes back with the logon
	if setup.sessionKey != 0x1badcafe {
		t.Errorf("session key %#08x, want the one the server gave", setup.sessionKey)
	}
	// an answer as strong as that of any other logon: nothing to warn of
	if out != "" {
		t.Errorf("output %q, want none", out)
	}
	if conn.nextAnswer() {
		t.Error("a logon that was taken has no other form to try")
	}

	// a local account is named without a domain
	srv = &oldServer{password: "secret", knows: []answerForm{answerNTLMv2}}
	conn, _ = srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Domain: "CORP", LocalAuth: true, Mode: AuthUser})
	if err := conn.SessionSetup(); err != nil || srv.setups[0].domain != "" {
		t.Errorf("local account: %v, domain %q", err, srv.setups[0].domain)
	}

	// a hash answers as well as the password it is of
	srv = &oldServer{password: "secret", knows: []answerForm{answerNTLMv2}}
	conn, _ = srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", HashBytes: ntlmssp.Ntowfv1("secret"), Domain: "CORP", Mode: AuthUser})
	if err := conn.SessionSetup(); err != nil {
		t.Errorf("pass-the-hash: %v", err)
	}
}

// A server that does not know the NTLMv2 answer says "logon failure" to it,
// as it does to a wrong password. The connection then has the older answers
// to send, once: the NTLM answer and, where the password has one, the LM
// answer. They can be cracked, so the operator is told which host got them.
func TestSMB1Conn_OlderAnswerAfterARefusal(t *testing.T) {
	srv := &oldServer{password: "secret", knows: []answerForm{answerNTLM}}
	conn, wire := srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Domain: "CORP", Mode: AuthUser})

	var err error
	out := captureLog(t, func() { err = conn.SessionSetup() })
	if !IsCredentialRejection(err) || conn.engine.Session != nil || out != "" {
		t.Fatalf("first answer: %v, session %v, output %q; want a rejection", err, conn.engine.Session, out)
	}
	if !conn.nextAnswer() {
		t.Fatal("after a refused NTLMv2 answer the older answers are left to send")
	}
	out = captureLog(t, func() { err = conn.SessionSetup() })
	if err != nil || wire.sent != 2 || sessionTypeOf(conn) != SessionUser {
		t.Fatalf("second answer: %v after %d request(s)", err, wire.sent)
	}
	if !strings.Contains(out, "192.0.2.7") || !strings.Contains(out, "the NTLM and LM answers of jdoe") {
		t.Errorf("the weaker answers must be announced with their host and account: %q", out)
	}
	setup := srv.setups[1]
	if len(setup.insensitive) != 24 || len(setup.sensitive) != 24 || bytes.Equal(setup.insensitive, setup.sensitive) {
		t.Errorf("answers %x and %x, want an LM and an NTLM answer", setup.insensitive, setup.sensitive)
	}
	if conn.nextAnswer() {
		t.Error("there is no third form")
	}

	// a server that reads the LM answer alone
	srv = &oldServer{password: "secret", knows: []answerForm{answerNTLM}, lmOnly: true}
	conn, _ = srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	captureLog(t, func() {
		if err := conn.SessionSetup(); !IsCredentialRejection(err) || !conn.nextAnswer() {
			t.Fatalf("first answer: %v", err)
		}
		if err := conn.SessionSetup(); err != nil {
			t.Errorf("the LM answer of a short password must be taken: %v", err)
		}
	})

	// a wrong password is refused twice, and that is the end of it
	srv = &oldServer{password: "secret", knows: []answerForm{answerNTLMv2, answerNTLM}}
	conn, wire = srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "wrong", Mode: AuthUser})
	captureLog(t, func() {
		if err := conn.SessionSetup(); !IsCredentialRejection(err) || !conn.nextAnswer() {
			t.Fatalf("first answer: %v", err)
		}
		if err := conn.SessionSetup(); !IsCredentialRejection(err) || conn.nextAnswer() || wire.sent != 2 {
			t.Errorf("second answer: %v after %d request(s); want a second and last rejection", err, wire.sent)
		}
	})
}

// The older answers are for a server that may not have understood the first.
// A server that understood it and says why the account cannot log on is not
// asked again, and neither is one that could not be heard.
func TestSMB1Conn_NoOtherAnswerWhenTheServerGaveAReason(t *testing.T) {
	for name, status := range map[string]uint32{
		"locked out":       smb.StatusAccountLockedOut,
		"disabled":         smb.StatusAccountDisabled,
		"password expired": smb.StatusPasswordExpired,
	} {
		srv := &oldServer{password: "secret", knows: nil, refusal: status}
		conn, _ := srv.connect(t)
		conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
		if err := conn.SessionSetup(); err == nil || conn.nextAnswer() {
			t.Errorf("%s: SessionSetup = %v; the account must not be tried again", name, err)
		}
	}

	conn, _ := scriptedSMB1(func([]byte) ([]byte, error) { return nil, errors.New("connection reset") })
	conn.engine.Session, conn.tree = nil, ""
	conn.challenge = []byte{1, 2, 3, 4, 5, 6, 7, 8}
	conn.engine.Connection.Server.Capabilities = capabilities.CAP_UNICODE
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	if err := conn.SessionSetup(); err == nil || IsCredentialRejection(err) || conn.nextAnswer() {
		t.Errorf("SessionSetup = %v; a broken connection has no other answer to take", err)
	}

	// what the server said to one logon says nothing of the next
	srv := &oldServer{password: "secret", knows: nil}
	conn, wire := srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	if err := conn.SessionSetup(); !IsCredentialRejection(err) {
		t.Fatalf("SessionSetup = %v, want the rejection", err)
	}
	wire.reply = func([]byte) ([]byte, error) { return nil, errors.New("connection reset") }
	if err := conn.SessionSetup(); err == nil || conn.nextAnswer() {
		t.Errorf("SessionSetup = %v; the refusal of the logon before is not this one's", err)
	}
}

// A server set up to take a failed logon for the Guest account's does not
// say "logon failure" to an answer it does not know: it lets the user in as
// Guest. That is a refusal of the credentials too, and the older answers
// follow it.
func TestSMB1Conn_OlderAnswerAfterAGuestSession(t *testing.T) {
	srv := &oldServer{password: "secret", knows: []answerForm{answerNTLM}, guests: true}
	conn, _ := srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	if err := conn.SessionSetup(); err != nil || !conn.IsGuestSession() {
		t.Fatalf("first answer: %v, guest %v", err, conn.IsGuestSession())
	}
	if !conn.nextAnswer() {
		t.Fatal("a guest session in place of the user's leaves the older answers to send")
	}
	captureLog(t, func() {
		if err := conn.SessionSetup(); err != nil || conn.IsGuestSession() || sessionTypeOf(conn) != SessionUser {
			t.Errorf("second answer: %v, session %s", err, sessionTypeOf(conn))
		}
	})
}

// The form of answer a host took is where the logon of the next account on
// that host starts: a matrix scan does not repeat what the server refused.
func TestSMB1Conn_StartsWithTheAnswerTheHostTook(t *testing.T) {
	srv := &oldServer{password: "secret", knows: []answerForm{answerNTLM}}
	conn, wire := srv.connect(t)
	conn.answer = answerNTLM
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	captureLog(t, func() {
		if err := conn.SessionSetup(); err != nil || wire.sent != 1 {
			t.Errorf("SessionSetup = %v after %d request(s), want the NTLM answer at once", err, wire.sent)
		}
	})
	if len(srv.setups[0].sensitive) != 24 {
		t.Errorf("answer of %d bytes", len(srv.setups[0].sensitive))
	}
	// and a wrong password is then refused once, not twice
	conn, _ = srv.connect(t)
	conn.answer = answerNTLM
	conn.logonAs(Options{Username: "jdoe", Password: "wrong", Mode: AuthUser})
	captureLog(t, func() {
		if err := conn.SessionSetup(); !IsCredentialRejection(err) || conn.nextAnswer() {
			t.Errorf("SessionSetup = %v; the NTLMv2 answer is not sent after the older ones", err)
		}
	})
}

// A Kerberos ticket answers no challenge, and the account that asked for
// Kerberos is not logged on with NTLM behind its owner's back.
func TestSMB1Conn_NoKerberosAnswerToAChallenge(t *testing.T) {
	srv := &oldServer{password: "secret", knows: []answerForm{answerNTLMv2, answerNTLM}}
	conn, wire := srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Domain: "corp.local", Kerberos: true, Mode: AuthUser})
	if err := conn.SessionSetup(); err == nil || IsCredentialRejection(err) || wire.sent != 0 || conn.nextAnswer() {
		t.Errorf("SessionSetup = %v with %d request(s); want a refusal to send", err, wire.sent)
	}
}

// Messages to a server that requires signing are signed with the session
// key of the answer followed by the answer itself, and the server's
// signature on its reply to the logon shows that it has both.
func TestSMB1Conn_ChallengeAnswerSigns(t *testing.T) {
	for name, form := range map[string]answerForm{"NTLMv2": answerNTLMv2, "NTLM": answerNTLM} {
		srv := &oldServer{password: "secret", knows: []answerForm{form}, signs: true}
		conn, _ := srv.connect(t)
		conn.answer = form
		conn.logonAs(Options{Username: "jdoe", Password: "secret", Domain: "CORP", Mode: AuthUser})
		var err error
		captureLog(t, func() { err = conn.SessionSetup() })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		state := conn.engine.Connection
		if !state.IsSigningActive || !bytes.Equal(state.SigningSessionKey, srv.macKey) || state.ClientNextSendSequenceNumber != 2 {
			t.Errorf("%s: signing active %v with key %x, want %x", name, state.IsSigningActive, state.SigningSessionKey, srv.macKey)
		}
		// the request says that its sender signs
		if srv.setups[0].flags2&0x0004 == 0 {
			t.Errorf("%s: flags2 %#04x, want the signature flag", name, srv.setups[0].flags2)
		}

		srv = &oldServer{password: "secret", knows: []answerForm{form}, signs: true, forgedSignature: true}
		conn, _ = srv.connect(t)
		conn.answer = form
		conn.logonAs(Options{Username: "jdoe", Password: "secret", Domain: "CORP", Mode: AuthUser})
		captureLog(t, func() { err = conn.SessionSetup() })
		if err == nil || conn.engine.Session != nil || IsCredentialRejection(err) {
			t.Errorf("%s: SessionSetup = %v; a reply signed with another key is not the server's", name, err)
		}
	}
}

// A server that reads single-byte strings gets them, and an account whose
// name does not fit into ASCII is not sent: the server would read another.
func TestSMB1Conn_ChallengeAnswerInSingleBytes(t *testing.T) {
	srv := &oldServer{password: "secret", knows: []answerForm{answerNTLMv2}, narrow: true}
	conn, _ := srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Domain: "CORP", Mode: AuthUser})
	if err := conn.SessionSetup(); err != nil {
		t.Fatal(err)
	}
	if setup := srv.setups[0]; setup.flags2&0x8000 != 0 || setup.account != "jdoe" || setup.domain != "CORP" {
		t.Errorf("flags2 %#04x, account %q of %q", setup.flags2, setup.account, setup.domain)
	}

	conn, wire := srv.connect(t)
	conn.logonAs(Options{Username: "jörg", Password: "secret", Mode: AuthUser})
	if err := conn.SessionSetup(); err == nil || wire.sent != 0 || IsCredentialRejection(err) {
		t.Errorf("SessionSetup = %v with %d request(s); want a refusal to send", err, wire.sent)
	}

	// in UTF-16 any name goes
	srv = &oldServer{password: "пароль", knows: []answerForm{answerNTLMv2}}
	conn, _ = srv.connect(t)
	conn.logonAs(Options{Username: "jörg", Password: "пароль", Domain: "CORP", Mode: AuthUser})
	if err := conn.SessionSetup(); err != nil || srv.setups[0].account != "jörg" {
		t.Errorf("SessionSetup = %v as %q", err, srv.setups[0].account)
	}
}

// The challenge is read off the answer to the negotiation, which the engine
// does not keep: the data after 17 parameter words, as long as the last of
// those bytes says. A server with extended security sends none.
func TestNegotiatedChallenge(t *testing.T) {
	answer := func(words byte, length byte, data []byte) []byte {
		raw := make([]byte, 32)
		copy(raw, "\xffSMB\x72")
		raw = append(raw, words)
		raw = append(raw, make([]byte, 33)...)
		raw = append(raw, length)
		raw = binary.LittleEndian.AppendUint16(raw, uint16(len(data)))
		return append(raw, data...)
	}
	eight := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if got := negotiatedChallenge(answer(17, 8, append(bytes.Clone(eight), "WORKGROUP\x00"...))); !bytes.Equal(got, eight) {
		t.Errorf("challenge %x, want %x", got, eight)
	}
	// as many bytes as the server says, not as many as a challenge mostly has
	if got := negotiatedChallenge(answer(17, 4, eight)); !bytes.Equal(got, eight[:4]) {
		t.Errorf("challenge %x, want the 4 bytes announced", got)
	}
	for name, raw := range map[string][]byte{
		"extended security: no challenge": answer(17, 0, []byte("a GUID and a token")),
		"cut off in the challenge":        answer(17, 8, eight[:5]),
		"cut off in the parameter words":  answer(17, 8, eight)[:50],
		"an older dialect's answer":       answer(13, 8, eight),
		"nothing":                         nil,
	} {
		if got := negotiatedChallenge(raw); got != nil {
			t.Errorf("%s: challenge %x, want none", name, got)
		}
	}
	// the caller owns what it gets
	raw := answer(17, 8, bytes.Clone(eight))
	got := negotiatedChallenge(raw)
	raw[len(raw)-1] = 0xff
	if !bytes.Equal(got, eight) {
		t.Error("the challenge must not change with the message it came in")
	}
}

// What cannot be an answer is not sent: there is no challenge of eight
// bytes to answer, or the domain does not fit the single-byte strings the
// server reads.
func TestSMB1Conn_ChallengeLogonRefusedBeforeItIsSent(t *testing.T) {
	srv := &oldServer{password: "secret", knows: []answerForm{answerNTLMv2, answerNTLM}}
	conn, wire := srv.connect(t)
	conn.challenge = []byte{1, 2, 3, 4}
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	if err := conn.SessionSetup(); err == nil || wire.sent != 0 || IsCredentialRejection(err) || conn.nextAnswer() {
		t.Errorf("a challenge of 4 bytes: SessionSetup = %v with %d request(s)", err, wire.sent)
	}

	srv = &oldServer{password: "secret", knows: []answerForm{answerNTLMv2}, narrow: true}
	conn, wire = srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Domain: "КОРП", Mode: AuthUser})
	if err := conn.SessionSetup(); err == nil || wire.sent != 0 || IsCredentialRejection(err) {
		t.Errorf("a domain beyond ASCII in single bytes: SessionSetup = %v with %d request(s)", err, wire.sent)
	}
}

// A server that answers in DOS error codes says "bad password" or "access
// denied" where the others say "logon failure": the older answers follow
// that too.
func TestSMB1Conn_OlderAnswerAfterADOSRefusal(t *testing.T) {
	for name, status := range map[string]uint32{"ERRSRV, ERRbadpw": 0x00020002, "ERRDOS, ERRnoaccess": 0x00050001} {
		srv := &oldServer{password: "secret", knows: []answerForm{answerNTLM}, refusal: status}
		conn, _ := srv.connect(t)
		conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
		if err := conn.SessionSetup(); !IsCredentialRejection(err) || !conn.nextAnswer() {
			t.Errorf("%s: SessionSetup = %v; want a rejection that leaves the older answers to send", name, err)
			continue
		}
		captureLog(t, func() {
			if err := conn.SessionSetup(); err != nil {
				t.Errorf("%s: second answer: %v", name, err)
			}
		})
	}
}

// A server that lets the user in as Guest and then loses the connection
// while the older answers are sent has not broken a scan: there was no
// session of the user's, and nothing is said about results to come.
func TestSMB1Conn_GuestSessionIsNotKeptForTheSecondAnswer(t *testing.T) {
	srv := &oldServer{password: "secret", knows: []answerForm{answerNTLM}, guests: true}
	conn, wire := srv.connect(t)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	if err := conn.SessionSetup(); err != nil || !conn.nextAnswer() {
		t.Fatalf("first answer: %v", err)
	}
	if conn.engine.Session != nil || conn.IsGuestSession() {
		t.Error("the guest's session must not stay the connection's")
	}
	wire.reply = func([]byte) ([]byte, error) { return nil, errors.New("connection reset") }
	var err error
	out := captureLog(t, func() { err = conn.SessionSetup() })
	if err == nil || strings.Contains(out, "incomplete") {
		t.Errorf("SessionSetup = %v, output %q", err, out)
	}
}

// Over SMB1 a session shows that the server checked the credentials only
// when the server has signed with the session key. Without that the guard
// learns nothing from it: see errUnprovenLogon.
func TestSMB1Conn_UnprovenLogon(t *testing.T) {
	for signs, unproven := range map[bool]bool{false: true, true: false} {
		srv := &oldServer{password: "secret", knows: []answerForm{answerNTLMv2}, signs: signs}
		conn, _ := srv.connect(t)
		conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
		if err := conn.SessionSetup(); err != nil {
			t.Fatal(err)
		}
		if conn.unprovenLogon() != unproven {
			t.Errorf("server signs: %v; unprovenLogon = %v", signs, conn.unprovenLogon())
		}
	}
	// Windows says when a session is its guest's, so a session it gives
	// without saying so is the user's; a server that does not name itself
	// Windows may be the Samba that keeps quiet about it
	for system, unproven := range map[string]bool{"Windows 5.1": false, "Windows NT 1381": false, "Unix": true, "": true, "Not Windows": true} {
		srv := &oldServer{password: "secret", knows: []answerForm{answerNTLMv2}, system: system}
		conn, _ := srv.connect(t)
		conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
		if err := conn.SessionSetup(); err != nil {
			t.Fatal(err)
		}
		if conn.unprovenLogon() != unproven {
			t.Errorf("a server that names itself %q: unprovenLogon = %v", system, conn.unprovenLogon())
		}
	}

	// the logon of such a server takes turns with those of its kind; one
	// with extended security has a single form
	srv := &oldServer{password: "secret", knows: []answerForm{answerNTLMv2}}
	conn, _ := srv.connect(t)
	if !conn.answersChallenge() {
		t.Error("a server without extended security that sends a challenge answers it in one of two forms")
	}
	conn.engine.Connection.Server.Capabilities |= capabilities.CAP_EXTENDED_SECURITY
	if conn.answersChallenge() {
		t.Error("a server with extended security is logged on to with NTLMSSP")
	}
}

// A server that decides the logon by the LM answer signs with a key made of
// the LM hash, whatever else the logon carried. Its signature on the reply
// tells which key it is: the one that verifies.
func TestSMB1Conn_SigningAfterTheLMAnswer(t *testing.T) {
	srv := &oldServer{password: "secret", knows: []answerForm{answerNTLM}, lmOnly: true, signs: true}
	conn, _ := srv.connect(t)
	conn.answer = answerNTLM
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	var err error
	captureLog(t, func() { err = conn.SessionSetup() })
	if err != nil {
		t.Fatal(err)
	}
	if state := conn.engine.Connection; !state.IsSigningActive || !bytes.Equal(state.SigningSessionKey, srv.macKey) {
		t.Errorf("signing active %v with key %x, want %x", state.IsSigningActive, state.SigningSessionKey, srv.macKey)
	}
}
