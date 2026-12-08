package scanner

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/capabilities"
	smb1 "github.com/TheManticoreProject/Manticore/network/smb/smb_v10/client"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message/commands"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/securitymode"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/signing"
	"github.com/TheManticoreProject/Manticore/windows/errors/nt_status"
	"github.com/jfjallid/go-smb/krb5ssp"
	"github.com/jfjallid/go-smb/ntlmssp"
	"github.com/jfjallid/go-smb/smb"
	"github.com/jfjallid/go-smb/spnego"
	"github.com/jfjallid/gokrb5/v9/client"
	"github.com/jfjallid/gokrb5/v9/credentials"
	"github.com/jfjallid/gokrb5/v9/iana/etypeID"
	"github.com/jfjallid/gokrb5/v9/types"
	"github.com/vflame6/sharefinder/utils"
)

// scriptedTransport is the wire of an SMB1 engine in a test: every request
// is answered by reply, so a test decides what the "server" says.
type scriptedTransport struct {
	reply   func(request []byte) ([]byte, error)
	pending []byte
	err     error
	sent    int
	closed  bool
}

func (t *scriptedTransport) Connect(net.IP, int) error { return nil }
func (t *scriptedTransport) IsConnected() bool         { return !t.closed }
func (t *scriptedTransport) SetTimeout(time.Duration)  {}

func (t *scriptedTransport) Close() error {
	t.closed = true
	return nil
}

func (t *scriptedTransport) Send(data []byte) (int, error) {
	t.sent++
	t.pending, t.err = t.reply(data)
	return len(data), nil
}

func (t *scriptedTransport) Receive() ([]byte, error) {
	reply, err := t.pending, t.err
	t.pending, t.err = nil, nil
	if reply == nil && err == nil {
		err = io.EOF
	}
	return reply, err
}

// statusReply answers request with nothing but a status, the way servers
// report a failed command.
func statusReply(status uint32) func([]byte) ([]byte, error) {
	return func(request []byte) ([]byte, error) {
		reply := append([]byte(nil), request[:32]...)
		binary.LittleEndian.PutUint32(reply[5:], status)
		reply[9] |= 0x80                   // SMB_FLAGS_REPLY
		return append(reply, 0, 0, 0), nil // no parameter words, no data
	}
}

// scriptedSMB1 returns a logged-on SMB1 connection with the share DATA
// connected, whose server is reply.
func scriptedSMB1(reply func([]byte) ([]byte, error)) (*smb1Conn, *scriptedTransport) {
	wire := &scriptedTransport{reply: reply}
	engine := smb1.NewFromTransport(wire, net.ParseIP("192.0.2.7"), 445)
	engine.Connection.Server.SecurityMode = securitymode.NEGOTIATE_USER_SECURITY | securitymode.NEGOTIATE_ENCRYPT_PASSWORDS
	engine.Session = &smb1.Session{Client: engine, SessionUID: 100, TreeID: 5}
	conn := &smb1Conn{engine: engine, host: DNHost{IP: net.ParseIP("192.0.2.7")}, o: &Options{}, ctx: context.Background(), tree: "DATA"}
	return conn, wire
}

// logonAs gives the connection the scan options o and the logon mechanism
// that goes with them, as NewSMBConnection does.
func (c *smb1Conn) logonAs(o Options) {
	*c.o = o
	c.mechanism = GetSMBOptions(c.ctx, c.host, c.o).Initiator
}

// The statuses of the SMB1 engine reach the scanner as go-smb's errors: its
// checks for access denied, a missing file or rejected credentials are
// written against those.
func TestSMB1Error(t *testing.T) {
	// the engine's typed error counts by its code, whatever its text says
	typed := &nt_status.StatusError{Code: nt_status.NT_STATUS(smb.StatusAccessDenied), Message: "the open was refused"}
	tests := []struct {
		name   string
		err    error
		status uint32 // 0: the error carries no status and stays as it is
	}{
		{"session setup", errors.New("session setup failed: NT_STATUS_LOGON_FAILURE (0xc000006d)"), smb.StatusLogonFailure},
		{"session setup, unnamed status", errors.New("session setup failed: 0xc0000234"), smb.StatusAccountLockedOut},
		{"kerberos session setup", errors.New("kerberos session setup failed: NT_STATUS_ACCESS_DENIED (0xc0000022)"), smb.StatusAccessDenied},
		{"tree connect", errors.New("tree connect failed: 0xc00000cc"), smb.StatusBadNetworkName},
		{"a shorter number before the status", errors.New("Transaction2 (subcommand 0x0001) failed: 0xc0000022"), smb.StatusAccessDenied},
		{"wrapped", fmt.Errorf("FIND_NEXT2 failed: %w", errors.New("Transaction2 (subcommand 0x0002) failed: 0xc000003a")), smb.StatusObjectPathNotFound},
		{"typed", fmt.Errorf("failed to open named pipe %q: %w", `\svcctl`, typed), smb.StatusAccessDenied},
		{"a status go-smb has no name for", errors.New("Delete failed: 0xc0000043"), 0xc0000043},
		{"DOS code: bad password", errors.New("session setup failed: 0x00020002"), smb.StatusLogonFailure},
		{"DOS code: access denied", errors.New("tree connect failed: 0x00050001"), smb.StatusAccessDenied},
		{"DOS code: file not found", errors.New("Delete failed: 0x00020001"), smb.StatusObjectNameNotFound},
		{"DOS code: account disabled or expired", errors.New("session setup failed: 0x08bf0002"), smb.StatusAccountDisabled},
		{"DOS code: password expired", errors.New("session setup failed: 0x08c20002"), smb.StatusPasswordExpired},
		{"I/O", errors.New("failed to receive response message: failed to read Direct TCP header: EOF"), 0},
		{"a short number is not a status", errors.New("unexpected response command: 0x73"), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := smb1Error("Op", tt.err)
			var status *smb.NTStatusError
			if tt.status == 0 {
				if got != tt.err {
					t.Fatalf("an error without a status must stay as it is, got %v", got)
				}
				return
			}
			if !errors.As(got, &status) || status.Status != tt.status || status.Op != "Op" {
				t.Fatalf("smb1Error(%v) = %#v, want status 0x%08x", tt.err, got, tt.status)
			}
			if sentinel := smb.StatusMap[tt.status]; sentinel != nil && !errors.Is(got, sentinel) {
				t.Errorf("%v must match go-smb's sentinel %v", got, sentinel)
			}
		})
	}
	if smb1Error("Op", nil) != nil {
		t.Error("no error must stay no error")
	}
	if !IsCredentialRejection(smb1Error("SessionSetup", errors.New("session setup failed: 0x00020002"))) {
		t.Error("a bad password must count for the lockout guard, also as a DOS error code")
	}
	if !isExpectedSMBWriteDeniedError(smb1Error("NtCreateAndx", typed)) || !isNotFoundError(smb1Error("Delete", errors.New("Delete failed: 0xc0000034"))) {
		t.Error("the write probe must recognise a refused create and a file that is not there")
	}
}

// The root of a volume holds no "." and "..": a search of an empty share
// finds nothing, which servers report as an error status. That is a
// directory without entries, not one that cannot be read.
func TestSMB1Conn_EmptyDirectory(t *testing.T) {
	for _, status := range []uint32{smb.StatusNoSuchFile, smb.StatusNoMoreFiles, 0x00120001 /* ERRDOS, ERRnofiles */} {
		conn, _ := scriptedSMB1(statusReply(status))
		files, err := conn.ListDirectory("DATA", "", "*")
		if err != nil || len(files) != 0 {
			t.Errorf("status 0x%08x: ListDirectory = %v, %v; want an empty listing", status, files, err)
		}
	}
	conn, _ := scriptedSMB1(statusReply(smb.StatusAccessDenied))
	if _, err := conn.ListDirectory("DATA", "", "*"); !errors.Is(err, smb.StatusMap[smb.StatusAccessDenied]) {
		t.Errorf("ListDirectory = %v, want access denied", err)
	}
}

// SMB1 deletes by search pattern: a name with wildcards must never go out.
func TestSMB1Conn_DeleteRefusesPatterns(t *testing.T) {
	for _, name := range []string{"*", "*.txt", "probe?.txt", `dir\*`} {
		conn, wire := scriptedSMB1(statusReply(0))
		if err := conn.DeleteFile("DATA", name); err == nil {
			t.Errorf("DeleteFile(%q) must be refused", name)
		}
		if wire.sent != 0 {
			t.Errorf("DeleteFile(%q) sent %d request(s)", name, wire.sent)
		}
	}
	conn, wire := scriptedSMB1(statusReply(0))
	if err := conn.DeleteFile("DATA", "probe.txt"); err != nil || wire.sent != 1 {
		t.Errorf("DeleteFile of a plain name: %v, %d request(s)", err, wire.sent)
	}
}

// A reply the SMB1 engine cannot handle costs the exchange it belongs to:
// the scan goes on, and nothing more is sent on that connection.
func TestSMB1Conn_PanicIsContained(t *testing.T) {
	conn, wire := scriptedSMB1(func([]byte) ([]byte, error) { panic("index out of range [7] with length 3") })
	var err error
	captureLog(t, func() { err = conn.DeleteFile("DATA", "probe.txt") })
	if err == nil || !strings.Contains(err.Error(), "index out of range") || !strings.Contains(err.Error(), "192.0.2.7") {
		t.Fatalf("DeleteFile = %v, want an error that names the host and the failure", err)
	}
	sent := wire.sent
	if _, err := conn.ListDirectory("DATA", "", "*"); err == nil {
		t.Error("the connection must not be used after the engine failed on it")
	}
	conn.Close()
	if wire.sent != sent {
		t.Errorf("%d request(s) went out on a connection in an unknown state", wire.sent-sent)
	}
	if !wire.closed {
		t.Error("Close must close the connection")
	}
}

// After an I/O error there is nobody to log off from: Close must not wait
// for a reply to a logoff.
func TestSMB1Conn_NoLogoffOnADeadConnection(t *testing.T) {
	conn, wire := scriptedSMB1(func([]byte) ([]byte, error) { return nil, io.ErrUnexpectedEOF })
	if err := conn.DeleteFile("DATA", "probe.txt"); err == nil {
		t.Fatal("DeleteFile must fail")
	}
	sent := wire.sent
	conn.Close()
	if wire.sent != sent || !wire.closed {
		t.Errorf("Close sent %d request(s), closed %v; want none, true", wire.sent-sent, wire.closed)
	}

	// a refusal by the server leaves the connection usable: the logoff goes out
	conn, wire = scriptedSMB1(statusReply(smb.StatusAccessDenied))
	_ = conn.DeleteFile("DATA", "probe.txt")
	sent = wire.sent
	conn.Close()
	if wire.sent != sent+1 {
		t.Errorf("Close sent %d request(s) after a refused command, want the logoff", wire.sent-sent)
	}
}

// Servers flag an anonymous logon as a guest logon; the null session that was
// asked for must keep its name.
func TestSMB1Conn_NullSessionIsNotGuest(t *testing.T) {
	conn, _ := scriptedSMB1(statusReply(0))
	conn.engine.Session.Guest = true
	if !conn.IsGuestSession() || sessionTypeOf(conn) != SessionGuest {
		t.Error("a logon the server mapped to Guest is a guest session")
	}
	conn.o.NullSession = true
	if conn.IsGuestSession() || sessionTypeOf(conn) != SessionNull {
		t.Errorf("session type %q, want null", sessionTypeOf(conn))
	}
}

func TestSMB1Conn_TargetInfo(t *testing.T) {
	conn, _ := scriptedSMB1(statusReply(0))
	// Kerberos: no NTLM challenge, no names
	if info := conn.TargetInfo(); info != nil || conn.ServerDomains() != nil {
		t.Fatalf("TargetInfo = %+v without a challenge, want nil", info)
	}
	// Windows XP SP3: version 5.1, build 2600
	conn.target = &smb.TargetInfo{NBComputerName: "XP01", NBDomainName: "CORP", DnsDomainName: "corp.local", OS: 0x0f0000000a280105}
	if info := conn.TargetInfo(); info.NBComputerName != "XP01" || info.DnsDomainName != "corp.local" || info.GuessedOSVersion != "Windows NT 5.1 Build 2600" {
		t.Errorf("TargetInfo = %+v", info)
	}
	if got := conn.ServerDomains(); len(got) != 2 || got[0] != "CORP" || got[1] != "corp.local" {
		t.Errorf("ServerDomains = %v", got)
	}
	// the name the server gives itself says more than the build number
	conn.nativeOS = "Windows 5.1"
	if info := conn.TargetInfo(); info.GuessedOSVersion != "Windows 5.1" {
		t.Errorf("operating system %q, want the server's own name", info.GuessedOSVersion)
	}
	// a server without a version in its challenge, such as Samba 3
	conn.target, conn.nativeOS = &smb.TargetInfo{NBComputerName: "NAS"}, ""
	if info := conn.TargetInfo(); info.GuessedOSVersion != "" {
		t.Errorf("operating system %q, want none", info.GuessedOSVersion)
	}

	// a server without extended security has no challenge to name itself
	// in, but names itself and its domain in the negotiation, in UTF-16
	conn.target, conn.nativeOS = nil, "Unix"
	srv := conn.engine.Connection.Server
	srv.Name, srv.DomainName = string(utf16z("OLDBOX")), string(utf16z("WORKGROUP"))
	if info := conn.TargetInfo(); info == nil || info.NBComputerName != "OLDBOX" || info.NBDomainName != "WORKGROUP" || info.GuessedOSVersion != "Unix" {
		t.Errorf("TargetInfo = %+v", info)
	}
	// what is not a name is not shown as one
	srv.Name, srv.DomainName = "\x01\x02\x03\x04", ""
	if info := conn.TargetInfo(); info == nil || info.NBComputerName != "" {
		t.Errorf("TargetInfo = %+v, want no computer name", info)
	}
}

func TestFiletime(t *testing.T) {
	when := time.Date(2003, 4, 24, 12, 30, 15, 0, time.UTC)
	if got := utils.ConvertToUnixTimestamp(filetime(when)); !got.Equal(when) {
		t.Errorf("filetime round trip: %v, want %v", got.UTC(), when)
	}
	if filetime(time.Time{}) != 0 {
		t.Error("a time the server left out is 0")
	}
}

// A server that requires signing must prove with its signature on the logon
// reply that it knows the session key; from then on every message is signed.
func TestSMB1Conn_SigningStartsWithTheLogonReply(t *testing.T) {
	key := []byte("0123456789abcdef")
	signedReply := func(sequence uint32) []byte {
		reply, _ := statusReply(0)(make([]byte, 32))
		copy(reply, "\xffSMB\x73")
		signing.Sign(key, reply, sequence)
		return reply
	}
	required := func() *smb1Conn {
		conn, _ := scriptedSMB1(statusReply(0))
		conn.engine.Session = nil
		conn.engine.Connection.Server.SigningState = smb1.SigningStateRequired
		return conn
	}

	conn := required()
	if err := conn.loggedOn(setupReply{uid: 7, raw: signedReply(1)}, key, key); err != nil {
		t.Fatal(err)
	}
	state := conn.engine.Connection
	if !state.IsSigningActive || !bytes.Equal(state.SigningSessionKey, key) || state.ClientNextSendSequenceNumber != 2 {
		t.Errorf("signing active %v, next sequence number %d; want true, 2", state.IsSigningActive, state.ClientNextSendSequenceNumber)
	}
	if conn.engine.Session == nil || conn.engine.Session.SessionUID != 7 {
		t.Errorf("session %+v, want the one the server granted", conn.engine.Session)
	}

	// a signature that is missing, or made for another message
	unsigned, _ := statusReply(0)(make([]byte, 32))
	for name, raw := range map[string][]byte{"unsigned": unsigned, "wrong sequence number": signedReply(3)} {
		conn = required()
		if err := conn.loggedOn(setupReply{uid: 7, raw: raw}, key, key); err == nil {
			t.Errorf("%s: the logon must fail", name)
		}
		if conn.engine.Connection.IsSigningActive || conn.engine.Session != nil {
			t.Errorf("%s: no session may come of a reply that does not verify", name)
		}
	}

	// a guest session shares no key with the server: it stays unsigned
	conn = required()
	if err := conn.loggedOn(setupReply{uid: 8, guest: true, raw: unsigned}, key, key); err != nil {
		t.Fatal(err)
	}
	if conn.engine.Connection.IsSigningActive || !conn.engine.Session.Guest || len(conn.engine.Session.SessionKey) != 0 {
		t.Error("a guest session must not be signed")
	}

	// A guest scan logs on as an account nobody has. The session it gets
	// is the guest's also when the server does not say so, as Samba 3.0 does
	// not: there is no key to sign with, and the session is not a user's.
	conn = required()
	conn.o.Mode = AuthGuest
	if err := conn.loggedOn(setupReply{uid: 12, raw: unsigned}, key, key); err != nil {
		t.Fatalf("guest scan: %v", err)
	}
	if conn.engine.Connection.IsSigningActive || sessionTypeOf(conn) != SessionGuest {
		t.Errorf("guest scan: signing active %v, session %s", conn.engine.Connection.IsSigningActive, sessionTypeOf(conn))
	}

	// a user's session without a key cannot be signed: on a server that
	// requires signing every request would come back as "access denied",
	// which reads like a finding
	conn = required()
	if err := conn.loggedOn(setupReply{uid: 10, raw: unsigned}, nil, nil); err == nil || conn.engine.Session != nil {
		t.Errorf("loggedOn = %v, session %v: a session that cannot be signed must fail the logon", err, conn.engine.Session)
	}
	// a null session has none either, and servers serve it unsigned
	conn = required()
	conn.o.NullSession = true
	if err := conn.loggedOn(setupReply{uid: 11, raw: unsigned}, nil, nil); err != nil || conn.engine.Connection.IsSigningActive {
		t.Errorf("null session: loggedOn = %v", err)
	}

	// a server that does not require signing is not asked to sign
	conn, _ = scriptedSMB1(statusReply(0))
	conn.engine.Connection.Server.SigningState = smb1.SigningStateEnabled
	if err := conn.loggedOn(setupReply{uid: 9, raw: unsigned}, key, key); err != nil || conn.engine.Connection.IsSigningActive {
		t.Errorf("loggedOn = %v, signing active %v; want nil, false", err, conn.engine.Connection.IsSigningActive)
	}
}

func TestSMB1_ResponseToken(t *testing.T) {
	challenge := []byte("NTLMSSP\x00\x02\x00\x00\x00rest")
	// a server that answers without SPNEGO
	if got, err := responseToken(challenge); err != nil || !bytes.Equal(got, challenge) {
		t.Errorf("bare NTLMSSP: %q, %v", got, err)
	}
	// a negTokenTarg: accept-incomplete, NTLMSSP, the challenge
	wrapped := tlv(0xa1, tlv(0x30, tlv(0xa0, []byte{0x0a, 0x01, 0x01}), tlv(0xa1, derNTLMSSP), tlv(0xa2, tlv(0x04, challenge))))
	if got, err := responseToken(wrapped); err != nil || !bytes.Equal(got, challenge) {
		t.Errorf("negTokenTarg: %q, %v", got, err)
	}
	for name, blob := range map[string][]byte{
		"empty":        nil,
		"not a token":  []byte("220 ready\r\n"),
		"no challenge": tlv(0xa1, tlv(0x30, tlv(0xa0, []byte{0x0a, 0x01, 0x02}))),
	} {
		if got, err := responseToken(blob); err == nil {
			t.Errorf("%s: got %q, want an error", name, got)
		}
	}
}

// DER lengths: one byte up to 127, then 0x81 and 0x82 forms.
func TestTLV(t *testing.T) {
	for _, n := range []int{0, 1, 127, 128, 255, 256, 4000, 65535, 65536, 70000} {
		element := tlv(0x04, make([]byte, n))
		var value asn1.RawValue
		rest, err := asn1.Unmarshal(element, &value)
		if err != nil || len(rest) != 0 || len(value.Bytes) != n || value.Tag != asn1.TagOctetString {
			t.Errorf("%d bytes: %v, %d left over, %d decoded", n, err, len(rest), len(value.Bytes))
		}
	}
}

// A server that answers the first leg of the logon with a refusal has said
// all there is to say: no second leg goes out.
func TestSMB1Conn_LogonRefusedAtOnce(t *testing.T) {
	for status, rejection := range map[uint32]bool{smb.StatusLogonFailure: true, smb.StatusAccessDenied: false, 0x00020002 /* ERRSRV, ERRbadpw */ : true} {
		conn, wire := scriptedSMB1(statusReply(status))
		conn.engine.Session = nil
		conn.engine.Connection.Server.Capabilities = capabilities.CAP_EXTENDED_SECURITY | capabilities.CAP_UNICODE
		conn.logonAs(Options{Username: "jdoe", Password: "secret", Domain: "CORP", Mode: AuthUser})
		err := conn.SessionSetup()
		var ntStatus *smb.NTStatusError
		if !errors.As(err, &ntStatus) || IsCredentialRejection(err) != rejection {
			t.Errorf("status 0x%08x: SessionSetup = %v, rejection %v; want a status error, rejection %v", status, err, IsCredentialRejection(err), rejection)
		}
		if wire.sent != 1 || conn.engine.Session != nil {
			t.Errorf("status 0x%08x: %d request(s), session %v; want 1, none", status, wire.sent, conn.engine.Session)
		}
	}

	// success where a challenge is due is not a logon
	conn, wire := scriptedSMB1(statusReply(0))
	conn.engine.Session = nil
	conn.engine.Connection.Server.Capabilities = capabilities.CAP_EXTENDED_SECURITY
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	err := conn.SessionSetup()
	var ntStatus *smb.NTStatusError
	if err == nil || errors.As(err, &ntStatus) || conn.engine.Session != nil || wire.sent != 1 {
		t.Errorf("SessionSetup = %v, session %v, %d request(s); want an error that is not a status, none, 1", err, conn.engine.Session, wire.sent)
	}
}

// legacySetup is a session setup without extended security, as a test
// reads it off the wire.
type legacySetup struct {
	flags2, vcNumber     uint16
	password             string // the bytes of the first password field
	unicodePasswordBytes int
	account, domain      string
}

func readLegacySetup(t *testing.T, request []byte) legacySetup {
	t.Helper()
	if len(request) < 61 || request[4] != 0x73 || request[32] != 13 {
		t.Fatalf("not a session setup with 13 parameter words: % x", request[:min(len(request), 40)])
	}
	words := request[33:59]
	data := request[61:]
	n := int(binary.LittleEndian.Uint16(words[14:]))
	fields := strings.SplitN(string(data[n:]), "\x00", 3)
	if len(fields) < 3 {
		t.Fatalf("the strings after the password are cut off: %q", data[n:])
	}
	return legacySetup{
		flags2:               binary.LittleEndian.Uint16(request[10:]),
		vcNumber:             binary.LittleEndian.Uint16(words[8:]),
		password:             string(data[:n]),
		unicodePasswordBytes: int(binary.LittleEndian.Uint16(words[16:])),
		account:              fields[0],
		domain:               fields[1],
	}
}

// legacyServer is a logged-off connection to a server without extended
// security: Samba 2, or a Samba 3 set up like it. It answers every session
// setup with status, as the Guest account when guest is set.
func legacyServer(mode securitymode.SecurityMode, status uint32, guest bool) (*smb1Conn, *scriptedTransport, *[][]byte) {
	var requests [][]byte
	conn, wire := scriptedSMB1(func(request []byte) ([]byte, error) {
		requests = append(requests, append([]byte(nil), request...))
		if status != 0 {
			return statusReply(status)(request)
		}
		action := byte(0)
		if guest {
			action = 1
		}
		return setupReplyBytes(0, []byte{0xff, 0, 0, 0, action, 0}, []byte("Unix\x00Samba 3.0.24\x00WORKGROUP\x00")), nil
	})
	conn.engine.Session, conn.tree = nil, ""
	server := conn.engine.Connection.Server
	server.SecurityMode = mode
	server.Capabilities = capabilities.CAP_UNICODE | capabilities.CAP_NT_SMBS | capabilities.CAP_STATUS32
	return conn, wire, &requests
}

// A server that wants the password itself gets it: the owner of the scan
// has said so, and old servers that know nothing else are what the SMB1
// code is for. It goes out the way the clients of such servers sent it.
func TestSMB1Conn_PlaintextLogon(t *testing.T) {
	const plaintext = securitymode.NEGOTIATE_USER_SECURITY // accounts, and no challenge to answer
	conn, wire, requests := legacyServer(plaintext, 0, false)
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Domain: "CORP", Mode: AuthUser})
	var err error
	out := captureLog(t, func() { err = conn.SessionSetup() })
	if err != nil {
		t.Fatal(err)
	}
	if wire.sent != 1 {
		t.Fatalf("%d requests, want one session setup", wire.sent)
	}
	// the operator is told which host got the password unprotected
	if !strings.Contains(out, "192.0.2.7") || !strings.Contains(out, "clear text") {
		t.Errorf("the clear-text logon must be announced: %q", out)
	}
	setup := readLegacySetup(t, (*requests)[0])
	if setup.password != "secret\x00" || setup.unicodePasswordBytes != 0 || setup.account != "jdoe" || setup.domain != "CORP" {
		t.Errorf("session setup %+v", setup)
	}
	// single-byte strings, no extended security, and not a first connection
	if setup.flags2&0x8800 != 0 || setup.vcNumber == 0 {
		t.Errorf("flags2 %#04x, VcNumber %d", setup.flags2, setup.vcNumber)
	}
	if conn.engine.Session == nil || conn.engine.Session.SessionUID != 0x0801 || sessionTypeOf(conn) != SessionUser {
		t.Errorf("session %+v, type %s", conn.engine.Session, sessionTypeOf(conn))
	}
	if info := conn.TargetInfo(); info == nil || info.GuessedOSVersion != "Unix" {
		t.Errorf("TargetInfo = %+v, want the operating system of the answer", info)
	}

	// a wrong password counts for the lockout guard
	conn, _, _ = legacyServer(plaintext, smb.StatusLogonFailure, false)
	conn.logonAs(Options{Username: "jdoe", Password: "wrong", Mode: AuthUser})
	if err := conn.SessionSetup(); !IsCredentialRejection(err) || conn.engine.Session != nil {
		t.Errorf("SessionSetup = %v, want the rejection", err)
	}

	// a hash is not a password: nothing can be sent
	conn, wire, _ = legacyServer(plaintext, 0, false)
	conn.logonAs(Options{Username: "jdoe", HashBytes: bytes.Repeat([]byte{0x31}, 16), Mode: AuthUser})
	if err := conn.SessionSetup(); err == nil || wire.sent != 0 || IsCredentialRejection(err) {
		t.Errorf("SessionSetup = %v with %d request(s); a server that wants the password cannot take a hash", err, wire.sent)
	}

	// The logon is sent in single bytes, which such a server reads in a
	// code page of its own: a name or password beyond ASCII would arrive as
	// another one, and the server would count a failed logon for the right
	// password. Such credentials are not sent.
	for _, o := range []Options{
		{Username: "jdoe", Password: "пароль", Mode: AuthUser},
		{Username: "jörg", Password: "secret", Mode: AuthUser},
	} {
		conn, wire, _ = legacyServer(plaintext, 0, false)
		conn.logonAs(o)
		out := captureLog(t, func() { err = conn.SessionSetup() })
		if err == nil || wire.sent != 0 || IsCredentialRejection(err) || out != "" {
			t.Errorf("%s: SessionSetup = %v with %d request(s) and output %q; want a refusal to send", o.Username, err, wire.sent, out)
		}
	}
}

// A null session and a guest probe have no secret to protect: a server from
// before NTLMSSP gets them the same way whether it wants passwords or answers
// to a challenge. (For an account on such a server see smb1_legacy_test.go.)
func TestSMB1Conn_NullAndGuestWithoutNTLMSSP(t *testing.T) {
	const challenge = securitymode.NEGOTIATE_USER_SECURITY | securitymode.NEGOTIATE_ENCRYPT_PASSWORDS
	for _, mode := range []securitymode.SecurityMode{challenge, securitymode.NEGOTIATE_USER_SECURITY} {
		// a null session: no account, and one zero byte for a password
		conn, wire, requests := legacyServer(mode, 0, false)
		conn.logonAs(Options{NullSession: true, Mode: AuthNull})
		var err error
		out := captureLog(t, func() { err = conn.SessionSetup() })
		if err != nil || wire.sent != 1 || sessionTypeOf(conn) != SessionNull {
			t.Fatalf("null session: %v, %d request(s), type %s", err, wire.sent, sessionTypeOf(conn))
		}
		if out != "" {
			t.Errorf("no secret went out, there is nothing to warn of: %q", out)
		}
		if setup := readLegacySetup(t, (*requests)[0]); setup.account != "" || setup.password != "\x00" || setup.vcNumber == 0 {
			t.Errorf("null session setup %+v", setup)
		}

		// a guest probe: an account nobody has, which the server maps to Guest
		conn, _, requests = legacyServer(mode, 0, true)
		conn.logonAs(Options{Username: "anonymous_probe", Mode: AuthGuest})
		if err := conn.SessionSetup(); err != nil || sessionTypeOf(conn) != SessionGuest {
			t.Fatalf("guest probe: %v, type %s", err, sessionTypeOf(conn))
		}
		if setup := readLegacySetup(t, (*requests)[0]); setup.account != "anonymous_probe" || setup.password != "\x00" {
			t.Errorf("guest session setup %+v", setup)
		}
	}
}

// A server with share-level security has no accounts: each share has its
// own password, or none. There is nobody to log on as, but what is shared
// without a password can be had without a logon, which a null or guest scan
// is after.
func TestSMB1Conn_ShareLevelServer(t *testing.T) {
	shareLevel := func(o Options) (*smb1Conn, *scriptedTransport) {
		conn, wire := scriptedSMB1(statusReply(0))
		conn.engine.Session, conn.tree = nil, ""
		conn.engine.Connection.Server.SecurityMode = securitymode.NEGOTIATE_ENCRYPT_PASSWORDS // bit 0 clear: share level
		*conn.o = o
		return conn, wire
	}

	conn, wire := shareLevel(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	err := conn.SessionSetup()
	if err == nil || !strings.Contains(err.Error(), "share") || IsCredentialRejection(err) {
		t.Errorf("SessionSetup = %v, want an error that names share-level security", err)
	}
	if wire.sent != 0 {
		t.Errorf("%d request(s) sent to a server without accounts", wire.sent)
	}

	for name, o := range map[string]Options{
		"null":  {NullSession: true, Mode: AuthNull},
		"guest": {Username: "anonymous_probe", Mode: AuthGuest},
	} {
		conn, wire := shareLevel(o)
		if err := conn.SessionSetup(); err != nil {
			t.Fatalf("%s: SessionSetup = %v", name, err)
		}
		if wire.sent != 0 {
			t.Errorf("%s: %d request(s) sent; a server without accounts takes no logon", name, wire.sent)
		}
		if got := sessionTypeOf(conn); got != SessionNull {
			t.Errorf("%s: session type %q, want null: nobody was logged on", name, got)
		}
		// the shares are connected without a session
		if conn.engine.Session == nil || conn.engine.Session.SessionUID != 0 {
			t.Errorf("%s: session %+v, want the engine ready to connect shares with no user id", name, conn.engine.Session)
		}
		// and there is no session to log off from
		conn.Close()
		if wire.sent != 0 || !wire.closed {
			t.Errorf("%s: Close sent %d request(s), closed %v; want none, true", name, wire.sent, wire.closed)
		}
	}
}

// setupReplyBytes builds the answer to a session setup: the header, the
// parameter words and the data.
func setupReplyBytes(headerFlags2 uint16, words, data []byte) []byte {
	raw := make([]byte, 32)
	copy(raw, "\xffSMB\x73")
	raw[9] = 0x80
	binary.LittleEndian.PutUint16(raw[10:], headerFlags2)
	binary.LittleEndian.PutUint16(raw[28:], 0x0801) // UID
	raw = append(raw, byte(len(words)/2))
	raw = append(raw, words...)
	raw = binary.LittleEndian.AppendUint16(raw, uint16(len(data)))
	return append(raw, data...)
}

func utf16z(s string) []byte {
	var out []byte
	for _, r := range s {
		out = append(out, byte(r), 0)
	}
	return append(out, 0, 0)
}

// The answer to a session setup is read here, not by the engine, which
// loses its place before the operating system name when the token before it
// has an odd length, and gives up on the answers of servers without
// extended security.
func TestReadSetupReply(t *testing.T) {
	const unicodeFlag = 0x8000
	andx := []byte{0xff, 0, 0, 0}
	words := func(action, tokenLen uint16) []byte {
		w := binary.LittleEndian.AppendUint16(append([]byte(nil), andx...), action)
		return binary.LittleEndian.AppendUint16(w, tokenLen)
	}
	even, odd := []byte("TOKEN!"), []byte("TOKEN")

	tests := []struct {
		name      string
		raw       []byte
		token     string
		guest     bool
		nativeOS  string
		wantError bool
	}{
		{name: "Unicode, even token: a pad byte aligns the name",
			raw:   setupReplyBytes(unicodeFlag, words(0, 6), append(append(append([]byte(nil), even...), 0), utf16z("Windows 5.1")...)),
			token: "TOKEN!", nativeOS: "Windows 5.1"},
		{name: "Unicode, odd token: the name follows at once",
			raw:   setupReplyBytes(unicodeFlag, words(1, 5), append(append([]byte(nil), odd...), utf16z("Windows Server 2003 3790 Service Pack 2")...)),
			token: "TOKEN", guest: true, nativeOS: "Windows Server 2003 3790 Service Pack 2"},
		{name: "OEM strings",
			raw:   setupReplyBytes(0, words(0, 5), append(append([]byte(nil), odd...), "Unix\x00Samba 3.0.24\x00"...)),
			token: "TOKEN", nativeOS: "Unix"},
		{name: "no token, as a server without extended security answers",
			raw:      setupReplyBytes(0, append(append([]byte(nil), andx...), 1, 0), []byte("Unix\x00Samba\x00WORKGROUP\x00")),
			guest:    true,
			nativeOS: "Unix"},
		{name: "a refusal has neither words nor data", raw: setupReplyBytes(0, nil, nil)},
		{name: "a token longer than the message", raw: setupReplyBytes(unicodeFlag, words(0, 4000), even), wantError: true},
		{name: "cut off in the words", raw: setupReplyBytes(unicodeFlag, words(0, 6), even)[:36], wantError: true},
		{name: "an unterminated name is taken as far as it goes",
			raw:   setupReplyBytes(unicodeFlag, words(0, 5), append(append([]byte(nil), odd...), 'W', 0, 'i', 0, 'n', 0)),
			token: "TOKEN", nativeOS: "Win"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reply, err := readSetupReply(tt.raw)
			if tt.wantError {
				if err == nil {
					t.Fatalf("readSetupReply = %+v, want an error", reply)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(reply.token) != tt.token || reply.guest != tt.guest || reply.nativeOS != tt.nativeOS || reply.uid != 0x0801 {
				t.Errorf("reply = token %q, guest %v, OS %q, uid %#x; want %q, %v, %q", reply.token, reply.guest, reply.nativeOS, reply.uid, tt.token, tt.guest, tt.nativeOS)
			}
		})
	}
	if _, err := readSetupReply([]byte("\xffSMB")); err == nil {
		t.Error("a message shorter than its header must be refused")
	}
}

// stubClient is an smbClient that only knows what the server said of itself.
type stubClient struct {
	smbClient
	info *smb.TargetInfo
}

func (s stubClient) TargetInfo() *smb.TargetInfo { return s.info }
func (s stubClient) Dialect() string             { return dialectSMB1 }

// After a Kerberos logon over SMB1 the server has still named its operating
// system, though not itself: the host keeps the name it was scanned by.
func TestDescribeHost_OperatingSystemWithoutNames(t *testing.T) {
	conn := &Connection{host: "10.0.0.5", SessionType: SessionUser, session: stubClient{info: &smb.TargetInfo{GuessedOSVersion: "Windows Server 2003 3790 Service Pack 2"}}}
	h := describeHost(conn, DNHost{Hostname: "fs01.corp.local", IP: net.ParseIP("10.0.0.5")}, &Options{Domain: "corp.local", NullSession: true})
	if h.Version != "Windows Server 2003 3790 Service Pack 2" || h.Hostname != "fs01.corp.local" || h.Domain != "corp.local" {
		t.Errorf("host = version %q, name %q, domain %q", h.Version, h.Hostname, h.Domain)
	}

	// a server that names anything about itself is described by that alone:
	// the domain of the credentials is not its domain
	for _, info := range []*smb.TargetInfo{
		{NBDomainName: "WORKGROUP"},
		{DnsDomainName: "other.example"},
		{NBComputerName: "NAS", NBDomainName: "WORKGROUP"},
	} {
		conn.session = stubClient{info: info}
		h = describeHost(conn, DNHost{Hostname: "fs01.corp.local", IP: net.ParseIP("10.0.0.5")}, &Options{Domain: "corp.local", NullSession: true})
		if h.Hostname != info.NBComputerName || h.Domain != info.DnsDomainName {
			t.Errorf("%+v: host = name %q, domain %q; want what the server said", info, h.Hostname, h.Domain)
		}
	}
}

// Once the logon is done, the checks of a host take "the server said no"
// and "the connection is gone" for the same thing: no access. A connection
// that breaks must therefore say so itself, once, or what the scan shows
// for the host from there on reads like findings.
func TestSMB1Conn_ABrokenConnectionIsReported(t *testing.T) {
	conn, _ := scriptedSMB1(func([]byte) ([]byte, error) { return nil, io.ErrUnexpectedEOF })
	out := captureLog(t, func() {
		_ = conn.DeleteFile("DATA", "a.txt")
		_, _ = conn.ListDirectory("DATA", "", "*")
		conn.Close()
	})
	if strings.Count(out, "192.0.2.7") != 1 || !strings.Contains(out, "incomplete") || strings.Contains(out, "[ERROR]") {
		t.Errorf("want one warning that names the host and says the results are incomplete:\n%s", out)
	}

	// a reply the engine cannot handle is a bug, and is reported as one
	conn, _ = scriptedSMB1(func([]byte) ([]byte, error) { panic("index out of range [7] with length 3") })
	out = captureLog(t, func() {
		_ = conn.DeleteFile("DATA", "a.txt")
		_, _ = conn.ListDirectory("DATA", "", "*")
	})
	if strings.Count(out, "[ERROR]") != 1 || !strings.Contains(out, "192.0.2.7") || !strings.Contains(out, "index out of range") {
		t.Errorf("want one error that names the host and the cause:\n%s", out)
	}

	// before the logon is done, the failed negotiation or logon is the report
	conn, _ = scriptedSMB1(func([]byte) ([]byte, error) { return nil, io.ErrUnexpectedEOF })
	conn.engine.Session = nil
	conn.logonAs(Options{Username: "jdoe", Password: "secret", Mode: AuthUser})
	conn.engine.Connection.Server.Capabilities = capabilities.CAP_EXTENDED_SECURITY
	if out = captureLog(t, func() { _ = conn.SessionSetup() }); out != "" {
		t.Errorf("a failed logon is reported by the scan, not here: %s", out)
	}

	// after Ctrl+C every connection breaks: that is not news
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, _ = scriptedSMB1(func([]byte) ([]byte, error) { return nil, io.ErrUnexpectedEOF })
	conn.ctx = ctx
	if out = captureLog(t, func() { _ = conn.DeleteFile("DATA", "a.txt") }); out != "" {
		t.Errorf("a connection closed by the scan itself needs no warning: %s", out)
	}

	// a server that does not answer the logoff has not spoilt any result
	answers := 0
	conn, _ = scriptedSMB1(func(request []byte) ([]byte, error) {
		if answers++; answers > 1 {
			return nil, io.ErrUnexpectedEOF
		}
		return statusReply(0)(request)
	})
	if out = captureLog(t, func() {
		_ = conn.DeleteFile("DATA", "a.txt")
		conn.Close()
	}); out != "" {
		t.Errorf("a failed logoff needs no warning: %s", out)
	}
}

// A Kerberos logon over SMB1, against a server that requires signing: one
// session setup that offers Kerberos the way Windows clients do and carries
// the request with the ticket; the server's answer proves it has the ticket's
// key and names the key that signs the session from then on.
func TestSMB1Conn_KerberosLogon(t *testing.T) {
	// jdoe@CORP.LOCAL holds a ticket for the server. The Kerberos client is
	// built from the ticket cache here: go-smb reads no cache on macOS.
	writeCCache(t, "cifs/fs01.corp.local")
	cache, err := credentials.LoadCCache(os.Getenv("KRB5CCNAME"))
	if err != nil {
		t.Fatal(err)
	}
	krb5Conf, err := newKrb5Config("CORP.LOCAL", "192.0.2.10", nil)
	if err != nil {
		t.Fatal(err)
	}
	krb, err := client.NewFromCCache(cache, []string{"cifs", "fs01.corp.local"}, krb5Conf, client.DisablePAFXFAST(true))
	if err != nil {
		t.Fatal(err)
	}
	kerberos := &spnego.KRB5Initiator{User: "jdoe", Domain: "corp.local", SPN: "cifs/fs01.corp.local"}
	if err := kerberos.SetClient(krb5ssp.NewClient(krb)); err != nil {
		t.Fatal(err)
	}
	ticketKey := rc4Key(t, windowsRC4Offer.ekey)
	sessionKey := types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: bytes.Repeat([]byte{0x5a}, 32)}

	var requests [][]byte
	conn, wire := scriptedSMB1(func(request []byte) ([]byte, error) {
		requests = append(requests, append([]byte(nil), request...))
		// accept-completed, Kerberos, and the server's half of the mutual
		// authentication, which carries the session key
		answer := tlv(0xa1, tlv(0x30, tlv(0xa0, []byte{0x0a, 0x01, 0x00}), tlv(0xa1, derKerberos), tlv(0xa2, tlv(0x04, apRepToken(t, ticketKey, sessionKey)))))
		words := binary.LittleEndian.AppendUint16([]byte{0xff, 0, 0, 0, 0, 0}, uint16(len(answer)))
		data := append(answer, make([]byte, (len(answer)+1)%2)...) // 43 bytes precede the data
		reply := setupReplyBytes(0x8000, words, append(data, utf16z("Windows Server 2003 3790 Service Pack 2")...))
		signing.Sign(sessionKey.KeyValue, reply, 1)
		return reply, nil
	})
	conn.engine.Session, conn.tree = nil, ""
	server := conn.engine.Connection.Server
	server.Capabilities = capabilities.CAP_EXTENDED_SECURITY | capabilities.CAP_UNICODE
	server.SigningState = smb1.SigningStateRequired
	conn.host = DNHost{Hostname: "fs01.corp.local", IP: net.ParseIP("192.0.2.7")}
	*conn.o = Options{Kerberos: true, Username: "jdoe", Domain: "corp.local", Mode: AuthUser}
	conn.mechanism = kerberos

	if err := conn.SessionSetup(); err != nil {
		t.Fatal(err)
	}
	if wire.sent != 1 {
		t.Fatalf("%d requests, want the one session setup of a Kerberos logon", wire.sent)
	}

	// what went out
	request := message.NewMessage()
	if err := request.Unmarshal(requests[0]); err != nil {
		t.Fatal(err)
	}
	setup, ok := request.Command.(*commands.SessionSetupAndxRequest)
	if !ok || setup.VcNumber == 0 {
		t.Fatalf("request %T, VcNumber %d", request.Command, setup.VcNumber)
	}
	// an initial token for SPNEGO: a negTokenInit with the offered
	// mechanisms and the mechanism's token, and nothing else
	app, ok1 := only(setup.SecurityBlob, asn1.ClassApplication, 0)
	oid, rest, ok2 := der(app, asn1.ClassUniversal, asn1.TagOID)
	init, ok3 := only(rest, asn1.ClassContextSpecific, 0)
	seq, ok4 := only(init, asn1.ClassUniversal, asn1.TagSequence)
	mechTypes, rest, ok5 := der(seq, asn1.ClassContextSpecific, 0)
	mechToken, ok6 := only(rest, asn1.ClassContextSpecific, 2)
	ticket, ok7 := only(mechToken, asn1.ClassUniversal, asn1.TagOctetString)
	wellFormed := ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7
	if !wellFormed || !bytes.Equal(oid, derSPNEGO[2:]) {
		t.Fatalf("the security blob is not a negTokenInit with a mechanism token: % x", setup.SecurityBlob)
	}
	// Windows 2000's wrong identifier for Kerberos first, then the right one
	if want := tlv(0x30, derMSKerberos, derKerberos); !bytes.Equal(mechTypes, want) {
		t.Errorf("offered mechanisms % x, want % x", mechTypes, want)
	}
	// the Kerberos request to the service: an application token for the
	// Kerberos mechanism, token id 01 00
	inner, isApp := only(ticket, asn1.ClassApplication, 0)
	if !isApp || !bytes.HasPrefix(inner, append(append([]byte(nil), derKerberos...), 1, 0)) {
		t.Errorf("the mechanism token is not a Kerberos AP-REQ: % x", ticket[:min(len(ticket), 24)])
	}

	// what came of it
	state := conn.engine.Connection
	if !state.IsSigningActive || !bytes.Equal(state.SigningSessionKey, sessionKey.KeyValue) || state.ClientNextSendSequenceNumber != 2 {
		t.Errorf("signing active %v with the server's session key %v, next sequence number %d", state.IsSigningActive, bytes.Equal(state.SigningSessionKey, sessionKey.KeyValue), state.ClientNextSendSequenceNumber)
	}
	if conn.engine.Session == nil || conn.engine.Session.SessionUID != 0x0801 || sessionTypeOf(conn) != SessionUser {
		t.Errorf("session %+v", conn.engine.Session)
	}
	// no names without NTLM, but the operating system
	if info := conn.TargetInfo(); info == nil || info.GuessedOSVersion != "Windows Server 2003 3790 Service Pack 2" || info.NBComputerName != "" {
		t.Errorf("TargetInfo = %+v", info)
	}
}

// ntlmServer answers the two session setups of an NTLM logon: the first
// with a challenge and firstStatus, the second with lastStatus.
func ntlmServer(t *testing.T, firstStatus, lastStatus uint32) (*smb1Conn, *scriptedTransport) {
	t.Helper()
	challenge := ntlmssp.NewChallenge()
	challenge.ServerChallenge = 0x1122334455667788
	name := utf16z("OLDBOX")
	name = name[:len(name)-2]
	challenge.TargetInfo = &ntlmssp.AvPairSlice{
		{AvID: ntlmssp.MsvAvNbComputerName, AvLen: uint16(len(name)), Value: name},
		{AvID: ntlmssp.MsvAvEOL},
	}
	raw, err := challenge.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	token := tlv(0xa1, tlv(0x30, tlv(0xa0, []byte{0x0a, 0x01, 0x01}), tlv(0xa1, derNTLMSSP), tlv(0xa2, tlv(0x04, raw))))

	leg := 0
	conn, wire := scriptedSMB1(func(request []byte) ([]byte, error) {
		if leg++; leg == 1 {
			words := binary.LittleEndian.AppendUint16([]byte{0xff, 0, 0, 0, 0, 0}, uint16(len(token)))
			reply := setupReplyBytes(0, words, append(append([]byte(nil), token...), "Unix\x00Samba\x00"...))
			binary.LittleEndian.PutUint32(reply[5:], firstStatus)
			return reply, nil
		}
		if lastStatus != 0 {
			return statusReply(lastStatus)(request)
		}
		return setupReplyBytes(0, []byte{0xff, 0, 0, 0, 0, 0, 0, 0}, []byte("Unix\x00Samba\x00")), nil
	})
	conn.engine.Session, conn.tree = nil, ""
	conn.engine.Connection.Server.Capabilities = capabilities.CAP_EXTENDED_SECURITY
	conn.logonAs(Options{Username: "jdoe", Password: "secret", LocalAuth: true, Mode: AuthUser})
	return conn, wire
}

// A server that answers in DOS error codes instead of NT status codes (an
// old Samba set up that way) says "more data" where the others say "more
// processing required", and "access denied" where they say "logon failure".
// The logon reads both, and the lockout guard counts the refusal.
func TestSMB1Conn_ServerWithDOSErrorCodes(t *testing.T) {
	const moreData, noAccess, srvAccess = 0x00EA0001, 0x00050001, 0x00040002
	for _, first := range []uint32{smb.StatusMoreProcessingRequired, moreData} {
		conn, wire := ntlmServer(t, first, 0)
		if err := conn.SessionSetup(); err != nil {
			t.Fatalf("first answer 0x%08x: %v", first, err)
		}
		if wire.sent != 2 || conn.engine.Session == nil || sessionTypeOf(conn) != SessionUser {
			t.Errorf("first answer 0x%08x: %d requests, session %v", first, wire.sent, conn.engine.Session)
		}
		// what the challenge said of the server
		if info := conn.TargetInfo(); info == nil || info.NBComputerName != "OLDBOX" || info.GuessedOSVersion != "Unix" {
			t.Errorf("TargetInfo = %+v", info)
		}
	}
	for _, refusal := range []uint32{smb.StatusLogonFailure, 0x00020002, noAccess, srvAccess} {
		conn, _ := ntlmServer(t, moreData, refusal)
		if err := conn.SessionSetup(); !IsCredentialRejection(err) || conn.engine.Session != nil {
			t.Errorf("refusal 0x%08x: SessionSetup = %v, want a rejection of the credentials", refusal, err)
		}
	}
	// access denied to anything else stays what it is
	if IsCredentialRejection(smb1Error("TreeConnect", errors.New("tree connect failed: 0x00050001"))) {
		t.Error("a share that is not open to the user is not a rejected logon")
	}
}

// Whether a host belongs in the list of NTLM relay targets: only a server
// that takes NTLM logons can be relayed to.
func TestSMB1Conn_RelayTarget(t *testing.T) {
	conn, _ := scriptedSMB1(statusReply(0))
	server := conn.engine.Connection.Server
	server.Capabilities = capabilities.CAP_EXTENDED_SECURITY
	if !conn.takesNTLM() {
		t.Error("a server with extended security takes NTLM")
	}
	// before NTLMSSP too, a server that sends a challenge takes its answer
	server.Capabilities = capabilities.CAP_UNICODE
	if !conn.takesNTLM() {
		t.Error("a server that logs accounts on with a challenge can be relayed to, with or without extended security")
	}
	server.SecurityMode = securitymode.NEGOTIATE_USER_SECURITY
	if conn.takesNTLM() {
		t.Error("a server that wants the password itself takes no answer to a challenge")
	}
	server.Capabilities, server.SecurityMode = capabilities.CAP_EXTENDED_SECURITY, securitymode.NEGOTIATE_ENCRYPT_PASSWORDS
	if conn.takesNTLM() {
		t.Error("a server with share-level security has no accounts to log on to")
	}
}

// A logon token that does not fit into one message of the server, as a
// Kerberos ticket of an account in many groups may not on Windows XP, is not
// sent: the server would answer with an error that says nothing of the
// reason.
func TestSMB1Conn_LogonTokenLargerThanTheServersBuffer(t *testing.T) {
	conn, wire := scriptedSMB1(statusReply(0))
	conn.engine.Session = nil
	server := conn.engine.Connection.Server
	server.Capabilities, server.MaxBufferSize = capabilities.CAP_EXTENDED_SECURITY, 4356
	_, err := conn.sessionSetup(0, make([]byte, 5000))
	if err == nil || !strings.Contains(err.Error(), "4356") || wire.sent != 0 {
		t.Errorf("sessionSetup = %v with %d request(s); want an error that names the server's limit, and nothing sent", err, wire.sent)
	}
	if _, err := conn.sessionSetup(0, make([]byte, 3000)); err != nil || wire.sent != 1 {
		t.Errorf("a token that fits: %v, %d request(s)", err, wire.sent)
	}
}
