package scanner

// The logon of an SMB1 server from before NTLMSSP: one without extended
// security, which wants the password itself or an answer to the challenge
// of its negotiation. Windows NT 4 is such a server, Samba 2 and what was
// built on them, and a Samba 3 that was set up to be one.

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/TheManticoreProject/Manticore/crypto/lm"
	"github.com/TheManticoreProject/Manticore/crypto/ntlmv1"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/capabilities"
	smb1 "github.com/TheManticoreProject/Manticore/network/smb/smb_v10/client"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message/header/flags2"
	"github.com/jfjallid/go-smb/ntlmssp"
	"github.com/jfjallid/go-smb/smb"
	"github.com/jfjallid/go-smb/smb/unicode"
	"github.com/vflame6/sharefinder/logger"
)

// answerForm is a form of answer to the challenge of such a server. The
// server does not say which it takes: to an answer in a form it does not
// know it says "logon failure", as it does to a wrong password.
type answerForm int

const (
	// answerNTLMv2 is the NTLMv2 answer with its LMv2 companion: what clients
	// have sent since Windows Vista, and all that the domain controller of a
	// hardened domain accepts for the accounts a server passes on to it. It
	// is sent first.
	answerNTLMv2 answerForm = iota
	// answerNTLM is the NTLM answer, with the LM answer where the password
	// has one: all that a server from before Windows NT 4 SP4 or Samba 3
	// knows. Whoever holds these answers can crack them.
	answerNTLM
)

// challengeAnswer is an answer to a challenge: the two fields of the session
// setup, which a server reads as the LM answer and as the NTLM answer, and
// the session key that goes with the second. lmKey is the session key of a
// server that decides the logon by the LM answer: the first half of the LM
// hash and eight zero bytes.
type challengeAnswer struct {
	insensitive, sensitive, key []byte
	lmKey                       []byte
}

// macKeys are the keys a server may sign with after this answer: its
// session key, followed by the answer in the second field.
func (a challengeAnswer) macKeys() [][]byte {
	keys := [][]byte{slices.Concat(a.key, a.sensitive)}
	if len(a.lmKey) > 0 {
		keys = append(keys, slices.Concat(a.lmKey, a.sensitive))
	}
	return keys
}

// ntlmv2Answer answers challenge for user of domain with the NTLMv2 answer
// and the LMv2 answer, both made with the client's own challenge; info is
// what the answer says of the server, timestamp the time it was made at.
func ntlmv2Answer(ntHash []byte, user, domain string, challenge, clientChallenge []byte, timestamp uint64, info []byte) challengeAnswer {
	hash := ntlmssp.Ntowfv2Hash(user, domain, ntHash)
	keyed := func(parts ...[]byte) []byte {
		mac := hmac.New(md5.New, hash)
		for _, part := range parts {
			mac.Write(part)
		}
		return mac.Sum(nil)
	}
	// its first 16 bytes prove the hash; the function appends to the
	// challenge it is given, which must not reach into the caller's bytes
	sensitive := ntlmssp.ComputeResponseNTLMv2(hash, nil, clientChallenge, slices.Clip(challenge), binary.LittleEndian.AppendUint64(nil, timestamp), info)
	return challengeAnswer{
		insensitive: append(keyed(challenge, clientChallenge), clientChallenge...),
		sensitive:   sensitive,
		key:         keyed(sensitive[:16]),
	}
}

// ntlmAnswer answers challenge with the NTLM answer and, when password has
// an LM hash, the LM answer. Windows gives a password of up to 14 characters
// one; here they must be ASCII as well, as the hash is made of the password
// in the server's code page, which is not known. Without an LM hash, and with
// a hash in place of the password, the NTLM answer fills both fields, as the
// clients of such servers sent it.
func ntlmAnswer(ntHash []byte, password string, challenge []byte) (challengeAnswer, error) {
	if len(challenge) != 8 {
		return challengeAnswer{}, fmt.Errorf("a challenge of %d bytes", len(challenge))
	}
	ctx := &ntlmv1.NTLMv1Ctx{ServerChallenge: [8]byte(challenge)}
	copy(ctx.NTHash[:], ntHash)
	sensitive, err := ctx.ComputeNtChallengeResponse()
	if err != nil {
		return challengeAnswer{}, err
	}
	key := ctx.SessionBaseKey()
	answer := challengeAnswer{insensitive: sensitive[:], sensitive: sensitive[:], key: key[:]}
	if n := len(password); n > 0 && n <= 14 && isASCII(password) {
		ctx.LMHash = lm.LMHash(password)
		insensitive, err := ctx.ComputeLmChallengeResponse()
		if err != nil {
			return challengeAnswer{}, err
		}
		answer.insensitive = insensitive[:]
		answer.lmKey = append(bytes.Clone(ctx.LMHash[:8]), make([]byte, 8)...)
	}
	return answer, nil
}

// domainInfo is what an NTLMv2 answer says of the server it is for. Such a
// server has said nothing of itself that could be repeated, so this is the
// domain of the account, as Samba's client does it.
func domainInfo(domain string) []byte {
	var info []byte
	if domain != "" {
		name := unicode.ToUnicode(domain)
		info = binary.LittleEndian.AppendUint16(info, uint16(ntlmssp.MsvAvNbDomainName))
		info = binary.LittleEndian.AppendUint16(info, uint16(len(name)))
		info = append(info, name...)
	}
	return append(info, 0, 0, 0, 0) // the end of the list
}

// windowsTime is t as Windows counts time: in units of 100 ns since 1601.
func windowsTime(t time.Time) uint64 {
	return uint64(t.UnixNano()/100) + 116444736000000000
}

// legacyLogon logs on to a server without extended security.
//
// A server that wants the password itself gets it, in clear text as its
// clients have always sent it: the owner of a scan has decided that reaching
// such a server comes first. A server that sends a challenge gets an answer
// to it: see challengeLogon. A null session and a guest probe have no secret
// and are sent the same way to both kinds.
func (c *smb1Conn) legacyLogon() error {
	o := c.o
	var account, domain, password string
	switch {
	case o.NullSession:
	case o.Mode == AuthGuest:
		account = o.Username
	case !c.engine.Connection.Server.SecurityMode.SupportsPlaintextPasswordAuth():
		return c.challengeLogon()
	case o.Kerberos || o.Password == "" && len(o.HashBytes) > 0:
		return errors.New("the server takes no NTLMSSP or Kerberos logon, only the password itself, which a hash or a ticket is not")
	case !isASCII(o.Username) || !isASCII(o.Password):
		// in single bytes, which the server reads in a code page of its
		// own: it would see another name or password, and count a failed
		// logon for the right one
		return errors.New("the server takes only a logon in single-byte characters, which this user name or password cannot be sent in")
	default:
		account, password = o.Username, o.Password
		if !o.LocalAuth {
			domain = o.Domain
		}
		logger.Warnf("[!] %s takes no NTLMSSP logon, only the password itself: sending the password of %s in clear text", c.host.Address(), printable(account))
	}
	// no password is one zero byte
	wire, err := c.legacySetup(account, domain, append([]byte(password), 0), nil, false, 0)
	if err != nil {
		return err
	}
	reply, err := c.exchangeSetup(wire)
	if err != nil {
		return err
	}
	if reply.status != 0 {
		return refusedLogon(reply.status)
	}
	return c.loggedOn(reply, nil, nil)
}

// challengeLogon logs an account on to a server without extended security
// by answering the challenge of its negotiation, in the form c.answer names.
// The NTLMv2 answer goes first and the older ones after a refusal of it: see
// nextAnswer for who sends the second logon.
func (c *smb1Conn) challengeLogon() error {
	o := c.o
	server := c.engine.Connection.Server
	wide := server.Capabilities&capabilities.CAP_UNICODE != 0
	account, domain := o.Username, o.Domain
	if o.LocalAuth {
		domain = ""
	}
	switch {
	case o.Kerberos:
		// not NTLM in its place: whoever asks for Kerberos may have an
		// account that must not log on with anything else
		return errors.New("the server takes no Kerberos logon, only an answer to the challenge of its negotiation, which a ticket is not")
	case len(c.challenge) != 8:
		return fmt.Errorf("the server asks for an answer to a challenge of %d bytes, and an answer is made of 8", len(c.challenge))
	case !wide && (!isASCII(account) || !isASCII(domain)):
		// see legacyLogon
		return errors.New("the server takes only a logon in single-byte characters, which this user name cannot be sent in")
	}
	ntHash := o.HashBytes
	if len(ntHash) == 0 {
		ntHash = ntlmssp.Ntowfv1(o.Password)
	}

	var answer challengeAnswer
	if c.answer == answerNTLMv2 {
		clientChallenge := make([]byte, 8)
		if _, err := rand.Read(clientChallenge); err != nil {
			return err
		}
		answer = ntlmv2Answer(ntHash, account, domain, c.challenge, clientChallenge, windowsTime(time.Now()), domainInfo(domain))
	} else {
		var err error
		if answer, err = ntlmAnswer(ntHash, o.Password, c.challenge); err != nil {
			return err
		}
		forms := "NTLM answer"
		if !bytes.Equal(answer.insensitive, answer.sensitive) {
			forms = "NTLM and LM answers"
		}
		logger.Warnf("[!] %s takes no NTLMSSP logon: sending it the %s of %s to its challenge, which can be cracked", c.host.Address(), forms, printable(account))
	}

	var headerFlags uint16
	if server.SigningState == smb1.SigningStateRequired {
		// the client signs too: a server may refuse one that does not say so
		headerFlags = flags2.FLAGS2_SECURITY_SIGNATURE
	}
	wire, err := c.legacySetup(account, domain, answer.insensitive, answer.sensitive, wide, headerFlags)
	if err != nil {
		return err
	}
	reply, err := c.exchangeSetup(wire)
	if err != nil {
		return err
	}
	if reply.status != 0 {
		err := refusedLogon(reply.status)
		// all a server says to an answer in a form it does not know; one
		// that names another reason has understood the answer. (A server
		// that answers in DOS error codes has one code for both and for a
		// locked account, which then gets the second logon as well.)
		c.untaken = errors.Is(err, smb.StatusMap[smb.StatusLogonFailure])
		return err
	}
	// a server may take a failed logon for the Guest account's
	c.untaken = reply.guest
	// messages are signed with the session key followed by the answer
	return c.loggedOn(reply, answer.key, answer.macKeys()...)
}

// nextAnswer reports that the server did not take the last logon's answer to
// its challenge and that another form is left, which the next SessionSetup
// then sends. A refusal may mean a wrong password just as well, in which
// case that logon is refused too: whoever calls this sends a second logon
// for the account and has to count both.
//
// The older answers follow the NTLMv2 answer, never the other way round: a
// host that took them once is started with them (see DNHost.answer).
func (c *smb1Conn) nextAnswer() bool {
	if !c.untaken || c.answer != answerNTLMv2 {
		return false
	}
	c.untaken = false
	c.answer = answerNTLM
	// the guest's session a server gave in place of the user's is not the
	// connection's: the server drops it with the connection
	c.engine.Session = nil
	return true
}

// answersChallenge reports a server from before NTLMSSP that logs an account
// on by its answer to the challenge of the negotiation: the logon of
// challengeLogon, which may take two forms.
func (c *smb1Conn) answersChallenge() bool {
	return c.engine.Connection.Server.Capabilities&capabilities.CAP_EXTENDED_SECURITY == 0 && c.takesNTLM()
}

// isASCII reports whether s is made of printable ASCII characters only.
func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e })
}

// legacySetup builds the session setup of a logon without extended
// security: the two password fields, the account and its domain. The strings
// are in UTF-16 when wide is set, for a server that reads it, and in single
// bytes otherwise, which every server reads.
func (c *smb1Conn) legacySetup(account, domain string, insensitive, sensitive []byte, wide bool, headerFlags uint16) ([]byte, error) {
	conn := c.engine.Connection
	if wide {
		headerFlags |= flags2.FLAGS2_UNICODE
	}
	wire, err := c.setupMessage(0, headerFlags).Header.Marshal()
	if err != nil {
		return nil, fmt.Errorf("encoding the session setup: %w", err)
	}

	words := []byte{0xff, 0, 0, 0} // no command follows
	words = binary.LittleEndian.AppendUint16(words, smb1.DefaultMaxBufferSize)
	words = binary.LittleEndian.AppendUint16(words, min(conn.MaxMpxCount, smb1.DefaultMaxMpxCount))
	words = binary.LittleEndian.AppendUint16(words, vcNumber)
	words = binary.LittleEndian.AppendUint32(words, uint32(conn.Server.SessionKey))
	words = binary.LittleEndian.AppendUint16(words, uint16(len(insensitive)))
	words = binary.LittleEndian.AppendUint16(words, uint16(len(sensitive)))
	words = binary.LittleEndian.AppendUint32(words, 0)
	words = binary.LittleEndian.AppendUint32(words, uint32(sessionSetupCapabilities&^capabilities.CAP_EXTENDED_SECURITY&conn.Server.Capabilities))

	data := slices.Concat(insensitive, sensitive)
	// UTF-16 starts on an even offset of the message
	if wide && (len(wire)+1+len(words)+2+len(data))%2 != 0 {
		data = append(data, 0)
	}
	for _, text := range []string{account, domain, c.engine.NativeOS, c.engine.NativeLanMan} {
		if wide {
			data = append(append(data, unicode.ToUnicode(text)...), 0, 0)
		} else {
			data = append(append(data, text...), 0)
		}
	}
	wire = append(wire, byte(len(words)/2))
	wire = append(wire, words...)
	wire = binary.LittleEndian.AppendUint16(wire, uint16(len(data)))
	return append(wire, data...), nil
}
