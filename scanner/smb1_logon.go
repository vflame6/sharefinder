package scanner

// The logon of an SMB1 connection, with NTLM or Kerberos.
//
// The tokens come from go-smb's mechanisms, the ones that log on over SMB 2
// and 3, so an account means the same over every version, and a Kerberos
// ticket comes from the ticket cache or through --proxy from the KDC (the
// engine's own Kerberos client dials the KDC directly). The exchange that
// carries the tokens is written here too, instead of left to the engine,
// for two things the engine does that old servers do not take:
//
//   - It always ends the logon with a token that also carries a
//     mechListMIC, as current clients do. Samba 3.0, which many old NAS
//     systems run, reads that token as a response token and nothing else,
//     and refuses the logon as malformed. Here a server gets the form the
//     clients of its time sent: see currentResponse.
//   - It numbers its connection 0 (VcNumber). An old Windows server takes
//     that for a client that restarted and drops its other connections: those
//     of a matrix scan, and of anyone else who comes from the same address.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"unicode/utf16"

	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/capabilities"
	smb1 "github.com/TheManticoreProject/Manticore/network/smb/smb_v10/client"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message/commands"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message/commands/codes"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message/header/flags"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message/header/flags2"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/signing"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/types"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
	"github.com/jfjallid/go-smb/gss"
	"github.com/jfjallid/go-smb/ntlmssp"
	"github.com/jfjallid/go-smb/smb"
	"github.com/jfjallid/go-smb/smb/unicode"
	"github.com/vflame6/sharefinder/logger"
)

// sessionSetupCapabilities is what the scanner can do, of which a session
// setup claims the part the server can do too.
const sessionSetupCapabilities = capabilities.CAP_UNICODE | capabilities.CAP_LARGE_FILES | capabilities.CAP_NT_SMBS |
	capabilities.CAP_STATUS32 | capabilities.CAP_LEVEL_II_OPLOCKS | capabilities.CAP_NT_FIND |
	capabilities.CAP_LARGE_READX | capabilities.CAP_LARGE_WRITEX | capabilities.CAP_EXTENDED_SECURITY

// setupReply is a server's answer to one session setup.
type setupReply struct {
	status   uint32
	uid      uint16
	token    []byte // the security blob
	guest    bool
	nativeOS string
	raw      []byte
}

// ntlmLogon logs on with NTLM in two session setups: the first carries the
// NTLM negotiate message and brings back the server's challenge, the second
// carries the response.
func (c *smb1Conn) ntlmLogon() error {
	mechanism := c.mechanism
	negotiate, err := mechanism.InitSecContext(nil)
	if err != nil {
		return err
	}
	first, err := c.sessionSetup(0, classicNegotiate(negotiate))
	if err != nil {
		return err
	}
	if ntStatus(first.status) != smb.StatusMoreProcessingRequired {
		if first.status == 0 {
			return errors.New("the server granted a session before the logon was sent")
		}
		return refusedLogon(first.status)
	}
	challenge, err := responseToken(first.token)
	if err != nil {
		return err
	}
	current := c.readChallenge(challenge)
	authenticate, err := mechanism.InitSecContext(challenge)
	if err != nil {
		return err
	}

	// a null session has no key: nothing signs it, neither its last token
	// nor its messages
	var key []byte
	last := classicResponse(authenticate)
	if !mechanism.IsNullSession() {
		key = mechanism.SessionKey()
		if current {
			last = currentResponse(authenticate, mechanism.Sum(ntlmMechTypes))
		}
	}
	reply, err := c.sessionSetup(first.uid, last)
	if err != nil {
		return err
	}
	if reply.status != 0 {
		return refusedLogon(reply.status)
	}
	if reply.nativeOS == "" {
		reply.nativeOS = first.nativeOS
	}
	return c.loggedOn(reply, key, key)
}

// kerberosLogon logs on with a service ticket for the host in one session
// setup. The ticket comes from go-smb's Kerberos code, the one that logs on
// over SMB 2 and 3: from the ticket cache, or from the KDC through --proxy
// with the password, hash or AES key. (The engine has a Kerberos client of
// its own, which dials the KDC directly.)
func (c *smb1Conn) kerberosLogon() error {
	mechanism := c.mechanism
	ticket, err := mechanism.InitSecContext(nil)
	if err != nil {
		return err
	}
	reply, err := c.sessionSetup(0, kerberosNegotiate(ticket))
	if err != nil {
		return err
	}
	if reply.status != 0 {
		return refusedLogon(reply.status)
	}
	// the server's half of the mutual authentication, with the key it chose
	// for the session
	if len(reply.token) > 0 {
		answer, err := responseToken(reply.token)
		if err != nil {
			return err
		}
		if _, err := mechanism.InitSecContext(answer); err != nil {
			return err
		}
	}
	key := mechanism.SessionKey()
	return c.loggedOn(reply, key, key)
}

// loggedOn makes the session the server granted the engine's, and starts
// message signing when the server requires it: with its signature on the
// answer to the logon the server shows that it has the session key. The
// requests of the logon itself are not signed, as no client signs them: the
// server has no key to check them with until it has read the last one.
//
// A guest session has no key the server shares, so it stays unsigned, as a
// null session does: servers that require signing serve both.
//
// macKeys are what messages may be signed with: the session key, followed
// after a logon without extended security by the answer that logon gave.
// Such a logon can leave the server more than one key to choose from (see
// challengeAnswer.lmKey): its signature tells which, the one that verifies.
func (c *smb1Conn) loggedOn(reply setupReply, key []byte, macKeys ...[]byte) error {
	conn := c.engine.Connection
	// A guest scan logs on as an account nobody has: the session it is given
	// is the guest's, also on a server that does not say so (Samba 3.0).
	if c.o.Mode == AuthGuest {
		reply.guest = true
	}
	macKeys = slices.DeleteFunc(macKeys, func(k []byte) bool { return len(k) == 0 })
	if reply.guest {
		key, macKeys = nil, nil
	}
	required := conn.Server.SigningState == smb1.SigningStateRequired
	if required && len(macKeys) == 0 && !reply.guest && !c.IsNullSession() {
		// unsigned, every request to come would be refused, and the checks
		// would take that for "no access"
		return errors.New("the server requires message signing, and this logon gives no key to sign with")
	}
	if required && len(macKeys) > 0 {
		// the request that completed the logon was message 0, this is 1
		at := slices.IndexFunc(macKeys, func(k []byte) bool { return signing.Verify(k, reply.raw, 1) })
		if at < 0 {
			return errors.New("the server requires message signing, and its signature on the logon reply does not verify")
		}
		macKey := macKeys[at]
		conn.SigningSessionKey = macKey
		conn.IsSigningActive = true
		conn.ClientNextSendSequenceNumber = signing.NextRequestSequenceNumber(0)
	}
	// the engine keeps credentials with a session; it is not asked to use them
	session := &smb1.Session{Client: c.engine, SessionUID: reply.uid, SessionKey: key, Guest: reply.guest, Credentials: &credentials.Credentials{}}
	c.engine.Session = session
	if conn.SessionTable == nil {
		conn.SessionTable = make(map[uint16]*smb1.Session)
	}
	conn.SessionTable[reply.uid] = session
	c.nativeOS = reply.nativeOS
	return nil
}

// setupMessage starts a session setup request: the header, with the given
// user id and the flags that say how the request is to be read.
func (c *smb1Conn) setupMessage(uid uint16, headerFlags uint16) *message.Message {
	request := message.NewMessage()
	request.Header.Command = codes.SMB_COM_SESSION_SETUP_ANDX
	request.Header.Flags = flags.Flags(flags.FLAGS_CANONICALIZED_PATHS | flags.FLAGS_CASE_INSENSITIVE)
	request.Header.Flags2 = flags2.Flags2(headerFlags | flags2.FLAGS2_NT_STATUS_ERROR_CODES | flags2.FLAGS2_LONG_NAMES_ALLOWED)
	// the process id the engine stamps on its own requests
	pid := types.ULONG(uint16(os.Getpid()))
	if pid == 0 {
		pid = 1
	}
	request.Header.SetPID(pid)
	c.setupMID++
	request.Header.MID = types.USHORT(c.setupMID)
	request.Header.TID = 0xFFFF
	request.Header.UID = types.USHORT(uid)
	return request
}

// vcNumber numbers the connection in a session setup. Not 0: that would be
// the first connection of a client that restarted, and an old Windows
// server then drops the client's other connections.
const vcNumber = 1

// sessionSetup sends one session setup that carries token and returns the
// server's answer, whatever its status.
func (c *smb1Conn) sessionSetup(uid uint16, token []byte) (setupReply, error) {
	conn := c.engine.Connection
	server := conn.Server
	headerFlags := uint16(flags2.FLAGS2_EXTENDED_SECURITY)
	if server.Capabilities&capabilities.CAP_UNICODE != 0 {
		headerFlags |= flags2.FLAGS2_UNICODE
	}
	if server.SigningState == smb1.SigningStateRequired {
		// the client signs too: a server may refuse one that does not say so
		headerFlags |= flags2.FLAGS2_SECURITY_SIGNATURE
	}
	request := c.setupMessage(uid, headerFlags)

	setup := commands.NewSessionSetupAndxRequest()
	setup.MaxBufferSize = types.USHORT(smb1.DefaultMaxBufferSize)
	setup.MaxMpxCount = types.USHORT(min(conn.MaxMpxCount, smb1.DefaultMaxMpxCount))
	setup.VcNumber = vcNumber
	setup.SessionKey = server.SessionKey
	setup.Capabilities = sessionSetupCapabilities & server.Capabilities
	setup.NativeOS, setup.NativeLanMan = c.engine.NativeOS, c.engine.NativeLanMan
	setup.SecurityBlob = token
	request.AddCommand(setup)

	wire, err := request.Marshal()
	if err != nil {
		return setupReply{}, fmt.Errorf("encoding the session setup: %w", err)
	}
	// A token may be longer than a message of the server: a Kerberos ticket
	// of an account in many groups, on a server that takes 4356 bytes. It
	// would have to go out in parts, which is not done here; sent whole,
	// the server answers with an error that says nothing of the reason.
	if limit := int(server.MaxBufferSize); limit > 0 && len(wire) > limit {
		return setupReply{}, fmt.Errorf("the logon needs a message of %d bytes and the server takes %d at most: the Kerberos ticket is too large for this server, an NTLM logon would fit", len(wire), limit)
	}
	return c.exchangeSetup(wire)
}

// exchangeSetup sends a session setup and reads the server's answer.
func (c *smb1Conn) exchangeSetup(wire []byte) (setupReply, error) {
	if _, err := c.engine.Transport.Send(wire); err != nil {
		return setupReply{}, fmt.Errorf("sending the session setup: %w", err)
	}
	raw, err := c.engine.Transport.Receive()
	if err != nil {
		return setupReply{}, fmt.Errorf("receiving the answer to the session setup: %w", err)
	}
	return readSetupReply(raw)
}

// refusedLogon is the error for a session setup the server refused. A
// server that answers in DOS error codes says "access denied" where the
// others say "logon failure"; at a logon both mean that the credentials
// were not taken, and the lockout guard counts them.
func refusedLogon(status uint32) error {
	switch status {
	case 0x00050001, 0x00040002: // ERRDOS, ERRnoaccess; ERRSRV, ERRaccess
		status = smb.StatusLogonFailure
	}
	return smb1StatusError("SessionSetup", status)
}

// readSetupReply reads a server's answer to a session setup: its status and
// user id, and with a session the guest flag, the security token and the
// name the server gives its operating system.
//
// The engine's reader is not used: it loses its place before the operating
// system name when the token before it has an odd length, and gives up on
// the answer of a server without extended security.
func readSetupReply(raw []byte) (setupReply, error) {
	const header = 32
	if len(raw) < header+1 || string(raw[:4]) != "\xffSMB" {
		return setupReply{}, errors.New("the server's answer to the session setup is not an SMB message")
	}
	if raw[4] != byte(codes.SMB_COM_SESSION_SETUP_ANDX) || raw[9]&0x80 == 0 {
		return setupReply{}, fmt.Errorf("the server answered the session setup with command 0x%02x", raw[4])
	}
	reply := setupReply{
		status: binary.LittleEndian.Uint32(raw[5:]),
		uid:    binary.LittleEndian.Uint16(raw[28:]),
		raw:    raw,
	}
	// the parameter words, a byte count, the data
	words := raw[header+1:]
	if n := int(raw[header]) * 2; len(words) < n+2 {
		return setupReply{}, errors.New("the server's answer to the session setup is cut off")
	} else {
		words = words[:n]
	}
	data := header + 1 + len(words) + 2
	end := min(len(raw), data+int(binary.LittleEndian.Uint16(raw[data-2:])))
	// AndX (4 bytes), Action, and with extended security the token's length
	if len(words) < 6 {
		return reply, nil
	}
	reply.guest = binary.LittleEndian.Uint16(words[4:])&1 != 0
	if len(words) >= 8 {
		n := int(binary.LittleEndian.Uint16(words[6:]))
		if data+n > end {
			return setupReply{}, errors.New("the server's answer to the session setup holds less than the token it announces")
		}
		reply.token = raw[data : data+n]
		data += n
	}
	reply.nativeOS = smbString(raw[:end], data, binary.LittleEndian.Uint16(raw[10:])&uint16(flags2.FLAGS2_UNICODE) != 0)
	return reply, nil
}

// smbString reads the string of message that starts at offset and ends with
// a zero: UTF-16, which starts on an even offset, or single bytes.
func smbString(message []byte, offset int, wide bool) string {
	if !wide {
		text, _, _ := bytes.Cut(message[min(offset, len(message)):], []byte{0})
		return string(text)
	}
	offset += offset % 2
	var units []uint16
	for ; offset+1 < len(message); offset += 2 {
		unit := binary.LittleEndian.Uint16(message[offset:])
		if unit == 0 {
			break
		}
		units = append(units, unit)
	}
	return string(utf16.Decode(units))
}

// responseToken returns the mechanism's token in a server's answer: the
// response token of a negTokenTarg, or the blob itself when the server
// answers in bare NTLMSSP.
func responseToken(blob []byte) ([]byte, error) {
	if bytes.HasPrefix(blob, []byte(ntlmssp.Signature)) {
		return blob, nil
	}
	var token gss.NegTokenResp
	if err := token.UnmarshalBinary(blob); err != nil {
		return nil, fmt.Errorf("the server's answer to the logon holds no challenge: %w", err)
	}
	if len(token.ResponseToken) == 0 {
		return nil, errors.New("the server's answer to the logon holds no challenge")
	}
	return token.ResponseToken, nil
}

// DER encodings of the object identifiers of SPNEGO and of the mechanisms
// it carries. Kerberos has two: Windows 2000 shipped with a wrong one, and
// clients have offered both ever since, the wrong one first.
var (
	derSPNEGO     = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	derNTLMSSP    = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	derKerberos   = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}
	derMSKerberos = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02}
)

// tlv encodes one DER element: its identifier octet, the length of its
// content, and the content.
func tlv(identifier byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	element := []byte{identifier}
	switch n := len(body); {
	case n < 0x80:
		element = append(element, byte(n))
	case n < 0x100:
		element = append(element, 0x81, byte(n))
	case n < 0x10000:
		element = append(element, 0x82, byte(n>>8), byte(n))
	default:
		element = append(element, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	return append(element, body...)
}

// ntlmMechTypes is the list of mechanisms a logon offers: NTLMSSP.
var ntlmMechTypes = tlv(0x30, derNTLMSSP)

// classicNegotiate wraps the first token of an NTLM logon the way clients
// have always done: a negTokenInit that offers NTLMSSP and holds the token,
// without flags or a mechListMIC.
func classicNegotiate(token []byte) []byte {
	mechToken := tlv(0xa2, tlv(0x04, token))
	return tlv(0x60, derSPNEGO, tlv(0xa0, tlv(0x30, tlv(0xa0, ntlmMechTypes), mechToken)))
}

// kerberosNegotiate wraps the token of a Kerberos logon, the request to the
// service with its ticket, in a negTokenInit that offers Kerberos.
func kerberosNegotiate(token []byte) []byte {
	mechTypes := tlv(0xa0, tlv(0x30, derMSKerberos, derKerberos))
	return tlv(0x60, derSPNEGO, tlv(0xa0, tlv(0x30, mechTypes, tlv(0xa2, tlv(0x04, token)))))
}

// The last token of a logon has two forms, and each kind of server takes
// only one.
//
// classicResponse is what clients sent before Windows Vista: a negTokenTarg
// that holds the response token and nothing else. Samba 3.0 reads the token
// as exactly that and refuses a logon whose token carries more.
//
// currentResponse adds the mechListMIC, the mechanism's signature over the
// offered mechanisms. A server from Windows Vista on holds the logon open
// until it has one whenever the NTLM response carries a MIC of its own,
// which it does when the server's challenge carried a timestamp. So the
// challenge tells which form its server takes.
func classicResponse(token []byte) []byte {
	return tlv(0xa1, tlv(0x30, tlv(0xa2, tlv(0x04, token))))
}

func currentResponse(token, mechListMIC []byte) []byte {
	return tlv(0xa1, tlv(0x30, tlv(0xa2, tlv(0x04, token)), tlv(0xa3, tlv(0x04, mechListMIC))))
}

// readChallenge keeps what the server says about itself in its NTLM
// challenge, which arrives before the logon is accepted or refused. It
// reports whether the challenge carries a timestamp: see currentResponse.
func (c *smb1Conn) readChallenge(raw []byte) (timestamp bool) {
	challenge := ntlmssp.NewChallenge()
	if err := challenge.UnmarshalBinary(raw); err != nil {
		logger.Debugf("%s: unreadable NTLM challenge: %v", c.host.Address(), err)
		return false
	}
	info := &smb.TargetInfo{OS: challenge.Version}
	if challenge.TargetInfo != nil {
		for _, pair := range *challenge.TargetInfo {
			var field *string
			switch pair.AvID {
			case ntlmssp.MsvAvNbComputerName:
				field = &info.NBComputerName
			case ntlmssp.MsvAvNbDomainName:
				field = &info.NBDomainName
			case ntlmssp.MsvAvDnsComputerName:
				field = &info.DnsComputerName
			case ntlmssp.MsvAvDnsDomainName:
				field = &info.DnsDomainName
			case ntlmssp.MsvAvTimestamp:
				timestamp = true
				continue
			default:
				continue
			}
			// informational: a name that does not decode is left out
			if name, err := unicode.FromUnicodeString(pair.Value); err == nil {
				*field = name
			}
		}
	}
	c.target = info
	return timestamp
}
