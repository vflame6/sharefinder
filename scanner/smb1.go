package scanner

// SMB1, for the servers that speak nothing newer: Windows before Vista and
// Server 2008, old Samba, and the NAS systems and appliances built on them.
// go-smb, which carries every other scan, has no SMB1; the protocol engine
// here is Manticore's smb_v10 client. This file makes it one more smbClient:
// its connections go through the scan's Dialer, and its errors become the
// ones go-smb returns for the same server status. The logon is not the
// engine's: see smb1_logon.go.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	dcerpcsmb "github.com/TheManticoreProject/Manticore/network/dcerpc/v5/transport/smb"
	"github.com/TheManticoreProject/Manticore/network/smb/common/transport"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/capabilities"
	smb1 "github.com/TheManticoreProject/Manticore/network/smb/smb_v10/client"
	"github.com/TheManticoreProject/Manticore/network/tcp"
	"github.com/TheManticoreProject/Manticore/windows/credentials"
	"github.com/TheManticoreProject/Manticore/windows/errors/nt_status"
	"github.com/jfjallid/go-smb/gss"
	"github.com/jfjallid/go-smb/smb"
	"github.com/vflame6/sharefinder/logger"
)

// dialectSMB1 is how the outputs name SMB1 (the NT LM 0.12 dialect), next to
// 2.0.2 to 3.1.1.
const dialectSMB1 = "1.0"

// smb1Conn is an SMB1 connection: negotiated first, then logged on, then
// used as the scanner's smbClient. The engine sends one request at a time
// and keeps one share connected, which is all a scan asks of a connection.
type smb1Conn struct {
	engine *smb1.Client
	host   DNHost
	o      *Options
	ctx    context.Context
	// mechanism makes the tokens of the logon: go-smb's NTLM or Kerberos,
	// the same that log on over SMB 2 and 3
	mechanism gss.Mechanism
	tree      string // the connected share; "" for none
	// from the NTLM logon: what the server's challenge says about it, and
	// the operating system it names in its answer
	target   *smb.TargetInfo
	nativeOS string
	setupMID uint16 // the message id of the last session setup of that logon
	// shareLevel is set for a server without accounts: there is no session
	shareLevel bool
	// for a server without extended security: the challenge of its
	// negotiation, the form of answer the logon sends next, and whether the
	// server did not take the last one (see nextAnswer)
	challenge []byte
	answer    answerForm
	untaken   bool
	// broken is set once the connection failed below SMB (I/O, a reply the
	// client cannot read): nothing more is sent on it, not even a logoff
	broken  bool
	closing bool // Close has begun
}

// dialSMB1 opens a connection to host for SMB1, through the scan's Dialer:
// it honours --proxy, the timeouts and Ctrl+C. Nothing is sent yet;
// mechanism will make the tokens of the logon.
func dialSMB1(ctx context.Context, host DNHost, o *Options, mechanism gss.Mechanism, port int) (*smb1Conn, error) {
	raw, err := dialSMB(ctx, host, o, port)
	if err != nil {
		return nil, err
	}

	// a NetBIOS session carries the messages as a connection to port 445 does
	engine := smb1.NewFromTransport(tcp.NewTCPTransportFromConn(raw), host.IP, port)
	// tree connects name the server the way the scan addressed it
	engine.Connection.ServerName = host.Address()
	// what smbclient and Impacket say about themselves: the defaults would
	// tell the server the scanner's operating system and library
	engine.NativeOS, engine.NativeLanMan = "Unix", "Samba"

	return &smb1Conn{engine: engine, host: host, o: o, ctx: ctx, mechanism: mechanism}, nil
}

// negotiate negotiates SMB1 on the connection. No credentials are sent. The
// challenge of a server without extended security is kept for its logon:
// the engine reads it and lets it go.
func (c *smb1Conn) negotiate() error {
	wire := &lastReceived{Transport: c.engine.Transport}
	c.engine.Transport = wire
	err := c.do("Negotiate", c.engine.Negotiate)
	c.engine.Transport = wire.Transport
	if err == nil {
		c.challenge = negotiatedChallenge(wire.raw)
	}
	return err
}

// lastReceived keeps the last message that came in over a transport.
type lastReceived struct {
	transport.Transport
	raw []byte
}

func (t *lastReceived) Receive() ([]byte, error) {
	raw, err := t.Transport.Receive()
	t.raw = raw
	return raw, err
}

// negotiatedChallenge returns the challenge in the answer to an NT LM 0.12
// negotiation: the data that follows 17 parameter words, the last byte of
// which is its length. A server with extended security sends none.
func negotiatedChallenge(raw []byte) []byte {
	const words, data = 33, 33 + 34 + 2
	if len(raw) < data || raw[32] != 17 {
		return nil
	}
	n := int(raw[words+33])
	if n == 0 || len(raw) < data+n {
		return nil
	}
	return slices.Clone(raw[data : data+n])
}

// do runs one exchange of the SMB1 engine. A server status in its error
// becomes the error go-smb returns for it. Any other failure (I/O, a reply
// the engine cannot read) ends the use of the connection, and so does a
// panic: the engine parses whatever the server sends, and a reply that
// breaks it must cost this exchange, not the scan.
func (c *smb1Conn) do(op string, exchange func() error) (err error) {
	if c.broken {
		return fmt.Errorf("%s: the SMB1 connection to %s is no longer usable", op, c.host.Address())
	}
	defer func() {
		if r := recover(); r != nil {
			c.broken = true
			reportPanic(c.host.Address()+", "+op+" over SMB1", r)
			err = fmt.Errorf("%s: the SMB1 client cannot handle the reply of %s: %v", op, c.host.Address(), r)
		}
	}()
	err = smb1Error(op, exchange())
	var status *smb.NTStatusError
	if err != nil && !errors.As(err, &status) {
		c.lost(op, err)
	}
	return err
}

// lost ends the use of the connection. Once the logon is done this is said
// aloud: the checks that follow take a failure for "no access", so what the
// scan shows for the host from here on would read like findings. Before the
// logon is done the scan reports the failure itself, a logoff that fails
// has spoilt nothing, and after Ctrl+C every connection breaks.
func (c *smb1Conn) lost(op string, err error) {
	c.broken = true
	if c.engine.Session != nil && !c.closing && c.ctx.Err() == nil {
		logger.Warnf("[-] %s: the SMB1 connection broke during %s (%v); what follows for this host is incomplete", c.host.Address(), op, err)
	}
}

// SessionSetup logs on with the scan's credentials: Kerberos, or NTLM with a
// password or hash, an empty identity for a null session, a made-up user for
// a guest session. Both are carried by extended security, which servers
// have offered since Windows 2000 and Samba 3; for the servers without it
// see legacyLogon, and withoutLogon for those without accounts.
func (c *smb1Conn) SessionSetup() error {
	c.untaken = false
	return c.do("SessionSetup", func() error {
		server := c.engine.Connection.Server
		switch {
		case server.SecurityMode.SupportsShareLevelAccessControl():
			return c.withoutLogon()
		case server.Capabilities&capabilities.CAP_EXTENDED_SECURITY == 0:
			return c.legacyLogon()
		case c.o.Kerberos:
			return c.kerberosLogon()
		}
		return c.ntlmLogon()
	})
}

// withoutLogon readies the connection for a server with share-level
// security. Such a server (Samba set up that way, as on some routers and
// NAS systems) has no accounts: each share has a password of its own, or none.
// There is nobody to log on as; what is shared without a password is
// connected without a session, which is what a null or guest scan looks for.
func (c *smb1Conn) withoutLogon() error {
	if c.o.Mode == AuthUser {
		return errors.New("the server has share-level security: it has no accounts to log on to, and a null or guest scan shows what it shares without a password")
	}
	c.engine.Session = &smb1.Session{Client: c.engine, Credentials: &credentials.Credentials{}}
	c.shareLevel = true
	return nil
}

// IsGuestSession reports that the server logged the user on as its Guest
// account. Servers flag a null session the same way; that one was asked for.
func (c *smb1Conn) IsGuestSession() bool {
	return c.engine.Session != nil && c.engine.Session.Guest && !c.IsNullSession()
}

// IsNullSession reports a session without an identity: the null session the
// scan asked for, or none at all on a server without accounts.
func (c *smb1Conn) IsNullSession() bool { return c.o.NullSession || c.shareLevel }

// ServerDomains returns the domains of the server's NTLM challenge, which
// arrives before the logon is accepted or refused.
func (c *smb1Conn) ServerDomains() []string {
	if c.target == nil {
		// a server from before NTLMSSP names its domain in the negotiation
		if domain := negotiatedName(c.engine.Connection.Server.DomainName); domain != "" {
			return []string{domain}
		}
		return nil
	}
	return []string{c.target.NBDomainName, c.target.DnsDomainName}
}

// unprovenLogon reports a user's session that does not show that the server
// checked the credentials. A server may let in an account it does not know
// without saying that it is as a guest (Samba 3.0 does), and then a wrong
// password looks like a right one. A scan may go on with such a session;
// the lockout guard must not take it for proof.
//
// Two things are proof over SMB1: the server has signed with the session
// key, which it does where it requires signing; or it is a Windows server
// by the name it gives its operating system in the answer to the logon, as
// Windows says when a session is its guest's.
func (c *smb1Conn) unprovenLogon() bool {
	return !c.engine.Connection.IsSigningActive && !strings.HasPrefix(c.nativeOS, "Windows")
}

func (c *smb1Conn) client() smbClient { return c }

// gone reports that the connection is no longer usable: see lost.
func (c *smb1Conn) gone() bool { return c.broken }

// signingRequired is the server's requirement from the negotiation.
func (c *smb1Conn) signingRequired() bool {
	return c.engine.Connection.Server.SecurityMode.IsSecuritySignatureRequired()
}

// takesNTLM reports a server that logs accounts on with the answer to a
// challenge, inside NTLMSSP or in the older form: only such a server is a
// target for an NTLM relay. One that wants the password itself, or has no
// accounts, is none.
func (c *smb1Conn) takesNTLM() bool {
	mode := c.engine.Connection.Server.SecurityMode
	return mode.SupportsUserLevelAccessControl() && mode.SupportsChallengeResponseAuth()
}

// Close logs off, so an old server does not keep the session of a client
// that vanished, and closes the connection.
func (c *smb1Conn) Close() {
	c.closing = true
	if c.engine.Session != nil && !c.broken && !c.shareLevel {
		logCloseError("failed to log off from "+c.host.Address(), c.do("Logoff", c.engine.Logoff))
	}
	logCloseError("failed to close the connection to "+c.host.Address(), c.engine.Disconnect())
}

func (c *smb1Conn) Dialect() string { return dialectSMB1 }

// TargetInfo is what the server says about itself: in its NTLM challenge,
// or, a server without extended security, in the negotiation. The operating
// system is the name the server gives in its answer to the logon, such as
// "Windows Server 2003 3790 Service Pack 2", which SMB 2 and 3 no longer
// carry; without one it is the version of the challenge. After a Kerberos
// logon that name is all there is, and nil when there is none.
func (c *smb1Conn) TargetInfo() *smb.TargetInfo {
	var info smb.TargetInfo
	if c.target != nil {
		info = *c.target
	} else {
		server := c.engine.Connection.Server
		info.NBComputerName, info.NBDomainName = negotiatedName(server.Name), negotiatedName(server.DomainName)
	}
	switch {
	case c.nativeOS != "":
		info.GuessedOSVersion = c.nativeOS
	case info.OS != 0:
		// major, minor, then the build number in two bytes
		info.GuessedOSVersion = fmt.Sprintf("Windows NT %d.%d Build %d", byte(info.OS), byte(info.OS>>8), uint16(info.OS>>16))
	}
	if info == (smb.TargetInfo{}) {
		return nil
	}
	return &info
}

// negotiatedName decodes a name of the negotiation, which the engine keeps
// as the bytes that arrived and takes for UTF-16. A server may have sent
// single bytes instead, which read as UTF-16 are something else: only what
// comes out as plain ASCII, as these names are, is taken for a name.
func negotiatedName(raw string) string {
	if name := smbString([]byte(raw), 0, true); isASCII(name) {
		return name
	}
	return ""
}

// TreeConnect connects share. The engine works on one share at a time, so a
// share that is still connected is disconnected first.
func (c *smb1Conn) TreeConnect(share string) error {
	if c.tree != "" {
		if strings.EqualFold(c.tree, share) {
			return nil
		}
		if err := c.TreeDisconnect(c.tree); err != nil {
			return err
		}
	}
	if err := c.do("TreeConnect", func() error { return c.engine.TreeConnect(share) }); err != nil {
		return err
	}
	c.tree = share
	return nil
}

func (c *smb1Conn) TreeDisconnect(share string) error {
	if !strings.EqualFold(c.tree, share) {
		return nil
	}
	c.tree = ""
	return c.do("TreeDisconnect", c.engine.TreeDisconnect)
}

func (c *smb1Conn) OpenPipe(share, name string) (rpcPipe, error) {
	if err := c.TreeConnect(share); err != nil {
		return nil, err
	}
	pipe := dcerpcsmb.New(c.engine, name)
	if err := c.do("NtCreateAndx", pipe.Connect); err != nil {
		return nil, err
	}
	return &smb1Pipe{conn: c, pipe: pipe}, nil
}

// smb1Pipe carries go-smb's RPC calls over an SMB1 named pipe: a PDU is
// written to the pipe and the reply is read from it.
type smb1Pipe struct {
	conn *smb1Conn
	pipe *dcerpcsmb.SMBNamedPipe
}

func (p *smb1Pipe) Transceive(pdu []byte) ([]byte, error) {
	if err := p.Write(pdu); err != nil {
		return nil, err
	}
	return p.Read(0)
}

func (p *smb1Pipe) Write(pdu []byte) error {
	return p.conn.do("WriteAndx", func() error { return p.pipe.Send(pdu) })
}

// Read returns the next fragment of an RPC answer. One read of the pipe
// brings a whole fragment from most servers. Windows XP and servers short
// of memory send at most 4356 bytes in a message, less than a full fragment,
// and hand out the rest in the next read: the pipe is read until the
// fragment has the length its header gives.
func (p *smb1Pipe) Read(uint16) ([]byte, error) {
	fragment, err := p.recv()
	// an RPC header holds the length of its fragment in bytes 8 and 9
	for err == nil && len(fragment) >= 10 && len(fragment) < int(binary.LittleEndian.Uint16(fragment[8:])) {
		var rest []byte
		if rest, err = p.recv(); err == nil && len(rest) == 0 {
			err = errors.New("the pipe ended in the middle of an RPC fragment")
		}
		fragment = append(fragment, rest...)
	}
	if err != nil {
		return nil, err
	}
	return fragment, nil
}

func (p *smb1Pipe) recv() (data []byte, err error) {
	err = p.conn.do("ReadAndx", func() (err error) {
		data, err = p.pipe.Recv()
		return err
	})
	return data, err
}

func (p *smb1Pipe) GetSessionKey() []byte {
	if session := p.conn.engine.Session; session != nil {
		return session.SessionKey
	}
	return nil
}

func (p *smb1Pipe) Close() error { return p.conn.do("Close", p.pipe.Close) }

// ListDirectory lists dir of share the way go-smb does: no "." and "..",
// FullPath relative to the share root, times as FILETIME.
func (c *smb1Conn) ListDirectory(share, dir, pattern string) ([]smb.SharedFile, error) {
	if err := c.TreeConnect(share); err != nil {
		return nil, err
	}
	if pattern == "" {
		pattern = "*"
	}
	search := `\` + pattern
	if dir != "" {
		search = `\` + dir + search
	}
	var entries []smb1.Entry
	err := c.do("FindFirst2", func() (err error) {
		entries, err = c.engine.ListEntries(search)
		return err
	})
	if err != nil {
		// a directory without entries: the root of a volume has no "." and
		// "..", so the search for "*" finds nothing there
		var status *smb.NTStatusError
		if errors.As(err, &status) && (status.Status == smb.StatusNoSuchFile || status.Status == smb.StatusNoMoreFiles) {
			return nil, nil
		}
		return nil, err
	}

	files := make([]smb.SharedFile, 0, len(entries))
	for _, e := range entries {
		if e.LongName == "." || e.LongName == ".." {
			continue
		}
		file := smb.SharedFile{
			Name:           e.LongName,
			FullPath:       e.LongName,
			IsDir:          e.IsDirectory,
			Size:           e.Size,
			IsHidden:       e.Attributes&smb.FileAttrHidden != 0,
			IsReadOnly:     e.Attributes&smb.FileAttrReadonly != 0,
			IsJunction:     e.Attributes&smb.FileAttrReparsePoint != 0,
			CreationTime:   filetime(e.CreatedAt),
			LastAccessTime: filetime(e.AccessedAt),
			LastWriteTime:  filetime(e.ModifiedAt),
			ChangeTime:     filetime(e.ChangedAt),
		}
		if dir != "" {
			file.FullPath = dir + `\` + e.LongName
		}
		files = append(files, file)
	}
	return files, nil
}

// filetime converts t to a Windows FILETIME: 100 ns ticks since 1601. The
// zero time, which the engine reports for a time the server left out, is 0.
func filetime(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	const unixEpoch = 116444736000000000
	return uint64(t.UnixNano()/100) + unixEpoch
}

// OpenRoot opens the share root with the access mask and closes it again.
func (c *smb1Conn) OpenRoot(share string, access uint32) error {
	if err := c.TreeConnect(share); err != nil {
		return err
	}
	var fid smb1.FID
	err := c.do("NtCreateAndx", func() (err error) {
		fid, err = c.engine.OpenFileWithAttributes("", access,
			smb.FileShareRead|smb.FileShareWrite|smb.FileShareDelete, smb.FileOpen, smb.FileDirectoryFile, 0)
		return err
	})
	if err != nil {
		return err
	}
	logCloseError("failed to close share root of "+share, c.closeFile(fid))
	return nil
}

func (c *smb1Conn) closeFile(fid smb1.FID) error {
	return c.do("Close", func() error { return c.engine.CloseFile(fid) })
}

// putFileAccess is the access go-smb asks for when it creates a file, so a
// write probe proves the same rights over every SMB version.
const putFileAccess = smb.FAccMaskFileReadData | smb.FAccMaskFileWriteData | smb.FAccMaskFileAppendData |
	smb.FAccMaskFileReadEA | smb.FAccMaskFileWriteEA | smb.FAccMaskFileReadAttributes | smb.FAccMaskFileWriteAttributes |
	smb.FAccMaskReadControl | smb.FAccMaskSynchronize

// PutFile creates path, or replaces it, and writes what callback supplies
// until it returns io.EOF, as go-smb's PutFile does.
func (c *smb1Conn) PutFile(share, path string, offset uint64, callback func([]byte) (int, error)) error {
	if err := c.TreeConnect(share); err != nil {
		return err
	}
	var fid smb1.FID
	err := c.do("NtCreateAndx", func() (err error) {
		fid, err = c.engine.OpenFileWithAttributes(path, putFileAccess,
			smb.FileShareRead|smb.FileShareWrite, smb.FileOverwriteIf, smb.FileNonDirectoryFile, 0)
		return err
	})
	if err != nil {
		return err
	}
	// closed before the caller goes on: a delete follows a write probe
	defer func() { logCloseError("failed to close "+path, c.closeFile(fid)) }()

	buffer := make([]byte, 32<<10)
	for {
		n, err := callback(buffer)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		err = c.do("WriteAndx", func() error {
			_, err := c.engine.WriteFile(fid, offset, buffer[:n])
			return err
		})
		if err != nil {
			return err
		}
		offset += uint64(n)
	}
}

// DeleteFile deletes one file. SMB1's delete takes a search pattern, so a
// name with wildcards is refused instead of deleting whatever matches.
func (c *smb1Conn) DeleteFile(share, path string) error {
	if strings.ContainsAny(path, `*?<>"`) {
		return fmt.Errorf("%q is a pattern, not the name of one file: nothing is deleted", path)
	}
	if err := c.TreeConnect(share); err != nil {
		return err
	}
	return c.do("Delete", func() error { return c.engine.DeleteFile(`\` + path) })
}

// smb1StatusText finds the server status in an error of the SMB1 engine,
// which prints it into the message: "tree connect failed: 0xc0000022".
var smb1StatusText = regexp.MustCompile(`\b0x([0-9a-fA-F]{8})\b`)

// smb1Status returns the server status an error of the SMB1 engine carries.
func smb1Status(err error) (uint32, bool) {
	var coded interface{ NTStatus() nt_status.NT_STATUS }
	if errors.As(err, &coded) {
		return uint32(coded.NTStatus()), true
	}
	match := smb1StatusText.FindStringSubmatch(err.Error())
	if match == nil {
		return 0, false
	}
	status, convErr := strconv.ParseUint(match[1], 16, 32)
	if convErr != nil {
		return 0, false
	}
	return uint32(status), true
}

// dosErrors maps the DOS error codes of servers without NT status codes
// (class in the low byte, code in the high word) to the status that means
// the same, for the errors the scanner tells apart.
var dosErrors = map[uint32]uint32{
	0x00020002: smb.StatusLogonFailure,           // ERRSRV, ERRbadpw
	0x00040002: smb.StatusAccessDenied,           // ERRSRV, ERRaccess
	0x00060002: smb.StatusBadNetworkName,         // ERRSRV, ERRinvnetname
	0x00050001: smb.StatusAccessDenied,           // ERRDOS, ERRnoaccess
	0x00020001: smb.StatusObjectNameNotFound,     // ERRDOS, ERRbadfile
	0x00030001: smb.StatusObjectPathNotFound,     // ERRDOS, ERRbadpath
	0x00120001: smb.StatusNoMoreFiles,            // ERRDOS, ERRnofiles
	0x00EA0001: smb.StatusMoreProcessingRequired, // ERRDOS, ERRmoredata
	0x08BF0002: smb.StatusAccountDisabled,        // ERRSRV, ERRaccountExpired: disabled or expired
	0x08C20002: smb.StatusPasswordExpired,        // ERRSRV, ERRpasswordExpired
}

// ntStatus translates a DOS error code to the status that means the same.
func ntStatus(status uint32) uint32 {
	if nt, isDOS := dosErrors[status]; isDOS {
		return nt
	}
	return status
}

// smb1Error returns err as go-smb reports the same server status, so that
// the lockout guard, the write probe and every other check that reads
// go-smb's errors treat an SMB1 server like any other. An error without a
// status (I/O, a reply the engine cannot read) is returned as it is.
func smb1Error(op string, err error) error {
	if err == nil {
		return nil
	}
	var done *smb.NTStatusError
	if errors.As(err, &done) {
		return err
	}
	status, ok := smb1Status(err)
	if !ok {
		return err
	}
	return smb1StatusError(op, status)
}

// smb1StatusError is the error go-smb returns for a server status, with the
// DOS error codes of servers without NT status codes translated.
func smb1StatusError(op string, status uint32) error {
	status = ntStatus(status)
	return &smb.NTStatusError{Op: op, Status: status, Err: smb.StatusMap[status]}
}
