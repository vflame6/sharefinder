package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jfjallid/go-smb/dcerpc"
	"github.com/jfjallid/go-smb/dcerpc/msrrp"
	"github.com/jfjallid/go-smb/dcerpc/msscmr"
	"github.com/jfjallid/go-smb/dcerpc/mssrvs"
	"github.com/jfjallid/go-smb/smb"
	"github.com/jfjallid/go-smb/spnego"
	"github.com/vflame6/sharefinder/logger"
)

type Connection struct {
	host    string
	session smbClient
	// SessionType is "user", "guest" or "null": what the server granted.
	SessionType string
	// SigningRequired is the server's requirement from the negotiation:
	// go-smb reports false after a null or guest logon, which never signs.
	SigningRequired bool
}

// disconnectTree disconnects share's tree. go-smb's file helpers disconnect
// it themselves, and its TreeConnect does nothing for a tree that is already
// connected, so a tree that is gone by now is not an error.
func (conn *Connection) disconnectTree(share string) {
	err := conn.session.TreeDisconnect(share)
	if err != nil && strings.Contains(err.Error(), "unable to find tree path") {
		return
	}
	logCloseError("failed to disconnect tree "+share, err)
}

func logCloseError(action string, err error) {
	if err != nil {
		logger.Debugf("%s: %v", action, err)
	}
}

// NewSMBConnection dials host through o.Dialer, negotiates SMB and
// authenticates with the credentials in o. With real credentials the session
// setup, the only step that sends them, runs under o.AuthGuard so a wrong
// password cannot reach every target. Errors are *StageError values.
func NewSMBConnection(ctx context.Context, host DNHost, o *Options) (*Connection, error) {
	options := GetSMBOptions(ctx, host, o)
	options.ManualLogin = true

	// dial and negotiate; no credentials are sent yet. A host whose port
	// answers but does not negotiate SMB 2 or 3 gets a second connection that
	// negotiates SMB1: old Windows, old Samba and what was built on them
	// speak nothing else. A host that negotiates neither is reported, not
	// taken for unreachable.
	var signingRequired bool
	negotiated := func(required, takesNTLM bool, port int) {
		// before the logon, this is the server's SecurityMode
		signingRequired = required
		// the relay list: a server without NTLM logons is no target
		if o.OnNegotiated != nil && takesNTLM {
			o.OnNegotiated(relayTarget(host, port, o), required)
		}
	}
	smb1Only := host.smb1 // once the host negotiated SMB1, a connection starts there
	var last *smb1Conn    // the SMB1 connection before this one, when the logon re-dials
	negotiateOn := func(port int) (sessionConn, error) {
		// answered tells a port that took the connection and then failed (a
		// NetBIOS session it refused) from a host that is not there
		unreached := func(err error) error {
			stage := StageConnect
			if answered := (*handshakeError)(nil); errors.As(err, &answered) {
				stage = StageNegotiate
			}
			return &StageError{Stage: stage, Host: host.Address(), Err: err}
		}
		var refusal error
		if !smb1Only {
			opts, dialer := options, &dialRecorder{dial: func(dialCtx context.Context) (net.Conn, error) {
				if o.overSession(port) {
					// go-smb gives its dial one --timeout in all. A session
					// may take a connection per name, and the dialer gives
					// each of them that time, as it does over SMB1.
					dialCtx = ctx
				}
				return dialSMB(dialCtx, host, o, port)
			}}
			onPort(&opts, port, o)
			if o.Dialer != nil {
				opts.ProxyDialer = dialer
			}
			session, err := smb.NewConnection(opts)
			if err == nil {
				negotiated(session.IsSigningRequired(), true, port)
				return smbSession{session}, nil
			}
			if session != nil {
				// go-smb hands back a half-open connection on error
				session.Close()
			}
			if !dialer.connected.Load() {
				if dialer.err != nil {
					err = dialer.err
				}
				return nil, unreached(err)
			}
			refusal = err
			logger.Debugf("%s does not negotiate SMB 2 or 3 (%v); trying SMB1", host.Address(), err)
		}
		legacy, err := dialSMB1(ctx, host, o, options.Initiator, port)
		if err != nil && refusal == nil {
			// a host that spoke SMB1 before does not answer now
			return nil, unreached(err)
		}
		if err == nil {
			if err = legacy.negotiate(); err != nil {
				legacy.Close()
			}
		}
		if err != nil {
			if refusal != nil {
				err = fmt.Errorf("SMB 2 and 3: %w; SMB1: %v", refusal, err)
			}
			return nil, &StageError{Stage: StageNegotiate, Host: host.Address(), Err: err}
		}
		smb1Only = true
		// the logon goes on in the form it had reached
		legacy.answer = host.answer
		if last != nil {
			legacy.answer = last.answer
		}
		last = legacy
		negotiated(legacy.signingRequired(), legacy.takesNTLM(), port)
		return legacy, nil
	}
	// A host that does not answer on port 445 may answer on 139, the port of
	// the NetBIOS session service: servers from before Windows 2000 have no
	// other, and a filter may close the one and not the other. Where a host
	// answers is found once in a scan (Dialer.found): by the sweep, or
	// without it by the first connection to the host, here. A host that has
	// answered on the port of the scan is never looked for on the other.
	negotiate := func() (sessionConn, error) {
		address := host.Address()
		conn, err := negotiateOn(o.portOf(host))
		if err == nil || classify(err) != StageConnect {
			// it answered there, whatever came of it
			o.Dialer.found(address, placeSMBPort)
			return conn, err
		}
		fallback := o.sessionPort()
		if fallback == 0 || o.Dialer == nil || o.Dialer.place(address) != placeUnknown {
			return nil, err
		}
		conn, sessionErr := negotiateOn(fallback)
		if sessionErr != nil && classify(sessionErr) == StageConnect {
			// nothing there either: the port of SMB is where the host is missed
			return nil, err
		}
		o.Dialer.found(address, placeSessionPort)
		logger.Debugf("%s does not answer on port %d but on %d: scanning it there", address, o.SmbPort, fallback)
		return conn, sessionErr
	}
	first, err := negotiate()
	if err != nil {
		return nil, err
	}

	// a connection that waits at the auth guard for half the I/O timeout may
	// be closed by its read deadline: negotiate again before logging on
	session := &freshSession{conn: first, ready: time.Now(), maxIdle: o.IOTimeout / 2, redial: negotiate, host: host.Address()}
	sessionType, err := establishSession(ctx, session, o.Mode, o.AuthGuard, host.Address(), accountScope{Domain: o.Domain, LocalAuth: o.LocalAuth})
	if err != nil {
		session.Close()
		return nil, err
	}

	conn := &Connection{
		host:            host.Address(),
		session:         session.conn.(negotiatedConn).client(),
		SessionType:     sessionType,
		SigningRequired: signingRequired,
	}
	return conn, nil
}

// dialSMB opens a connection to the SMB service of host on port through the
// scan's dialer: a NetBIOS session when port is that of the session service.
func dialSMB(ctx context.Context, host DNHost, o *Options, port int) (net.Conn, error) {
	address := net.JoinHostPort(host.Address(), strconv.Itoa(port))
	if o.overSession(port) {
		return o.Dialer.DialSession(ctx, address, sessionNames(host))
	}
	return o.Dialer.DialContext(ctx, "tcp", address)
}

// onPort sets the go-smb options that depend on the port a host is scanned
// on. Over a NetBIOS session nothing is encrypted: Windows has no SMB
// encryption on that transport and does not answer a request that arrives
// encrypted, so the request would be waited for until the I/O timeout and
// take the connection, and the rest of the host, with it. go-smb would
// encrypt every request on its own account, and for a share that asks for
// encryption even when told to leave the choice to the server. A client that
// offers no encryption is refused by such a share at once, which is the
// finding: not accessible on this port.
func onPort(opts *smb.Options, port int, o *Options) {
	opts.Port = port
	opts.Encryption = smb.EncryptionPreferred
	if o.overSession(port) {
		opts.Encryption = smb.EncryptionDisabled
	}
}

// relayTarget names host in the list of relay targets: its address, and for
// a host that was not found on the port of the scan but on port 139, where a
// relay tool would not look, the address with that port.
func relayTarget(host DNHost, port int, o *Options) string {
	if port == o.SmbPort {
		return host.Address()
	}
	return "smb://" + net.JoinHostPort(host.Address(), strconv.Itoa(port))
}

// dialRecorder is the dialer go-smb is given: it opens the connection to
// the host's SMB service, whatever address go-smb asks for, and notes that
// the connection was made, so a failure after it (the port answered, SMB
// negotiation failed) is told apart from an unreachable host.
type dialRecorder struct {
	dial      func(context.Context) (net.Conn, error)
	connected atomic.Bool
	err       error // why the connection was not made
}

func (d *dialRecorder) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *dialRecorder) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	conn, err := d.dial(ctx)
	if err == nil {
		d.connected.Store(true)
	}
	d.err = err
	return conn, err
}

// GetSMBOptions builds the go-smb options for host from the scanner options.
// Every connection goes through o.Dialer so that it carries the I/O timeout
// and can be closed when the scan is cancelled.
func GetSMBOptions(ctx context.Context, host DNHost, o *Options) smb.Options {
	smbOptions := smb.Options{
		Host:                  host.Address(),
		RequireMessageSigning: false,
		DialTimeout:           o.Timeout,
		ProxyDialer:           o.Dialer,
	}
	onPort(&smbOptions, o.portOf(host), o)

	if o.Kerberos {
		hostname := host.Hostname
		if hostname == "" {
			// Kerberos requires a hostname for SPN — attempt reverse DNS lookup
			names, err := net.DefaultResolver.LookupAddr(ctx, host.Address())
			if err == nil && len(names) > 0 {
				hostname = strings.TrimSuffix(names[0], ".")
				logger.Debugf("Resolved %s to %s for Kerberos SPN", host.Address(), hostname)
			} else if o.DCHostname != "" && o.Domain != "" {
				// construct FQDN from dc-hostname + domain when target is the DC itself
				hostname = o.DCHostname + "." + o.Domain
				logger.Debugf("Using DC hostname for SPN: %s", hostname)
			} else {
				logger.Warnf("Kerberos requires a hostname for SPN but target %s has no hostname — use hunt command or specify target as hostname", host.Address())
			}
		}
		var dcIPStr string
		if o.DomainController != nil && !o.DomainController.Equal(net.IPv4zero) {
			dcIPStr = o.DomainController.String()
		}
		initiator := &spnego.KRB5Initiator{
			Domain:      o.Domain,
			User:        o.Username,
			Password:    o.Password,
			Hash:        o.HashBytes,
			AESKey:      o.AESKey,
			SPN:         "cifs/" + hostname,
			DCIP:        dcIPStr,
			DialTimeout: o.Timeout,
			Host:        hostname,
		}
		// The KDC is reached through the SOCKS proxy only when one is set.
		if o.Dialer.Proxied() {
			initiator.ProxyDialer = o.Dialer
		}
		smbOptions.Initiator = initiator
	} else {
		smbOptions.Initiator = &spnego.NTLMInitiator{
			Domain:      o.Domain,
			User:        o.Username,
			Password:    o.Password,
			Hash:        o.HashBytes,
			LocalUser:   o.LocalAuth,
			NullSession: o.NullSession,
		}
	}

	return smbOptions
}

// legacy reports that the connection speaks SMB1.
func (conn *Connection) legacy() bool {
	return conn.session.Dialect() == dialectSMB1
}

// oldAnswer is the form of answer to its challenge that a server from before
// NTLMSSP took at the logon; the first form for every other server.
func (conn *Connection) oldAnswer() answerForm {
	if legacy, ok := conn.session.(*smb1Conn); ok {
		return legacy.answer
	}
	return answerNTLMv2
}

// gone reports that the connection to the server is lost: see connectionGone.
func (conn *Connection) gone() bool { return connectionGone(conn.session) }

// Close is a function to close the active connection
func (conn *Connection) Close() {
	conn.session.Close()
}

func (conn *Connection) GetTargetInfo() *smb.TargetInfo {
	return conn.session.TargetInfo()
}

// openPipe connects IPC$ and opens the named pipe name on it for RPC. The
// returned function closes the pipe and disconnects the share.
func (conn *Connection) openPipe(name string) (rpcPipe, func(), error) {
	const share = "IPC$"
	if err := conn.session.TreeConnect(share); err != nil {
		return nil, nil, err
	}
	pipe, err := conn.session.OpenPipe(share, name)
	if err != nil {
		conn.disconnectTree(share)
		return nil, nil, err
	}
	return pipe, func() {
		logCloseError("failed to close "+name+" pipe", pipe.Close())
		conn.disconnectTree(share)
	}, nil
}

func (conn *Connection) GetSharesList() ([]mssrvs.NetShare, error) {
	transport, done, err := conn.openPipe("srvsvc")
	if err != nil {
		return nil, err
	}
	defer done()
	bind, err := dcerpc.Bind(transport, mssrvs.MSRPCUuidSrvSvc, 3, 0, dcerpc.MSRPCUuidNdr)
	if err != nil {
		return nil, err
	}
	rpccon := mssrvs.NewRPCCon(bind)
	shares, err := rpccon.NetShareEnumAll(conn.host)
	if err != nil {
		return nil, err
	}
	return shares, nil
}

func (conn *Connection) CheckLocalAdmin() (bool, error) {
	transport, done, err := conn.openPipe(msscmr.MSRPCSvcCtlPipe)
	if err != nil {
		return false, err
	}
	defer done()
	bind, err := dcerpc.Bind(transport, msscmr.MSRPCUuidSvcCtl, 2, 0, dcerpc.MSRPCUuidNdr)
	if err != nil {
		return false, err
	}

	rpccon := msscmr.NewRPCCon(bind)
	req := msscmr.ROpenSCManagerWReq{
		MachineName:   "DUMMY",
		DatabaseName:  "ServicesActive",
		DesiredAccess: msscmr.SCManagerCreateService,
	}
	reqBuf, err := req.Marshal()
	if err != nil {
		return false, err
	}

	buffer, err := rpccon.MakeRequest(msscmr.SvcCtlROpenSCManagerW, reqBuf)
	if err != nil {
		return false, err
	}

	res := msscmr.ROpenSCManagerWRes{}
	if err := res.Unmarshal(buffer); err != nil {
		return false, err
	}

	if res.ReturnCode == msscmr.ErrorSuccess {
		rpccon.CloseServiceHandle(res.ContextHandle[:])
		return true, nil
	}
	if res.ReturnCode == msscmr.ErrorAccessDenied {
		return false, nil
	}
	if status, found := msscmr.ServiceResponseCodeMap[res.ReturnCode]; found {
		return false, status
	}

	return false, fmt.Errorf("unexpected svcctl admin-check return code: 0x%x", res.ReturnCode)
}

func (conn *Connection) DetectWindowsVersion(fallback string) (string, error) {
	transport, done, err := conn.openPipe(msrrp.MSRRPPipe)
	if err != nil {
		return "", err
	}
	defer done()
	bind, err := dcerpc.Bind(transport, msrrp.MSRRPUuid, msrrp.MSRRPMajorVersion, msrrp.MSRRPMinorVersion, dcerpc.MSRPCUuidNdr)
	if err != nil {
		return "", err
	}

	rpccon := msrrp.NewRPCCon(bind)
	hklm, err := rpccon.OpenBaseKey(msrrp.HKEYLocalMachine)
	if err != nil {
		return "", err
	}
	defer func() {
		logCloseError("failed to close hklm key handle", rpccon.CloseKeyHandle(hklm))
	}()

	currentVersionKey, err := rpccon.OpenSubKey(hklm, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`)
	if err != nil {
		return "", err
	}
	defer func() {
		logCloseError("failed to close current version key handle", rpccon.CloseKeyHandle(currentVersionKey))
	}()

	queryString := func(name string) string {
		value, _, err := rpccon.QueryValueExt(currentVersionKey, name)
		if err != nil {
			return ""
		}
		stringValue, ok := value.(string)
		if !ok {
			return ""
		}
		return strings.TrimSpace(stringValue)
	}
	queryDWORD := func(name string) uint32 {
		value, _, err := rpccon.QueryValueExt(currentVersionKey, name)
		if err != nil {
			return 0
		}
		dwordValue, ok := value.(uint32)
		if !ok {
			return 0
		}
		return dwordValue
	}

	return buildWindowsVersionString(
		queryString("ProductName"),
		queryString("DisplayVersion"),
		queryString("ReleaseId"),
		queryString("CurrentVersion"),
		queryString("CurrentBuildNumber"),
		queryDWORD("UBR"),
		fallback,
	), nil
}

func (conn *Connection) CheckReadAccess(share string) error {
	err := conn.session.TreeConnect(share)
	if err != nil {
		return err
	}
	defer func() {
		conn.disconnectTree(share)
	}()

	_, err = conn.session.ListDirectory(share, "", "*")
	return err
}

// Statuses without a sentinel in go-smb: STATUS_PRIVILEGE_NOT_HELD, and
// STATUS_MEDIA_WRITE_PROTECTED, the answer of a share on a read-only medium
// such as a CD drive.
const (
	statusPrivilegeNotHeld    uint32 = 0xc0000061
	statusMediaWriteProtected uint32 = 0xc00000a2
)

// isExpectedSMBWriteDeniedError reports a write probe the server refused:
// access denied, privilege not held, or a medium that cannot be written to.
func isExpectedSMBWriteDeniedError(err error) bool {
	if errors.Is(err, smb.StatusMap[smb.StatusAccessDenied]) {
		return true
	}
	var statusErr *smb.NTStatusError
	return errors.As(err, &statusErr) && (statusErr.Status == statusPrivilegeNotHeld || statusErr.Status == statusMediaWriteProtected)
}

// WalkShare connects to share and lists it within lim; see walkShare.
func (conn *Connection) WalkShare(ctx context.Context, share string, lim ListLimits, recurse bool,
	emit func(dir smb.SharedFile, depth int, entries []smb.SharedFile),
	onErr func(dir string, err error)) (walkStats, error) {

	if err := conn.session.TreeConnect(share); err != nil {
		return walkStats{}, err
	}
	defer func() {
		conn.disconnectTree(share)
	}()
	return walkShare(ctx, conn.session, share, lim, recurse, emit, onErr)
}
