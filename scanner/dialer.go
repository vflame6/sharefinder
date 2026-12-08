package scanner

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// ErrDialerClosed is returned by a Dialer after CloseAll: the scan is stopping
// and no new connection may be opened.
var ErrDialerClosed = errors.New("dialer closed: scan is stopping")

// Dialer opens TCP connections directly or through a SOCKS5 proxy, bounds the
// connect with a timeout, and tracks every connection it hands out so that
// CloseAll can unblock all in-flight I/O when the scan is cancelled.
//
// Connections from DialContext additionally carry per-I/O deadlines: every
// Read and Write is given ioTimeout to make progress, so a host that accepts
// TCP but never answers fails instead of hanging its worker forever.
type Dialer struct {
	base           proxy.ContextDialer
	proxied        bool
	connectTimeout time.Duration
	ioTimeout      time.Duration

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	conns  map[*trackedConn]struct{}
	closed bool

	// for NetBIOS sessions (see DialSession): the name each host took a
	// session under, the name the scan calls itself, and the port of the
	// hosts' name service when it is not 137
	sessionNames map[string]string
	workstation  string
	namePort     int
	// where each host's SMB service was found: see found
	places map[string]smbPlace
}

// smbPlace is where a host's SMB service answers.
type smbPlace int

const (
	placeUnknown     smbPlace = iota // not asked yet
	placeSMBPort                     // on the port of the scan
	placeSessionPort                 // on the port of the NetBIOS session service only
)

// place returns where host's SMB service was found.
func (d *Dialer) place(host string) smbPlace {
	if d == nil {
		return placeUnknown
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.places[host]
}

// found records where host's SMB service answers: on the port of the scan,
// or only on that of the NetBIOS session service, which is looked at when the
// first does not answer. The first finding stands for the whole scan,
// whoever made it (the sweep, a host's first connection) and whatever
// becomes of the host's connections later: a host that has answered on the
// port of the scan is never looked for on the other.
func (d *Dialer) found(host string, place smbPlace) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.places == nil {
		d.places = make(map[string]smbPlace)
	}
	if d.places[host] == placeUnknown {
		d.places[host] = place
	}
}

// NewDialer returns a Dialer. proxyAddr is empty for direct connections or
// "IP:PORT" of a SOCKS5 proxy. A connectTimeout or ioTimeout <= 0 disables
// that bound.
func NewDialer(proxyAddr string, connectTimeout, ioTimeout time.Duration) (*Dialer, error) {
	direct := &net.Dialer{Timeout: connectTimeout}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dialer{
		base:           direct,
		connectTimeout: connectTimeout,
		ioTimeout:      ioTimeout,
		ctx:            ctx,
		cancel:         cancel,
		conns:          make(map[*trackedConn]struct{}),
	}

	if proxyAddr != "" {
		proxyURL, err := url.Parse("socks5://" + proxyAddr)
		if err != nil || proxyURL.Host == "" {
			cancel()
			return nil, errors.New("invalid proxy setting, try IP:PORT")
		}
		socks, err := proxy.SOCKS5("tcp", proxyURL.Host, nil, direct)
		if err != nil {
			cancel()
			return nil, errors.New("invalid proxy setting, try IP:PORT")
		}
		contextDialer, ok := socks.(proxy.ContextDialer)
		if !ok {
			cancel()
			return nil, errors.New("SOCKS5 dialer does not support contexts")
		}
		d.base = contextDialer
		d.proxied = true
	}

	return d, nil
}

// Dial implements proxy.Dialer.
func (d *Dialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// DialContext implements proxy.ContextDialer. The returned connection applies
// the I/O timeout to every Read and Write and is closed by CloseAll.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dial(ctx, network, address, d.ioTimeout, nil)
}

// DialTracked opens a connection that CloseAll closes but that has no per-I/O
// deadline. It suits protocols with their own request timeouts and long idle
// gaps between requests, such as LDAP.
func (d *Dialer) DialTracked(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dial(ctx, network, address, 0, nil)
}

// DialSession opens a NetBIOS session to address, the session service of a
// host (port 139): a connection like one from DialContext, on which the
// server has accepted a session request. Then it carries SMB.
//
// The request calls the server by name, and a server refuses a name that is
// not its own; each of called is asked for in turn, on a connection of its
// own, as a refusal ends the connection. When none is taken and no proxy is
// in the way, the host's name service is asked for the name. The name a host
// took is remembered: the next session to it asks for that one first.
func (d *Dialer) DialSession(ctx context.Context, address string, called []string) (net.Conn, error) {
	var tried []string
	attempt := func(name string) (net.Conn, error) {
		tried = append(tried, name)
		return d.dial(ctx, "tcp", address, d.ioTimeout, func(conn net.Conn) (net.Conn, error) {
			if err := requestSession(conn, name, d.callingName()); err != nil {
				return nil, err
			}
			return &netbiosConn{Conn: conn}, nil
		})
	}
	// refused is false for an error that another name would not change
	refused := func(err error) bool {
		var refusal *sessionRefusal
		return errors.As(err, &refusal) && refusal.wrongName()
	}
	// answered: the session service has refused a name, so it is there,
	// whatever becomes of the connections for the next names
	answered := false
	failed := func(err error) error {
		if handshake := (*handshakeError)(nil); answered && !errors.As(err, &handshake) {
			return &handshakeError{err}
		}
		return err
	}

	if known := d.sessionName(address); known != "" {
		called = append([]string{known}, called...)
	}
	for _, name := range called {
		if slices.Contains(tried, name) {
			continue
		}
		conn, err := attempt(name)
		if err == nil {
			d.rememberSession(address, name)
			return conn, nil
		}
		if !refused(err) {
			return nil, failed(err)
		}
		answered = true
	}
	// A datagram to port 137, which a SOCKS proxy does not carry.
	if host, _, err := net.SplitHostPort(normalizeHostPort(address)); err == nil && !d.proxied {
		port := d.namePort
		if port == 0 {
			port = netbiosNamePort
		}
		// given up with the scan, like a connection attempt
		queryCtx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(d.ctx, cancel)
		name, err := nodeStatusName(queryCtx, host, port, d.connectTimeout)
		stop()
		cancel()
		if err == nil && !slices.Contains(tried, name) {
			conn, err := attempt(name)
			if err == nil {
				d.rememberSession(address, name)
				return conn, nil
			}
			if !refused(err) {
				return nil, failed(err)
			}
		}
	}
	return nil, &handshakeError{&sessionNameError{tried: tried, proxied: d.proxied}}
}

// handshakeError is the failure of what follows the TCP connection in a
// dial: the port answered, so the host is there.
type handshakeError struct{ err error }

func (e *handshakeError) Error() string { return e.err.Error() }
func (e *handshakeError) Unwrap() error { return e.err }

// callingName is the name the scan calls itself in its session requests.
func (d *Dialer) callingName() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.workstation == "" {
		d.workstation = workstationName()
	}
	return d.workstation
}

func (d *Dialer) sessionName(address string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sessionNames[address]
}

func (d *Dialer) rememberSession(address, name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sessionNames == nil {
		d.sessionNames = make(map[string]string)
	}
	d.sessionNames[address] = name
}

// dial opens a connection. prepare, when set, readies it for use before it
// is handed out, as part of connecting: under the connect timeout, and given
// up on when ctx ends or the dialer closes.
func (d *Dialer) dial(ctx context.Context, network, address string, ioTimeout time.Duration, prepare func(net.Conn) (net.Conn, error)) (net.Conn, error) {
	if d.isClosed() {
		return nil, ErrDialerClosed
	}

	// Abort the dial when either the caller's context or the dialer itself
	// (CloseAll) is done, and never wait longer than the connect timeout.
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	if d.connectTimeout > 0 {
		var cancelTimeout context.CancelFunc
		dialCtx, cancelTimeout = context.WithTimeout(dialCtx, d.connectTimeout)
		defer cancelTimeout()
	}

	conn, err := d.base.DialContext(dialCtx, network, normalizeHostPort(address))
	if err != nil {
		if d.isClosed() {
			return nil, ErrDialerClosed
		}
		return nil, err
	}
	if prepare != nil {
		// The connect timeout, the caller's ctx or CloseAll ends the wait, by
		// a deadline that has passed. raw is the connection for good: the
		// function below may still run when conn is given its new value.
		raw, expired := conn, make(chan struct{})
		stopWaiting := context.AfterFunc(dialCtx, func() {
			_ = raw.SetDeadline(time.Unix(1, 0))
			close(expired)
		})
		prepared, err := prepare(raw)
		if !stopWaiting() {
			// given up while the connection was readied: it carries that
			// deadline, or is about to, and is not handed out
			<-expired
			if err == nil {
				err = context.Cause(dialCtx)
			}
		}
		if err != nil {
			_ = raw.Close()
			if d.isClosed() {
				return nil, ErrDialerClosed
			}
			return nil, &handshakeError{err}
		}
		conn = prepared
	}

	tc := &trackedConn{Conn: conn, timeout: ioTimeout, dialer: d}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		_ = conn.Close()
		return nil, ErrDialerClosed
	}
	d.conns[tc] = struct{}{}
	return tc, nil
}

// CloseAll closes every connection handed out so far and makes all further
// dials fail with ErrDialerClosed. It is safe to call more than once and on a
// nil Dialer.
func (d *Dialer) CloseAll() {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	conns := d.conns
	d.conns = nil
	d.mu.Unlock()

	d.cancel()
	for c := range conns {
		_ = c.Conn.Close()
	}
}

// Proxied reports whether connections go through a SOCKS5 proxy.
func (d *Dialer) Proxied() bool {
	return d != nil && d.proxied
}

// ConnectTimeout returns the bound on establishing a connection.
func (d *Dialer) ConnectTimeout() time.Duration {
	return d.connectTimeout
}

// IOTimeout returns the bound on each Read and Write of a DialContext connection.
func (d *Dialer) IOTimeout() time.Duration {
	return d.ioTimeout
}

func (d *Dialer) isClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

func (d *Dialer) untrack(c *trackedConn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.conns, c)
}

// trackedConn is a connection registered with its Dialer. When timeout > 0,
// every Read gets a fresh read deadline and every Write a fresh read and write
// deadline, so progress keeps the connection alive and silence ends it.
type trackedConn struct {
	net.Conn
	timeout time.Duration
	dialer  *Dialer
}

func (c *trackedConn) Read(b []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.SetReadDeadline(time.Now().Add(c.timeout))
	}
	return c.Conn.Read(b)
}

func (c *trackedConn) Write(b []byte) (int, error) {
	if c.timeout > 0 {
		deadline := time.Now().Add(c.timeout)
		_ = c.SetWriteDeadline(deadline)
		// A request was sent: give the reply a full timeout even if the
		// reader has been parked in Read for a while.
		_ = c.SetReadDeadline(deadline)
	}
	return c.Conn.Write(b)
}

func (c *trackedConn) Close() error {
	c.dialer.untrack(c)
	return c.Conn.Close()
}

// normalizeHostPort repairs "host:port" strings built with fmt.Sprintf("%s:%d")
// for IPv6 hosts, e.g. "::1:445" becomes "[::1]:445". Other input is returned
// unchanged.
func normalizeHostPort(address string) string {
	if _, _, err := net.SplitHostPort(address); err == nil {
		return address
	}
	i := strings.LastIndex(address, ":")
	if i <= 0 || i == len(address)-1 {
		return address
	}
	host, port := address[:i], address[i+1:]
	if _, err := netip.ParseAddr(host); err != nil {
		return address
	}
	return net.JoinHostPort(host, port)
}
