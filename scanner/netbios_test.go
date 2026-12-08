package scanner

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The name of a session request is written as RFC 1001 has it: sixteen
// bytes, two letters each. This is the wildcard name as every capture of a
// NetBIOS session shows it.
func TestNetBIOSName(t *testing.T) {
	got := netbiosName("*smbserver", 0x20)
	if want := "\x20CKFDENECFDEFFCFGEFFCCACACACACACA\x00"; string(got) != want {
		t.Errorf("netbiosName = %q, want %q", got, want)
	}
	// longer than a NetBIOS name: the first fifteen characters, as Windows
	// names a computer whose DNS name is longer
	long := decodeNetBIOSName(t, netbiosName("a-very-long-computer-name", 0x00))
	if long != "A-VERY-LONG-COM\x00" {
		t.Errorf("long name = %q", long)
	}
}

func decodeNetBIOSName(t *testing.T, encoded []byte) string {
	t.Helper()
	name, ok := readNetBIOSName(encoded)
	if !ok {
		t.Fatalf("not an encoded NetBIOS name: %q", encoded)
	}
	return name
}

// readNetBIOSName decodes the 34 bytes of an encoded name to its 16.
func readNetBIOSName(encoded []byte) (string, bool) {
	if len(encoded) != 34 || encoded[0] != 0x20 || encoded[33] != 0 {
		return "", false
	}
	var name []byte
	for i := 1; i < 33; i += 2 {
		name = append(name, (encoded[i]-'A')<<4|(encoded[i+1]-'A'))
	}
	return string(name), true
}

// A session request calls the server by name. The names worth trying, the
// likeliest first: the one the target was given by, and the wildcard that
// Samba and Windows before Vista answer to.
func TestSessionNames(t *testing.T) {
	for _, tt := range []struct {
		hostname string
		want     string
	}{
		{"fileserver.corp.example.com", "FILESERVER *SMBSERVER"},
		{"oldbox", "OLDBOX *SMBSERVER"},
		{"", "*SMBSERVER"},
		{"a-very-long-computer-name.corp.local", "A-VERY-LONG-COM *SMBSERVER"},
		{"сервер.corp.local", "*SMBSERVER"}, // no NetBIOS name is made of that
		{"*smbserver", "*SMBSERVER"},
	} {
		got := strings.Join(sessionNames(DNHost{Hostname: tt.hostname, IP: net.ParseIP("192.0.2.7")}), " ")
		if got != tt.want {
			t.Errorf("sessionNames(%q) = %s, want %s", tt.hostname, got, tt.want)
		}
	}
}

// sessionService is a NetBIOS session service on a socket: it accepts a
// session request that calls one of its names, and then passes messages on
// to the SMB server behind it, or back to the sender when there is none.
type sessionService struct {
	port    int
	names   []string // "" in it: any name will do, as with Samba
	backend string   // host:port of the SMB server behind it
	// refusal is the error code of a refused request; "called name not
	// present" when zero
	refusal byte
	// retarget: it sends every caller elsewhere
	retarget bool
	// chatty: its "yes" to a session request has a body, which none has
	chatty bool
	// silent: it accepts connections and says nothing
	silent bool
	// keepAlive: it sends a keep-alive packet before every message
	keepAlive bool
	// deaf: it does not pass on, or answer, a message that is encrypted, as
	// Windows does on this port
	deaf bool
	// slow is the time it takes to answer a session request
	slow time.Duration

	mu        sync.Mutex
	called    []string // the called name of every session request
	callers   []string // and the calling name
	encrypted int      // messages that arrived encrypted
}

func (s *sessionService) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.called)
}

func startSessionService(t testing.TB, s *sessionService) *sessionService {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

// readFrame reads one packet of the session service: its type and its body.
func readFrame(r io.Reader) (byte, []byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	body := make([]byte, int(header[1])<<16|int(header[2])<<8|int(header[3]))
	_, err := io.ReadFull(r, body)
	return header[0], body, err
}

// frame is a packet of the session service. Its length is written as SMB
// servers write it on this port too: in 24 bits, where RFC 1002 has 17.
func frame(kind byte, body []byte) []byte {
	return append([]byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

func (s *sessionService) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if s.silent {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	kind, body, err := readFrame(c)
	if err != nil || kind != 0x81 || len(body) != 68 {
		return
	}
	called, _ := readNetBIOSName(body[:34])
	caller, _ := readNetBIOSName(body[34:])
	name := strings.TrimRight(called[:15], " ")
	s.mu.Lock()
	s.called = append(s.called, name)
	s.callers = append(s.callers, strings.TrimRight(caller[:15], " "))
	s.mu.Unlock()
	time.Sleep(s.slow)
	switch {
	case s.retarget:
		_, _ = c.Write(frame(0x84, []byte{192, 0, 2, 99, 0, 139}))
		return
	case !slices.Contains(s.names, "") && !slices.ContainsFunc(s.names, func(own string) bool { return strings.EqualFold(own, name) }):
		code := s.refusal
		if code == 0 {
			code = 0x82
		}
		_, _ = c.Write(frame(0x83, []byte{code}))
		return
	}
	if s.chatty {
		_, _ = c.Write(frame(0x82, []byte("welcome")))
		return
	}
	if _, err := c.Write(frame(0x82, nil)); err != nil {
		return
	}

	var backend net.Conn
	if s.backend != "" {
		if backend, err = net.Dial("tcp", s.backend); err != nil {
			return
		}
		defer func() { _ = backend.Close() }()
		go func() { // the server's messages, to the client
			for {
				kind, body, err := readFrame(backend)
				if err != nil {
					_ = c.Close()
					return
				}
				if s.keepAlive {
					_, _ = c.Write(frame(0x85, nil))
				}
				if _, err := c.Write(frame(kind, body)); err != nil {
					return
				}
			}
		}()
	}
	for {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		kind, body, err := readFrame(c)
		if err != nil {
			return
		}
		if strings.HasPrefix(string(body), "\xfdSMB") {
			s.mu.Lock()
			s.encrypted++
			s.mu.Unlock()
			if s.deaf {
				continue
			}
		}
		out := c
		if backend != nil {
			out = backend
		} else if s.keepAlive {
			_, _ = c.Write(frame(0x85, nil))
		}
		if _, err := out.Write(frame(kind, body)); err != nil {
			return
		}
	}
}

func sessionDialer(t *testing.T) *Dialer {
	t.Helper()
	d, err := NewDialer("", 2*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.CloseAll)
	return d
}

func (s *sessionService) address() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(s.port)) }

// echoed sends one message over conn and returns what comes back.
func echoed(t *testing.T, conn net.Conn, message string) string {
	t.Helper()
	if _, err := conn.Write(frame(0, []byte(message))); err != nil {
		t.Fatal(err)
	}
	kind, body, err := readFrame(conn)
	if err != nil || kind != 0 {
		t.Fatalf("reading the echo: type %#x, %v", kind, err)
	}
	return string(body)
}

// A session is asked for under each name in turn, each on a connection of
// its own: a server closes the one it refused. The name a host took is the
// first asked the next time.
func TestDialSession_TriesTheNamesInTurn(t *testing.T) {
	svc := startSessionService(t, &sessionService{names: []string{"OLDBOX"}})
	d := sessionDialer(t)

	conn, err := d.DialSession(context.Background(), svc.address(), []string{"FILESRV", "OLDBOX", "*SMBSERVER"})
	if err != nil {
		t.Fatal(err)
	}
	if got := echoed(t, conn, "hello"); got != "hello" {
		t.Errorf("echo = %q", got)
	}
	_ = conn.Close()
	if got := strings.Join(svc.requests(), " "); got != "FILESRV OLDBOX" {
		t.Errorf("session requests: %s; want FILESRV, then OLDBOX, and no more", got)
	}

	conn, err = d.DialSession(context.Background(), svc.address(), []string{"FILESRV", "*SMBSERVER"})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if got := strings.Join(svc.requests(), " "); got != "FILESRV OLDBOX OLDBOX" {
		t.Errorf("session requests: %s; want the name the host took asked first", got)
	}

	// the caller names itself like a Windows workstation, the same in every
	// request of a scan, and not after the machine the scan runs on
	svc.mu.Lock()
	callers := slices.Clone(svc.callers)
	svc.mu.Unlock()
	hostname, _ := os.Hostname()
	for _, caller := range callers {
		if caller != callers[0] || !strings.HasPrefix(caller, "WIN-") || len(caller) != 15 || strings.EqualFold(caller, hostname) {
			t.Errorf("calling names %v", callers)
		}
	}
}

// A server that knows none of the names is not reached, and the error says
// what was asked for and what would help.
func TestDialSession_NoNameTaken(t *testing.T) {
	svc := startSessionService(t, &sessionService{names: []string{"REALNAME"}})
	d := sessionDialer(t)
	d.proxied = true // its name service cannot be asked
	_, err := d.DialSession(context.Background(), svc.address(), []string{"GUESS", "*SMBSERVER"})
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{"GUESS", "*SMBSERVER", "NetBIOS name", "host name"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if got := strings.Join(svc.requests(), " "); got != "GUESS *SMBSERVER" {
		t.Errorf("session requests: %s", got)
	}
}

// Without a proxy in the way the host's own name service says what the host
// is called: one datagram to port 137.
func TestDialSession_AsksTheHostForItsName(t *testing.T) {
	svc := startSessionService(t, &sessionService{names: []string{"REALNAME"}})
	names := startNameService(t, []nodeName{
		{"WORKGROUP", 0x00, true}, {"REALNAME", 0x00, false}, {"REALNAME", 0x20, false}, {"WORKGROUP", 0x1e, true},
	})
	d := sessionDialer(t)
	d.namePort = names.port

	conn, err := d.DialSession(context.Background(), svc.address(), []string{"*SMBSERVER"})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if got := strings.Join(svc.requests(), " "); got != "*SMBSERVER REALNAME" {
		t.Errorf("session requests: %s; want the wildcard, then the name the host gave", got)
	}
	if names.queries() != 1 {
		t.Errorf("%d name queries, want 1", names.queries())
	}

	// through a proxy there is no datagram to send
	proxied := sessionDialer(t)
	proxied.proxied, proxied.namePort = true, names.port
	if _, err := proxied.DialSession(context.Background(), svc.address(), []string{"*SMBSERVER"}); err == nil || names.queries() != 1 {
		t.Errorf("DialSession = %v with %d name queries; a proxied scan asks no name service", err, names.queries())
	}
}

// Not every refusal is about the name: a server without room for another
// session has none under any name, and one that sends its callers elsewhere
// is not followed, wherever it points.
func TestDialSession_RefusalsThatEndTheAttempt(t *testing.T) {
	for name, svc := range map[string]*sessionService{
		"insufficient resources":             {names: []string{"OLDBOX"}, refusal: 0x83},
		"not listening for the calling name": {names: []string{"OLDBOX"}, refusal: 0x81},
		"unspecified error":                  {names: []string{"OLDBOX"}, refusal: 0x8f},
		"retarget":                           {names: []string{""}, retarget: true},
		"an answer that is no answer":        {names: []string{""}, chatty: true},
	} {
		startSessionService(t, svc)
		d := sessionDialer(t)
		d.proxied = true
		if _, err := d.DialSession(context.Background(), svc.address(), []string{"FIRST", "SECOND"}); err == nil {
			t.Errorf("%s: want an error", name)
		}
		if got := svc.requests(); len(got) != 1 {
			t.Errorf("%s: %d session requests, want 1", name, len(got))
		}
	}
}

// The session request is part of connecting: a server that accepts the
// connection and never answers costs the connect timeout, and a cancelled
// scan does not wait for it.
func TestDialSession_SilentServer(t *testing.T) {
	svc := startSessionService(t, &sessionService{silent: true})
	d, err := NewDialer("", 300*time.Millisecond, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.CloseAll)
	start := time.Now()
	if _, err := d.DialSession(context.Background(), svc.address(), []string{"OLDBOX"}); err == nil {
		t.Fatal("want an error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("gave up after %v, want the connect timeout of 300ms", elapsed)
	}

	d2, _ := NewDialer("", time.Minute, time.Minute)
	t.Cleanup(d2.CloseAll)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start = time.Now()
	if _, err := d2.DialSession(ctx, svc.address(), []string{"OLDBOX"}); err == nil {
		t.Fatal("want an error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("gave up %v after the scan was cancelled", elapsed)
	}
}

// A server may send keep-alive packets between messages. They are not SMB
// and do not reach the SMB client, which would take them for a message of
// impossible length.
func TestDialSession_KeepAlivesAreDropped(t *testing.T) {
	svc := startSessionService(t, &sessionService{names: []string{""}, keepAlive: true})
	d := sessionDialer(t)
	conn, err := d.DialSession(context.Background(), svc.address(), []string{"*SMBSERVER"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// the last one is longer than a session message of RFC 1002 may be: a
	// current server sends such answers on this port as on 445
	for _, message := range []string{"one", "", strings.Repeat("x", 70000), strings.Repeat("y", 300000)} {
		if got := echoed(t, conn, message); got != message {
			t.Errorf("echo of %d bytes = %d bytes", len(message), len(got))
		}
	}
}

// What is not a message or a keep-alive ends the connection: the stream
// cannot be read on from there.
func TestNetBIOSConn_UnexpectedPacket(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	go func() {
		_, _ = server.Write(frame(0, []byte("fine")))
		_, _ = server.Write(frame(0x83, []byte{0x8f}))
	}()
	conn := &netbiosConn{Conn: client}
	if kind, body, err := readFrame(conn); err != nil || kind != 0 || string(body) != "fine" {
		t.Fatalf("first message: %q, %v", body, err)
	}
	if _, _, err := readFrame(conn); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("second packet: %v, want an error that names it", err)
	}
}

// nodeName is one entry of a host's NetBIOS name table.
type nodeName struct {
	name   string
	suffix byte
	group  bool
}

// nameService is a host's NetBIOS name service on a datagram socket: it
// answers a node status request with its name table.
type nameService struct {
	port  int
	mu    sync.Mutex
	count int
}

func (s *nameService) queries() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

func nodeStatusResponse(id []byte, names []nodeName) []byte {
	reply := append(slices.Clone(id), 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0)
	reply = append(reply, wildcardQueryName()...)
	reply = append(reply, 0, 0x21, 0, 1, 0, 0, 0, 0)
	data := []byte{byte(len(names))}
	for _, n := range names {
		entry := []byte(n.name + strings.Repeat(" ", 15-len(n.name)))
		flags := uint16(0x0400)
		if n.group {
			flags |= 0x8000
		}
		data = append(append(data, entry...), n.suffix, byte(flags>>8), byte(flags))
	}
	data = append(data, make([]byte, 46)...) // statistics
	reply = binary.BigEndian.AppendUint16(reply, uint16(len(data)))
	return append(reply, data...)
}

func startNameService(t *testing.T, names []nodeName) *nameService {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	s := &nameService{port: pc.LocalAddr().(*net.UDPAddr).Port}
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 50 || buf[n-4] != 0 || buf[n-3] != 0x21 {
				continue
			}
			s.mu.Lock()
			s.count++
			s.mu.Unlock()
			_, _ = pc.WriteTo(nodeStatusResponse(buf[:2], names), from)
		}
	}()
	return s
}

// The name a session request calls is the one the server registered for
// its file service: unique, with the suffix 0x20. A host that shares nothing
// has none.
func TestNodeStatusName(t *testing.T) {
	id := []byte{0x12, 0x34}
	name, err := readNodeStatus(nodeStatusResponse(id, []nodeName{
		{"WORKGROUP", 0x00, true}, {"FILESRV", 0x00, false}, {"WORKGROUP", 0x20, true}, {"FILESRV", 0x20, false},
	}), id)
	if err != nil || name != "FILESRV" {
		t.Errorf("readNodeStatus = %q, %v; want FILESRV", name, err)
	}
	if name, err := readNodeStatus(nodeStatusResponse(id, []nodeName{{"WORKGROUP", 0x00, true}, {"CLIENT", 0x00, false}}), id); err == nil {
		t.Errorf("readNodeStatus = %q for a host without a file service name; want an error", name)
	}
	// another exchange's answer, and what is cut off or no answer at all
	if _, err := readNodeStatus(nodeStatusResponse([]byte{9, 9}, []nodeName{{"FILESRV", 0x20, false}}), id); err == nil {
		t.Error("an answer to another request must not be read")
	}
	whole := nodeStatusResponse(id, []nodeName{{"FILESRV", 0x20, false}})
	for n := 0; n < len(whole)-46; n++ {
		if _, err := readNodeStatus(whole[:n], id); err == nil {
			t.Fatalf("the first %d bytes of an answer were read as a whole one", n)
		}
	}
}

// A dial that is given up while its connection is still being readied hands
// out nothing: not a connection whose deadline has already passed, and none
// that nobody will close.
func TestDialer_GivenUpWhileTheConnectionIsReadied(t *testing.T) {
	port := listen(t)
	for i := 0; i < 50; i++ {
		d, err := NewDialer("", time.Minute, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		conn, err := d.dial(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Minute, func(c net.Conn) (net.Conn, error) {
			cancel() // the scan is stopped in the last moment of a session request that succeeds
			return &netbiosConn{Conn: c}, nil
		})
		if err == nil || conn != nil {
			t.Fatalf("dial = %v, %v; want no connection from a dial that was given up", conn, err)
		}
		d.mu.Lock()
		tracked := len(d.conns)
		d.mu.Unlock()
		if tracked != 0 {
			t.Fatalf("%d connection(s) still tracked", tracked)
		}
		d.CloseAll()
	}
}

// A scan that is stopped does not wait for a name service that says nothing:
// the question is given up with every other connection attempt.
func TestDialSession_NameServiceAndAStoppedScan(t *testing.T) {
	svc := startSessionService(t, &sessionService{names: []string{"REALNAME"}})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // takes the question, never answers
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	d, err := NewDialer("", 8*time.Second, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	d.namePort = pc.LocalAddr().(*net.UDPAddr).Port
	time.AfterFunc(200*time.Millisecond, d.CloseAll)
	start := time.Now()
	if _, err := d.DialSession(context.Background(), svc.address(), []string{"*SMBSERVER"}); err == nil {
		t.Fatal("want an error")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("returned %v after the scan was stopped", elapsed)
	}
}

// A session is a connection like any other of the scan: a server that stops
// answering in the middle of it is given up after the I/O timeout.
func TestDialSession_SilenceAfterTheSession(t *testing.T) {
	svc := startSessionService(t, &sessionService{names: []string{""}, backend: fmt.Sprintf("127.0.0.1:%d", listenSilently(t))})
	d, err := NewDialer("", 2*time.Second, 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.CloseAll)
	conn, err := d.DialSession(context.Background(), svc.address(), []string{"*SMBSERVER"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(frame(0, []byte("anybody there?"))); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, _, err := readFrame(conn); err == nil {
		t.Fatal("want an error from a server that does not answer")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("gave up after %v, want the I/O timeout of 300ms", elapsed)
	}
}

// listenSilently is a port that takes connections and never says anything.
func listenSilently(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// A session service that has answered once is there. When the connection
// for the next name fails, the host is still one that answers and could not
// be scanned, not one that is missing.
func TestDialSession_PortAnsweredThenGone(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { // refuses the first name, and is gone
		c, err := ln.Accept()
		_ = ln.Close()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		if kind, _, err := readFrame(c); err == nil && kind == 0x81 {
			_, _ = c.Write(frame(0x83, []byte{0x82}))
		}
	}()
	d := sessionDialer(t)
	d.proxied = true
	_, err = d.DialSession(context.Background(), ln.Addr().String(), []string{"FIRST", "SECOND"})
	var answered *handshakeError
	if err == nil || !errors.As(err, &answered) {
		t.Errorf("DialSession = %v, want the error of a port that answered", err)
	}
}
