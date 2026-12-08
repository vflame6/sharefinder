package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jfjallid/go-smb/smb"
	"golang.org/x/net/proxy"
)

// closedPort returns a port of 127.0.0.1 that refuses connections.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// countingBase counts the connections a dialer opens, by address.
type countingBase struct {
	next  proxy.ContextDialer
	mu    sync.Mutex
	dials map[string]int
}

func (b *countingBase) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	b.mu.Lock()
	b.dials[address]++
	b.mu.Unlock()
	return b.next.DialContext(ctx, network, address)
}

func (b *countingBase) to(port int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dials[net.JoinHostPort("127.0.0.1", strconv.Itoa(port))]
}

func countDials(d *Dialer) *countingBase {
	b := &countingBase{next: d.base, dials: make(map[string]int)}
	d.base = b
	return b
}

// scanHostXML scans host with o and returns the parsed XML output, the
// text output and the scanner.
func scanHostXML(t *testing.T, o *Options, host DNHost) (*sharefinderRun, string, *Scanner) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "out.xml")
	f, err := CreateOutputFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteXMLHeader("test", nil, time.Now(), f); err != nil {
		t.Fatal(err)
	}
	o.FileXML = f
	s := NewScanner(o, nil, time.Now(), 2)
	out := captureLog(t, func() {
		s.StartOutputs()
		if err := s.Run(context.Background(), targetsFromList([]DNHost{host})); err != nil {
			t.Error(err)
		}
		s.CloseOutputter()
	})
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	run, err := parseSharefinderRun(data)
	if err != nil {
		t.Fatalf("XML output does not parse: %v", err)
	}
	return run, out, s
}

var localhost = DNHost{IP: net.ParseIP("127.0.0.1")}

// A host that does not answer on the port of SMB but on that of the NetBIOS
// session service is scanned there, with the same findings: found by the
// sweep, or without it by the first connection. Later connections to the
// host do not ask the closed port again.
func TestNetBIOS_HostThatAnswersOnTheSessionPortOnly(t *testing.T) {
	for name, sweep := range map[string]bool{"with the sweep": true, "without the sweep": false} {
		t.Run(name, func(t *testing.T) {
			srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
			svc := startSessionService(t, &sessionService{names: []string{""}, backend: fmt.Sprintf("127.0.0.1:%d", srv.Port()), keepAlive: true})
			port := closedPort(t)
			o := asUser(integrationOptions(port), testPassword)
			o.netbiosPort = svc.port
			o.List, o.Recurse, o.MaxConnsPerHost = true, true, 2
			if sweep {
				o.Discovery = SweepConfig{Enabled: true, Threads: 2, Timeout: 2 * time.Second}
			}
			dials := countDials(o.Dialer)
			var mu sync.Mutex
			relayed := map[string]bool{}
			o.OnNegotiated = func(host string, _ bool) {
				mu.Lock()
				relayed[host] = true
				mu.Unlock()
			}

			run, out, s := scanHostXML(t, o, localhost)
			if len(run.Hosts) != 1 {
				t.Fatalf("got %d hosts, want 1:\n%s", len(run.Hosts), out)
			}
			host := run.Hosts[0]
			if host.Port != svc.port || host.Session != SessionUser || host.Dialect == "" || host.Dialect == dialectSMB1 {
				t.Errorf("host on port %d, session %q, dialect %q; want the session port %d", host.Port, host.Session, host.Dialect, svc.port)
			}
			data := findShare(t, run, "DATA")
			if !data.ReadPermission || !data.WritePermission {
				t.Errorf("DATA: %+v", data)
			}
			if got, want := strings.Join(listedPaths(data), ","), `IT\,IT\web.config,readme.txt`; got != want {
				t.Errorf("DATA listing %q, want %q", got, want)
			}
			if !strings.Contains(out, fmt.Sprintf("(port:%d)", svc.port)) {
				t.Errorf("the host line must name the port:\n%s", out)
			}
			if strings.Contains(out, "[-]") || s.Stats.Failed.Load() != 0 || s.Stats.Reachable.Load() != 1 {
				t.Errorf("reachable %d, failed %d:\n%s", s.Stats.Reachable.Load(), s.Stats.Failed.Load(), out)
			}

			// the port of SMB was asked once; every connection after that went
			// to the session service at once
			if n := dials.to(port); n != 1 {
				t.Errorf("%d connections to the closed port, want 1", n)
			}
			if n := len(svc.requests()); n < 2 {
				t.Errorf("%d sessions, want the host's connection and one more that lists", n)
			}
			// a relay tool is told where the host answers
			if want := fmt.Sprintf("smb://127.0.0.1:%d", svc.port); len(relayed) != 1 || !relayed[want] {
				t.Errorf("relay targets %v, want %s", relayed, want)
			}
		})
	}
}

// Windows has no SMB encryption on port 139: a request that arrives encrypted
// is not answered at all. So over a session nothing is encrypted, not even
// for a share that asks for it: that share is refused by the server at once
// and shows as not accessible, and the rest of the host is scanned as usual.
// (A client that encrypted for that share would wait out the I/O timeout,
// lose the connection, and report every share after it as not accessible.)
func TestNetBIOS_NothingIsEncryptedOverASession(t *testing.T) {
	shares := []testShare{
		{Name: "AAA", Writable: true, Files: map[string]string{"a.txt": "a"}},
		{Name: "BBB", Writable: true, Encrypted: true, Files: map[string]string{"b.txt": "b"}},
		{Name: "CCC", Writable: true, Files: map[string]string{"c.txt": "c"}},
	}
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: shares, Encryption: true})
	backend := fmt.Sprintf("127.0.0.1:%d", srv.Port())

	// on the port of SMB the scan encrypts, and reads the share that wants it
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.List = true
	run, out, _ := scanHostXML(t, o, localhost)
	if len(run.Hosts) != 1 || !findShare(t, run, "BBB").ReadPermission {
		t.Fatalf("port of SMB: %+v\n%s", run.Hosts, out)
	}

	svc := startSessionService(t, &sessionService{names: []string{""}, backend: backend, deaf: true})
	o = asUser(integrationOptions(closedPort(t)), testPassword)
	o.netbiosPort = svc.port
	o.List = true
	start := time.Now()
	run, out, _ = scanHostXML(t, o, localhost)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("the scan took %v: it waited for an answer that does not come", elapsed)
	}
	if len(run.Hosts) != 1 {
		t.Fatalf("got %d hosts:\n%s", len(run.Hosts), out)
	}
	for _, name := range []string{"AAA", "CCC"} {
		if share := findShare(t, run, name); !share.ReadPermission || !share.WritePermission || len(listedPaths(share)) != 1 {
			t.Errorf("%s: %+v", name, share)
		}
	}
	if share := findShare(t, run, "BBB"); share.ReadPermission || share.WritePermission {
		t.Errorf("BBB wants encryption, which there is none of on this port: %+v", share)
	}
	svc.mu.Lock()
	encrypted := svc.encrypted
	svc.mu.Unlock()
	if encrypted != 0 || strings.Contains(out, "may remain") || strings.Contains(out, "[ERROR]") {
		t.Errorf("%d encrypted message(s) over the session; output:\n%s", encrypted, out)
	}
}

// A host that answers on the port of SMB is scanned there and nowhere else:
// its session service is not connected to, whatever it would say.
func TestNetBIOS_NotTriedWhenThePortOfSMBAnswers(t *testing.T) {
	for name, sweep := range map[string]bool{"with the sweep": true, "without the sweep": false} {
		t.Run(name, func(t *testing.T) {
			srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
			svc := startSessionService(t, &sessionService{names: []string{""}, backend: fmt.Sprintf("127.0.0.1:%d", srv.Port())})
			o := asUser(integrationOptions(srv.Port()), testPassword)
			o.netbiosPort = svc.port
			if sweep {
				o.Discovery = SweepConfig{Enabled: true, Threads: 2, Timeout: 2 * time.Second}
			}
			dials := countDials(o.Dialer)
			run, out, _ := scanHostXML(t, o, localhost)
			if len(run.Hosts) != 1 || run.Hosts[0].Port != 0 || strings.Contains(out, "(port:") {
				t.Fatalf("hosts %+v:\n%s", run.Hosts, out)
			}
			if n := dials.to(svc.port); n != 0 {
				t.Errorf("%d connections to the session service of a host that answers on the port of SMB", n)
			}
		})
	}
}

// forwardFirst is a port that passes its first connections on to backend
// and then refuses: a host that answered and has gone away since.
func forwardFirst(t *testing.T, backend string, connections int) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		defer func() { _ = ln.Close() }()
		for i := 0; i < connections; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer func() { _ = b.Close() }()
				go func() { _, _ = io.Copy(b, c) }()
				_, _ = io.Copy(c, b)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// A host that has answered on the port of SMB is not looked for on the
// session port, with or without the sweep: when a later connection to it
// fails (one more that lists, the next identity of a matrix, a re-dial), the
// host has gone away or has enough of the scan. Its session service has
// seen nothing of the scan and sees nothing now.
func TestNetBIOS_NotTriedOnceTheHostAnsweredOnThePortOfSMB(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	backend := fmt.Sprintf("127.0.0.1:%d", srv.Port())
	svc := startSessionService(t, &sessionService{names: []string{""}, backend: backend})
	// the scan's first connection gets through, the one that lists more does not
	o := asUser(integrationOptions(forwardFirst(t, backend, 1)), testPassword)
	o.netbiosPort = svc.port
	o.List, o.MaxConnsPerHost = true, 2
	dials := countDials(o.Dialer)
	run, out, _ := scanHostXML(t, o, localhost)
	if len(run.Hosts) != 1 || run.Hosts[0].Port != 0 || !findShare(t, run, "PUBLIC").ReadPermission {
		t.Fatalf("hosts %+v:\n%s", run.Hosts, out)
	}
	if n := dials.to(svc.port); n != 0 {
		t.Errorf("%d connection(s) to the session service of a host that answered on the port of SMB", n)
	}
	if srv.LogonAttempts() != 1 {
		t.Errorf("%d logons, want the one of the connection that got through", srv.LogonAttempts())
	}
}

// A port of SMB that takes the connection and does not speak SMB has
// answered: the host is reported as one that does not negotiate, and its
// session port is left alone.
func TestNetBIOS_NotTriedWhenThePortOfSMBAnswersWithoutSMB(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	svc := startSessionService(t, &sessionService{names: []string{""}, backend: fmt.Sprintf("127.0.0.1:%d", srv.Port())})
	o := asUser(integrationOptions(listen(t)), testPassword) // accepts, and hangs up
	o.netbiosPort = svc.port
	dials := countDials(o.Dialer)
	run, out, s := scanHostXML(t, o, localhost)
	if len(run.Hosts) != 0 || dials.to(svc.port) != 0 {
		t.Errorf("%d host(s), %d connection(s) to the session service:\n%s", len(run.Hosts), dials.to(svc.port), out)
	}
	if s.Stats.Reachable.Load() != 1 || s.Stats.Failed.Load() != 1 {
		t.Errorf("reachable %d, failed %d; want a host that answers and does not negotiate", s.Stats.Reachable.Load(), s.Stats.Failed.Load())
	}
}

// A session service that refuses the session for another reason than the
// name is there: the host counts as one that answers and could not be
// scanned, with the reason, and not as one that is not there.
func TestNetBIOS_SessionRefusedIsNotUnreachable(t *testing.T) {
	svc := startSessionService(t, &sessionService{names: []string{"OLDBOX"}, refusal: 0x83})
	o := asUser(integrationOptions(closedPort(t)), testPassword)
	o.netbiosPort = svc.port
	run, out, s := scanHostXML(t, o, localhost)
	if len(run.Hosts) != 0 || !strings.Contains(out, "insufficient resources") {
		t.Errorf("hosts %+v, output:\n%s", run.Hosts, out)
	}
	if s.Stats.Reachable.Load() != 1 || s.Stats.Failed.Load() != 1 {
		t.Errorf("reachable %d, failed %d; want 1 and 1", s.Stats.Reachable.Load(), s.Stats.Failed.Load())
	}
}

// The sweep has found the host on the port of SMB. When the connection that
// follows fails, the host has gone away: it is not looked for on the session
// port, which would cost a second timeout for every host that does that.
func TestNetBIOS_NotTriedAfterTheSweepFoundThePortOfSMB(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { // answers the sweep's probe and is gone
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
		}
		_ = ln.Close()
	}()
	svc := startSessionService(t, &sessionService{names: []string{""}})
	o := asUser(integrationOptions(ln.Addr().(*net.TCPAddr).Port), testPassword)
	o.netbiosPort = svc.port
	o.Discovery = SweepConfig{Enabled: true, Threads: 1, Timeout: 2 * time.Second}
	dials := countDials(o.Dialer)
	run, out, _ := scanHostXML(t, o, localhost)
	if len(run.Hosts) != 0 || dials.to(svc.port) != 0 {
		t.Errorf("%d host(s), %d connection(s) to the session service:\n%s", len(run.Hosts), dials.to(svc.port), out)
	}
}

// With --smb-port 139 the session service is the port asked for: the host
// is scanned there, and there is no other port to fall back to or to name.
func TestNetBIOS_AsThePortAskedFor(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	svc := startSessionService(t, &sessionService{names: []string{""}, backend: fmt.Sprintf("127.0.0.1:%d", srv.Port())})
	o := asUser(integrationOptions(svc.port), testPassword)
	o.netbiosPort = svc.port
	o.Discovery = SweepConfig{Enabled: true, Threads: 2, Timeout: 2 * time.Second}
	var relayed []string
	o.OnNegotiated = func(host string, _ bool) { relayed = append(relayed, host) }
	run, out, _ := scanHostXML(t, o, localhost)
	if len(run.Hosts) != 1 || run.Hosts[0].Port != 0 || !findShare(t, run, "DATA").ReadPermission {
		t.Fatalf("hosts %+v:\n%s", run.Hosts, out)
	}
	if len(relayed) == 0 || relayed[0] != "127.0.0.1" {
		t.Errorf("relay targets %v, want the address as for every other --smb-port", relayed)
	}
}

// An SMB1 server behind a session service, as the servers that have no port
// 445 at all are: SMB 2 and 3 are refused over one session, SMB1 is spoken
// over the next.
func TestNetBIOS_SMB1(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	svc := startSessionService(t, &sessionService{names: []string{""}, backend: fmt.Sprintf("127.0.0.1:%d", srv.Port()), keepAlive: true})
	o := asUser(integrationOptions(closedPort(t)), testPassword)
	o.netbiosPort = svc.port
	o.List = true
	run, out, _ := scanHostXML(t, o, localhost)
	if len(run.Hosts) != 1 {
		t.Fatalf("got %d hosts:\n%s", len(run.Hosts), out)
	}
	if host := run.Hosts[0]; host.Dialect != dialectSMB1 || host.Port != svc.port || host.Hostname != "OLDNAS" {
		t.Errorf("host %q, dialect %q on port %d", host.Hostname, host.Dialect, host.Port)
	}
	if data := findShare(t, run, "DATA"); !data.ReadPermission || !data.WritePermission || !strings.Contains(strings.Join(listedPaths(data), ","), "readme.txt") {
		t.Errorf("DATA: %+v", data)
	}
}

// A session service that takes a session under the server's own name only,
// as Windows does since Vista. The name a target was given by gets the scan
// in, and is the one every later session asks for.
func TestNetBIOS_ServerThatWantsItsName(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	svc := startSessionService(t, &sessionService{names: []string{"FILESRV"}, backend: fmt.Sprintf("127.0.0.1:%d", srv.Port())})
	o := asUser(integrationOptions(closedPort(t)), testPassword)
	o.netbiosPort = svc.port
	o.List, o.MaxConnsPerHost = true, 2
	run, out, _ := scanHostXML(t, o, DNHost{Hostname: "filesrv.corp.local", IP: net.ParseIP("127.0.0.1")})
	if len(run.Hosts) != 1 || !findShare(t, run, "DATA").ReadPermission {
		t.Fatalf("hosts %+v:\n%s", run.Hosts, out)
	}
	for _, called := range svc.requests() {
		if called != "FILESRV" {
			t.Errorf("session requests %v, want every one for FILESRV", svc.requests())
			break
		}
	}

	// Scanned by address through a proxy there is no name to ask for and
	// nobody to ask: the host is reported as one that answers, with what
	// would get the scan in.
	svc = startSessionService(t, &sessionService{names: []string{"FILESRV"}, backend: fmt.Sprintf("127.0.0.1:%d", srv.Port())})
	o = asUser(integrationOptions(closedPort(t)), testPassword)
	o.netbiosPort = svc.port
	o.Dialer.proxied = true
	run, out, s := scanHostXML(t, o, localhost)
	if len(run.Hosts) != 0 || !strings.Contains(out, "NetBIOS name") || !strings.Contains(out, "127.0.0.1") {
		t.Errorf("hosts %+v, output:\n%s", run.Hosts, out)
	}
	if s.Stats.Reachable.Load() != 1 || s.Stats.Failed.Load() != 1 {
		t.Errorf("reachable %d, failed %d; want a host that answers and could not be scanned", s.Stats.Reachable.Load(), s.Stats.Failed.Load())
	}
	if o.AuthGuard.Failures() != 0 {
		t.Error("no logon was sent, none was rejected")
	}
}

// Each name is asked for on a connection of its own, and each of those has
// the connect timeout to itself, whichever protocol the scan is trying: a
// slow server that refuses the first name is still there for the second.
func TestNetBIOS_EachNameHasItsOwnTimeout(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	svc := startSessionService(t, &sessionService{names: []string{wildcardName}, backend: fmt.Sprintf("127.0.0.1:%d", srv.Port()), slow: 300 * time.Millisecond})
	o := asUser(integrationOptions(closedPort(t)), testPassword)
	o.netbiosPort = svc.port
	// two answers take longer than one timeout
	o.Timeout = 500 * time.Millisecond
	d, err := NewDialer("", o.Timeout, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	o.Dialer = d
	run, out, _ := scanHostXML(t, o, DNHost{Hostname: "alias.corp.local", IP: net.ParseIP("127.0.0.1")})
	if len(run.Hosts) != 1 || !findShare(t, run, "DATA").ReadPermission {
		t.Fatalf("hosts %+v:\n%s", run.Hosts, out)
	}
	if got := strings.Join(svc.requests(), " "); !strings.HasPrefix(got, "ALIAS "+wildcardName) {
		t.Errorf("session requests: %s", got)
	}
}

// A matrix scan connects to a host once per identity. After the first has
// found the host on the session port, the others start there.
func TestNetBIOS_Matrix(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares(), AllowGuest: true, AllowAnonymous: true})
	svc := startSessionService(t, &sessionService{names: []string{""}, backend: fmt.Sprintf("127.0.0.1:%d", srv.Port())})
	port := closedPort(t)
	o := integrationOptions(port)
	o.netbiosPort = svc.port
	ids, err := BuildIdentities([]string{testUser}, []string{testPassword}, nil, nil, true, true, true, "")
	if err != nil {
		t.Fatal(err)
	}
	o.Matrix = ids
	dials := countDials(o.Dialer)
	s := NewScanner(o, nil, time.Now(), 1)
	out := captureLog(t, func() {
		if err := s.Run(context.Background(), targetsFromList([]DNHost{localhost})); err != nil {
			t.Error(err)
		}
	})
	s.CloseOutputter()
	if !strings.Contains(out, "DATA") || !strings.Contains(out, "tester:RW") {
		t.Errorf("matrix:\n%s", out)
	}
	if n := dials.to(port); n != 1 {
		t.Errorf("%d connections to the closed port for %d identities, want 1", n, len(ids))
	}

	// where the host answers is known from the first connection, also when
	// the logon over it was refused, as a null session mostly is
	srv = startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	svc = startSessionService(t, &sessionService{names: []string{""}, backend: fmt.Sprintf("127.0.0.1:%d", srv.Port())})
	port = closedPort(t)
	o = integrationOptions(port)
	o.netbiosPort = svc.port
	if o.Matrix, err = BuildIdentities([]string{testUser}, []string{testPassword}, nil, nil, true, true, true, ""); err != nil {
		t.Fatal(err)
	}
	dials = countDials(o.Dialer)
	s = NewScanner(o, nil, time.Now(), 1)
	out = captureLog(t, func() {
		if err := s.Run(context.Background(), targetsFromList([]DNHost{localhost})); err != nil {
			t.Error(err)
		}
	})
	s.CloseOutputter()
	if !strings.Contains(out, "tester:RW") {
		t.Errorf("matrix:\n%s", out)
	}
	if n := dials.to(port); n != 1 {
		t.Errorf("%d connections to the closed port after refused logons, want 1", n)
	}
}

// The sweep asks the port of SMB first and the session port only when that
// one has not answered: at once after a refusal, after a moment of silence
// otherwise, and then both at the same time, so that an address where
// nothing answers costs one timeout and not two. The port of SMB wins
// whenever it answers at all.
func TestFirstToAnswer(t *testing.T) {
	const smbPort, sessionPort = 445, 139
	const delay = 80 * time.Millisecond
	refused := errors.New("connection refused")
	tooManyFiles := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("socket", syscall.EMFILE)}
	type behaviour struct {
		after time.Duration // 0: at once; negative: never
		err   error
	}
	for _, tt := range []struct {
		name            string
		smb, session    behaviour
		fallback        int
		wantPort        int
		wantErr         error
		sessionDialled  bool
		atLeast, within time.Duration
	}{
		{name: "the port of SMB answers", smb: behaviour{}, session: behaviour{}, fallback: sessionPort,
			wantPort: smbPort, sessionDialled: false, within: delay / 2},
		{name: "refused there, the session port answers", smb: behaviour{err: refused}, session: behaviour{}, fallback: sessionPort,
			wantPort: sessionPort, sessionDialled: true, within: delay / 2},
		{name: "silent there, the session port answers", smb: behaviour{after: -1}, session: behaviour{}, fallback: sessionPort,
			wantPort: sessionPort, sessionDialled: true, atLeast: delay},
		{name: "slow there, and it still wins", smb: behaviour{after: 3 * delay}, session: behaviour{}, fallback: sessionPort,
			wantPort: smbPort, sessionDialled: true, atLeast: 3 * delay},
		{name: "neither answers", smb: behaviour{err: refused}, session: behaviour{err: errors.New("no route")}, fallback: sessionPort,
			wantErr: refused, sessionDialled: true},
		{name: "no port to fall back to", smb: behaviour{err: refused}, session: behaviour{}, fallback: 0,
			wantErr: refused, sessionDialled: false},
		// out of sockets on this machine: that says nothing of the host,
		// and is no reason to look for it elsewhere
		{name: "the scanner cannot open a connection", smb: behaviour{err: tooManyFiles}, session: behaviour{}, fallback: sessionPort,
			wantErr: tooManyFiles, sessionDialled: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 6*delay)
			defer cancel()
			var mu sync.Mutex
			dialled := map[int]bool{}
			dial := func(ctx context.Context, port int) error {
				mu.Lock()
				dialled[port] = true
				mu.Unlock()
				b := tt.smb
				if port == sessionPort {
					b = tt.session
				}
				if b.after < 0 {
					<-ctx.Done()
					return ctx.Err()
				}
				select {
				case <-time.After(b.after):
					return b.err
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			start := time.Now()
			port, err := firstToAnswer(ctx, dial, smbPort, tt.fallback, delay)
			elapsed := time.Since(start)
			if port != tt.wantPort || !errors.Is(err, tt.wantErr) {
				t.Errorf("firstToAnswer = %d, %v; want %d, %v", port, err, tt.wantPort, tt.wantErr)
			}
			mu.Lock()
			defer mu.Unlock()
			if dialled[sessionPort] != tt.sessionDialled {
				t.Errorf("session port dialled: %v, want %v", dialled[sessionPort], tt.sessionDialled)
			}
			if tt.within > 0 && elapsed > tt.within {
				t.Errorf("took %v, want under %v", elapsed, tt.within)
			}
			if elapsed < tt.atLeast {
				t.Errorf("took %v, want at least %v", elapsed, tt.atLeast)
			}
		})
	}
}

// Over a NetBIOS session the client does not encrypt: Windows does not
// answer what arrives encrypted on that transport. On a connection to the
// port of SMB nothing changes.
func TestGetSMBOptions_EncryptionOverASession(t *testing.T) {
	d, _ := NewDialer("", time.Second, time.Second)
	o := &Options{Dialer: d, SmbPort: 445, Username: "jdoe", Password: "secret"}
	if got := GetSMBOptions(context.Background(), localhost, o); got.Encryption != smb.EncryptionPreferred || got.Port != 445 {
		t.Errorf("port of SMB: encryption policy %d on port %d", got.Encryption, got.Port)
	}
	// a host that was found on the session port only
	d.found("127.0.0.1", placeSessionPort)
	if got := GetSMBOptions(context.Background(), localhost, o); got.Encryption != smb.EncryptionDisabled || got.Port != 139 {
		t.Errorf("session port: encryption policy %d on port %d", got.Encryption, got.Port)
	}
	d, _ = NewDialer("", time.Second, time.Second)
	o.Dialer = d
	o.SmbPort = 139
	if got := GetSMBOptions(context.Background(), localhost, o); got.Encryption != smb.EncryptionDisabled || got.Port != 139 {
		t.Errorf("--smb-port 139: encryption policy %d on port %d", got.Encryption, got.Port)
	}
}

// The session port is where a host is looked for that does not answer on
// 445. Another --smb-port is somebody's forwarded or moved service: there is
// no second place to look.
func TestOptions_SessionPort(t *testing.T) {
	for port, want := range map[int]int{445: 139, 139: 0, 4445: 0} {
		if got := (&Options{SmbPort: port}).sessionPort(); got != want {
			t.Errorf("--smb-port %d: session port %d, want %d", port, got, want)
		}
	}
}
