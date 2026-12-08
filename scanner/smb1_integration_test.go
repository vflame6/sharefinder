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
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheManticoreProject/Manticore/crypto/spnego"
	mlogger "github.com/TheManticoreProject/Manticore/logger"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message/commands"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/message/header/flags2"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/server"
	"github.com/TheManticoreProject/Manticore/network/smb/smb_v10/server/rpcpipe"
	"github.com/jfjallid/go-smb/ntlmssp"
)

// SMB1 tests: real SMB1 exchanges against Manticore's in-process SMB1 server.
// It speaks no SMB 2 or 3, like the old Windows and NAS systems the fallback
// is for, so every scan of it starts with a refused SMB 2/3 negotiation.
//
// It is not Windows: every logged-on session may open every share, and a
// share is either writable for all of them or for none.

// smb1ServerConfig describes the SMB1 test server.
type smb1ServerConfig struct {
	Shares         []testShare
	User, Password string
	// Domain is the domain the account is in: "" for the local accounts
	// --local-auth names.
	Domain                     string
	AllowGuest, AllowAnonymous bool
	Signing                    server.SigningPolicy
	// Observe sees every request before the server answers it.
	Observe func(request *message.Message)
	// Legacy makes the NTLM challenge that of a server from before Windows
	// Vista: it carries no timestamp, so the client's response has no MIC.
	Legacy bool
	// MaxBufferSize is the largest message the server takes and sends; 0 is
	// the server's default of 16644.
	MaxBufferSize uint32
}

// smb1TestServer is a running in-process SMB1 server.
type smb1TestServer struct {
	port   int
	roots  map[string]string
	logons atomic.Int64
}

func (s *smb1TestServer) Port() int { return s.port }

// LogonAttempts counts the logons with a user name the server checked.
func (s *smb1TestServer) LogonAttempts() int { return int(s.logons.Load()) }

// Root returns the directory backing a share.
func (s *smb1TestServer) Root(share string) string { return s.roots[share] }

// startSMB1Server serves cfg over SMB1 on 127.0.0.1 until the test ends.
func startSMB1Server(t testing.TB, cfg smb1ServerConfig) *smb1TestServer {
	t.Helper()
	ts := &smb1TestServer{roots: make(map[string]string)}

	var hash [16]byte
	copy(hash[:], ntlmssp.Ntowfv1(cfg.Password))
	accounts := server.StaticAccounts(server.Account{Domain: cfg.Domain, Username: cfg.User, NTHash: hash})
	srv, err := server.NewServer(server.Config{
		ServerName:      "OLDNAS",
		DomainName:      "LEGACY",
		DNSComputerName: "oldnas.legacy.local",
		DNSDomainName:   "legacy.local",
		NativeOS:        "Windows Server 2003 3790 Service Pack 2",
		NativeLanMan:    "Windows Server 2003 5.2",
		Authenticator: func(domain, username string) ([16]byte, bool) {
			ts.logons.Add(1)
			return accounts(domain, username)
		},
		AllowGuest:     cfg.AllowGuest,
		AllowAnonymous: cfg.AllowAnonymous,
		SigningPolicy:  cfg.Signing,
		MaxBufferSize:  cfg.MaxBufferSize,
		OnAcceptContext: func(accept *spnego.AcceptContext) {
			if cfg.Legacy {
				accept.TargetInfo = withoutTimestamp(accept.TargetInfo)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, share := range cfg.Shares {
		root := t.TempDir()
		writeShareFiles(t, root, share.Files)
		fs, err := server.NewLocalFileSystem(root, share.Name)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.AddShare(&server.Share{Name: share.Name, Type: server.ShareTypeDisk, Comment: share.Remark, ReadOnly: !share.Writable, FS: fs}); err != nil {
			t.Fatal(err)
		}
		ts.roots[share.Name] = root
	}
	ipc := &server.Share{Name: "IPC$", Type: server.ShareTypeNamedPipe, Comment: "Remote IPC",
		Pipes: rpcpipe.ForServer(srv, rpcpipe.Options{ServerName: "OLDNAS"})}
	if err := srv.AddShare(ipc); err != nil {
		t.Fatal(err)
	}

	if cfg.Observe != nil {
		srv.RegisterHandler(server.HandlerFunc(func(_ *server.Server, _ *server.Connection, _ server.ResponseWriter, request *message.Message) bool {
			cfg.Observe(request)
			return false
		}))
	}
	mlogger.SetOutput(io.Discard) // the server logs every connection
	go func() { _ = srv.ListenAndServe("127.0.0.1:0") }()
	t.Cleanup(func() { _ = srv.Close() })
	for deadline := time.Now().Add(5 * time.Second); !srv.Listening(); {
		if time.Now().After(deadline) {
			t.Fatal("the SMB1 test server did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ts.port = srv.Addr().(*net.TCPAddr).Port
	return ts
}

// withoutTimestamp removes the MsvAvTimestamp pair from the target info of
// an NTLM challenge: a list of pairs, each an id, a length and a value.
func withoutTimestamp(info []byte) []byte {
	var out []byte
	for len(info) >= 4 {
		id, n := binary.LittleEndian.Uint16(info), int(binary.LittleEndian.Uint16(info[2:]))
		if len(info) < 4+n {
			break
		}
		if id != 7 {
			out = append(out, info[:4+n]...)
		}
		info = info[4+n:]
	}
	return out
}

// listedPaths returns every path of a share listing read back from XML.
func listedPaths(share Share) []string {
	var paths []string
	for _, d := range share.Directories {
		paths = append(paths, d.Name+`\`)
		for _, f := range d.Files {
			if f.Type != "dir" {
				paths = append(paths, d.Name+`\`+f.Name)
			}
		}
	}
	for _, f := range share.Files {
		if f.Type != "dir" {
			paths = append(paths, f.Name)
		}
	}
	sort.Strings(paths)
	return paths
}

// A server that refuses SMB 2 and 3 is scanned over SMB1, with the same
// findings a newer server gives: its identity, the shares, what the account
// may do on each, and their files.
func TestSMB1_FallbackScansTheHost(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	before := dirEntries(t, srv.Root("DATA"))

	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.List, o.Recurse = true, true
	var run *sharefinderRun
	var err error
	out := captureLog(t, func() { run, err = scanXML(t, context.Background(), o) })
	if err != nil {
		t.Fatal(err)
	}
	// a share that cannot be written to is a result, not a problem
	if strings.Contains(out, "[ERROR]") || strings.Contains(out, "may remain") {
		t.Errorf("the scan must not report errors: %s", out)
	}
	if len(run.Hosts) != 1 {
		t.Fatalf("got %d hosts, want 1", len(run.Hosts))
	}
	host := run.Hosts[0]
	if host.Dialect != "1.0" || host.Session != SessionUser {
		t.Errorf("dialect %q, session %q; want 1.0, user", host.Dialect, host.Session)
	}
	if host.Hostname != "OLDNAS" || host.Domain != "legacy.local" {
		t.Errorf("hostname %q, domain %q; want OLDNAS, legacy.local", host.Hostname, host.Domain)
	}
	if host.Version != "Windows Server 2003 3790 Service Pack 2" {
		t.Errorf("version %q, want the operating system the server names in its logon reply", host.Version)
	}

	data, public := findShare(t, run, "DATA"), findShare(t, run, "PUBLIC")
	if data.Description != "Department data" {
		t.Errorf("DATA remark %q", data.Description)
	}
	if !data.ReadPermission || !public.ReadPermission {
		t.Errorf("both shares must be readable: %+v %+v", data, public)
	}
	if !data.WritePermission || public.WritePermission {
		t.Errorf("write: DATA %v, PUBLIC %v; want true, false", data.WritePermission, public.WritePermission)
	}
	if after := dirEntries(t, srv.Root("DATA")); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("the write check left %v in the share root (was %v)", after, before)
	}
	if got, want := strings.Join(listedPaths(data), ","), `IT\,IT\web.config,readme.txt`; got != want {
		t.Errorf("DATA listing %q, want %q", got, want)
	}
	if got, want := strings.Join(listedPaths(public), ","), "notice.txt"; got != want {
		t.Errorf("PUBLIC listing %q, want %q", got, want)
	}
}

func TestSMB1_SessionTypes(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, AllowGuest: true, AllowAnonymous: true, Shares: labShares()})
	for _, tt := range []struct {
		name string
		opts *Options
		want string
	}{
		{"null", asNull(integrationOptions(srv.Port())), SessionNull},
		{"guest", asGuest(integrationOptions(srv.Port())), SessionGuest},
		{"user", asUser(integrationOptions(srv.Port()), testPassword), SessionUser},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run, err := scanXML(t, context.Background(), tt.opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(run.Hosts) != 1 || run.Hosts[0].Session != tt.want {
				t.Fatalf("hosts %+v, want session %q", run.Hosts, tt.want)
			}
			if data := findShare(t, run, "DATA"); !data.ReadPermission {
				t.Errorf("DATA must be readable in a %s session: %+v", tt.want, data)
			}
		})
	}
}

// The lockout guard reads SMB1 logon failures like any other: a wrong
// password reaches the server once, however many connections wait to log on.
func TestSMB1_WrongPasswordIsSentOnce(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	o := asUser(integrationOptions(srv.Port()), "wrong password")
	var wg sync.WaitGroup
	errs := make([]error, 6)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			host := DNHost{Hostname: fmt.Sprintf("t%d", i), IP: net.ParseIP("127.0.0.1")}
			conn, err := NewSMBConnection(context.Background(), host, o)
			if err == nil {
				conn.Close()
				t.Errorf("connection %d logged on with a wrong password", i)
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	if n := srv.LogonAttempts(); n != 1 {
		t.Fatalf("the server received %d logons with a wrong password, want 1", n)
	}
	rejections := 0
	for _, err := range errs {
		if classify(err) != StageAuth {
			t.Errorf("error %v is not an authentication failure", err)
		}
		if IsCredentialRejection(err) && !errors.Is(err, ErrAuthLimitReached) {
			rejections++
		}
	}
	if rejections != 1 {
		t.Errorf("%d connections report the server's rejection, want the one that was sent: %v", rejections, errs)
	}
}

// A rejected logon stops the scan through the lockout guard, also when it
// was the last thing the scan did.
func TestSMB1_WrongPasswordStopsTheScan(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	run, err := scanXML(t, context.Background(), asUser(integrationOptions(srv.Port()), "wrong password"))
	if !errors.Is(err, ErrAuthLimitReached) || !IsCredentialRejection(err) {
		t.Fatalf("Run error = %v, want the guard to stop on the rejected logon", err)
	}
	if len(run.Hosts) != 0 {
		t.Fatalf("a rejected logon must produce no results, got %+v", run.Hosts)
	}
}

// With real credentials, a server that answers an account it does not know
// with its Guest account has rejected them.
func TestSMB1_GuestFallbackRejected(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, AllowGuest: true, Shares: labShares()})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.Username = "nosuchuser"
	run, err := scanXML(t, context.Background(), o)
	if !errors.Is(err, ErrAuthLimitReached) || !errors.Is(err, ErrGuestFallback) {
		t.Fatalf("Run error = %v, want the guard to stop on the guest fallback", err)
	}
	if len(run.Hosts) != 0 {
		t.Fatalf("a guest-mapped logon must produce no results, got %+v", run.Hosts)
	}
}

func TestSMB1_PassTheHashAndDomainAccount(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Domain: "LEGACY", Shares: labShares()})
	o := integrationOptions(srv.Port())
	o.Username, o.Domain, o.HashBytes = testUser, "LEGACY", ntlmssp.Ntowfv1(testPassword)
	o.Mode, o.AuthGuard = AuthUser, NewAuthGuard(1)
	run, err := scanXML(t, context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Hosts) != 1 || run.Hosts[0].Session != SessionUser {
		t.Fatalf("hosts %+v, want one user session", run.Hosts)
	}
}

func TestSMB1_WriteCheckModes(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	before := dirEntries(t, srv.Root("DATA"))
	for _, tt := range []struct {
		mode                   WriteCheckMode
		dataWrite, publicWrite bool
		checkPublic            bool
	}{
		{WriteCheckFile, true, false, true},
		{WriteCheckOff, false, false, true},
		// the test server refuses writes to a read-only share, not opens
		// that ask for write access: only the positive result means something
		{WriteCheckMask, true, false, false},
	} {
		t.Run(string(tt.mode), func(t *testing.T) {
			o := asUser(integrationOptions(srv.Port()), testPassword)
			o.WriteCheck = tt.mode
			run, err := scanXML(t, context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			data, public := findShare(t, run, "DATA"), findShare(t, run, "PUBLIC")
			if data.WritePermission != tt.dataWrite {
				t.Errorf("DATA write = %v, want %v", data.WritePermission, tt.dataWrite)
			}
			if tt.checkPublic && public.WritePermission != tt.publicWrite {
				t.Errorf("PUBLIC write = %v, want %v", public.WritePermission, tt.publicWrite)
			}
			if after := dirEntries(t, srv.Root("DATA")); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("the write check left %v in the share root (was %v)", after, before)
			}
		})
	}
}

// The signing requirement comes from the SMB1 negotiation, for every session
// type, and feeds the relay list like a newer server's.
func TestSMB1_SigningDialectAndRelayList(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy server.SigningPolicy
		mode   AuthMode
	}{
		{"user, signing required", server.SigningRequired, AuthUser},
		{"user, signing offered", server.SigningEnabled, AuthUser},
		{"user, no signing", server.SigningDisabled, AuthUser},
		{"null session, signing required", server.SigningRequired, AuthNull},
		{"null session, no signing", server.SigningDisabled, AuthNull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var announced atomic.Int64 // session setups that say the client signs
			srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares(), Signing: tc.policy, AllowAnonymous: true,
				Observe: func(request *message.Message) {
					if _, ok := request.Command.(*commands.SessionSetupAndxRequest); ok && uint16(request.Header.Flags2)&flags2.FLAGS2_SECURITY_SIGNATURE != 0 {
						announced.Add(1)
					}
				}})
			o := integrationOptions(srv.Port())
			if tc.mode == AuthUser {
				o = asUser(o, testPassword)
			} else {
				o = asNull(o)
			}
			var jsonl, relay bytes.Buffer
			relaySink := NewRelaySink(&relay)
			o.Sink = MultiSink{NewJSONLSink(&jsonl, ScanRecord{ScanID: "01J"}), relaySink}
			o.OnNegotiated = relaySink.Negotiated

			s := NewScanner(o, nil, time.Now(), 1)
			if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
				t.Fatal(err)
			}
			s.CloseOutputter()

			required := tc.policy == server.SigningRequired
			// a client says that it signs exactly where it has to
			if n := announced.Load(); (n == 2) != required || (n != 0 && !required) {
				t.Errorf("%d session setups announce signing; required: %v", n, required)
			}
			// from the negotiation, whatever becomes of the logon
			if listed := relay.String() == "127.0.0.1\n"; listed == required {
				t.Errorf("relay list %q", relay.String())
			}
			var host map[string]any
			var shares []string
			for _, rec := range jsonLines(t, jsonl.String()) {
				switch rec["type"] {
				case "host":
					host = rec
				case "share":
					shares = append(shares, fmt.Sprint(rec["share"], ":", rec["read"]))
				}
			}
			if tc.mode == AuthNull && required {
				// unlike Windows, the test server refuses a null session,
				// which cannot sign, when it requires signing
				return
			}
			if host == nil {
				t.Fatalf("no host record in %s", jsonl.String())
			}
			if host["signing"] != required || host["dialect"] != "1.0" {
				t.Errorf("signing %v, dialect %v; want %v, 1.0", host["signing"], host["dialect"], required)
			}
			sort.Strings(shares)
			if got := strings.Join(shares, " "); got != "DATA:true PUBLIC:true" {
				t.Errorf("shares %q: the session must work whatever the signing policy", got)
			}
		})
	}
}

// An empty share is readable: its root has no entries at all.
func TestSMB1_EmptyShareIsReadable(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword,
		Shares: []testShare{{Name: "EMPTY", Writable: true}, {Name: "DEEP", Files: map[string]string{"a/b/": "", "a/c.txt": "x"}}}})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.List, o.Recurse = true, true
	run, err := scanXML(t, context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if empty := findShare(t, run, "EMPTY"); !empty.ReadPermission || !empty.WritePermission {
		t.Errorf("EMPTY must be readable and writable: %+v", empty)
	}
	if got, want := strings.Join(listedPaths(findShare(t, run, "DEEP")), ","), `a\,a\b\,a\c.txt`; got != want {
		t.Errorf("DEEP listing %q, want %q", got, want)
	}
}

func TestSMB1_Matrix(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares(), AllowGuest: true, AllowAnonymous: true})
	o := integrationOptions(srv.Port())
	ids, err := BuildIdentities([]string{testUser}, []string{testPassword}, nil, nil, true, true, true, "")
	if err != nil {
		t.Fatal(err)
	}
	o.Matrix = ids
	s := NewScanner(o, nil, time.Now(), 1)
	out := captureLog(t, func() {
		if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
			t.Error(err)
		}
	})
	s.CloseOutputter()
	// the test server lets every session write where the share allows it
	for _, want := range []string{`(?m)^DATA\s+null:RW\s+guest:RW\s+tester:RW$`, `(?m)^PUBLIC\s+null:R\s+guest:R\s+tester:R$`} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("matrix lacks %s:\n%s", want, out)
		}
	}
}

// A service that is neither SMB 2/3 nor SMB1 is reported once, with what
// each negotiation got.
func TestSMB1_NeitherProtocol(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_, _ = c.Write([]byte("220 not an SMB server\r\n"))
			_ = c.Close()
		}
	}()
	o := asNull(integrationOptions(ln.Addr().(*net.TCPAddr).Port))
	s := NewScanner(o, nil, time.Now(), 1)
	out := captureLog(t, func() {
		if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
			t.Error(err)
		}
	})
	if n := strings.Count(out, "[-] 127.0.0.1: SMB negotiation failed"); n != 1 {
		t.Errorf("the host must be reported once:\n%s", out)
	}
	if !strings.Contains(out, "SMB 2 and 3: ") || !strings.Contains(out, "; SMB1: ") {
		t.Errorf("the message must say what each negotiation got:\n%s", out)
	}
	if got, want := s.Stats.SummaryLine(), "Summary: 1 targets, 1 reachable, 0 authenticated, 1 failed"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
	if n := accepted.Load(); n != 2 {
		t.Errorf("%d connections, want 2: one per protocol family", n)
	}
}

// An SMB1 host is listed over the one connection it was checked on, whatever
// --max-conns-per-host allows: servers of that age take few sessions, and
// parallel work is what makes them fall over.
func TestSMB1_OneConnectionPerHost(t *testing.T) {
	var shares []testShare
	for _, name := range []string{"A", "B", "C", "D"} {
		shares = append(shares, testShare{Name: name, Files: map[string]string{"dir/file.txt": "x"}})
	}
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: shares})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.List, o.Recurse, o.MaxConnsPerHost = true, true, 4

	s := NewScanner(o, nil, time.Now(), 8)
	var buf bytes.Buffer
	o.Sink = NewJSONLSink(&buf, ScanRecord{ScanID: "01J"})
	if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
		t.Fatal(err)
	}
	s.CloseOutputter()

	listed := 0
	for _, rec := range jsonLines(t, buf.String()) {
		if rec["type"] == "share" && rec["listed"] == true && rec["files"] == float64(1) {
			listed++
		}
	}
	if listed != len(shares) {
		t.Errorf("%d shares listed, want %d", listed, len(shares))
	}
	if n := srv.LogonAttempts(); n != 1 {
		t.Errorf("%d logons, want 1: the host must be scanned over one connection", n)
	}
}

// drain returns what a channel of a test proxy holds.
func drain(ch <-chan string) []string {
	var got []string
	for {
		select {
		case v := <-ch:
			got = append(got, v)
		default:
			return got
		}
	}
}

// Through --proxy the SMB1 connection goes through the proxy like the
// SMB 2/3 one before it: the target network is usually reachable no other way.
func TestSMB1_ThroughProxy(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	proxyAddr, connects := socksProxy(t, true)
	o := asUser(integrationOptions(srv.Port()), testPassword)
	d, err := NewDialer(proxyAddr, 2*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	o.Dialer = d
	run, err := scanXML(t, context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Hosts) != 1 || run.Hosts[0].Dialect != "1.0" {
		t.Fatalf("hosts %+v, want the host scanned over SMB1", run.Hosts)
	}
	target := net.JoinHostPort("127.0.0.1", fmt.Sprint(srv.Port()))
	if got := drain(connects); strings.Join(got, " ") != target+" "+target {
		t.Errorf("connections through the proxy: %v, want two to %s: SMB 2/3, then SMB1", got, target)
	}
}

// A Kerberos logon over SMB1 takes its ticket from the scan's own Kerberos
// client, whose exchanges with the KDC go through --proxy; the SMB1 engine
// would dial the KDC directly.
func TestSMB1_KerberosKDCThroughProxy(t *testing.T) {
	t.Setenv("KRB5CCNAME", "") // the password logs on, whatever the shell exports
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	proxyAddr, connects := socksProxy(t, true)
	o := integrationOptions(srv.Port())
	d, err := NewDialer(proxyAddr, 2*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	o.Dialer = d
	o.Kerberos, o.Username, o.Password, o.Domain = true, "jdoe", "secret", "corp.local"
	o.DomainController, o.DCHostname = net.ParseIP("192.0.2.10"), "dc01"
	o.Mode, o.AuthGuard = AuthUser, NewAuthGuard(1)

	host := DNHost{Hostname: "oldnas.corp.local", IP: net.ParseIP("127.0.0.1")}
	conn, err := NewSMBConnection(context.Background(), host, o)
	if err == nil {
		conn.Close()
		t.Fatal("the logon cannot succeed: the proxy refuses the KDC")
	}
	if classify(err) != StageAuth || IsCredentialRejection(err) {
		t.Errorf("error %v: want an authentication failure that is not a rejection of the credentials", err)
	}
	got := drain(connects)
	if !slices.Contains(got, "192.0.2.10:88") {
		t.Errorf("connections through the proxy: %v, want the KDC 192.0.2.10:88 among them", got)
	}
	if srv.LogonAttempts() != 0 {
		t.Error("no logon may reach the server without a ticket")
	}
}

// der returns the content of the DER element data starts with and what
// follows it; ok is false when the element is not of the given class and tag.
func der(data []byte, class, tag int) (content, rest []byte, ok bool) {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(data, &v)
	return v.Bytes, rest, err == nil && v.Class == class && v.Tag == tag
}

// only is der for an element that data consists of entirely.
func only(data []byte, class, tag int) ([]byte, bool) {
	content, rest, ok := der(data, class, tag)
	return content, ok && len(rest) == 0
}

// samba30Negotiate reads the first token of a logon the way Samba 3.0's
// parse_negTokenTarg does: the SPNEGO OID, the offered mechanisms and the
// mechanism token, and nothing else. It returns the mechanism token.
func samba30Negotiate(blob []byte) ([]byte, error) {
	app, ok := only(blob, asn1.ClassApplication, 0)
	if !ok {
		return nil, errors.New("not an initial context token")
	}
	oid, rest, ok := der(app, asn1.ClassUniversal, asn1.TagOID)
	if !ok || !bytes.Equal(oid, []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}) {
		return nil, errors.New("not SPNEGO")
	}
	init, ok := only(rest, asn1.ClassContextSpecific, 0)
	if !ok {
		return nil, errors.New("no negTokenInit")
	}
	seq, ok := only(init, asn1.ClassUniversal, asn1.TagSequence)
	if !ok {
		return nil, errors.New("negTokenInit is not a sequence")
	}
	mechTypes, rest, ok := der(seq, asn1.ClassContextSpecific, 0)
	if !ok {
		return nil, errors.New("no mechTypes")
	}
	if _, ok := only(mechTypes, asn1.ClassUniversal, asn1.TagSequence); !ok {
		return nil, errors.New("mechTypes is not a sequence")
	}
	mechToken, ok := only(rest, asn1.ClassContextSpecific, 2)
	if !ok {
		return nil, fmt.Errorf("after mechTypes comes something else than the mechanism token and the end: % x", rest)
	}
	token, ok := only(mechToken, asn1.ClassUniversal, asn1.TagOctetString)
	if !ok {
		return nil, errors.New("the mechanism token is not an octet string")
	}
	return token, nil
}

// samba30Auth reads the last token of a logon the way Samba 3.0's
// spnego_parse_auth does: the response token and nothing else.
func samba30Auth(blob []byte) ([]byte, error) {
	targ, ok := only(blob, asn1.ClassContextSpecific, 1)
	if !ok {
		return nil, errors.New("not a negTokenTarg")
	}
	seq, ok := only(targ, asn1.ClassUniversal, asn1.TagSequence)
	if !ok {
		return nil, errors.New("negTokenTarg is not a sequence")
	}
	response, ok := only(seq, asn1.ClassContextSpecific, 2)
	if !ok {
		return nil, fmt.Errorf("the token holds something else than the response token: % x", seq)
	}
	token, ok := only(response, asn1.ClassUniversal, asn1.TagOctetString)
	if !ok {
		return nil, errors.New("the response token is not an octet string")
	}
	return token, nil
}

// The last token of an NTLM logon has two forms, and each kind of server
// takes only one. Samba 3.0, which many old NAS systems run, reads it as a
// response token and nothing else, and refuses the logon as malformed when
// it carries more. A server from Windows Vista on waits for one more field,
// the mechListMIC, whenever the NTLM response in the token has a MIC of its
// own, which it has when the server's challenge carried a timestamp. So the
// challenge decides, as it does for the clients of each time.
//
// And no logon may say it is the client's first connection (VcNumber 0): an
// old Windows server then drops the other connections of that client, those
// of a matrix scan and of whoever else comes from the scanner's address.
func TestSMB1_LogonTokens(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		var mu sync.Mutex
		var setups []*commands.SessionSetupAndxRequest
		signed := false
		srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares(),
			AllowGuest: true, AllowAnonymous: true, Legacy: legacy,
			Observe: func(request *message.Message) {
				mu.Lock()
				defer mu.Unlock()
				if setup, ok := request.Command.(*commands.SessionSetupAndxRequest); ok {
					setups = append(setups, setup)
				}
				if uint16(request.Header.Flags2)&flags2.FLAGS2_SECURITY_SIGNATURE != 0 {
					signed = true
				}
			}})
		for name, o := range map[string]*Options{
			"user":  asUser(integrationOptions(srv.Port()), testPassword),
			"guest": asGuest(integrationOptions(srv.Port())),
			"null":  asNull(integrationOptions(srv.Port())),
		} {
			t.Run(fmt.Sprintf("%s, legacy server %v", name, legacy), func(t *testing.T) {
				mu.Lock()
				setups = nil
				mu.Unlock()
				run, err := scanXML(t, context.Background(), o)
				if err != nil {
					t.Fatal(err)
				}
				if len(run.Hosts) != 1 {
					t.Fatalf("%d hosts, want 1: the logon must work", len(run.Hosts))
				}
				mu.Lock()
				defer mu.Unlock()
				if len(setups) != 2 {
					t.Fatalf("%d session setups, want the two of an NTLM logon", len(setups))
				}
				for i, setup := range setups {
					if setup.VcNumber == 0 {
						t.Errorf("session setup %d has VcNumber 0", i+1)
					}
				}
				// signing is one more thing an old server can get wrong: it
				// is used where the server requires it and not otherwise
				if signed {
					t.Error("a request asks for message signing, which this server does not require")
				}
				negotiate, err := samba30Negotiate(setups[0].SecurityBlob)
				if err != nil || !bytes.HasPrefix(negotiate, []byte("NTLMSSP\x00\x01")) {
					t.Errorf("first token: %v (% x)", err, setups[0].SecurityBlob)
				}
				authenticate, err := samba30Auth(setups[1].SecurityBlob)
				// a null session has no key to make a MIC with
				if legacy || name == "null" {
					if err != nil || !bytes.HasPrefix(authenticate, []byte("NTLMSSP\x00\x03")) {
						t.Errorf("last token: %v", err)
					}
					return
				}
				if err == nil {
					t.Error("last token: a server that sent a timestamp must get the mechListMIC")
				}
			})
		}
	}
}

// Windows XP and servers short of memory take and send messages of 4356
// bytes at most. An answer to an RPC call that is longer than that, such as
// the list of the shares of a server that has many, comes in more than one
// read of the pipe, and a directory in more than one search.
func TestSMB1_SmallServerBuffer(t *testing.T) {
	var shares []testShare
	for i := range 60 {
		shares = append(shares, testShare{Name: fmt.Sprintf("DEPARTMENT%02d", i), Remark: strings.Repeat("r", 40)})
	}
	files := map[string]string{}
	for i := range 600 {
		files[fmt.Sprintf("reports/quarterly-report-%04d.xlsx", i)] = "x"
	}
	shares[0].Files = files
	// 4356 is Windows XP's; with 2048 an RPC fragment takes three reads
	for _, size := range []uint32{4356, 2048} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: shares, MaxBufferSize: size})
			o := asUser(integrationOptions(srv.Port()), testPassword)
			o.List, o.Recurse, o.WriteCheck = true, true, WriteCheckOff
			var run *sharefinderRun
			var err error
			out := captureLog(t, func() { run, err = scanXML(t, context.Background(), o) })
			if err != nil {
				t.Fatal(err)
			}
			if len(run.Hosts) != 1 || len(run.Hosts[0].Shares) != len(shares) {
				t.Fatalf("hosts %d, want 1 with %d shares\n%s", len(run.Hosts), len(shares), out)
			}
			if got := len(listedPaths(findShare(t, run, "DEPARTMENT00"))); got != 601 {
				t.Errorf("%d paths listed in DEPARTMENT00, want the directory and its 600 files", got)
			}
		})
	}
}

// A host that has refused SMB 2 and 3 once is not asked again by the same
// scan of it: the logons of a matrix that follow the first go straight to
// SMB1.
func TestSMB1_MatrixAsksForSMB2Once(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares(), AllowGuest: true, AllowAnonymous: true})
	proxyAddr, connects := socksProxy(t, true)
	o := integrationOptions(srv.Port())
	d, err := NewDialer(proxyAddr, 2*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	o.Dialer = d
	ids, err := BuildIdentities([]string{testUser}, []string{testPassword}, nil, nil, true, true, true, "")
	if err != nil {
		t.Fatal(err)
	}
	o.Matrix = ids
	s := NewScanner(o, nil, time.Now(), 1)
	out := captureLog(t, func() {
		if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
			t.Error(err)
		}
	})
	s.CloseOutputter()
	if !regexp.MustCompile(`(?m)^DATA\s+null:RW\s+guest:RW\s+tester:RW$`).MatchString(out) {
		t.Fatalf("matrix lacks the DATA row:\n%s", out)
	}
	if got := len(drain(connects)); got != len(ids)+1 {
		t.Errorf("%d connections for %d identities, want one that asks for SMB 2 or 3 and one per identity", got, len(ids))
	}
}

// An SMB1 host that stops taking connections in the middle of a matrix scan
// keeps what the identities before found: the one that could not connect is
// shown as failed, as on any other host.
func TestSMB1_MatrixLateConnectFailure(t *testing.T) {
	srv := startSMB1Server(t, smb1ServerConfig{User: testUser, Password: testPassword, Shares: labShares(), AllowGuest: true, AllowAnonymous: true})
	// the SMB 2/3 attempt and the null session get through, then two more
	o := integrationOptions(refuseAfter(t, srv.Port(), 3))
	ids, err := BuildIdentities([]string{testUser}, []string{testPassword}, nil, nil, true, true, true, "")
	if err != nil {
		t.Fatal(err)
	}
	o.Matrix, o.Sink = ids, MultiSink{}
	s := NewScanner(o, nil, time.Now(), 1)
	out := captureLog(t, func() {
		if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
			t.Error(err)
		}
	})
	if !regexp.MustCompile(`(?m)^DATA\s+null:RW\s+guest:RW\s+tester:x$`).MatchString(out) {
		t.Fatalf("the host stays, the identity that could not connect is x:\n%s", out)
	}
	if strings.Contains(out, "SMB negotiation failed") {
		t.Errorf("a host that negotiated SMB1 before has not failed to negotiate:\n%s", out)
	}
	if s.Stats.Reachable.Load() != 1 || s.Stats.Failed.Load() != 0 {
		t.Errorf("reachable %d, failed %d; want 1, 0", s.Stats.Reachable.Load(), s.Stats.Failed.Load())
	}
}

// legacyTCPServer is a server from before NTLMSSP, on a socket: it knows no
// SMB 2 or 3 dialect, negotiates NT LM 0.12 without extended security in
// the given security mode, names itself OLDBOX in WORKGROUP, and takes
// every session setup. The session setups it got are in setups.
type legacyTCPServer struct {
	port   int
	mu     sync.Mutex
	setups [][]byte
	// old, when set, answers the session setups in place of "yes": a server
	// that checks the answers to its challenge
	old *oldServer
}

func (s *legacyTCPServer) sessionSetups() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.setups...)
}

func startLegacyTCPServer(t *testing.T, securityMode byte) *legacyTCPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := &legacyTCPServer{port: ln.Addr().(*net.TCPAddr).Port}

	answer := func(request []byte, status uint32, words, data []byte) []byte {
		reply := append([]byte(nil), request[:32]...)
		binary.LittleEndian.PutUint32(reply[5:], status)
		reply[9] |= 0x80
		binary.LittleEndian.PutUint16(reply[28:], 0x0801) // UID
		reply = append(reply, byte(len(words)/2))
		reply = append(reply, words...)
		reply = binary.LittleEndian.AppendUint16(reply, uint16(len(data)))
		return append(reply, data...)
	}
	serve := func(c net.Conn) {
		defer func() { _ = c.Close() }()
		for {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var prefix [4]byte
			if _, err := io.ReadFull(c, prefix[:]); err != nil {
				return
			}
			request := make([]byte, int(prefix[1])<<16|int(prefix[2])<<8|int(prefix[3]))
			if _, err := io.ReadFull(c, request); err != nil || len(request) < 35 {
				return
			}
			var reply []byte
			var err error
			switch request[4] {
			case 0x72: // negotiate
				index := -1
				for i, dialect := range bytes.Split(request[35:], []byte{0}) {
					if string(dialect) == "\x02NT LM 0.12" {
						index = i
					}
				}
				if index < 0 {
					reply = answer(request, 0, []byte{0xff, 0xff}, nil) // none of these dialects
					break
				}
				words := binary.LittleEndian.AppendUint16(nil, uint16(index))
				words = append(words, securityMode)
				words = binary.LittleEndian.AppendUint16(words, 50)    // MaxMpxCount
				words = binary.LittleEndian.AppendUint16(words, 1)     // MaxNumberVcs
				words = binary.LittleEndian.AppendUint32(words, 16644) // MaxBufferSize
				words = binary.LittleEndian.AppendUint32(words, 65536) // MaxRawSize
				words = binary.LittleEndian.AppendUint32(words, 0)     // SessionKey
				words = binary.LittleEndian.AppendUint32(words, 0x0004|0x0008|0x0010|0x0040|0x0200)
				words = binary.LittleEndian.AppendUint64(words, 0) // SystemTime
				words = binary.LittleEndian.AppendUint16(words, 0) // ServerTimeZone
				var data []byte
				if securityMode&0x02 != 0 {
					words = append(words, 8)
					data = []byte{1, 2, 3, 4, 5, 6, 7, 8} // the challenge
				} else {
					words = append(words, 0)
				}
				for _, name := range []string{"WORKGROUP", "OLDBOX"} {
					for _, r := range name {
						data = append(data, byte(r), 0)
					}
					data = append(data, 0, 0)
				}
				reply = answer(request, 0, words, data)
			case 0x73: // session setup
				srv.mu.Lock()
				srv.setups = append(srv.setups, request)
				srv.mu.Unlock()
				if srv.old != nil {
					if reply, err = srv.old.reply(request); err != nil {
						return
					}
					break
				}
				// strings the way the request asks for them
				names := []byte("Unix\x00Samba 2.2.12\x00WORKGROUP\x00")
				if request[11]&0x80 != 0 {
					names = []byte{0} // UTF-16 starts on an even offset
					for _, name := range []string{"Unix", "Samba 2.2.12", "WORKGROUP"} {
						names = append(names, utf16z(name)...)
					}
				}
				reply = answer(request, 0, []byte{0xff, 0, 0, 0, 0, 0}, names)
			case 0x74: // logoff
				reply = answer(request, 0, []byte{0xff, 0, 0, 0}, nil)
			default:
				reply = answer(request, 0xc00000bb, nil, nil) // not supported
			}
			frame := append([]byte{0, byte(len(reply) >> 16), byte(len(reply) >> 8), byte(len(reply))}, reply...)
			if _, err := c.Write(frame); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return srv
}

// A server from before NTLMSSP, reached the way a scan reaches every host:
// SMB 2 and 3 first, SMB1 after their refusal, then the logon such a server
// takes. Only a server that logs accounts on with a challenge is told to
// the relay list.
func TestSMB1_ServerFromBeforeNTLMSSP(t *testing.T) {
	host := DNHost{IP: net.ParseIP("127.0.0.1")}
	for _, tt := range []struct {
		name         string
		securityMode byte
		options      func(*Options) *Options
		session      string
		relayTarget  bool
	}{
		{"plaintext passwords, an account", 0x01, func(o *Options) *Options { return asUser(o, testPassword) }, SessionUser, false},
		{"plaintext passwords, a null session", 0x01, asNull, SessionNull, false},
		{"a challenge, an account", 0x03, func(o *Options) *Options { return asUser(o, testPassword) }, SessionUser, true},
		{"a challenge, a null session", 0x03, asNull, SessionNull, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := startLegacyTCPServer(t, tt.securityMode)
			o := tt.options(integrationOptions(srv.port))
			var relayed []string
			o.OnNegotiated = func(host string, signingRequired bool) {
				relayed = append(relayed, fmt.Sprint(host, " ", signingRequired))
			}

			var conn *Connection
			var err error
			out := captureLog(t, func() { conn, err = NewSMBConnection(context.Background(), host, o) })
			if want := []string{"127.0.0.1 false"}; tt.relayTarget != slices.Equal(relayed, want) {
				t.Errorf("told to the relay list: %v; a relay target: %v", relayed, tt.relayTarget)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if conn.SessionType != tt.session || !conn.legacy() {
				t.Errorf("session %q over %s", conn.SessionType, conn.session.Dialect())
			}
			// the server named itself in the negotiation
			if info := conn.GetTargetInfo(); info == nil || info.NBComputerName != "OLDBOX" || info.NBDomainName != "WORKGROUP" || info.GuessedOSVersion != "Unix" {
				t.Errorf("TargetInfo = %+v", info)
			}
			setups := srv.sessionSetups()
			if len(setups) != 1 {
				t.Fatalf("%d session setups, want 1", len(setups))
			}
			setup := readLegacySetup(t, setups[0])
			switch {
			case tt.session == SessionUser && tt.securityMode&0x02 != 0:
				// an answer to the challenge, which says nothing of the password
				answer, err := readOldSetup(setups[0])
				if err != nil || answer.account != testUser || len(answer.insensitive) != 24 || len(answer.sensitive) <= 24 || out != "" {
					t.Errorf("session setup %+v (%v), output %q", answer, err, out)
				}
			case tt.session == SessionUser:
				if setup.account != testUser || setup.password != testPassword+"\x00" || !strings.Contains(out, "clear text") {
					t.Errorf("session setup %+v, output %q", setup, out)
				}
			case setup.account != "" || setup.password != "\x00" || out != "":
				t.Errorf("session setup %+v, output %q", setup, out)
			}
		})
	}
}

// startOldServer starts a server from before NTLMSSP on a socket that checks
// the answers to its challenge: see oldServer.
func startOldServer(t *testing.T, old *oldServer) *legacyTCPServer {
	t.Helper()
	old.challenge = []byte{1, 2, 3, 4, 5, 6, 7, 8} // the one legacyTCPServer sends
	srv := startLegacyTCPServer(t, 0x03)
	srv.old = old
	return srv
}

// A scan reaches a server that knows only the older answers: SMB 2 and 3
// are refused, SMB1 is negotiated, the NTLMv2 answer is refused, the NTLM
// answer is taken. The refusal that the same host took back is no rejected
// logon for the lockout guard.
func TestSMB1_OldServerTakesTheOlderAnswer(t *testing.T) {
	old := &oldServer{password: testPassword, knows: []answerForm{answerNTLM}}
	srv := startOldServer(t, old)
	o := asUser(integrationOptions(srv.port), testPassword)
	o.AuthGuard = NewAuthGuard(2)

	var conn *Connection
	var err error
	out := captureLog(t, func() { conn, err = NewSMBConnection(context.Background(), DNHost{IP: net.ParseIP("127.0.0.1")}, o) })
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	setups := old.seen()
	if len(setups) != 2 || len(setups[0].sensitive) <= 24 || len(setups[1].sensitive) != 24 {
		t.Fatalf("session setups %+v, want an NTLMv2 answer and then an NTLM answer", setups)
	}
	if conn.SessionType != SessionUser || !conn.legacy() || conn.oldAnswer() != answerNTLM {
		t.Errorf("session %q, answer form %d", conn.SessionType, conn.oldAnswer())
	}
	if o.AuthGuard.Failures() != 0 || o.AuthGuard.Err() != nil {
		t.Errorf("%d failure(s) counted for a host that took the credentials", o.AuthGuard.Failures())
	}
	if !strings.Contains(out, "127.0.0.1") || !strings.Contains(out, "can be cracked") {
		t.Errorf("output %q, want the host that got the weaker answer", out)
	}
}

// A wrong password costs two rejected logons on such a server, both
// counted, and with --max-auth-failures 1 only the first is sent.
func TestSMB1_OldServerWrongPassword(t *testing.T) {
	host := DNHost{IP: net.ParseIP("127.0.0.1")}
	old := &oldServer{password: testPassword, knows: []answerForm{answerNTLMv2, answerNTLM}}
	o := asUser(integrationOptions(startOldServer(t, old).port), "wrong")
	o.AuthGuard = NewAuthGuard(5)
	var err error
	captureLog(t, func() { _, err = NewSMBConnection(context.Background(), host, o) })
	if !IsCredentialRejection(err) || classify(err) != StageAuth {
		t.Fatalf("NewSMBConnection = %v, want the rejection", err)
	}
	if n := len(old.seen()); n != 2 || o.AuthGuard.Failures() != 2 {
		t.Errorf("%d session setup(s), %d failure(s) counted; want 2 and 2", n, o.AuthGuard.Failures())
	}

	old = &oldServer{password: testPassword, knows: []answerForm{answerNTLMv2, answerNTLM}}
	o = asUser(integrationOptions(startOldServer(t, old).port), "wrong")
	o.AuthGuard = NewAuthGuard(1)
	captureLog(t, func() { _, err = NewSMBConnection(context.Background(), host, o) })
	if !IsCredentialRejection(err) || len(old.seen()) != 1 || !errors.Is(o.AuthGuard.Err(), ErrAuthLimitReached) {
		t.Errorf("limit of 1: %v after %d session setup(s), guard %v; want one logon and a tripped guard", err, len(old.seen()), o.AuthGuard.Err())
	}
}

// The second logon may go out over a new connection: the first waited at
// the guard for too long. It carries on with the second form.
func TestSMB1_OldServerSecondAnswerAfterARedial(t *testing.T) {
	old := &oldServer{password: testPassword, knows: []answerForm{answerNTLM}}
	o := asUser(integrationOptions(startOldServer(t, old).port), testPassword)
	o.AuthGuard = NewAuthGuard(2)
	o.IOTimeout = 2 * time.Nanosecond // every logon finds its connection too old
	var conn *Connection
	var err error
	captureLog(t, func() { conn, err = NewSMBConnection(context.Background(), DNHost{IP: net.ParseIP("127.0.0.1")}, o) })
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if setups := old.seen(); len(setups) != 2 || len(setups[1].sensitive) != 24 {
		t.Errorf("session setups %+v, want the NTLM answer as the second", setups)
	}
}

// A matrix scan logs several accounts on to a host. The form of answer the
// host took for one is where the next starts: its NTLMv2 answer would be
// refused again, a rejected logon for nothing.
func TestSMB1_MatrixStartsWithTheAnswerTheHostTook(t *testing.T) {
	old := &oldServer{password: testPassword, knows: []answerForm{answerNTLM}}
	o := integrationOptions(startOldServer(t, old).port)
	o.Matrix = []Identity{
		{Label: "first", Mode: AuthUser, Username: "first", Password: testPassword, LocalAuth: true, Guard: NewAuthGuard(5)},
		{Label: "second", Mode: AuthUser, Username: "second", Password: testPassword, LocalAuth: true, Guard: NewAuthGuard(5)},
	}
	s := NewScanner(o, nil, time.Now(), 1)
	captureLog(t, func() {
		if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
			t.Error(err)
		}
	})
	s.CloseOutputter()
	var got []string
	for _, setup := range old.seen() {
		form := "NTLM"
		if len(setup.sensitive) > 24 {
			form = "NTLMv2"
		}
		got = append(got, setup.account+":"+form)
	}
	if want := "first:NTLMv2 first:NTLM second:NTLM"; strings.Join(got, " ") != want {
		t.Errorf("logons %v, want %s", got, want)
	}
	for _, id := range o.Matrix {
		if id.Guard.Failures() != 0 {
			t.Errorf("%s: %d failure(s) counted on a host that took the account", id.Label, id.Guard.Failures())
		}
	}
}

// A server from before NTLMSSP names its domain in the negotiation. One
// that is not in the credential's domain keeps accounts of its own: once the
// credentials have worked elsewhere, its refusal says nothing about them
// and is not counted, as with any other such host.
func TestSMB1_OldServerOutsideTheDomain(t *testing.T) {
	old := &oldServer{password: "another", knows: []answerForm{answerNTLMv2, answerNTLM}}
	o := integrationOptions(startOldServer(t, old).port) // names WORKGROUP
	o.Username, o.Password, o.Domain = "jdoe", "secret", "CORP"
	o.Mode, o.AuthGuard = AuthUser, NewAuthGuard(3)
	if err := o.AuthGuard.Do(context.Background(), func() error { return nil }); err != nil { // accepted in the domain
		t.Fatal(err)
	}
	var err error
	captureLog(t, func() { _, err = NewSMBConnection(context.Background(), localhost, o) })
	var hostOnly *hostRejection
	if !IsCredentialRejection(err) || !errors.As(err, &hostOnly) {
		t.Fatalf("NewSMBConnection = %v, want a rejection by a host with accounts of its own", err)
	}
	if n := len(old.seen()); n != 2 || o.AuthGuard.Failures() != 0 {
		t.Errorf("%d logons, %d counted; want 2 and 0", n, o.AuthGuard.Failures())
	}
}

// Old servers that know the older answers only are logged on to one at a
// time, also when the scan runs many hosts side by side: see DoEither. The
// credentials are right, and no limit stops the scan.
func TestSMB1_OldServersTakeTurns(t *testing.T) {
	guard := NewAuthGuard(2)
	if err := guard.Do(context.Background(), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 6)
	captureLog(t, func() {
		for i := range errs {
			old := &oldServer{password: testPassword, knows: []answerForm{answerNTLM}}
			o := asUser(integrationOptions(startOldServer(t, old).port), testPassword)
			o.LocalAuth, o.Domain, o.AuthGuard = false, "WORKGROUP", guard
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, err := NewSMBConnection(context.Background(), localhost, o)
				if err == nil {
					conn.Close()
				}
				errs[i] = err
			}()
		}
		wg.Wait()
	})
	for i, err := range errs {
		if err != nil {
			t.Errorf("host %d: %v", i, err)
		}
	}
	if guard.Failures() != 0 || guard.Err() != nil {
		t.Errorf("%d failures, %v; the credentials are right", guard.Failures(), guard.Err())
	}
}
