package scanner

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	srvsvcsrv "github.com/jfjallid/go-smb/dcerpc/mssrvs/server"
	dcserver "github.com/jfjallid/go-smb/dcerpc/server"
	"github.com/jfjallid/go-smb/ntlmssp"
	"github.com/jfjallid/go-smb/smb"
	"github.com/jfjallid/go-smb/smb/server"
	"github.com/jfjallid/go-smb/smb/server/filevfs"
	"github.com/vflame6/sharefinder/logger"
)

// Integration tests: real SMB exchanges against go-smb's in-process server.

const (
	testUser     = "tester"
	testPassword = "Testpass1!"
)

// The test server is go-smb's SMB server: file-backed shares, one account,
// the guest and anonymous switches, and the srvsvc pipe that share
// enumeration needs. It is not Windows: ACLs are not enforced on
// write-access opens, so negative mask write checks need a real server.

// testShare is one disk share served from a temporary directory.
type testShare struct {
	Name   string
	Remark string
	// Files maps a slash-separated path to its content; a path ending in "/"
	// creates a directory.
	Files map[string]string
	// Writable lets the configured user write; GuestWritable and
	// AnonymousWritable do the same for guest and null sessions.
	Writable, GuestWritable, AnonymousWritable bool
	// Encrypted makes the share take encrypted requests only (the server
	// needs Encryption).
	Encrypted bool
}

// testServerConfig describes the test server.
type testServerConfig struct {
	Shares         []testShare
	User, Password string
	// AllowGuest maps failed logons with a user name to a guest session;
	// AllowAnonymous accepts null sessions.
	AllowGuest, AllowAnonymous bool
	SigningRequired            bool
	// Latency delays every request, to keep long operations in flight.
	Latency time.Duration
	// DNSName is the DNS computer name the server reports in NTLM target info.
	DNSName string
	// Encryption makes the server offer SMB 3 encryption.
	Encryption bool
}

// testServer is a running in-process SMB server.
type testServer struct {
	port   int
	roots  map[string]string
	logons atomic.Int64
}

// startTestServer serves cfg on 127.0.0.1 until the test ends.
func startTestServer(t testing.TB, cfg testServerConfig) *testServer {
	t.Helper()
	s := &testServer{roots: make(map[string]string)}

	accounts := map[string]*server.Account{}
	if cfg.User != "" {
		accounts[cfg.User] = &server.Account{NTHash: ntlmssp.Ntowfv1(cfg.Password)}
	}
	srv := &server.Server{Config: &server.ServerConfig{
		NetBIOSName:     "SMBTEST",
		NetBIOSDomain:   "WORKGROUP",
		DnsComputerName: cfg.DNSName,
		// no Domain: accept the account whatever domain the client names,
		// as a standalone server does for local accounts
		Authenticator:       &server.MapAuthenticator{Accounts: accounts},
		AllowGuest:          cfg.AllowGuest,
		AllowAnonymous:      cfg.AllowAnonymous,
		SigningRequired:     cfg.SigningRequired,
		EncryptionSupported: cfg.Encryption,
		OnSessionSetup: func(_ *server.Conn, _ *server.Session, _ []byte, stage server.SessionSetupStage) (*server.Status, error) {
			if stage == server.SessionSetupStageAuthenticate {
				s.logons.Add(1)
			}
			return nil, nil
		},
	}}
	if cfg.Latency > 0 {
		srv.Config.OnRawRequest = func(*server.Conn, []byte) (bool, error) {
			time.Sleep(cfg.Latency)
			return false, nil
		}
	}

	for _, share := range cfg.Shares {
		root := t.TempDir()
		writeShareFiles(t, root, share.Files)
		vfs, err := filevfs.New(filevfs.Options{Root: root})
		if err != nil {
			t.Fatalf("test server: share %s: %v", share.Name, err)
		}
		writers := map[string]bool{} // non-nil: only listed users may write
		if share.Writable && cfg.User != "" {
			writers[strings.ToLower(cfg.User)] = true
		}
		srv.RegisterShare(share.Name, server.Share{
			Type:              smb.ShareTypeDisk,
			Remark:            share.Remark,
			VFS:               vfs,
			WritableUsers:     writers,
			GuestWritable:     share.GuestWritable,
			AnonymousWritable: share.AnonymousWritable,
			EncryptData:       share.Encrypted,
		})
		s.roots[share.Name] = root
	}

	srvsvc := &srvsvcsrv.Service{ServerName: "SMBTEST", Shares: srvsvcsrv.FromConfig(srv.Config)}
	srv.Config.PipeOpener = &server.MapPipeOpener{Pipes: map[string]func(*server.Session) (server.PipeBackend, error){
		"srvsvc": func(*server.Session) (server.PipeBackend, error) {
			return dcserver.NewPipeHandler("srvsvc", srvsvc), nil
		},
	}}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("test server: listen: %v", err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(l)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-served
	})
	s.port = l.Addr().(*net.TCPAddr).Port
	return s
}

// Port is the TCP port the server listens on.
func (s *testServer) Port() int { return s.port }

// LogonAttempts counts authenticate-stage session setups the server received.
func (s *testServer) LogonAttempts() int { return int(s.logons.Load()) }

// Root returns the directory backing a share.
func (s *testServer) Root(share string) string { return s.roots[share] }

func writeShareFiles(t testing.TB, root string, files map[string]string) {
	t.Helper()
	for path, content := range files {
		full := filepath.Join(root, filepath.FromSlash(path))
		if strings.HasSuffix(path, "/") {
			if err := os.MkdirAll(full, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func labShares() []testShare {
	return []testShare{
		{Name: "DATA", Remark: "Department data", Writable: true, Files: map[string]string{"IT/web.config": "secret", "readme.txt": "hello"}},
		{Name: "PUBLIC", Remark: "Read only", Files: map[string]string{"notice.txt": "hi"}},
	}
}

func integrationOptions(port int) *Options {
	const ioTimeout = 5 * time.Second
	d, _ := NewDialer("", 2*time.Second, ioTimeout)
	return &Options{
		Dialer:     d,
		IOTimeout:  ioTimeout,
		Timeout:    2 * time.Second,
		SmbPort:    port,
		Exclude:    []string{"IPC$"},
		WriteCheck: WriteCheckFile,
		Depth:      0,
	}
}

func asUser(o *Options, password string) *Options {
	o.Username, o.Password, o.LocalAuth = testUser, password, true
	o.Mode, o.AuthGuard = AuthUser, NewAuthGuard(1)
	return o
}

func asGuest(o *Options) *Options {
	o.Username, o.Mode = "anonymous_probe", AuthGuest
	return o
}

func asNull(o *Options) *Options {
	o.NullSession, o.Mode = true, AuthNull
	return o
}

// scanXML scans 127.0.0.1 with o and returns the parsed XML output and the
// error Run returned.
func scanXML(t *testing.T, ctx context.Context, o *Options) (*sharefinderRun, error) {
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
	s.StartOutputs()
	runErr := s.Run(ctx, targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}}))
	s.CloseOutputter()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	run, err := parseSharefinderRun(data)
	if err != nil {
		t.Fatalf("XML output does not parse: %v", err)
	}
	return run, runErr
}

func findShare(t *testing.T, run *sharefinderRun, name string) Share {
	t.Helper()
	if len(run.Hosts) != 1 {
		t.Fatalf("got %d hosts, want 1", len(run.Hosts))
	}
	for _, s := range run.Hosts[0].Shares {
		if s.ShareName == name {
			return s
		}
	}
	t.Fatalf("share %s not in results", name)
	return Share{}
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestIntegration_Permissions(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	before := dirEntries(t, srv.Root("DATA"))

	tests := []struct {
		mode                   WriteCheckMode
		dataWrite, publicWrite bool
		checkPublic            bool
	}{
		{WriteCheckFile, true, false, true},
		{WriteCheckOff, false, false, true},
		// go-smb's server does not enforce ACLs on write-access opens, so
		// only the positive mask result is meaningful here.
		{WriteCheckMask, true, false, false},
	}
	for _, tt := range tests {
		t.Run(string(tt.mode), func(t *testing.T) {
			o := asUser(integrationOptions(srv.Port()), testPassword)
			o.WriteCheck = tt.mode
			run, err := scanXML(t, context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			data, public := findShare(t, run, "DATA"), findShare(t, run, "PUBLIC")
			if !data.ReadPermission || !public.ReadPermission {
				t.Fatalf("both shares must be readable: %+v %+v", data, public)
			}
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

func TestIntegration_GuestFallbackRejected(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, AllowGuest: true, Shares: labShares()})
	run, err := scanXML(t, context.Background(), asUser(integrationOptions(srv.Port()), "wrong password"))
	if !errors.Is(err, ErrAuthLimitReached) || !errors.Is(err, ErrGuestFallback) {
		t.Fatalf("Run error = %v, want the guard to stop on the guest fallback", err)
	}
	if len(run.Hosts) != 0 {
		t.Fatalf("a guest-mapped logon must produce no results, got %+v", run.Hosts)
	}
}

func TestIntegration_NullAndGuestSessionTypes(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, AllowGuest: true, AllowAnonymous: true, Shares: labShares()})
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
		})
	}
}

func TestIntegration_DepthLimit(t *testing.T) {
	files := map[string]string{"l1/l2/l3/l4/l5/l6/l7/l8/bottom.txt": "x"}
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword,
		Shares: []testShare{{Name: "DEEP", Files: files}}})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.List, o.Recurse, o.Depth = true, true, 4 // the root and 3 levels below
	run, err := scanXML(t, context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	deep := findShare(t, run, "DEEP")
	var names []string
	for _, d := range deep.Directories {
		names = append(names, d.Name)
	}
	want := []string{`l1`, `l1\l2`, `l1\l2\l3`}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("listed directories %v, want %v", names, want)
	}
}

func TestIntegration_WrongPasswordSixConnections(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	o := asUser(integrationOptions(srv.Port()), "wrong password")
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			host := DNHost{Hostname: fmt.Sprintf("t%d", i), IP: net.ParseIP("127.0.0.1")}
			if conn, err := NewSMBConnection(context.Background(), host, o); err == nil {
				conn.Close()
				t.Errorf("connection %d logged on with a wrong password", i)
			}
		}(i)
	}
	wg.Wait()
	if n := srv.LogonAttempts(); n != 1 {
		t.Fatalf("the server received %d logons with a wrong password, want 1", n)
	}
}

func TestIntegration_CancelDuringRecursiveListing(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	files := map[string]string{}
	for i := 0; i < 40; i++ {
		for j := 0; j < 25; j++ {
			files[fmt.Sprintf("d%d/s%d/", i, j)] = ""
		}
	}
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Latency: 2 * time.Millisecond,
		Shares: []testShare{{Name: "WIDE", Files: files}}})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.List, o.Recurse = true, true

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(1500*time.Millisecond, cancel)
	start := time.Now()
	_, err := scanXML(t, ctx, o) // fails the test if the XML does not parse
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v, want context.Canceled (the listing finished before the cancel?)", err)
	}
	if elapsed := time.Since(start); elapsed > 3500*time.Millisecond {
		t.Fatalf("Run returned %v after start, want within 2s of the cancel", elapsed)
	}
}

func TestIntegration_JSONL(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.List = true
	var buf bytes.Buffer
	o.Sink = NewJSONLSink(&buf, ScanRecord{ScanID: NewScanID(), Identity: o.Identity()})

	s := NewScanner(o, nil, time.Now(), 2)
	if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
		t.Fatal(err)
	}
	s.CloseOutputter()

	// jq -r 'select(.type=="share" and .write) | .unc'
	var writable, files []string
	for _, rec := range jsonLines(t, buf.String()) {
		if rec["type"] == "share" && rec["write"] == true {
			writable = append(writable, rec["unc"].(string))
		}
		if rec["type"] == "file" {
			files = append(files, rec["unc"].(string))
			if rec["identity"] != testUser || rec["scan_id"] == "" || rec["host"] != "127.0.0.1" {
				t.Errorf("file record lacks scan_id, identity or host: %v", rec)
			}
		}
	}
	if strings.Join(writable, ",") != "//127.0.0.1/DATA" {
		t.Fatalf("writable shares = %v, want [//127.0.0.1/DATA]", writable)
	}
	if !slices.Contains(files, "//127.0.0.1/DATA/readme.txt") {
		t.Fatalf("file records = %v, want //127.0.0.1/DATA/readme.txt among them", files)
	}
}

// resumeFile writes a JSONL scan in which 127.0.0.1 declared DATA and PUBLIC
// and finished the given shares.
func resumeFile(t *testing.T, done ...string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(jsonLine(t, ScanRecord{Type: RecordScan, ScanID: "01JPREVIOUS", Time: sinkTime, Identity: testUser}))
	b.WriteString(jsonLine(t, HostRecord{Type: RecordHost, ScanID: "01JPREVIOUS", Identity: testUser, Host: "127.0.0.1", Shares: []string{"DATA", "PUBLIC"}}))
	for _, share := range done {
		b.WriteString(jsonLine(t, ShareRecord{Type: RecordShare, ScanID: "01JPREVIOUS", Identity: testUser, Host: "127.0.0.1", Share: share, Read: true}))
	}
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// resumeRun continues the scan in path against srv and returns the file.
func resumeRun(t *testing.T, srv *testServer, path string) string {
	t.Helper()
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.List = true
	r, err := LoadResume(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := CreateOutputFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	o.Resume, o.FileJSON, o.OutputJSONFileName = r, f, path

	s := NewScanner(o, nil, time.Now(), 2)
	s.StartOutputs()
	if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
		t.Fatal(err)
	}
	s.CloseOutputter()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Ctrl+C while the permissions of a host's shares are being checked, then
// --resume: the shares that were not checked yet are checked by the resumed
// scan, not taken for done.
func TestIntegration_ResumeAfterCtrlCDuringChecks(t *testing.T) {
	var shares []testShare
	for i := range 20 {
		shares = append(shares, testShare{Name: fmt.Sprintf("S%02d", i), Files: map[string]string{"a.txt": "a"}})
	}
	// 10 ms a request: checking 20 shares takes more than a second
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: shares, Latency: 10 * time.Millisecond})
	path := filepath.Join(t.TempDir(), "scan.jsonl")

	o := asUser(integrationOptions(srv.Port()), testPassword)
	f, err := CreateOutputFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	o.FileJSON, o.OutputJSONFileName = f, path
	s := NewScanner(o, nil, time.Now(), 1)
	s.StartOutputs()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { // Ctrl+C while the shares are being checked
		for srv.LogonAttempts() == 0 && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		cancel()
	}()
	_ = s.Run(ctx, targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}}))
	cancel()
	s.Interrupted = true
	s.CloseOutputter()
	if first, _ := os.ReadFile(path); strings.Count(string(first), `"type":"share"`) == 20 {
		t.Skip("the interrupt came after every share was checked")
	}

	r, err := LoadResume(path)
	if err != nil {
		t.Fatal(err)
	}
	if r.HostDone(testUser, "127.0.0.1") {
		data, _ := os.ReadFile(path)
		t.Fatalf("a host interrupted while its shares were checked is not done:\n%s", data)
	}

	data := resumeRun(t, srv, path)
	seen := map[string]int{}
	for _, rec := range jsonLines(t, data) {
		if rec["type"] == "share" {
			seen[rec["share"].(string)]++
		}
	}
	if len(seen) != 20 {
		t.Fatalf("after --resume every share is recorded, got %d: %v", len(seen), seen)
	}
	for share, n := range seen {
		if n != 1 {
			t.Errorf("share %s recorded %d times", share, n)
		}
	}
}

func TestIntegration_ResumeSkipsDoneHosts(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	resumeRun(t, srv, resumeFile(t, "DATA", "PUBLIC"))
	if got := srv.LogonAttempts(); got != 0 {
		t.Fatalf("a host done in the resumed scan must not be contacted, %d logons", got)
	}
}

func TestIntegration_ResumeFinishesOpenShares(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	data := resumeRun(t, srv, resumeFile(t, "DATA"))

	counts := map[string]int{}
	var shares []string
	for _, rec := range jsonLines(t, data) {
		counts[rec["type"].(string)]++
		if rec["type"] == "share" {
			shares = append(shares, rec["share"].(string))
		}
		if rec["type"] != "scan" && rec["scan_id"] != "01JPREVIOUS" {
			t.Errorf("appended records keep the scan id: %v", rec)
		}
	}
	if counts["scan"] != 1 || counts["host"] != 1 || counts["end"] != 1 {
		t.Errorf("one scan, one host and one end record, got %v", counts)
	}
	if strings.Join(shares, ",") != "DATA,PUBLIC" {
		t.Errorf("only PUBLIC is scanned again, share records: %v", shares)
	}
}

// Signing is the server's requirement, also for null and guest sessions,
// which never sign: a relay list built from them must not list servers that
// require signing.
func TestIntegration_SigningDialectAndRelayList(t *testing.T) {
	for _, tc := range []struct {
		name     string
		required bool
		mode     AuthMode
	}{
		{"user, signing required", true, AuthUser},
		{"user, signing not required", false, AuthUser},
		{"null session, signing required", true, AuthNull},
		{"null session, signing not required", false, AuthNull},
	} {
		srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares(), SigningRequired: tc.required, AllowAnonymous: true})
		o := integrationOptions(srv.Port())
		if tc.mode == AuthUser {
			o = asUser(o, testPassword)
		} else {
			o.NullSession, o.Mode = true, AuthNull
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

		var host map[string]any
		for _, rec := range jsonLines(t, jsonl.String()) {
			if rec["type"] == "host" {
				host = rec
			}
		}
		if host == nil {
			t.Fatalf("%s: no host record in %s", tc.name, jsonl.String())
		}
		if host["signing"] != tc.required || host["dialect"] != "3.1.1" {
			t.Errorf("%s: signing %v, dialect %v; want %v, 3.1.1", tc.name, host["signing"], host["dialect"], tc.required)
		}
		if listed := relay.String() == "127.0.0.1\n"; listed == tc.required {
			t.Errorf("%s: relay list %q", tc.name, relay.String())
		}
	}
}

// The relay list comes from the negotiation: before any credentials work, a
// host that refuses the null session is still a relay target.
func TestIntegration_RelayListWithoutALogon(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()}) // no anonymous logons
	o := integrationOptions(srv.Port())
	o.NullSession, o.Mode = true, AuthNull
	var relay bytes.Buffer
	relaySink := NewRelaySink(&relay)
	o.Sink, o.OnNegotiated = relaySink, relaySink.Negotiated

	s := NewScanner(o, nil, time.Now(), 1)
	_ = captureLog(t, func() {
		if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
			t.Error(err)
		}
	})
	s.CloseOutputter()
	if s.Stats.Authenticated.Load() != 0 {
		t.Fatal("the null session must be refused for this test")
	}
	if relay.String() != "127.0.0.1\n" {
		t.Fatalf("relay list = %q, want the host that does not require signing", relay.String())
	}
}

// hunt knows a computer's operating system from LDAP, which names the
// edition; it is shown when the registry cannot be read (no admin rights).
func TestIntegration_LDAPOperatingSystem(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	var jsonl bytes.Buffer
	o.Sink = NewJSONLSink(&jsonl, ScanRecord{ScanID: "01J"})
	s := NewScanner(o, nil, time.Now(), 1)
	target := DNHost{IP: net.ParseIP("127.0.0.1"), OS: "Windows Server 2022 Datacenter 10.0 (20348)"}
	if err := s.Run(context.Background(), targetsFromList([]DNHost{target})); err != nil {
		t.Fatal(err)
	}
	for _, rec := range jsonLines(t, jsonl.String()) {
		if rec["type"] == "host" && rec["os"] != target.OS {
			t.Fatalf("host os = %v, want %s", rec["os"], target.OS)
		}
	}
}

// The roadmap's done-when: one run prints DATA  null:R  guest:R  tester:RW,
// what three separate runs gave.
func TestIntegration_Matrix(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares(), AllowGuest: true, AllowAnonymous: true})
	o := integrationOptions(srv.Port())
	ids, err := BuildIdentities([]string{testUser}, []string{testPassword}, nil, nil, true, true, true, "")
	if err != nil {
		t.Fatal(err)
	}
	o.Matrix = ids
	var jsonl bytes.Buffer
	o.Sink = NewJSONLSink(&jsonl, ScanRecord{ScanID: "01J"})

	s := NewScanner(o, nil, time.Now(), 1)
	out := captureLog(t, func() {
		if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
			t.Error(err)
		}
	})
	s.CloseOutputter()

	for _, want := range []string{`(?m)^DATA\s+null:R\s+guest:R\s+tester:RW$`, `(?m)^PUBLIC\s+null:R\s+guest:R\s+tester:R$`} {
		if !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("matrix lacks %s:\n%s", want, out)
		}
	}
	// the JSONL output records each identity's view
	shares := map[string]string{}
	for _, rec := range jsonLines(t, jsonl.String()) {
		if rec["type"] == "share" && rec["share"] == "DATA" {
			shares[rec["identity"].(string)] = fmt.Sprint(rec["read"], rec["write"])
		}
	}
	if shares["null"] != "true false" || shares["guest"] != "true false" || shares[testUser] != "true true" {
		t.Errorf("DATA share records by identity: %v", shares)
	}
	// one logon per identity: the null session (empty NTLM credentials), the
	// made-up guest user and tester
	if srv.LogonAttempts() != 3 {
		t.Errorf("logons = %d, want 3", srv.LogonAttempts())
	}
}

// A wrong password stops the scan: the host's checks are cut short, and the
// matrix must not print the cut-short checks as "no access".
func TestIntegration_MatrixStoppedPrintsNoCells(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares(), AllowAnonymous: true})
	o := integrationOptions(srv.Port())
	ids, err := BuildIdentities([]string{testUser}, []string{"wrong"}, nil, nil, true, true, false, "")
	if err != nil {
		t.Fatal(err)
	}
	ids[1].Guard = NewAuthGuard(1)
	o.Matrix, o.Sink = ids, MultiSink{}
	s := NewScanner(o, nil, time.Now(), 1)
	var runErr error
	out := captureLog(t, func() {
		runErr = s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}}))
	})
	if !errors.Is(runErr, ErrAuthLimitReached) {
		t.Fatalf("run = %v, want the lockout guard to stop it", runErr)
	}
	if regexp.MustCompile(`(?m)^DATA\s`).MatchString(out) {
		t.Fatalf("a stopped scan must not print the host's cut-short matrix:\n%s", out)
	}
}

// refuseAfter forwards the first n connections to port, then stops
// listening: later connections are refused.
func refuseAfter(t *testing.T, port, n int) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for range n {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				b, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
				if err != nil {
					_ = c.Close()
					return
				}
				go func() { _, _ = io.Copy(b, c); _ = b.Close() }()
				_, _ = io.Copy(c, b)
				_ = c.Close()
			}()
		}
		_ = ln.Close()
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// A host that answered the first identities stays in the matrix when a
// later identity cannot connect: that identity's cells are x.
func TestIntegration_MatrixLateConnectFailure(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares(), AllowGuest: true, AllowAnonymous: true})
	o := integrationOptions(refuseAfter(t, srv.Port(), 2))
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
	if !regexp.MustCompile(`(?m)^DATA\s+null:R\s+guest:R\s+tester:x$`).MatchString(out) {
		t.Fatalf("the host stays, the identity that could not connect is x:\n%s", out)
	}
	if s.Stats.Reachable.Load() != 1 {
		t.Fatalf("reachable = %d, want 1", s.Stats.Reachable.Load())
	}
}

// go-smb's file helpers disconnect the tree themselves (its TreeConnect does
// nothing when the tree is connected), so the probe's own disconnect finds
// none: that is not an error worth a --debug line per share (seen on GOAD).
func TestIntegration_NoSpuriousTreeDisconnectErrors(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.Sink = MultiSink{}
	prev := logger.Log.Debug
	logger.Log.Debug = true
	defer func() { logger.Log.Debug = prev }()
	s := NewScanner(o, nil, time.Now(), 1)
	out := captureLog(t, func() {
		if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
			t.Error(err)
		}
	})
	if strings.Contains(out, "failed to disconnect tree") {
		t.Fatalf("--debug output reports trees go-smb already disconnected:\n%s", out)
	}
}

func TestIntegration_TwoSharesTwoConns(t *testing.T) {
	for _, tc := range []struct{ conns, logons int }{{2, 2}, {1, 1}} {
		srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
		o := asUser(integrationOptions(srv.Port()), testPassword)
		o.List, o.Recurse, o.Sink, o.MaxConnsPerHost = true, true, MultiSink{}, tc.conns

		s := NewScanner(o, nil, time.Now(), 2)
		if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
			t.Fatal(err)
		}
		if got := srv.LogonAttempts(); got != tc.logons {
			t.Errorf("--max-conns-per-host %d: %d logons, want %d", tc.conns, got, tc.logons)
		}
		if shares, files := s.Stats.Shares.Load(), s.Stats.Files.Load(); shares != 2 || files != 3 {
			t.Errorf("--max-conns-per-host %d: shares %d, files %d; want 2, 3", tc.conns, shares, files)
		}
	}
}

func TestIntegration_DiscoverySweep(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.Sink = MultiSink{}
	o.Discovery = SweepConfig{Enabled: true, Threads: 50, Timeout: 500 * time.Millisecond}

	s := NewScanner(o, nil, time.Now(), 2)
	targets := []DNHost{{IP: net.ParseIP("192.0.2.1")}, {IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("203.0.113.9")}}
	if err := s.Run(context.Background(), targetsFromList(targets)); err != nil {
		t.Fatal(err)
	}
	if got, want := s.Stats.SummaryLine(), "Summary: 3 targets, 1 reachable, 1 authenticated, 0 failed"; got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	if done := s.Stats.Done.Load(); done != 3 {
		t.Fatalf("done = %d, want 3", done)
	}
	if srv.LogonAttempts() != 1 {
		t.Fatalf("logons = %d, want 1: the sweep itself never logs on", srv.LogonAttempts())
	}
}

func TestIntegration_ProgressCounts(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.List, o.Recurse, o.Sink = true, true, MultiSink{}

	s := NewScanner(o, nil, time.Now(), 2)
	if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
		t.Fatal(err)
	}
	// DATA holds readme.txt and IT/web.config, PUBLIC holds notice.txt
	if done, shares, files := s.Stats.Done.Load(), s.Stats.Shares.Load(), s.Stats.Files.Load(); done != 1 || shares != 2 || files != 3 {
		t.Fatalf("done %d, shares %d, files %d; want 1, 2, 3", done, shares, files)
	}
}

// A host scanned by address is named by that address in UNC paths: the DNS
// name a server reports for itself may resolve to another host (a cloned VM,
// a lying server), which a content scanner fed the UNC list would then hit.
func TestIntegration_UNCNamesTheScannedAddress(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares(), DNSName: "fs01.corp.local"})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	var buf bytes.Buffer
	o.Sink = NewUNCSink(&buf)

	s := NewScanner(o, nil, time.Now(), 2)
	if err := s.Run(context.Background(), targetsFromList([]DNHost{{IP: net.ParseIP("127.0.0.1")}})); err != nil {
		t.Fatal(err)
	}
	s.CloseOutputter()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	slices.Sort(lines)
	if got, want := strings.Join(lines, ","), "//127.0.0.1/DATA,//127.0.0.1/PUBLIC"; got != want {
		t.Fatalf("UNC list = %q, want %q", got, want)
	}
}

func TestIntegration_OutputFormats(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	dir := t.TempDir()
	// --output-html without --output-json renders from a temporary JSONL file
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.List = true
	txtPath := filepath.Join(dir, "out.txt")
	txt, err := CreateOutputFile(txtPath, false)
	if err != nil {
		t.Fatal(err)
	}
	o.FileTXT = txt
	o.OutputHTML, o.OutputHTMLFileName = true, filepath.Join(dir, "out.html")
	csvPath, uncFile := filepath.Join(dir, "out.csv"), filepath.Join(dir, "out.unc.txt")
	if o.FileCSV, err = CreateOutputFile(csvPath, false); err != nil {
		t.Fatal(err)
	}
	if o.FileUNC, err = CreateOutputFile(uncFile, false); err != nil {
		t.Fatal(err)
	}

	run, err := scanXML(t, context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(findShare(t, run, "DATA").Files) == 0 {
		t.Fatal("XML lacks the DATA listing")
	}
	raw, err := os.ReadFile(txtPath)
	if err != nil || !strings.Contains(string(raw), "readme.txt") {
		t.Fatalf("text output lacks the listing: %v\n%s", err, raw)
	}
	html, err := os.ReadFile(o.OutputHTMLFileName)
	if err != nil || !strings.Contains(string(html), "Sharefinder Scan Report") {
		t.Fatalf("HTML report missing: %v", err)
	}
	var files [][]any
	jsonBlock(t, string(html), "sf-files", &files)
	if !slices.ContainsFunc(files, func(row []any) bool { return row[1] == "DATA" && row[2] == "readme.txt" }) {
		t.Fatalf("HTML report lacks DATA/readme.txt: %v", files)
	}
	if left, _ := filepath.Glob(filepath.Join(tmp, "*")); len(left) > 0 {
		t.Errorf("the temporary JSONL must be removed, found %v", left)
	}
	csvData, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(csvData)).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("CSV: want a header and a row per share, got %q (%v)", rows, err)
	}
	wantRow := []string{testUser, "127.0.0.1", "SMBTEST", "DATA", "//127.0.0.1/DATA", "true", "true", "WRITE", "Department data"}
	if !slices.ContainsFunc(rows, func(row []string) bool { return slices.Equal(row, wantRow) }) {
		t.Errorf("CSV lacks the DATA row: %q", rows)
	}
	unc, err := os.ReadFile(uncFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(unc)), "\n")
	slices.Sort(lines)
	if got := strings.Join(lines, ","); got != "//127.0.0.1/DATA,//127.0.0.1/PUBLIC" {
		t.Errorf("UNC list = %q", unc)
	}
}
