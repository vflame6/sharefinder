package scanner

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vflame6/sharefinder/logger"
)

// silentScanner returns a scanner whose targets all point at a listener that
// accepts TCP and never answers, so every worker blocks in SMB negotiation.
func silentScanner(t *testing.T, threads int, ioTimeout time.Duration) *Scanner {
	t.Helper()
	addr := silentListener(t)
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)
	d, err := NewDialer("", time.Second, ioTimeout)
	if err != nil {
		t.Fatal(err)
	}
	opts := &Options{
		Dialer:      d,
		IOTimeout:   ioTimeout,
		NullSession: true,
		SmbPort:     port,
		Timeout:     time.Second,
	}
	return NewScanner(opts, nil, time.Now(), threads)
}

func TestRun_CancelReturnsPromptly(t *testing.T) {
	s := silentScanner(t, 4, 30*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)

	produce := func(ctx context.Context, out chan<- DNHost) error {
		for i := 0; i < 20; i++ {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case out <- DNHost{IP: net.ParseIP("127.0.0.1")}:
			}
		}
		return nil
	}

	start := time.Now()
	err := s.Run(ctx, produce)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Run returned after %v, want under 2s", elapsed)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v, want context.Canceled", err)
	}
}

func TestRun_ProducerStopsOnCancel(t *testing.T) {
	s := silentScanner(t, 2, 30*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	produce := func(ctx context.Context, out chan<- DNHost) error {
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case out <- DNHost{IP: net.ParseIP("127.0.0.1")}:
			}
		}
	}

	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, produce) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s of cancellation with an endless producer")
	}
}

func TestRun_ProducerErrorStopsRun(t *testing.T) {
	s := silentScanner(t, 2, 30*time.Second)
	want := errors.New("bad target")
	produce := func(ctx context.Context, out chan<- DNHost) error {
		select {
		case <-ctx.Done():
		case out <- DNHost{IP: net.ParseIP("127.0.0.1")}:
		}
		return want
	}

	start := time.Now()
	err := s.Run(context.Background(), produce)
	if !errors.Is(err, want) {
		t.Fatalf("Run error = %v, want %v", err, want)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Run returned after %v, want under 2s", elapsed)
	}
}

// targetsFromList returns a Producer that sends hosts in order.
func targetsFromList(hosts []DNHost) Producer {
	return func(ctx context.Context, out chan<- DNHost) error {
		for _, h := range hosts {
			select {
			case <-ctx.Done():
				return context.Cause(ctx)
			case out <- h:
			}
		}
		return nil
	}
}

// captureLog returns everything the logger printed, results and messages,
// while fn ran.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevErr := logger.Log.Out, logger.Log.Err
	logger.SetWriters(&buf, &buf)
	defer logger.SetWriters(prevOut, prevErr)
	fn()
	return buf.String()
}

func TestCloseOutputter_Idempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.xml")
	f, err := CreateOutputFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteXMLHeader("test", []string{"null", "10.0.0.1"}, time.Now(), f); err != nil {
		t.Fatal(err)
	}
	s := NewScanner(&Options{FileXML: f}, nil, time.Now(), 1)

	s.CloseOutputter()
	if out := captureLog(t, s.CloseOutputter); out != "" {
		t.Fatalf("second CloseOutputter printed %q, want nothing", out)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "</SharefinderRun>"); n != 1 {
		t.Fatalf("found %d closing tags, want 1", n)
	}
	if _, err := parseSharefinderRun(data); err != nil {
		t.Fatalf("XML does not parse: %v", err)
	}
}

func TestCloseOutputter_DefaultsTimeEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.xml")
	f, err := CreateOutputFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteXMLHeader("test", nil, time.Now(), f); err != nil {
		t.Fatal(err)
	}
	s := NewScanner(&Options{FileXML: f}, nil, time.Now(), 1)

	s.CloseOutputter()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	run, err := parseSharefinderRun(data)
	if err != nil {
		t.Fatal(err)
	}
	if run.TimeEnd.Time.IsZero() {
		t.Fatal("interrupted runs must still record an end time")
	}
}

// A panic while one host is scanned, in sharefinder or in a protocol library
// reading what the server sent, ends that host's scan and is reported; the
// worker goes on with the next host.
func TestRun_PanicInAHostScanIsContained(t *testing.T) {
	srv := startTestServer(t, testServerConfig{User: testUser, Password: testPassword, Shares: labShares()})
	o := asUser(integrationOptions(srv.Port()), testPassword)
	o.Dialer, _ = NewDialer("", 300*time.Millisecond, 5*time.Second)
	o.Timeout = 300 * time.Millisecond
	o.OnNegotiated = func(host string, _ bool) { panic("slice bounds out of range [:9] with capacity 4") }

	s := NewScanner(o, nil, time.Now(), 1)
	var runErr error
	out := captureLog(t, func() {
		runErr = s.Run(context.Background(), targetsFromList([]DNHost{
			{IP: net.ParseIP("127.0.0.1")},
			{IP: net.ParseIP("192.0.2.1")}, // TEST-NET-1: never answers
		}))
	})
	if runErr != nil {
		t.Fatalf("Run = %v, want the scan to finish", runErr)
	}
	if !strings.Contains(out, "[ERROR] 127.0.0.1: ") || !strings.Contains(out, "slice bounds out of range") {
		t.Errorf("the failure must be reported with its host and cause:\n%s", out)
	}
	if done := s.Stats.Done.Load(); done != 2 {
		t.Errorf("%d targets done, want 2: the worker must go on after the panic", done)
	}
	if failed, authenticated := s.Stats.Failed.Load(), s.Stats.Authenticated.Load(); failed != 1 || authenticated != 0 {
		t.Errorf("%d failed, %d authenticated; want 1, 0", failed, authenticated)
	}
}
