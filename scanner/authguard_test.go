package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfjallid/go-smb/smb"
)

// Failures returns the number of rejected logons sent so far.
func (g *AuthGuard) Failures() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.failures
}

// Verified reports that a logon has shown the credentials to be right.
func (g *AuthGuard) Verified() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.verified
}

func logonFailure() error {
	return fmt.Errorf("session setup: %w", smb.StatusMap[smb.StatusLogonFailure])
}

// runConcurrently calls guard.Do from n goroutines and returns their errors.
func runConcurrently(n int, guard *AuthGuard, logon func() error) []error {
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = guard.Do(context.Background(), logon)
		}(i)
	}
	wg.Wait()
	return errs
}

func TestAuthGuard_WrongPasswordSixTargetsOneLogon(t *testing.T) {
	guard := NewAuthGuard(1)
	var logons atomic.Int32
	errs := runConcurrently(6, guard, func() error {
		logons.Add(1)
		time.Sleep(20 * time.Millisecond)
		return logonFailure()
	})

	if n := logons.Load(); n != 1 {
		t.Fatalf("%d logons sent with a wrong password, want exactly 1", n)
	}
	limited := 0
	for i, err := range errs {
		if err == nil {
			t.Fatalf("caller %d got no error", i)
		}
		if errors.Is(err, ErrAuthLimitReached) {
			limited++
		}
	}
	if limited != 5 {
		t.Fatalf("%d callers got ErrAuthLimitReached, want 5", limited)
	}
	if guard.Err() == nil || !errors.Is(guard.Err(), ErrAuthLimitReached) {
		t.Fatalf("guard must report the limit, got %v", guard.Err())
	}
	select {
	case <-guard.Done():
	default:
		t.Fatal("Done must be closed once the limit is reached")
	}
}

func TestAuthGuard_ParallelAfterFirstSuccess(t *testing.T) {
	guard := NewAuthGuard(1)
	var active, peak atomic.Int32
	errs := runConcurrently(10, guard, func() error {
		n := active.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		active.Add(-1)
		return nil
	})
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	if peak.Load() < 2 {
		t.Fatalf("logons did not run in parallel after the first success (peak %d)", peak.Load())
	}
}

func TestAuthGuard_MaxThree(t *testing.T) {
	guard := NewAuthGuard(3)
	var logons atomic.Int32
	runConcurrently(8, guard, func() error {
		logons.Add(1)
		return logonFailure()
	})
	if n := logons.Load(); n != 3 {
		t.Fatalf("%d logons sent, want exactly 3", n)
	}
}

func TestAuthGuard_InconclusiveReleasesProbe(t *testing.T) {
	guard := NewAuthGuard(1)
	var calls atomic.Int32
	errs := runConcurrently(2, guard, func() error {
		if calls.Add(1) == 1 {
			time.Sleep(30 * time.Millisecond)
			return io.EOF // connection problem, says nothing about the password
		}
		return nil
	})
	if calls.Load() != 2 {
		t.Fatalf("the waiting caller must probe after an inconclusive error, got %d calls", calls.Load())
	}
	if guard.Failures() != 0 {
		t.Fatalf("an inconclusive error must not count as a failed logon, got %d", guard.Failures())
	}
	if errs[0] == nil && errs[1] == nil {
		t.Fatal("one caller must see io.EOF")
	}
}

func TestAuthGuard_CancelWhileWaiting(t *testing.T) {
	guard := NewAuthGuard(1)
	release := make(chan struct{})
	started := make(chan struct{})
	go func() {
		_ = guard.Do(context.Background(), func() error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started
	defer close(release)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- guard.Do(ctx, func() error { return nil }) }()
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiting caller returned %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiting caller did not return after cancellation")
	}
}

func TestAuthGuard_Disabled(t *testing.T) {
	guard := NewAuthGuard(0)
	var logons int
	for i := 0; i < 3; i++ {
		err := guard.Do(context.Background(), func() error {
			logons++
			return logonFailure()
		})
		if errors.Is(err, ErrAuthLimitReached) {
			t.Fatalf("a disabled guard must never trip: %v", err)
		}
	}
	if logons != 3 {
		t.Fatalf("%d logons sent, want 3", logons)
	}
}

func TestAuthGuard_HostRejectionAfterSuccessIsNotCounted(t *testing.T) {
	guard := NewAuthGuard(1)
	if err := guard.Do(context.Background(), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	// a NAS outside the domain refuses the (valid) domain credentials
	err := guard.Do(context.Background(), func() error { return &hostRejection{err: logonFailure()} })
	if err == nil {
		t.Fatal("the host's rejection must still be returned")
	}
	if guard.Failures() != 0 || guard.Err() != nil {
		t.Fatalf("a host-level rejection after a successful logon must not stop the scan (failures %d, tripped %v)", guard.Failures(), guard.Err())
	}
}

func TestAuthGuard_HostRejectionBeforeSuccessCounts(t *testing.T) {
	guard := NewAuthGuard(1)
	_ = guard.Do(context.Background(), func() error { return &hostRejection{err: logonFailure()} })
	if guard.Failures() != 1 || guard.Err() == nil {
		t.Fatal("before any logon succeeded, every rejection must count: the password may be wrong")
	}
}

func TestAuthGuard_DomainRejectionAfterSuccessCounts(t *testing.T) {
	guard := NewAuthGuard(1)
	_ = guard.Do(context.Background(), func() error { return nil })
	_ = guard.Do(context.Background(), func() error { return logonFailure() })
	if guard.Err() == nil {
		t.Fatal("a rejection from a host in the credential's domain must still stop the scan (password changed or account locked)")
	}
}

func TestAuthGuard_LimitErrorNamesHostAndReason(t *testing.T) {
	guard := NewAuthGuard(1)
	_ = guard.Do(context.Background(), func() error {
		return &StageError{Stage: StageAuth, Host: "10.0.0.5", Err: smb.StatusMap[smb.StatusLogonFailure]}
	})
	err := guard.Err()
	want := "stopping: credentials rejected by 10.0.0.5 (Logon failed); 1 failed logon(s) sent, --max-auth-failures=1"
	if err == nil || err.Error() != want {
		t.Fatalf("limit error = %q, want %q", err, want)
	}
}

// A logon that panics has no outcome to record. The scan contains the panic
// and goes on to the next host, whose logon must not wait for that outcome
// for ever.
func TestAuthGuard_PanicInTheProbeLogonReleasesIt(t *testing.T) {
	g := NewAuthGuard(3)
	func() {
		defer func() { _ = recover() }()
		_ = g.Do(context.Background(), func() error { panic("index out of range") })
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ran := false
	err := g.Do(ctx, func() error {
		ran = true
		return nil
	})
	if err != nil || !ran {
		t.Fatalf("Do = %v, logon ran %v: the guard still waits for the logon that panicked", err, ran)
	}
	if g.Err() != nil {
		t.Errorf("a panic is not a rejected logon: %v", g.Err())
	}
}

// twoForms is the logon of a host that may take the credentials in a second
// form after it refused the first: it fails as outcomes say, one per attempt.
type twoForms struct {
	outcomes []error
	sent     int
}

func (f *twoForms) logon() error {
	err := f.outcomes[f.sent]
	f.sent++
	return err
}

// another reports that a form is left, as the connection of such a host does
// after a refusal.
func (f *twoForms) another() bool { return f.sent < len(f.outcomes) }

// A host from before NTLMSSP does not say which form of answer it takes, so
// the second form follows a refusal of the first. When the host accepts it,
// the refusal was of the form and not of the password: the logon that
// followed has reset the account's count of bad passwords, and the guard's
// count goes back with it.
func TestAuthGuard_RefusalTakenBackByTheOtherForm(t *testing.T) {
	guard := NewAuthGuard(2)
	for i := 0; i < 5; i++ {
		host := &twoForms{outcomes: []error{logonFailure(), nil}}
		if err := guard.DoEither(context.Background(), host.logon, host.another); err != nil || host.sent != 2 {
			t.Fatalf("host %d: DoEither = %v after %d logon(s), want nil after 2", i, err, host.sent)
		}
	}
	if guard.Failures() != 0 || guard.Err() != nil {
		t.Errorf("%d failures, tripped: %v; hosts that took the second form are no rejections", guard.Failures(), guard.Err())
	}
}

// A wrong password is refused in both forms: two rejected logons, and both
// count.
func TestAuthGuard_BothFormsRefusedCountTwice(t *testing.T) {
	guard := NewAuthGuard(5)
	host := &twoForms{outcomes: []error{logonFailure(), logonFailure()}}
	if err := guard.DoEither(context.Background(), host.logon, host.another); !IsCredentialRejection(err) || host.sent != 2 {
		t.Fatalf("DoEither = %v after %d logon(s), want the rejection after 2", err, host.sent)
	}
	if guard.Failures() != 2 {
		t.Errorf("%d failures, want 2", guard.Failures())
	}
	// the place the host kept for its two forms is free again for the next
	// host, whatever came of them: here, and after a logon that broke off
	for _, host := range []func() error{
		func() error { return nil },
		func() error { panic("a logon that breaks off") },
		func() error { return nil },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		func() {
			defer func() { _ = recover() }()
			once := &twoForms{outcomes: []error{logonFailure(), nil}}
			if err := guard.DoEither(ctx, func() error {
				if err := once.logon(); err != nil {
					return err
				}
				return host()
			}, once.another); err != nil {
				t.Errorf("the next host: %v", err)
			}
		}()
		cancel()
	}

	// and they trip a guard that allows two
	guard = NewAuthGuard(2)
	host = &twoForms{outcomes: []error{logonFailure(), logonFailure()}}
	_ = guard.DoEither(context.Background(), host.logon, host.another)
	if !errors.Is(guard.Err(), ErrAuthLimitReached) {
		t.Errorf("guard.Err() = %v, want the limit", guard.Err())
	}
}

// The second form is one more logon that may be rejected. A guard that has
// no rejection left to spend does not send it, and the host keeps the error
// of the logon that was sent.
func TestAuthGuard_OtherFormNotSentPastTheLimit(t *testing.T) {
	guard := NewAuthGuard(1)
	host := &twoForms{outcomes: []error{logonFailure(), nil}}
	err := guard.DoEither(context.Background(), host.logon, host.another)
	if host.sent != 1 {
		t.Fatalf("%d logons sent, want 1: the limit is one rejected logon", host.sent)
	}
	if !IsCredentialRejection(err) || errors.Is(err, ErrAuthLimitReached) {
		t.Errorf("DoEither = %v, want the rejection the host gave", err)
	}
	if !errors.Is(guard.Err(), ErrAuthLimitReached) {
		t.Fatalf("guard.Err() = %v, want the limit", guard.Err())
	}
	// The password may be right: whoever reads "credentials rejected" is
	// told that a form of the logon was left unsent, and what sends it.
	if msg := guard.Err().Error(); !strings.Contains(msg, "older form") || !strings.Contains(msg, "--max-auth-failures of 2 or more") {
		t.Errorf("the limit's message must say that a form of the logon was not sent, and which limit sends it: %s", msg)
	}
	// only the host whose refusal was the last one has a form left unsent
	guard = NewAuthGuard(1)
	_ = guard.Do(context.Background(), logonFailure)
	other := &twoForms{outcomes: []error{logonFailure(), nil}}
	guard.formUnsent(other.outcomes[0])
	if msg := guard.Err().Error(); strings.Contains(msg, "older form") {
		t.Errorf("message of a limit another host reached: %s", msg)
	}

	// a limit reached by a host that has one form says nothing of the kind
	guard = NewAuthGuard(1)
	_ = guard.Do(context.Background(), logonFailure)
	if msg := guard.Err().Error(); strings.Contains(msg, "older form") {
		t.Errorf("message of an ordinary rejection: %s", msg)
	}
}

// No other form is asked for after a success, and none is sent when the
// host has none. There are two forms, not more: a host that keeps saying it
// has another is not logged on to for ever.
func TestAuthGuard_OtherFormOnlyAfterARefusal(t *testing.T) {
	guard := NewAuthGuard(0)
	asked := 0
	err := guard.DoEither(context.Background(), func() error { return nil }, func() bool { asked++; return true })
	if err != nil || asked != 0 {
		t.Errorf("DoEither = %v, asked %d time(s) for another form after a success", err, asked)
	}

	sent := 0
	err = guard.DoEither(context.Background(), func() error { sent++; return logonFailure() }, func() bool { return true })
	if !IsCredentialRejection(err) || sent != 2 {
		t.Errorf("DoEither = %v after %d logon(s), want the rejection after 2", err, sent)
	}

	sent = 0
	err = guard.DoEither(context.Background(), func() error { sent++; return logonFailure() }, func() bool { return false })
	if !IsCredentialRejection(err) || sent != 1 {
		t.Errorf("DoEither = %v after %d logon(s), want the rejection after 1", err, sent)
	}
}

// A refusal that was never counted cannot be taken back: once a logon has
// succeeded, a host with accounts of its own does not count.
func TestAuthGuard_UncountedRefusalIsNotTakenBack(t *testing.T) {
	guard := NewAuthGuard(5)
	if err := guard.Do(context.Background(), logonFailure); err == nil { // one that counts
		t.Fatal("want the rejection")
	}
	if err := guard.Do(context.Background(), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	foreign := &hostRejection{err: &StageError{Stage: StageAuth, Host: "10.0.0.9", Err: logonFailure()}}
	host := &twoForms{outcomes: []error{foreign, nil}}
	if err := guard.DoEither(context.Background(), host.logon, host.another); err != nil {
		t.Fatal(err)
	}
	if guard.Failures() != 1 {
		t.Errorf("%d failures, want the 1 that was counted before", guard.Failures())
	}
}

// Hosts whose logon may take two forms log on one after the other, both
// forms of one before the first of the next, whatever the limit and also
// when it is off. A refusal of the first form is a bad password to the
// server that keeps the accounts, until the second form is accepted and
// resets the count: several hosts that share such a server and were refused
// at the same time would lock the account out with the right password. And
// counted side by side, those refusals would stop a scan whose credentials
// are right.
func TestAuthGuard_HostsWithTwoFormsTakeTurns(t *testing.T) {
	for _, limit := range []int{0, 2} {
		guard := NewAuthGuard(limit)
		if err := guard.Do(context.Background(), func() error { return nil }); err != nil { // logons run side by side from here
			t.Fatal(err)
		}
		var inFlight, most, outstanding, worst atomic.Int64
		var wg sync.WaitGroup
		errs := make([]error, 12)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sent := 0
				errs[i] = guard.DoEither(context.Background(), func() error {
					sent++
					if n := inFlight.Add(1); n > most.Load() {
						most.Store(n)
					}
					defer inFlight.Add(-1)
					time.Sleep(2 * time.Millisecond)
					if sent == 1 {
						// the account's count of bad passwords, on a server all these hosts ask
						if n := outstanding.Add(1); n > worst.Load() {
							worst.Store(n)
						}
						return logonFailure()
					}
					outstanding.Store(0)
					return nil
				}, func() bool { return sent == 1 })
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("limit %d, host %d: %v", limit, i, err)
			}
		}
		if most.Load() != 1 || worst.Load() != 1 {
			t.Errorf("limit %d: %d logons at a time, %d bad passwords in a row; want 1 and 1", limit, most.Load(), worst.Load())
		}
		if guard.Failures() != 0 || guard.Err() != nil {
			t.Errorf("limit %d: %d failures, %v", limit, guard.Failures(), guard.Err())
		}
	}
}

// A logon that fails below SMB after the host refused the first form leaves
// the refusal as what the host said: it was counted, and it is the reason.
func TestAuthGuard_SecondFormLostOnTheWay(t *testing.T) {
	guard := NewAuthGuard(5)
	host := &twoForms{outcomes: []error{logonFailure(), io.ErrUnexpectedEOF}}
	err := guard.DoEither(context.Background(), host.logon, host.another)
	if !IsCredentialRejection(err) || host.sent != 2 || guard.Failures() != 1 {
		t.Errorf("DoEither = %v after %d logon(s), %d failure(s); want the refusal, 2 and 1", err, host.sent, guard.Failures())
	}
}

// A session that shows nothing about the credentials is no rejection, and
// it does not end the time in which logons go out one by one: a server that
// lets anybody in, without saying that it is as a guest, has not checked the
// password, and the next server may still refuse it.
func TestAuthGuard_UnprovenLogonDoesNotVerify(t *testing.T) {
	guard := NewAuthGuard(3)
	if err := guard.Do(context.Background(), func() error { return errUnprovenLogon }); err != nil {
		t.Fatalf("Do = %v; the logon succeeded", err)
	}
	if guard.Verified() || guard.Failures() != 0 {
		t.Errorf("verified %v, %d failures; want neither", guard.Verified(), guard.Failures())
	}
	// logons still go out one at a time
	var inFlight, most atomic.Int64
	errs := runConcurrently(6, guard, func() error {
		if n := inFlight.Add(1); n > most.Load() {
			most.Store(n)
		}
		defer inFlight.Add(-1)
		time.Sleep(2 * time.Millisecond)
		return errUnprovenLogon
	})
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if most.Load() != 1 {
		t.Errorf("%d logons at a time before any has shown the credentials to be right", most.Load())
	}
	// the second form that is taken shows as little, and still takes the
	// refusal of the first back
	host := &twoForms{outcomes: []error{logonFailure(), errUnprovenLogon}}
	if err := guard.DoEither(context.Background(), host.logon, host.another); err != nil || guard.Failures() != 0 || guard.Verified() {
		t.Errorf("DoEither = %v, %d failures, verified %v", err, guard.Failures(), guard.Verified())
	}
}

// Before any logon has succeeded, the host that is trying its two forms
// keeps its place for both: no other host's logon goes out between them, or
// next to the second. With a wrong password that would be one rejected logon
// more than the limit allows; with a right one, a host that was refused
// there could reach the limit and keep the second form from being sent.
func TestAuthGuard_NoLogonBetweenTheTwoForms(t *testing.T) {
	for round := 0; round < 100; round++ {
		guard := NewAuthGuard(2)
		var sent, inFlight, most atomic.Int64
		refused := func() error {
			sent.Add(1)
			if n := inFlight.Add(1); n > most.Load() {
				most.Store(n)
			}
			defer inFlight.Add(-1)
			time.Sleep(300 * time.Microsecond)
			return logonFailure()
		}
		started := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-started // the old host is at its first form
				_ = guard.Do(context.Background(), refused)
			}()
		}
		first := true
		err := guard.DoEither(context.Background(), func() error {
			if first {
				first = false
				close(started)
			}
			return refused()
		}, func() bool { return true })
		wg.Wait()
		if !IsCredentialRejection(err) || sent.Load() != 2 || most.Load() != 1 {
			t.Fatalf("round %d: %v; %d logons sent, %d at a time; want the old host's two, one after the other, and no more",
				round, err, sent.Load(), most.Load())
		}
	}
}

// The turn is for the moment between two forms, not for a server that never
// answers: after turnLimit the next host of the kind goes on, whatever the
// first is still waiting for.
func TestAuthGuard_TurnIsNotHeldForEver(t *testing.T) {
	guard := NewAuthGuard(0)
	guard.turnLimit = 50 * time.Millisecond
	hung := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- guard.DoEither(context.Background(), func() error { <-hung; return nil }, func() bool { return false })
	}()
	time.Sleep(10 * time.Millisecond) // the hung host has the turn
	start := time.Now()
	if err := guard.DoEither(context.Background(), func() error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("the next host waited %v behind one that does not answer", elapsed)
	}
	// The slow host gave its turn up once. When it comes back it does not
	// take the turn of the host that has it now.
	guard.turnLimit = time.Hour // the next host keeps its turn for as long as it is busy
	busy, entered := make(chan struct{}), make(chan struct{})
	next := make(chan error, 1)
	go func() {
		next <- guard.DoEither(context.Background(), func() error { close(entered); <-busy; return nil }, nil)
	}()
	<-entered
	close(hung)
	if err := <-done; err != nil {
		t.Errorf("the slow host: %v", err)
	}
	short, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := guard.DoEither(short, func() error { return nil }, nil); err == nil {
		t.Error("a third host got the turn while the second still had it")
	}
	close(busy)
	if err := <-next; err != nil {
		t.Error(err)
	}
	// and the turn is free in the end
	if err := guard.DoEither(context.Background(), func() error { return nil }, nil); err != nil || len(guard.turn) != 0 {
		t.Errorf("DoEither = %v with %d holder(s) of the turn left", err, len(guard.turn))
	}
}
