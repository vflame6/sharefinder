package scanner

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// AuthGuard keeps a scan with wrong credentials from locking accounts out.
//
// Until one logon has succeeded, logons are sent one at a time, so a wrong
// password reaches a single target instead of every target the workers hold.
// After a success they run in parallel. Every rejected logon is counted; once
// the count reaches the limit, the guard trips: logons that have not been sent
// fail with ErrAuthLimitReached and Done is closed so the scan can stop.
type AuthGuard struct {
	max int

	mu       sync.Mutex
	verified bool          // a logon succeeded: no more serialisation
	probing  bool          // a logon is in flight before verification
	failures int           // rejected logons sent
	tripped  error         // set once failures reach max
	changed  chan struct{} // closed and replaced on every state change
	done     chan struct{} // closed when the guard trips
	// turn is held by the one host whose logon may take two forms, for
	// turnLimit at most: see DoEither
	turn      chan struct{}
	turnLimit time.Duration
}

// NewAuthGuard returns a guard that trips after maxFailures rejected logons.
// maxFailures <= 0 disables it: logons are neither serialised nor limited.
func NewAuthGuard(maxFailures int) *AuthGuard {
	return &AuthGuard{
		max:     maxFailures,
		changed: make(chan struct{}),
		done:    make(chan struct{}),
		turn:    make(chan struct{}, 1),

		turnLimit: turnLimit,
	}
}

// Do runs logon under the guard and returns its error, or an error wrapping
// ErrAuthLimitReached when the guard has tripped before logon was sent, or the
// context's cause when ctx ends while waiting for the probe logon.
func (g *AuthGuard) Do(ctx context.Context, logon func() error) error {
	probe, err := g.acquire(ctx)
	if err != nil {
		return err
	}
	_, err = g.attempt(probe, logon)
	return err
}

// DoEither is Do for a host that may take the credentials in a second form
// after it refused the first, and does not say which it takes: a server from
// before NTLMSSP (see smb1Conn.nextAnswer). When logon fails and another
// reports that a form is left, logon runs once more to send it.
//
// The second logon is one more that may be rejected, so it goes through the
// guard like the first: it is not sent once the limit is reached, and a wrong
// password counts twice. When the host accepts it, the first refusal was of
// the form: the logon that followed has reset the account's count of bad
// passwords, and the refusal leaves the guard's count as well.
//
// Such hosts log on one after the other, whatever the limit, and also when a
// logon has succeeded and the others run side by side. Until its second form
// is accepted, the refusal of the first is a bad password to whoever keeps
// the account. Hosts that share that keeper and were refused together would
// lock the account out with the right password, and their refusals, counted
// together, would stop a scan whose credentials are right. For the same
// reason the host that probes, before any logon has succeeded, keeps its
// place for both forms: no other host's logon goes out between them.
func (g *AuthGuard) DoEither(ctx context.Context, logon func() error, another func() bool) error {
	select {
	case g.turn <- struct{}{}:
	case <-g.done:
		return g.Err()
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	// The turn is for the moment between two forms, not for a server that
	// never answers: after turnLimit the next host goes on.
	var once sync.Once
	giveBack := func() { once.Do(func() { <-g.turn }) }
	limit := time.AfterFunc(g.turnLimit, giveBack)
	defer func() {
		limit.Stop()
		giveBack()
	}()

	probe, err := g.acquire(ctx)
	if err != nil {
		return err
	}
	defer g.release(probe)
	counted, err := g.attempt(false, logon)
	if err == nil || another == nil || !another() {
		return err
	}
	if g.Err() != nil {
		// the limit is reached: the other form is not sent, and what the
		// host said to the first says more than the limit does
		g.formUnsent(err)
		return err
	}
	_, second := g.attempt(false, logon)
	switch {
	case second == nil:
		if counted {
			g.uncount()
		}
	case !IsCredentialRejection(second):
		// lost on the way: the refusal is what the host said, and it counted
		return err
	}
	return second
}

// formUnsent notes that the logon whose rejection tripped the guard had a
// second form, which the limit kept from being sent: the message of the
// limit then says so, as the password may be right.
func (g *AuthGuard) formUnsent(rejection error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if limit, ok := g.tripped.(*authLimitError); ok && errors.Is(limit.last, rejection) {
		limit.formUnsent.Store(true)
	}
}

// turnLimit is how long a host keeps the turn of DoEither at most.
const turnLimit = time.Minute

// acquire waits until a logon may be sent and reports whether it is the
// probe, the one logon that is out before any has succeeded: its slot is
// given back by attempt or by release. The error is the guard's when it has
// tripped, or the context's cause.
func (g *AuthGuard) acquire(ctx context.Context) (probe bool, err error) {
	if g.max <= 0 {
		return false, nil
	}
	for {
		g.mu.Lock()
		if g.tripped != nil {
			err := g.tripped
			g.mu.Unlock()
			return false, err
		}
		if g.verified || !g.probing {
			probe := !g.verified
			if probe {
				g.probing = true
			}
			g.mu.Unlock()
			return probe, nil
		}
		wait := g.changed
		g.mu.Unlock()

		select {
		case <-ctx.Done():
			return false, context.Cause(ctx)
		case <-wait:
		}
	}
}

// release gives the probe's slot back.
func (g *AuthGuard) release(probe bool) {
	if !probe {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.probing = false
	close(g.changed)
	g.changed = make(chan struct{})
}

// errLogonAborted is the outcome of a logon that panicked: neither a
// success nor a rejection.
var errLogonAborted = errors.New("the logon did not finish")

// errUnprovenLogon is what a logon returns to the guard when the server
// accepted it without showing that it checked the credentials. Do returns
// nil for it: the session is there. But the guard has learnt nothing: the
// logon is no rejection, and it does not end the time in which logons go
// out one at a time, as the next server may still refuse the password.
var errUnprovenLogon = errors.New("the logon shows nothing about the credentials")

// attempt runs logon and records its outcome, also when it panics: the scan
// contains a panic and goes on, and the logons that wait for this one must
// not wait for ever. release gives the probe's slot back with the outcome;
// a caller that keeps the slot for another logon passes false. It reports
// whether the logon counted as rejected.
func (g *AuthGuard) attempt(release bool, logon func() error) (bool, error) {
	finished := false
	defer func() {
		if !finished {
			g.record(release, errLogonAborted)
		}
	}()
	err := logon()
	finished = true
	if errors.Is(err, errUnprovenLogon) {
		g.record(release, errLogonAborted) // neither a success nor a rejection
		return false, nil
	}
	return g.record(release, err), err
}

// record updates the guard with the outcome of one logon and reports whether
// it counted as rejected.
func (g *AuthGuard) record(release bool, err error) (counted bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if release {
		g.probing = false
	}
	switch {
	case err == nil:
		g.verified = true
	case IsCredentialRejection(err):
		var hostOnly *hostRejection
		if g.verified && errors.As(err, &hostOnly) {
			// the credentials work; this host just does not know the account
			break
		}
		counted = true
		g.failures++
		if g.max > 0 && g.failures >= g.max && g.tripped == nil {
			g.tripped = &authLimitError{failures: g.failures, max: g.max, last: err}
			close(g.done)
		}
	}
	close(g.changed)
	g.changed = make(chan struct{})
	return counted
}

// uncount takes one rejected logon out of the count: see DoEither. A guard
// that has tripped stays tripped.
func (g *AuthGuard) uncount() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failures > 0 && g.tripped == nil {
		g.failures--
	}
}

// Max is the number of rejected logons that trips the guard; 0 for none.
func (g *AuthGuard) Max() int { return g.max }

// Done is closed when the guard trips.
func (g *AuthGuard) Done() <-chan struct{} { return g.done }

// Err returns the error the guard tripped with, or nil.
func (g *AuthGuard) Err() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.tripped
}

// authLimitError explains why the scan stopped.
type authLimitError struct {
	failures, max int
	last          error
	// formUnsent: the host of last may take the logon in a second form,
	// which was not sent
	formUnsent atomic.Bool
}

func (e *authLimitError) Error() string {
	host, reason := "a target", e.last.Error()
	var se *StageError
	if errors.As(e.last, &se) {
		host, reason = se.Host, se.Err.Error()
	}
	msg := fmt.Sprintf("stopping: credentials rejected by %s (%s); %d failed logon(s) sent, --max-auth-failures=%d", host, reason, e.failures, e.max)
	if e.formUnsent.Load() {
		msg += fmt.Sprintf("; %s is from before NTLMSSP and may know only an older form of the logon, which was not sent: it takes a --max-auth-failures of %d or more", host, e.max+1)
	}
	return msg
}

func (e *authLimitError) Unwrap() []error { return []error{ErrAuthLimitReached, e.last} }
