package scanner

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"

	"github.com/vflame6/sharefinder/logger"
)

// Producer sends scan targets to out. It must return when ctx is done.
type Producer func(ctx context.Context, out chan<- DNHost) error

// Run enumerates every target the producer sends with s.Threads workers.
//
// When ctx is cancelled (Ctrl+C) every connection the dialer handed out is
// closed, so in-flight hosts fail at once instead of being waited for; workers
// stop taking new targets and Run returns the cancellation cause. A producer
// error, or the AuthGuard tripping, stops the run the same way and is returned.
func (s *Scanner) Run(ctx context.Context, produce Producer) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// Registered after cancel so it is unregistered first: a run that ends
	// normally must not close the dialer for later phases.
	stop := context.AfterFunc(ctx, s.Options.Dialer.CloseAll)
	defer stop()

	// Too many rejected logons stop the whole run, not only the host; in a
	// matrix each user has a guard of its own.
	guards := []*AuthGuard{s.Options.AuthGuard}
	for _, id := range s.Options.Matrix {
		guards = append(guards, id.Guard)
	}
	for _, guard := range guards {
		if guard == nil {
			continue
		}
		go func() {
			select {
			case <-guard.Done():
				cancel(guard.Err())
			case <-ctx.Done():
			}
		}()
	}

	if s.Options.Progress {
		stopProgress := s.startProgress()
		defer stopProgress()
	}

	// producer -> discovery sweep (its own pool) -> SMB workers; with
	// --disable-discovery every target goes straight to an SMB worker
	targets := make(chan DNHost, 256)
	queue, enumerate := (<-chan DNHost)(targets), s.processHost
	sweepDone := make(chan struct{})
	if s.Options.Discovery.Enabled {
		live := make(chan DNHost, 256)
		queue, enumerate = live, s.enumerateHost // the sweep admitted them
		go func() {
			defer close(sweepDone)
			s.sweep(ctx, targets, live)
			close(live)
		}()
	} else {
		close(sweepDone)
	}

	// each host worker holds a slot while it works; extra connections that
	// list a host's shares in parallel take free slots
	s.slots = make(slots, max(s.Threads, 1))
	var wg sync.WaitGroup
	for i := 0; i < s.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.worker(ctx, queue, enumerate)
		}()
	}

	err := produce(ctx, targets)
	if err != nil && ctx.Err() == nil {
		cancel(err)
	}
	close(targets)
	wg.Wait()
	<-sweepDone

	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	// a guard that tripped on the last logon of the run: the workers were
	// done before its cancellation arrived
	for _, guard := range guards {
		if guard != nil && guard.Err() != nil {
			return guard.Err()
		}
	}
	return err
}

// worker enumerates hosts from queue until it is drained or ctx is done.
func (s *Scanner) worker(ctx context.Context, queue <-chan DNHost, enumerate func(context.Context, DNHost)) {
	for {
		select {
		case <-ctx.Done():
			return
		case host, ok := <-queue:
			if !ok {
				return
			}
			select {
			case s.slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			s.contained(ctx, host, enumerate)
			s.slots.release()
		}
	}
}

// contained runs the scan of one host. A panic in it ends that host's scan
// and is reported, and the scan goes on: the protocol libraries read
// whatever a server sends, and one reply that breaks them must not cost the
// hosts that are left.
func (s *Scanner) contained(ctx context.Context, host DNHost, enumerate func(context.Context, DNHost)) {
	defer func() {
		if r := recover(); r != nil {
			s.Stats.Failed.Add(1)
			reportPanic(host.Address(), r)
		}
	}()
	enumerate(ctx, host)
}

// reportPanic says where a scan broke off with a panic. It is a bug, in
// sharefinder or in a library, and is never kept quiet: what the scan shows
// for that place is less than there is.
func reportPanic(where string, r any) {
	logger.Error(fmt.Errorf("%s: the scan broke off here, which is a bug worth reporting: %v", where, r))
	logger.Debugf("%s: %s", where, debug.Stack())
}
