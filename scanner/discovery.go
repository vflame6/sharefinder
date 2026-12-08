package scanner

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/vflame6/sharefinder/logger"
)

// SweepConfig configures the discovery sweep: a TCP connect to the SMB port
// of every target, with its own large pool and short timeout, so that only
// hosts that answer wait for an SMB worker.
type SweepConfig struct {
	Enabled bool          // unless --disable-discovery
	Threads int           // --discovery-threads
	Timeout time.Duration // --connect-timeout
}

// sweep admits the targets from in (resolution, --exclude-hosts, duplicates)
// and sends those that accept a TCP connection on the SMB port to out. It
// returns when in is drained or ctx is done; it does not close out.
func (s *Scanner) sweep(ctx context.Context, in <-chan DNHost, out chan<- DNHost) {
	threads := max(s.Options.Discovery.Threads, 1)
	var wg sync.WaitGroup
	for range threads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case target, ok := <-in:
					if !ok {
						return
					}
					host, ok := s.admit(ctx, target)
					if !ok {
						continue
					}
					if !s.responds(ctx, host) {
						s.Stats.Done.Add(1)
						continue
					}
					select {
					case out <- host:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	wg.Wait()
}

// responds reports whether host accepts a TCP connection on the SMB port,
// or failing that on the port of the NetBIOS session service (see
// firstToAnswer). Where it answered is where the scan connects to it.
func (s *Scanner) responds(ctx context.Context, host DNHost) bool {
	o := s.Options
	// What a host is given to answer in, on both ports together:
	// --connect-timeout, or the dialer's own connect timeout when that is
	// the shorter, which would end the first probe and leave the second to
	// start late.
	timeout := o.Discovery.Timeout
	if own := o.Dialer.ConnectTimeout(); own > 0 && (timeout <= 0 || own < timeout) {
		timeout = own
	}
	dialCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	probe := func(ctx context.Context, port int) error {
		conn, err := o.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(host.Address(), strconv.Itoa(port)))
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	// The session port is asked after half of that time: a host that is
	// there has answered on the port of SMB by then, also through a slow
	// proxy, for which the timeout is raised; the session port keeps the
	// other half.
	port, err := firstToAnswer(dialCtx, probe, o.SmbPort, o.sessionPort(), timeout/2)
	if err != nil {
		if ctx.Err() == nil {
			reportHostError(host.Address(), err)
		}
		return false
	}
	if port == o.SmbPort {
		o.Dialer.found(host.Address(), placeSMBPort)
	} else {
		o.Dialer.found(host.Address(), placeSessionPort)
		logger.Debugf("%s does not answer on port %d but on %d: scanning it there", host.Address(), o.SmbPort, port)
	}
	return true
}

// firstToAnswer finds the port a host is scanned on: primary, the port of
// SMB, when it answers, and fallback when only that one does. dial tries a
// port; the error returned when neither answers is the primary's.
//
// fallback is not tried while primary may still answer in good time: a host
// that answers on the port of SMB sees nothing on the other. It is tried at
// once when primary refuses, and after delay when primary is silent, the two
// then waiting side by side, so that an address where nothing answers costs
// one timeout and not two. A fallback of 0 is no port.
func firstToAnswer(ctx context.Context, dial func(ctx context.Context, port int) error, primary, fallback int, delay time.Duration) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // the attempt that lost
	first := make(chan error, 1)
	go func() { first <- dial(ctx, primary) }()
	if fallback == 0 {
		if err := <-first; err != nil {
			return 0, err
		}
		return primary, nil
	}

	var second chan error
	try := func() {
		second = make(chan error, 1)
		go func() { second <- dial(ctx, fallback) }()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	var primaryErr error
	primaryDone, tried, fallbackDone, fallbackAnswers := false, false, false, false
	for !primaryDone || !fallbackDone {
		select {
		case err := <-first:
			if err == nil {
				return primary, nil
			}
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				// this machine is out of sockets, which says nothing of
				// the host: it is not looked for elsewhere on that account
				return 0, err
			}
			primaryErr, primaryDone, first = err, true, nil
		case <-timer.C:
		case err := <-second:
			fallbackDone, fallbackAnswers, second = true, err == nil, nil
		}
		if !tried {
			tried = true
			try()
		}
	}
	if fallbackAnswers {
		return fallback, nil
	}
	return 0, primaryErr
}
