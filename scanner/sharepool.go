package scanner

import (
	"context"
	"fmt"
	"sync"

	"github.com/jfjallid/go-smb/smb"
	"github.com/vflame6/sharefinder/logger"
)

// slots bounds the SMB connections in use at once (--threads): a host worker
// holds one, and each extra connection that lists shares of a host holds one.
type slots chan struct{}

// acquire waits for a free slot until stop is closed or ctx is done; a nil
// slots has none.
func (sl slots) acquire(ctx context.Context, stop <-chan struct{}) bool {
	if sl == nil {
		return false
	}
	select {
	case sl <- struct{}{}:
		return true
	case <-stop:
		return false
	case <-ctx.Done():
		return false
	}
}

func (sl slots) release() { <-sl }

// shareJob is one share to list.
type shareJob struct {
	host  *Host
	share *Share
}

// shareConn is an SMB connection that lists shares.
type shareConn interface {
	WalkShare(ctx context.Context, share string, lim ListLimits, recurse bool,
		emit func(dir smb.SharedFile, depth int, entries []smb.SharedFile),
		onErr func(dir string, err error)) (walkStats, error)
	Close()
}

// listShares lists the shares of h and then finishes the host. The first
// connection, whose slot the host worker holds, takes jobs at once; up to
// --max-conns-per-host - 1 more connections are opened with open as slots
// free up while jobs remain, so a large host listed late in a busy scan
// still gets them, and the scan never exceeds --threads connections.
// Without open the first connection does all the work.
// Every job is finished, also after Ctrl+C (as partial).
func (s *Scanner) listShares(ctx context.Context, h *Host, jobs []shareJob, first shareConn, open func(context.Context) (shareConn, error)) {
	o := s.Options
	sink := s.sink()
	limits := ListLimits{MaxDepth: o.Depth, FollowLinks: o.FollowLinks, MaxFiles: o.MaxFiles}

	var mu sync.Mutex
	next := 0
	drained := make(chan struct{}) // closed when the last job is taken
	take := func() (shareJob, bool) {
		mu.Lock()
		defer mu.Unlock()
		if next == len(jobs) {
			return shareJob{}, false
		}
		next++
		if next == len(jobs) {
			close(drained)
		}
		return jobs[next-1], true
	}
	remaining := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return next < len(jobs)
	}
	work := func(conn shareConn) {
		for job, ok := take(); ok; job, ok = take() {
			switch {
			case ctx.Err() != nil:
				job.share.Partial = true
			case connectionGone(conn):
				// said once already, when it happened
				job.share.ListError = "the connection to the host was lost"
			default:
				s.listContained(ctx, conn, sink, h, job.share, limits)
			}
			sink.ShareFinished(h, job.share)
			s.Stats.Shares.Add(1)
		}
	}

	extra := min(o.MaxConnsPerHost, len(jobs)) - 1
	if open == nil {
		extra = 0
	}
	var wg sync.WaitGroup
	for range extra {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					reportPanic(h.IP, r)
				}
			}()
			if !s.slots.acquire(ctx, drained) {
				return
			}
			defer s.slots.release()
			if !remaining() {
				return
			}
			conn, err := open(ctx)
			if err != nil {
				if ctx.Err() == nil {
					logger.Debugf("Listing %s over one connection less: %v", h.IP, err)
				}
				return
			}
			defer conn.Close()
			work(conn)
		}()
	}
	work(first)
	wg.Wait()
	sink.HostFinished(h)
}

// listContained lists one share. A panic in the listing costs that listing:
// the share keeps what was listed so far and says why there is no more.
func (s *Scanner) listContained(ctx context.Context, conn shareConn, sink Sink, h *Host, share *Share, limits ListLimits) {
	defer func() {
		if r := recover(); r != nil {
			share.ListError = fmt.Sprintf("the listing broke off: %v", r)
			reportPanic(h.IP+`\`+printable(share.ShareName), r)
		}
	}()
	listShare(ctx, conn, sink, h, share, limits, s.Options.Recurse, &s.Stats.Files)
}
