package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/cli"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/store"
)

// The shared host's snapshot, over the existing private live-owner channel.
// The host - the one process that owns the store - writes the copy to a new
// private file in the local owner root and returns only its location and
// metadata; the calling command moves it to its destination, so no other
// process ever reads or copies the store.
//
// Every request on the channel is bounded to 10 seconds, which a copy of a
// large store (up to the 1 GiB snapshot cap) can exceed. The copy therefore
// runs as one background job of the host under the host's own authority, and
// the channel carries three metadata-only requests about it, each as bounded
// as every other request:
//
//	snapshot-begin           starts the job and returns its ticket
//	snapshot-status TICKET   running, or the finished receipt
//	snapshot-cancel TICKET   cancels it
//
// The job is bounded (snapshotJobLimit), cancellable (the command line cancels
// it when it is interrupted; the host's shutdown cancels it) and alone: at most
// one job exists, the newest begin supersedes a running one (a command killed
// mid-copy must be repeatable at once; the superseded command's next status
// request finds no job and it reports that), a job whose command line stopped
// polling for snapshotAbandonAfter is cancelled, and a finished job's
// unclaimed copy is removed when the next begins. The legacy single request
// snapshot-file, bounded to the 10-second request, stays for a command line
// that is older than its host.

// snapshotJobLimit bounds one copy: far above what a 1 GiB store needs on
// the supported disks, so only a stuck copy reaches it.
const snapshotJobLimit = 10 * time.Minute

// snapshotPollEvery spaces the status requests of a waiting command line.
const snapshotPollEvery = 250 * time.Millisecond

// snapshotAbandonAfter is how long a running job may go without a status
// request before the host concludes its command line is gone and cancels it.
// Far above the poll spacing and the 10-second request bound.
var snapshotAbandonAfter = 30 * time.Second

// snapshotSupersedeWait bounds how long a new begin waits for the job it
// supersedes to stop; a cancelled copy stops at once.
const snapshotSupersedeWait = 8 * time.Second

// SnapshotCommand asks the running shared host, over the private live-owner
// channel, to mint a snapshot of its store, and waits for it: a background job
// of the host, polled with bounded requests and cancelled if ctx ends first.
// The receipt frame written to out is the host's: status "minted", the file
// in the local owner root and the snapshot facts.
func SnapshotCommand(ctx context.Context, project, database string, out io.Writer) error {
	var begun bytes.Buffer
	if err := callLive(ctx, project, database, []string{"snapshot-begin"}, &begun); err != nil {
		var typed *domain.Error
		if errors.As(err, &typed) && typed.Code == "invalid_argument" {
			// A host that predates the job protocol: its one request, bounded to 10 s.
			return callLive(ctx, project, database, []string{"snapshot-file"}, out)
		}
		if errors.As(err, &typed) && typed.Code == "not_available" && typed.Message == "local owner request refused" {
			// The channel carries codes only.
			return domain.Fail("not_available", "the shared host did not start the snapshot; the previous one is still stopping: try again in a moment")
		}
		return err
	}
	var ticket struct {
		Status string `json:"status"`
		Ticket string `json:"ticket"`
		Limit  int    `json:"limit_seconds"`
	}
	if json.Unmarshal(bytes.TrimSpace(begun.Bytes()), &ticket) != nil || ticket.Status != "started" || domain.ValidateID(ticket.Ticket) != nil {
		return domain.Fail("not_available", "the shared host's snapshot ticket is not valid; its outcome is unknown")
	}
	deadline := time.NewTimer(snapshotJobLimit + 30*time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(snapshotPollEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			snapshotCancelBestEffort(project, database, ticket.Ticket)
			return domain.Fail("not_available", "the snapshot was cancelled")
		case <-deadline.C:
			snapshotCancelBestEffort(project, database, ticket.Ticket)
			return domain.Fail("not_available", "the snapshot did not finish within its limit and was cancelled")
		case <-tick.C:
		}
		// A tick and the end of ctx can be ready together (select picks either):
		// an interrupted command never polls again, it cancels.
		if ctx.Err() != nil {
			snapshotCancelBestEffort(project, database, ticket.Ticket)
			return domain.Fail("not_available", "the snapshot was cancelled")
		}
		var status bytes.Buffer
		if err := callLive(ctx, project, database, []string{"snapshot-status", ticket.Ticket}, &status); err != nil {
			if ctx.Err() != nil {
				// Interrupted while the poll was being sent: the job is still
				// running, so cancel it now instead of leaving it to be
				// abandoned after snapshotAbandonAfter.
				snapshotCancelBestEffort(project, database, ticket.Ticket)
				return domain.Fail("not_available", "the snapshot was cancelled")
			}
			var typed *domain.Error
			if errors.As(err, &typed) && typed.Code == "not_found" {
				return domain.Fail("not_available", "the shared host no longer has this snapshot (a newer snapshot request replaced it, or the host restarted): run the command again")
			}
			return err
		}
		var frame struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(bytes.TrimSpace(status.Bytes()), &frame) != nil {
			return domain.Fail("not_available", "the shared host's snapshot status is not valid; its outcome is unknown")
		}
		switch frame.Status {
		case "running":
		case "minted":
			_, err := out.Write(status.Bytes())
			return err
		default:
			return domain.Fail("not_available", "the shared host's snapshot status is not valid; its outcome is unknown")
		}
	}
}

func snapshotCancelBestEffort(project, database, ticket string) {
	ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	_ = callLive(ctx, project, database, []string{"snapshot-cancel", ticket}, io.Discard)
}

// mintSnapshot makes the host's copy; tests replace it to drive the job
// protocol with a copy that takes as long as they choose.
var mintSnapshot = func(ctx context.Context, owner *cli.ServerOwner, path string) (domain.SoloSnapshotFacts, error) {
	return owner.Service.MintSoloSnapshotFile(ctx, owner.Project, path)
}

// snapshotJob is the one background copy of the host.
type snapshotJob struct {
	ticket string
	path   string
	cancel context.CancelFunc
	done   chan struct{}
	start  time.Time
	// polled is the last time the job's command line asked about it (unix ns).
	polled atomic.Int64
	// facts and err are written before done closes and read after.
	facts domain.SoloSnapshotFacts
	err   error
}

func (j *snapshotJob) finished() bool {
	select {
	case <-j.done:
		return true
	default:
		return false
	}
}

// snapshotJobs holds the host's snapshot job.
type snapshotJobs struct {
	mu      sync.Mutex
	current *snapshotJob
}

// begin starts the job for a copy to a new file in root, bounded by limit and
// by serving, the host's lifetime. A running previous job is superseded: it is
// cancelled and awaited; a finished one's unclaimed copy is removed.
func (s *snapshotJobs) begin(serving context.Context, root string, limit time.Duration, mint func(context.Context, string) (domain.SoloSnapshotFacts, error)) (*snapshotJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != nil {
		if !s.current.finished() {
			s.current.cancel()
			select {
			case <-s.current.done:
			case <-time.After(snapshotSupersedeWait):
				return nil, domain.Fail("not_available", "the previous snapshot is still stopping")
			}
		}
		s.release()
	}
	store.SweepSoloSnapshotMints(root)
	id, err := api.NewID()
	if err != nil {
		return nil, err
	}
	ticket, err := api.NewID()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(serving, limit)
	job := &snapshotJob{ticket: ticket, path: filepath.Join(root, "snapshot-"+id+".db"), cancel: cancel, done: make(chan struct{}), start: time.Now()}
	job.polled.Store(time.Now().UnixNano())
	s.current = job
	// A command line that stops polling is gone; its copy is cancelled.
	go func() {
		tick := time.NewTicker(max(snapshotAbandonAfter/4, 10*time.Millisecond))
		defer tick.Stop()
		for {
			select {
			case <-job.done:
				return
			case <-tick.C:
				if time.Since(time.Unix(0, job.polled.Load())) > snapshotAbandonAfter {
					job.cancel()
					return
				}
			}
		}
	}()
	go func() {
		defer close(job.done)
		defer cancel()
		job.facts, job.err = mint(ctx, job.path)
		if job.err == nil && ctx.Err() != nil {
			// Cancelled after the copy was published: nobody wants it.
			job.err = ctx.Err()
			_ = store.RemoveSoloSnapshotCopy(job.path, job.facts.Bytes, job.facts.SHA256)
		}
	}()
	return job, nil
}

// release forgets the finished current job and removes its copy if the
// command line never moved it. Callers hold s.mu.
func (s *snapshotJobs) release() {
	job := s.current
	s.current = nil
	if job != nil && job.err == nil {
		_ = store.RemoveSoloSnapshotCopy(job.path, job.facts.Bytes, job.facts.SHA256)
	}
}

// find returns the current job when ticket names it.
func (s *snapshotJobs) find(ticket string) (*snapshotJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.current.ticket != ticket {
		return nil, domain.Fail("not_found", "no snapshot job has that ticket")
	}
	s.current.polled.Store(time.Now().UnixNano())
	return s.current, nil
}

// stop cancels the job, if any, and waits for it to end (the copy aborts at
// once), so that the store it reads is not closed under it.
func (s *snapshotJobs) stop() {
	s.mu.Lock()
	job := s.current
	s.mu.Unlock()
	if job != nil {
		job.cancel()
		<-job.done
	}
}

// snapshotControl serves the snapshot requests of the owner channel. serving
// is the host's lifetime context, which the job outlives the request by.
func snapshotControl(ctx, serving context.Context, args []string, out io.Writer, owner *cli.ServerOwner, jobs *snapshotJobs) error {
	if owner == nil || len(args) == 0 {
		return domain.Invalid("a snapshot requires the running project owner")
	}
	principal, err := store.LocalPrincipal()
	if err != nil {
		return err
	}
	if err = owner.Store.VerifyLocalOwner(principal); err != nil {
		return err
	}
	root, err := store.LocalOwnerRoot()
	if err != nil {
		return err
	}
	switch args[0] {
	case "snapshot-file":
		if len(args) != 1 {
			return domain.Invalid("a snapshot requires the running project owner")
		}
		// A command line that predates the job protocol: one bounded request.
		store.SweepSoloSnapshotMints(root)
		id, err := api.NewID()
		if err != nil {
			return err
		}
		path := filepath.Join(root, "snapshot-"+id+".db")
		facts, err := mintSnapshot(ctx, owner, path)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"status": "minted", "file": path, "snapshot": facts})
	case "snapshot-begin":
		if len(args) != 1 || jobs == nil {
			return domain.Invalid("a snapshot requires the running project owner")
		}
		job, err := jobs.begin(serving, root, snapshotJobLimit, func(ctx context.Context, path string) (domain.SoloSnapshotFacts, error) {
			return mintSnapshot(ctx, owner, path)
		})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"status": "started", "ticket": job.ticket, "limit_seconds": int(snapshotJobLimit / time.Second)})
	case "snapshot-status", "snapshot-cancel":
		if len(args) != 2 || jobs == nil || domain.ValidateID(args[1]) != nil {
			return domain.Invalid("a snapshot ticket is required")
		}
		job, err := jobs.find(args[1])
		if err != nil {
			return err
		}
		if args[0] == "snapshot-cancel" {
			job.cancel()
			select {
			case <-job.done:
			case <-ctx.Done():
				return domain.Fail("not_available", "the snapshot is still stopping")
			}
			jobs.mu.Lock()
			if jobs.current == job {
				jobs.release()
			}
			jobs.mu.Unlock()
			return json.NewEncoder(out).Encode(map[string]any{"status": "cancelled"})
		}
		if !job.finished() {
			return json.NewEncoder(out).Encode(map[string]any{"status": "running", "elapsed_ms": time.Since(job.start).Milliseconds()})
		}
		if job.err != nil {
			return job.err
		}
		return json.NewEncoder(out).Encode(map[string]any{"status": "minted", "file": job.path, "snapshot": job.facts})
	}
	return domain.Invalid("unknown snapshot request")
}
