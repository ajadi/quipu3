// Package notesemantic keeps RAM-only multilingual vectors for the current
// heads of reported client notes in one owner's project. It is the optional
// semantic stage of reported-note search: it never decides visibility, never
// writes anything derived from note content to disk or logs, and never fetches
// a model. When no model can be opened, search stays exact-then-lexical.
package notesemantic

import (
	"context"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	StatusUnavailable = "unavailable"
	StatusWarming     = "warming"
	StatusActive      = "active"

	// MaxNotes bounds the vectors held for the project: 4,096 x 768 float32
	// (the installed GTE model, TASK-160) is about 12 MiB. Later heads stay
	// lexical-only.
	MaxNotes = 4096

	// The bundled model reads at most 512 tokens. Bounding the document
	// before tokenization keeps one inference cheap without changing what the
	// model can see of an ordinary note.
	maxDocumentBytes = 16 << 10

	idlePoll   = 30 * time.Second
	retryDelay = 5 * time.Second
)

// Embedder is the model contract used here. Both embedding calls return
// L2-normalized vectors of one fixed dimension.
type Embedder interface {
	EmbedDocument(context.Context, string) ([]float32, error)
	EmbedQuery(context.Context, string) ([]float32, error)
	Close() error
}

// Note is one current head. Text is empty when the source skipped hydration
// because known reported the evidence as already handled.
type Note struct {
	Evidence, Text string
}

// Source enumerates current heads in a stable order, one bounded page at a
// time, without holding any lock or transaction after it returns.
type Source interface {
	NotePage(ctx context.Context, after string, known func(evidence string) bool) (notes []Note, next string, err error)
}

// Index is safe for concurrent use. A nil *Index is valid and unavailable.
type Index struct {
	owner, project string
	open           func() (Embedder, error)
	source         Source

	// inference admits one model call at a time, for queries and backfill.
	inference sync.Mutex

	mu              sync.Mutex
	status          string
	startupFailure  string
	indexReadFailed bool
	atCapacity      bool
	queryFailed     bool
	embedder        Embedder
	closed          bool
	vectors         map[string][]float32
	failed          map[string]bool
	started         uint64
	completed       uint64
	changed         chan struct{}

	wake   chan struct{}
	cancel context.CancelFunc
	done   chan struct{}
}

// Start opens the model and fills the index in the background. The returned
// index reports StatusWarming until the first complete pass, and
// StatusUnavailable for good if open fails. Close stops it.
func Start(parent context.Context, owner, project string, open func() (Embedder, error), source Source) *Index {
	ctx, cancel := context.WithCancel(parent)
	x := &Index{
		owner: owner, project: project, open: open, source: source,
		status: StatusWarming, vectors: map[string][]float32{}, failed: map[string]bool{},
		changed: make(chan struct{}), wake: make(chan struct{}, 1), cancel: cancel, done: make(chan struct{}),
	}
	go x.run(ctx)
	return x
}

// Close stops the background fill and releases the model.
func (x *Index) Close() error {
	if x == nil {
		return nil
	}
	x.cancel()
	<-x.done
	x.inference.Lock()
	defer x.inference.Unlock()
	x.mu.Lock()
	embedder := x.embedder
	x.embedder, x.closed, x.vectors, x.failed = nil, true, map[string][]float32{}, map[string]bool{}
	if x.status != StatusUnavailable {
		x.status = StatusUnavailable
		x.startupFailure = "index_closed"
		x.broadcast()
	}
	x.mu.Unlock()
	if embedder != nil {
		return embedder.Close()
	}
	return nil
}

// Status is StatusUnavailable, StatusWarming or StatusActive.
func (x *Index) Status() string {
	if x == nil {
		return StatusUnavailable
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.status
}

// Wake requests a prompt fill pass, for example after a note was admitted.
func (x *Index) Wake() {
	if x == nil {
		return
	}
	select {
	case x.wake <- struct{}{}:
	default:
	}
}

// QueryVector embeds a search query. It reports false whenever no model is
// usable, so the caller keeps its lexical-only behavior.
func (x *Index) QueryVector(ctx context.Context, text string) ([]float32, bool) {
	if x == nil {
		return nil, false
	}
	x.inference.Lock()
	defer x.inference.Unlock()
	x.mu.Lock()
	embedder := x.embedder
	x.mu.Unlock()
	if embedder == nil {
		return nil, false
	}
	vector, err := embedder.EmbedQuery(ctx, text)
	usable := err == nil && len(vector) != 0
	if ctx.Err() == nil {
		x.mu.Lock()
		x.queryFailed = !usable
		x.mu.Unlock()
	}
	if !usable {
		return nil, false
	}
	return vector, true
}

// NoteVector returns the vector of a current head. Callers must look up only
// heads that already passed authorization; owner and project must match the
// index partition exactly. The returned slice is read-only.
func (x *Index) NoteVector(owner, project, evidence string) ([]float32, bool) {
	if x == nil || owner != x.owner || project != x.project {
		return nil, false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	vector, ok := x.vectors[evidence]
	return vector, ok
}

// Len reports how many heads currently have a vector.
func (x *Index) Len() int {
	if x == nil {
		return 0
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return len(x.vectors)
}

// Sync waits for a complete fill pass that starts after the call. It fails
// when the index is or becomes unavailable.
func (x *Index) Sync(ctx context.Context) error {
	if x == nil {
		return errUnavailable
	}
	x.mu.Lock()
	target := x.started + 1
	x.mu.Unlock()
	x.Wake()
	for {
		x.mu.Lock()
		completed, status, changed := x.completed, x.status, x.changed
		x.mu.Unlock()
		if completed >= target {
			return nil
		}
		if status == StatusUnavailable {
			return errUnavailable
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

type unavailableError struct{}

func (unavailableError) Error() string { return "semantic note index is unavailable" }

var errUnavailable error = unavailableError{}

// broadcast must be called with mu held.
func (x *Index) broadcast() {
	close(x.changed)
	x.changed = make(chan struct{})
}

func (x *Index) run(ctx context.Context) {
	defer close(x.done)
	var embedder Embedder
	var err error
	if x.open != nil && x.source != nil {
		embedder, err = x.open()
	}
	x.mu.Lock()
	if embedder == nil || err != nil || ctx.Err() != nil {
		x.status = StatusUnavailable
		x.startupFailure = startupReason(err)
		x.broadcast()
		x.mu.Unlock()
		if embedder != nil {
			_ = embedder.Close()
		}
		return
	}
	x.embedder = embedder
	x.mu.Unlock()
	for {
		err := x.pass(ctx)
		if ctx.Err() != nil {
			return
		}
		delay := idlePoll
		if err != nil {
			delay = retryDelay
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-x.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// pass enumerates all current heads, embeds new ones outside any source
// transaction, and then drops every entry that is no longer a current head:
// corrected, withdrawn, erased or otherwise invisible notes leave the index.
func (x *Index) pass(ctx context.Context) error {
	x.mu.Lock()
	x.started++
	x.mu.Unlock()
	seen := map[string]bool{}
	atCapacity := false
	// Existing vectors and failed heads need no hydration. Record whether
	// capacity skipped a new head, even when the pass later evicts old heads.
	known := func(evidence string) bool {
		x.mu.Lock()
		defer x.mu.Unlock()
		if _, ok := x.vectors[evidence]; ok || x.failed[evidence] {
			return true
		}
		if len(x.vectors) >= MaxNotes {
			atCapacity = true
			return true
		}
		return false
	}
	after := ""
	for {
		notes, next, err := x.source.NotePage(ctx, after, known)
		if err != nil {
			if ctx.Err() == nil {
				x.mu.Lock()
				x.indexReadFailed = true
				x.broadcast()
				x.mu.Unlock()
			}
			return err
		}
		for _, note := range notes {
			seen[note.Evidence] = true
			if note.Text == "" || known(note.Evidence) {
				continue
			}
			vector, err := x.embedDocument(ctx, note.Text)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			x.mu.Lock()
			if err != nil || len(vector) == 0 {
				x.failed[note.Evidence] = true
			} else if len(x.vectors) < MaxNotes {
				x.vectors[note.Evidence] = vector
			}
			x.mu.Unlock()
		}
		if next == "" {
			break
		}
		after = next
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for evidence := range x.vectors {
		if !seen[evidence] {
			delete(x.vectors, evidence)
		}
	}
	for evidence := range x.failed {
		if !seen[evidence] {
			delete(x.failed, evidence)
		}
	}
	x.atCapacity = atCapacity
	x.indexReadFailed = false
	x.completed++
	if x.status == StatusWarming {
		x.status = StatusActive
	}
	x.broadcast()
	return nil
}

func (x *Index) embedDocument(ctx context.Context, text string) ([]float32, error) {
	if len(text) > maxDocumentBytes {
		cut := maxDocumentBytes
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut]
	}
	x.inference.Lock()
	defer x.inference.Unlock()
	x.mu.Lock()
	embedder := x.embedder
	x.mu.Unlock()
	if embedder == nil {
		return nil, errUnavailable
	}
	return embedder.EmbedDocument(ctx, text)
}
