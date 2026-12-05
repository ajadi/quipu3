package api

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// MeaningModel is a trusted local embedding model. Composition opens it from
// pinned local files; it never downloads. Both embedding calls return
// L2-normalized vectors of Identity().Dimensions.
type MeaningModel interface {
	Identity() domain.EmbeddingIdentity
	EmbedDocument(context.Context, string) ([]float32, error)
	EmbedQuery(context.Context, string) ([]float32, error)
	Close() error
}

// MeaningSearchConfiguration adds search by meaning to local search. Open is
// called once, by RunMeaningWorker, outside every request. Project is the
// served project scope whose memories the worker embeds as the local owner.
// Unavailable, which may be nil, is told once, without content, why search by
// meaning is off.
type MeaningSearchConfiguration struct {
	Open        func() (MeaningModel, error)
	Project     string
	Unavailable func(note string)
}

type meaningRepository interface {
	ResolveMeaningGeneration(context.Context, string, domain.EmbeddingIdentity, bool) (domain.EmbeddingGeneration, bool, error)
	MeaningEmbeddingPage(context.Context, string, scopepolicy.Selector, domain.EmbeddingGeneration, string, func(string, int64) bool) ([]domain.EmbeddingReindexItem, string, error)
	MeaningMaintenanceQuiet(context.Context) error
	DeliverMeaningSearchPlan(context.Context, string, *scopepolicy.Selector, scopepolicy.Query, domain.SearchPlan, *domain.KnowledgeStateRequest, domain.SearchMeaning, func(context.Context, []byte) error) error
}

const (
	// The bundled model reads at most 512 tokens; bounding a memory before
	// tokenization keeps one inference cheap without changing what the model
	// can see of an ordinary memory (as the reported-notes index does).
	meaningDocumentBytes = 16 << 10
	meaningIdlePoll      = 30 * time.Second
	meaningRetryDelay    = 2 * time.Second
)

// meaningQueryTimeout bounds how long one search waits for, and spends in,
// embedding its query; after it the search uses words only. Tests shorten it.
var meaningQueryTimeout = 3 * time.Second

const (
	meaningNoteUnavailable   = "the bundled meaning model is absent, altered or not protected; search matched words only"
	meaningNoteLoading       = "the meaning model is still loading; search matched words only"
	meaningNoteConfiguration = domain.MeaningConfigurationDiffers + "; search matched words only"
	meaningNoteExact         = "the query is a memory identity and was looked up exactly"
	meaningNoteNotEmbedded   = "the query could not be embedded in time; search matched words only"
)

type meaningComposition struct {
	config MeaningSearchConfiguration
	repo   meaningRepository
	// inference admits one model call at a time, for queries and the worker.
	inference chan struct{}
	wake      chan struct{}
	started   atomic.Bool

	mu         sync.Mutex
	model      MeaningModel
	generation domain.EmbeddingGeneration
	off        domain.SearchMeaning // the report while model is nil
	failed     map[string]int64

	// documents counts document inferences, so tests can prove that stored
	// vectors are reused.
	documents atomic.Int64

	// The pause gate keeps the worker's commits out of Solo operations.
	// Integrity start fences on every commit of another connection before its
	// job exists, which the store's quiet-store predicate cannot see yet.
	gate   sync.Mutex
	paused int
	busy   bool
	idle   chan struct{} // closed when the in-flight item ends
}

// meaningPauseBound bounds how long a Solo operation waits for the worker's
// in-flight item (one inference of at most 16 KiB and one vector write).
var meaningPauseBound = 10 * time.Second

// begin admits one worker item (generation registration, or inference and
// vector write) unless a Solo operation holds the worker paused.
func (m *meaningComposition) begin() bool {
	m.gate.Lock()
	defer m.gate.Unlock()
	if m.paused > 0 || m.busy {
		return false
	}
	m.busy, m.idle = true, make(chan struct{})
	return true
}

func (m *meaningComposition) end() {
	m.gate.Lock()
	m.busy = false
	close(m.idle)
	m.gate.Unlock()
}

// pause keeps the worker from starting another item and waits, bounded and
// cancellable, for the item in flight. The returned release resumes it. A nil
// composition pauses nothing.
func (m *meaningComposition) pause(ctx context.Context) (func(), error) {
	if m == nil {
		return func() {}, nil
	}
	m.gate.Lock()
	m.paused++
	busy, idle := m.busy, m.idle
	m.gate.Unlock()
	release := func() {
		m.gate.Lock()
		m.paused--
		m.gate.Unlock()
		m.wakeWorker()
	}
	if busy {
		timer := time.NewTimer(meaningPauseBound)
		defer timer.Stop()
		select {
		case <-idle:
		case <-ctx.Done():
			release()
			return nil, ctx.Err()
		case <-timer.C:
			release()
			return nil, domain.Fail("busy", "search by meaning is finishing a write; try again")
		}
	}
	return release, nil
}

// ConfigureMeaningSearch composes search by meaning for local search. Only
// the process that owns the store runs RunMeaningWorker; searches of every
// attached client use the same composition.
func (s *AuthorizedService) ConfigureMeaningSearch(c MeaningSearchConfiguration) error {
	if s == nil || c.Open == nil || !strings.HasPrefix(c.Project, "project:") || !scopepolicy.Text(c.Project) {
		return domain.Invalid("trusted meaning model composition and project are required")
	}
	repo, ok := s.repo.(meaningRepository)
	if !ok {
		return domain.Fail("not_available", "search by meaning is unavailable for this repository")
	}
	if s.meaning != nil {
		return domain.Fail("conflict", "search by meaning is already configured")
	}
	s.meaning = &meaningComposition{config: c, repo: repo, inference: make(chan struct{}, 1), wake: make(chan struct{}, 1), failed: map[string]int64{},
		off: domain.SearchMeaning{State: domain.MeaningOff, Reason: domain.MeaningModelLoading, Note: meaningNoteLoading}}
	return nil
}

// MeaningDocumentInferences reports how many memories this process embedded.
func (s *AuthorizedService) MeaningDocumentInferences() int64 {
	if s == nil || s.meaning == nil {
		return 0
	}
	return s.meaning.documents.Load()
}

func (m *meaningComposition) wakeWorker() {
	if m == nil {
		return
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *meaningComposition) setOff(reason, note string) {
	m.mu.Lock()
	m.off = domain.SearchMeaning{State: domain.MeaningOff, Reason: reason, Note: note}
	m.mu.Unlock()
	if m.config.Unavailable != nil {
		m.config.Unavailable(note)
	}
}

// infer runs one model call under the inference gate. ctx bounds the wait.
func (m *meaningComposition) infer(ctx context.Context, call func(MeaningModel) ([]float32, error)) ([]float32, error) {
	select {
	case m.inference <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-m.inference }()
	m.mu.Lock()
	model, generation := m.model, m.generation
	m.mu.Unlock()
	if model == nil {
		return nil, domain.Fail("not_available", "meaning model is not ready")
	}
	vector, err := call(model)
	if err == nil {
		err = domain.ValidateVector(vector, generation)
	}
	return vector, err
}

// prepare embeds the query once, before the repository takes its authority
// lock, when the model is ready and the query is not an identity. Every
// failure leaves the query word-only and says why.
func (m *meaningComposition) prepare(ctx context.Context, q scopepolicy.Query) (scopepolicy.Query, domain.SearchMeaning) {
	if q.Generation != nil || q.Vector != nil || q.Union {
		return q, domain.SearchMeaning{State: domain.MeaningOn}
	}
	if domain.ValidateID(strings.TrimSpace(q.Text)) == nil {
		return q, domain.SearchMeaning{State: domain.MeaningOff, Reason: domain.MeaningExactID, Note: meaningNoteExact}
	}
	m.mu.Lock()
	ready, generation, off := m.model != nil, m.generation, m.off
	m.mu.Unlock()
	if !ready {
		return q, off
	}
	work, cancel := context.WithTimeout(ctx, meaningQueryTimeout)
	defer cancel()
	vector, err := m.infer(work, func(model MeaningModel) ([]float32, error) { return model.EmbedQuery(work, q.Text) })
	if err != nil {
		return q, domain.SearchMeaning{State: domain.MeaningOff, Reason: domain.MeaningQueryNotEmbedded, Note: meaningNoteNotEmbedded}
	}
	q.Generation, q.Vector, q.Union = &generation, vector, true
	return q, domain.SearchMeaning{State: domain.MeaningOn}
}

func (m *meaningComposition) known(id string, revision int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	failed, ok := m.failed[id]
	return ok && failed == revision
}

// meaningDocument cuts a memory to meaningDocumentBytes on a rune boundary.
func meaningDocument(text string) string {
	if len(text) <= meaningDocumentBytes {
		return text
	}
	cut := meaningDocumentBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

// RunMeaningWorker opens the configured model and keeps a vector for every
// memory that local search can return, until ctx ends. It runs only in the
// process that owns the store. Without a usable model, or when the store's
// vectors belong to another model configuration, search stays word-only and
// says why; the worker then waits for ctx. It wakes on start, after each
// successful Write of this service and periodically; it embeds one memory at
// a time outside every transaction, never while MeaningMaintenanceQuiet
// refuses, and writes through PutEmbedding, serialized with Write.
func (s *AuthorizedService) RunMeaningWorker(ctx context.Context) error {
	m := s.meaning
	if m == nil || !m.started.CompareAndSwap(false, true) {
		return domain.Invalid("search by meaning is not configured or already running")
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	if owner, err := s.auth.Owner(ctx); err != nil || !owner {
		return domain.Fail("policy_rejected", "authenticated owner authority is required for the meaning index")
	}
	model, err := m.config.Open()
	if err != nil || model == nil {
		m.setOff(domain.MeaningModelUnavailable, meaningNoteUnavailable)
		<-ctx.Done()
		return nil
	}
	closeModel := func() {
		m.inference <- struct{}{}
		m.mu.Lock()
		m.model = nil
		m.mu.Unlock()
		<-m.inference
		_ = model.Close()
	}
	identity := model.Identity()
	if identity.Validate() != nil {
		_ = model.Close()
		m.setOff(domain.MeaningModelUnavailable, meaningNoteUnavailable)
		<-ctx.Done()
		return nil
	}
	var generation domain.EmbeddingGeneration
	for {
		var ok bool
		// A store without vectors gets the model's generation once it is
		// quiet; until then, and while a Solo operation runs, the worker
		// retries.
		generation, ok, err = domain.EmbeddingGeneration{}, false, domain.Fail("busy", "paused")
		if m.begin() {
			generation, ok, err = m.repo.ResolveMeaningGeneration(ctx, principal, identity, true)
			m.end()
		}
		var failure *domain.Error
		if errors.As(err, &failure) && failure.Code == "conflict" && failure.Message == domain.MeaningConfigurationDiffers {
			_ = model.Close()
			m.setOff(domain.MeaningModelConfiguration, meaningNoteConfiguration)
			<-ctx.Done()
			return nil
		}
		if err == nil && ok {
			break
		}
		if !meaningWait(ctx, m.wake, meaningRetryDelay) {
			_ = model.Close()
			return nil
		}
	}
	m.mu.Lock()
	m.model, m.generation = model, generation
	m.mu.Unlock()
	defer closeModel()
	selector := scopepolicy.Selector{CurrentProject: m.config.Project, Consumer: "meaning-index"}
	for {
		err := s.meaningPass(ctx, principal, selector, generation)
		if ctx.Err() != nil {
			return nil
		}
		delay := meaningIdlePoll
		if err != nil {
			delay = meaningRetryDelay
		}
		if !meaningWait(ctx, m.wake, delay) {
			return nil
		}
	}
}

func meaningWait(ctx context.Context, wake <-chan struct{}, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-wake:
	case <-timer.C:
	}
	return true
}

// errMeaningRetry ends a pass that met a busy store or a stale decision; the
// next pass starts after the retry delay.
var errMeaningRetry = errors.New("meaning index pass deferred")

// meaningPass embeds every pending memory once. A memory whose inference or
// write is refused for good is not retried in this process while it keeps
// the same revision; content cannot change in place (TestAtomContentIsImmutable).
func (s *AuthorizedService) meaningPass(ctx context.Context, principal string, selector scopepolicy.Selector, generation domain.EmbeddingGeneration) error {
	m := s.meaning
	seen := map[string]bool{}
	after := ""
	for {
		items, next, err := m.repo.MeaningEmbeddingPage(ctx, principal, selector, generation, after, m.known)
		if err != nil {
			return err
		}
		for _, item := range items {
			seen[item.AtomID] = true
			if item.Content == "" {
				continue
			}
			if !m.begin() {
				return errMeaningRetry
			}
			err = s.meaningItem(ctx, selector, generation, item)
			m.end()
			var failure *domain.Error
			switch {
			case err == nil, errors.Is(err, errMeaningSkipped):
			case ctx.Err() != nil:
				return ctx.Err()
			case errors.Is(err, errMeaningRetry), AuthorizationChanged(err), errors.As(err, &failure) && (failure.Code == "busy" || failure.Code == "backpressure" || failure.Code == "conflict"):
				// A busy store, an open integrity job or preview, a newer
				// revision or a stale decision: retried by a later pass.
				return errMeaningRetry
			default:
				m.fail(item)
			}
		}
		if next == "" {
			break
		}
		after = next
	}
	m.mu.Lock()
	for id := range m.failed {
		if !seen[id] {
			delete(m.failed, id)
		}
	}
	m.mu.Unlock()
	return nil
}

// errMeaningSkipped reports an item whose inference failed; it is recorded
// as failed and not retried while it keeps its revision.
var errMeaningSkipped = errors.New("meaning item skipped")

// meaningItem embeds and writes one memory inside the worker's pause gate.
func (s *AuthorizedService) meaningItem(ctx context.Context, selector scopepolicy.Selector, generation domain.EmbeddingGeneration, item domain.EmbeddingReindexItem) error {
	m := s.meaning
	if err := m.repo.MeaningMaintenanceQuiet(ctx); err != nil {
		return errMeaningRetry
	}
	vector, err := m.infer(ctx, func(model MeaningModel) ([]float32, error) {
		m.documents.Add(1)
		return model.EmbedDocument(ctx, meaningDocument(item.Content))
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		m.fail(item)
		return errMeaningSkipped
	}
	return s.putMeaningEmbedding(ctx, &selector, scopepolicy.Embedding{ObjectID: item.AtomID, SourceRevision: item.Revision, Generation: generation, Vector: vector})
}

func (m *meaningComposition) fail(item domain.EmbeddingReindexItem) {
	m.mu.Lock()
	m.failed[item.AtomID] = item.Revision
	m.mu.Unlock()
}

// putMeaningEmbedding takes the same turn as Write, so a vector write never
// makes a client write resolve again or fail, and resolves a decision that
// another committer made stale again, a bounded number of times. The write
// carries the quiet-maintenance marker, which the repository checks under its
// own write fence.
func (s *AuthorizedService) putMeaningEmbedding(ctx context.Context, selector *scopepolicy.Selector, e scopepolicy.Embedding) error {
	s.writes.Lock()
	defer s.writes.Unlock()
	ctx = scopepolicy.WithQuietMaintenance(ctx)
	for attempt := 1; ; attempt++ {
		err := s.PutEmbedding(ctx, selector, e)
		if attempt == writeResolveAttempts || !AuthorizationChanged(err) {
			return err
		}
	}
}
