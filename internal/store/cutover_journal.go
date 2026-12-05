package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This private coordinator is usable only with ONE root fixed by trusted
// composition, never an arbitrary request-selected root. It does not establish
// global exclusion across alternate roots. Source fencing and current target /
// configuration identity and authorization remain mandatory external gates.
// Root and its ancestors have the fence's privileged namespace trust boundary:
// UID-0 / CAP_DAC_OVERRIDE namespace actors must be trusted or quiescent.
// Hash chaining detects damage, not an administrator rewriting the entire log.
const (
	cutoverJournalFormat     = 1
	cutoverJournalMaxRecord  = 1 << 20
	cutoverJournalMaxRecords = 1024
	cutoverJournalMaxBytes   = 256 << 20
	cutoverJournalMaxTemps   = 64
	// A maximum 16-source fence has 64 nodes, with one freeze and two
	// rollback records per node. Reserve a conservative complete run tail
	// before starting; disk-full errors still require durable-storage repair.
	cutoverJournalRunReserve = 209
)

var (
	errCutoverJournalUnsafe   = errors.New("invalid or unsafe cutover journal")
	errCutoverJournalBusy     = errors.New("cutover coordinator is already locked")
	errCutoverJournalState    = errors.New("cutover journal transition refused")
	errCutoverJournalPoisoned = errors.New("cutover journal I/O is ambiguous; close and reopen")
)

// All paths are supplied by trusted composition before even the empty lock
// file can be created. The existing source/target/configuration parent
// directories must be protected and disjoint from the coordinator directory.
type cutoverJournalSpec struct {
	Root        string
	SourcePaths []string
	TargetPath  string
	ConfigPaths []string
}

type cutoverJournalSource struct {
	SourceID    string
	Fingerprint string
	Source      cutoverFenceSource
}

type cutoverJournalManifest struct {
	RunID            string
	Sources          []cutoverJournalSource
	TargetPath       string
	TargetCoreID     string
	ConfigPaths      []string
	MappingDigest    string
	AdoptionDigest   string
	PolicyDigest     string
	ConfigPlanDigest string
	// Public composition requires this binding before any source is fenced.
	// Omission preserves historical private primitive records, not public apply.
	ReplayDigest string `json:",omitempty"`
}

type cutoverJournalAction string

const (
	cutoverJournalBegin     cutoverJournalAction = "begin"
	cutoverJournalFence     cutoverJournalAction = "fence"
	cutoverJournalRollback  cutoverJournalAction = "rollback"
	cutoverJournalBootstrap cutoverJournalAction = "target_bootstrap"
	cutoverJournalImport    cutoverJournalAction = "target_import"
	cutoverJournalConfig    cutoverJournalAction = "configuration_switch"
	cutoverJournalFinish    cutoverJournalAction = "finish"
)

type cutoverJournalView struct {
	Sequence  uint64
	Hash      string
	Manifest  *cutoverJournalManifest
	Fence     *cutoverFenceReceipt
	Configs   []cutoverConfigPublishState
	Target    *cutoverTargetState
	Vectors   *cutoverVectorJournalState
	Replay    *cutoverReplayPrepared
	Direction string // empty, rollback_selected, target_admission_started
	Active    bool
}

// Authorization is fresh trusted authority for this exact action and current
// durable state. In particular, Finish must verify the completed target/config
// state, and every target callback must validate its current identities. A
// persisted bool, Decision, old callback result or operator checkbox is not
// authority. Neither callback may reenter the journal or retain its action.
type cutoverJournalAuthorization func(context.Context, cutoverJournalAction, cutoverJournalView) error

type cutoverJournalRecord struct {
	Format   int
	Sequence uint64
	Previous string
	RunID    string
	Kind     string
	Manifest *cutoverJournalManifest
	Fence    *cutoverFenceEvent
	Config   *cutoverConfigPublishEvent `json:",omitempty"`
	Target   *cutoverTargetEvent        `json:",omitempty"`
	Vectors  *cutoverVectorJournalEvent `json:",omitempty"`
	Replay   *cutoverReplayPrepared     `json:",omitempty"`
	Hash     string
}

type cutoverJournalStorage interface {
	load(context.Context, func([]byte) error) error
	publish(context.Context, uint64, []byte) error
	close() error
}

type cutoverJournal struct {
	spec     cutoverJournalSpec
	admit    scopepolicy.Admission
	disk     cutoverJournalStorage
	gate     chan struct{}
	state    cutoverJournalView
	bytes    int64
	poisoned bool
	closed   bool
	runs     map[string]bool
	// Private fault boundary for disposable publication tests; nil in production.
	configAfterIO func(string, int) error
	targetAfterIO func(string) error
}

func openCutoverJournal(ctx context.Context, spec cutoverJournalSpec, admit scopepolicy.Admission) (*cutoverJournal, error) {
	if admit == nil {
		return nil, errCutoverJournalUnsafe
	}
	ctx, cancel := context.WithTimeout(ctx, cutoverFenceTimeout)
	defer cancel()
	if len(spec.SourcePaths) == 0 || len(spec.SourcePaths) > cutoverFenceMaxSources || len(spec.ConfigPaths) == 0 || len(spec.ConfigPaths) > 16 {
		return nil, errCutoverJournalUnsafe
	}
	for _, paths := range [][]string{spec.SourcePaths, spec.ConfigPaths} {
		for _, path := range paths {
			if len(path) == 0 || len(path) > 4096 {
				return nil, errCutoverJournalUnsafe
			}
		}
	}
	spec.SourcePaths = append([]string(nil), spec.SourcePaths...)
	spec.ConfigPaths = append([]string(nil), spec.ConfigPaths...)
	sort.Strings(spec.ConfigPaths)
	disk, err := openCutoverJournalStorage(ctx, spec)
	if err != nil {
		return nil, err
	}
	j := &cutoverJournal{spec: spec, admit: admit, disk: disk, gate: make(chan struct{}, 1), runs: make(map[string]bool)}
	err = disk.load(ctx, func(raw []byte) error {
		record, err := decodeCutoverJournalRecord(raw)
		if err != nil {
			return err
		}
		if err = j.advance(record); err != nil {
			return err
		}
		j.bytes += int64(len(raw))
		return nil
	})
	if err == nil && j.state.Active && validateCutoverJournalManifest(*j.state.Manifest, spec) != nil {
		err = errCutoverJournalState
	}
	if err != nil {
		_ = disk.close()
		return nil, err
	}
	return j, nil
}

func (j *cutoverJournal) enter(ctx context.Context) (context.Context, func(), error) {
	return j.enterWithBudget(ctx, cutoverFenceTimeout)
}

// Imports and vector inference have a longer bounded budget than metadata and
// fence operations. A caller/authority deadline always takes precedence.
const cutoverOperationTimeout = time.Minute

func (j *cutoverJournal) enterOperation(ctx context.Context) (context.Context, func(), error) {
	return j.enterWithBudget(ctx, cutoverOperationTimeout)
}

func (j *cutoverJournal) enterWithBudget(ctx context.Context, budget time.Duration) (context.Context, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, budget)
	select {
	case j.gate <- struct{}{}:
		if j.closed || j.poisoned {
			<-j.gate
			cancel()
			return nil, nil, errCutoverJournalPoisoned
		}
		if err := ctx.Err(); err != nil {
			<-j.gate
			cancel()
			return nil, nil, err
		}
		return ctx, func() { <-j.gate; cancel() }, nil
	case <-ctx.Done():
		cancel()
		return nil, nil, ctx.Err()
	}
}

func cloneCutoverJournalManifest(m cutoverJournalManifest) cutoverJournalManifest {
	m.Sources = append([]cutoverJournalSource(nil), m.Sources...)
	m.ConfigPaths = append([]string(nil), m.ConfigPaths...)
	return m
}

func cloneCutoverJournalView(s cutoverJournalView) cutoverJournalView {
	s.Configs = append([]cutoverConfigPublishState(nil), s.Configs...)
	if s.Replay != nil {
		replay := *s.Replay
		s.Replay = &replay
	}
	if s.Vectors != nil {
		vectors := *s.Vectors
		s.Vectors = &vectors
	}
	if s.Target != nil {
		target := *s.Target
		s.Target = &target
	}
	if s.Manifest != nil {
		m := cloneCutoverJournalManifest(*s.Manifest)
		s.Manifest = &m
	}
	if s.Fence != nil {
		f := cloneCutoverFenceReceipt(*s.Fence)
		s.Fence = &f
	}
	return s
}

func (j *cutoverJournal) State(ctx context.Context) (cutoverJournalView, error) {
	_, done, err := j.enter(ctx)
	if err != nil {
		return cutoverJournalView{}, err
	}
	defer done()
	return cloneCutoverJournalView(j.state), nil
}

func (j *cutoverJournal) authorize(ctx context.Context, action cutoverJournalAction, authorize cutoverJournalAuthorization) error {
	if authorize == nil {
		return errCutoverJournalState
	}
	if err := authorize(ctx, action, cloneCutoverJournalView(j.state)); err != nil {
		return err
	}
	return ctx.Err()
}

func (j *cutoverJournal) Begin(ctx context.Context, manifest cutoverJournalManifest, authorize cutoverJournalAuthorization) error {
	ctx, done, err := j.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	if j.state.Active || validateCutoverJournalManifest(manifest, j.spec) != nil {
		return errCutoverJournalState
	}
	// No log rotation in this slice. Reserve all mandatory recovery records
	// before starting, not just the next record before each irreversible step.
	if j.state.Sequence+cutoverJournalRunReserve > cutoverJournalMaxRecords ||
		j.bytes+cutoverJournalRunReserve*cutoverJournalMaxRecord > cutoverJournalMaxBytes {
		return errCutoverJournalState
	}
	manifest = cloneCutoverJournalManifest(manifest)
	view := cloneCutoverJournalView(j.state)
	view.Manifest = &manifest
	if authorize == nil {
		return errCutoverJournalState
	}
	if err = authorize(ctx, cutoverJournalBegin, cloneCutoverJournalView(view)); err != nil {
		return err
	}
	return j.append(ctx, cutoverJournalRecord{Kind: "run_started", RunID: manifest.RunID, Manifest: &manifest})
}

// Fence callbacks are intentionally not exposed as a free append API. The
// primitive controls their sequence while the coordinator lock remains held.
func (j *cutoverJournal) FenceSources(ctx context.Context, authorize cutoverJournalAuthorization) error {
	ctx, done, err := j.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	if !j.state.Active || j.state.Direction != "" || j.state.Fence != nil {
		return errCutoverJournalState
	}
	if err = j.authorize(ctx, cutoverJournalFence, authorize); err != nil {
		return err
	}
	if err = j.verifyPreparedReplay(ctx); err != nil {
		return err
	}
	sources := make([]cutoverFenceSource, len(j.state.Manifest.Sources))
	for i, source := range j.state.Manifest.Sources {
		sources[i] = source.Source
	}
	_, err = fenceCutoverSources(ctx, sources, j.recordFence)
	return err
}

func (j *cutoverJournal) recordFence(ctx context.Context, event cutoverFenceEvent) error {
	event.Receipt = cloneCutoverFenceReceipt(event.Receipt)
	var verify func(context.Context) error
	if event.Kind == "prepared" || event.Kind == "fenced" {
		verify = j.verifyPreparedReplay
	}
	// Bind bytes before the first flag change and at completed freeze. Per-node
	// intents do not republish the artifact. Rollback restores recorded flags
	// even if that file was lost; rehashing it cannot authorize recovery.
	return j.appendChecked(ctx, cutoverJournalRecord{Kind: "fence", RunID: j.state.Manifest.RunID, Fence: &event}, verify)
}

func (j *cutoverJournal) RollbackSources(ctx context.Context, authorize cutoverJournalAuthorization) error {
	ctx, done, err := j.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	if !j.state.Active || j.state.Direction == "target_admission_started" {
		return errCutoverJournalState
	}
	if err = j.authorize(ctx, cutoverJournalRollback, authorize); err != nil {
		return err
	}
	if j.state.Direction == "" {
		if err = j.append(ctx, cutoverJournalRecord{Kind: "rollback_selected", RunID: j.state.Manifest.RunID}); err != nil {
			return err
		}
	}
	if j.state.Fence == nil {
		return j.append(ctx, cutoverJournalRecord{Kind: "rollback_completed", RunID: j.state.Manifest.RunID})
	}
	return rollbackCutoverFence(ctx, *j.state.Fence, func(ctx context.Context, receipt cutoverFenceReceipt) error {
		if j.state.Direction != "rollback_selected" || !reflect.DeepEqual(receipt, *j.state.Fence) {
			return errCutoverJournalState
		}
		return ctx.Err() // fresh authorization just ran under the same lock
	}, j.recordFence)
}

// The callback executes under both the in-process gate and coordinator lock.
// It may perform only the freshly authorized action and must validate actual
// target/configuration identities, including after an uncertain earlier call.
// An error/cancellation after the durable admission bar never permits rollback.
// The callback and blocked kernel I/O cannot be forcibly time bounded.
func (j *cutoverJournal) TargetAction(ctx context.Context, action cutoverJournalAction, authorize cutoverJournalAuthorization, mutate func(context.Context, cutoverJournalView) error) error {
	ctx, done, err := j.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	if action != cutoverJournalBootstrap && action != cutoverJournalImport && action != cutoverJournalConfig || mutate == nil ||
		!j.state.Active || j.state.Direction == "rollback_selected" || j.state.Fence == nil || !j.state.Fence.Complete {
		return errCutoverJournalState
	}
	if err = j.authorize(ctx, action, authorize); err != nil {
		return err
	}
	if err = verifyCutoverFence(ctx, *j.state.Fence); err != nil {
		return err
	}
	if j.state.Direction == "" {
		if err = j.append(ctx, cutoverJournalRecord{Kind: "target_admission_started", RunID: j.state.Manifest.RunID}); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return mutate(ctx, cloneCutoverJournalView(j.state))
}

func (j *cutoverJournal) Finish(ctx context.Context, authorize cutoverJournalAuthorization) error {
	ctx, done, err := j.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	if !j.state.Active || j.state.Direction != "target_admission_started" || !cutoverConfigsComplete(j.state) {
		return errCutoverJournalState
	}
	if err = j.authorize(ctx, cutoverJournalFinish, authorize); err != nil {
		return err
	}
	if err = verifyCutoverFence(ctx, *j.state.Fence); err != nil {
		return err
	}
	return j.append(ctx, cutoverJournalRecord{Kind: "run_completed", RunID: j.state.Manifest.RunID})
}

// Close only releases the coordinator descriptor; it never changes source
// flags, discards an active run or resolves an uncertain target operation.
func (j *cutoverJournal) Close() error {
	j.gate <- struct{}{}
	defer func() { <-j.gate }()
	if j.closed {
		return nil
	}
	j.closed = true
	return j.disk.close()
}

func (j *cutoverJournal) append(ctx context.Context, record cutoverJournalRecord) error {
	return j.appendChecked(ctx, record, nil)
}

// verify runs after admission so a callback cannot invalidate an external proof
// between its last check and the durable transition. The caller holds j.gate.
func (j *cutoverJournal) appendChecked(ctx context.Context, record cutoverJournalRecord, verify func(context.Context) error) error {
	if j.closed || j.poisoned {
		return errCutoverJournalPoisoned
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	record.Format, record.Sequence, record.Previous = cutoverJournalFormat, j.state.Sequence+1, j.state.Hash
	raw, err := encodeCutoverJournalRecord(record)
	if err != nil || record.Sequence > cutoverJournalMaxRecords || j.bytes+int64(len(raw)) > cutoverJournalMaxBytes {
		return errCutoverJournalState
	}
	record, err = decodeCutoverJournalRecord(raw)
	if err != nil {
		return err
	}
	// Validate without changing live state before admission or I/O.
	runs := make(map[string]bool, len(j.runs))
	for id := range j.runs {
		runs[id] = true
	}
	preview := &cutoverJournal{spec: j.spec, state: cloneCutoverJournalView(j.state), runs: runs}
	if err = preview.advance(record); err != nil {
		return err
	}
	if err = j.admit(ctx, append(json.RawMessage(nil), raw...)); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if verify != nil {
		if err = verify(ctx); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
	}
	if err = j.disk.publish(ctx, record.Sequence, raw); err != nil {
		j.poisoned = true
		return errCutoverJournalPoisoned
	}
	j.state, j.runs, j.bytes = preview.state, preview.runs, j.bytes+int64(len(raw))
	return ctx.Err()
}

func encodeCutoverJournalRecord(record cutoverJournalRecord) ([]byte, error) {
	record.Hash = ""
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > cutoverJournalMaxRecord-80 {
		return nil, errCutoverJournalUnsafe
	}
	hash := sha256.Sum256(raw)
	record.Hash = hex.EncodeToString(hash[:])
	return json.Marshal(record)
}

func decodeCutoverJournalRecord(raw []byte) (cutoverJournalRecord, error) {
	var record cutoverJournalRecord
	if len(raw) == 0 || len(raw) > cutoverJournalMaxRecord {
		return record, errCutoverJournalUnsafe
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&record) != nil {
		return record, errCutoverJournalUnsafe
	}
	canonical, err := encodeCutoverJournalRecord(record)
	// Exact canonical equality also refuses duplicate/missing fields, alternate
	// key casing, trailing JSON and whitespace; no ambiguous JSON is admitted.
	if err != nil || !bytes.Equal(raw, canonical) {
		return record, errCutoverJournalUnsafe
	}
	return record, nil
}

func cutoverJournalDigest(value string) bool {
	return len(value) == 64 && strings.Trim(value, "0123456789abcdef") == ""
}

func cutoverJournalID(value string) bool {
	return len(value) > 0 && len(value) <= 128 && strings.Trim(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:") == ""
}

func cutoverJournalPath(path string) bool {
	return len(path) > 0 && len(path) <= 4096 && utf8.ValidString(path) && filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

func validateCutoverJournalManifest(m cutoverJournalManifest, spec cutoverJournalSpec) error {
	if m.ReplayDigest != "" && !cutoverJournalDigest(m.ReplayDigest) {
		return errCutoverJournalUnsafe
	}
	if len(m.ConfigPaths) == 0 || len(m.ConfigPaths) > 16 {
		return errCutoverJournalUnsafe
	}
	for _, path := range m.ConfigPaths {
		if !cutoverJournalPath(path) {
			return errCutoverJournalUnsafe
		}
	}
	configs := append([]string(nil), m.ConfigPaths...)
	sort.Strings(configs)
	if !cutoverJournalID(m.RunID) || len(m.TargetCoreID) != 36 || !canonicalCutoverID(m.TargetCoreID) || !cutoverJournalDigest(m.MappingDigest) || !cutoverJournalDigest(m.AdoptionDigest) ||
		!cutoverJournalDigest(m.PolicyDigest) || !cutoverJournalDigest(m.ConfigPlanDigest) || m.TargetPath != spec.TargetPath || !reflect.DeepEqual(configs, spec.ConfigPaths) ||
		!cutoverJournalPath(m.TargetPath) || len(configs) == 0 || len(configs) > 16 ||
		len(m.Sources) == 0 || len(m.Sources) != len(spec.SourcePaths) || len(m.Sources) > cutoverFenceMaxSources {
		return errCutoverJournalUnsafe
	}
	seen := make(map[string]bool)
	for _, path := range configs {
		if !cutoverJournalPath(path) || seen[path] {
			return errCutoverJournalUnsafe
		}
		seen[path] = true
	}
	seen = make(map[string]bool)
	var total int64
	for i, source := range m.Sources {
		if !cutoverJournalID(source.SourceID) || seen[source.SourceID] || !cutoverJournalDigest(source.Fingerprint) ||
			source.Source.Path != spec.SourcePaths[i] || !cutoverJournalPath(source.Source.Path) || !source.Source.Files[0].Present {
			return errCutoverJournalUnsafe
		}
		seen[source.SourceID] = true
		for _, f := range source.Source.Files {
			if !f.Present && f != (cutoverFile{}) || f.Present && (!cutoverJournalDigest(f.SHA256) || f.Bytes < 0 || f.Bytes > cutoverMaxSourceBytes) {
				return errCutoverJournalUnsafe
			}
			total += f.Bytes
			if total > cutoverMaxSourceBytes {
				return errCutoverJournalUnsafe
			}
		}
	}
	return nil
}

func (j *cutoverJournal) advance(r cutoverJournalRecord) error {
	if r.Format != cutoverJournalFormat || r.Sequence != j.state.Sequence+1 || r.Previous != j.state.Hash || !cutoverJournalDigest(r.Hash) || !cutoverJournalID(r.RunID) {
		return errCutoverJournalUnsafe
	}
	if r.Kind == "run_started" {
		if j.state.Active || r.Manifest == nil || r.Fence != nil || r.Config != nil || r.Target != nil || r.Vectors != nil || r.Replay != nil || r.RunID != r.Manifest.RunID || j.runs[r.RunID] {
			return errCutoverJournalState
		}
		// Completed runs can describe other paths at this SAME fixed root.
		// Only the latest active manifest must match the opener's exact spec.
		historical := cutoverJournalSpec{TargetPath: r.Manifest.TargetPath, ConfigPaths: append([]string(nil), r.Manifest.ConfigPaths...)}
		sort.Strings(historical.ConfigPaths)
		for _, source := range r.Manifest.Sources {
			historical.SourcePaths = append(historical.SourcePaths, source.Source.Path)
		}
		if validateCutoverJournalManifest(*r.Manifest, historical) != nil {
			return errCutoverJournalState
		}
		if j.runs == nil {
			j.runs = make(map[string]bool)
		}
		j.runs[r.RunID] = true
		m := cloneCutoverJournalManifest(*r.Manifest)
		j.state = cutoverJournalView{Manifest: &m, Active: true}
	} else {
		if !j.state.Active || r.Manifest != nil || r.RunID != j.state.Manifest.RunID || r.Kind != "fence" && r.Fence != nil || r.Kind != "config" && r.Config != nil || r.Kind != "target" && r.Target != nil || r.Kind != "vectors" && r.Vectors != nil || r.Kind != "replay_prepared" && r.Replay != nil {
			return errCutoverJournalState
		}
		switch r.Kind {
		case "replay_prepared":
			if r.Replay == nil || j.advanceReplay(*r.Replay) != nil {
				return errCutoverJournalState
			}
		case "vectors":
			if r.Vectors == nil || j.advanceVectors(*r.Vectors) != nil {
				return errCutoverJournalState
			}
		case "target":
			if r.Target == nil || j.state.Fence == nil || !j.state.Fence.Complete || j.state.Fence.RollbackStarted || advanceCutoverTarget(&j.state.Target, *r.Target, j.state.Manifest, j.state.Direction) != nil {
				return errCutoverJournalState
			}
		case "config":
			if r.Config == nil || j.state.Vectors != nil && !j.state.Vectors.Committed || j.advanceConfig(*r.Config) != nil {
				return errCutoverJournalState
			}
		case "fence":
			if r.Fence == nil || j.advanceFence(*r.Fence) != nil {
				return errCutoverJournalState
			}
		case "rollback_selected":
			if j.state.Direction != "" {
				return errCutoverJournalState
			}
			j.state.Direction = r.Kind
		case "target_admission_started":
			if j.state.Direction != "" || j.state.Fence == nil || !j.state.Fence.Complete || j.state.Fence.RollbackStarted {
				return errCutoverJournalState
			}
			j.state.Direction = r.Kind
		case "rollback_completed":
			if j.state.Direction != "rollback_selected" || j.state.Fence != nil {
				return errCutoverJournalState
			}
			j.state.Active = false
		case "run_completed":
			if j.state.Direction != "target_admission_started" || j.state.Vectors != nil && !j.state.Vectors.Committed || !cutoverConfigsComplete(j.state) {
				return errCutoverJournalState
			}
			j.state.Active = false
		default:
			return errCutoverJournalState
		}
	}
	j.state.Sequence, j.state.Hash = r.Sequence, r.Hash
	return nil
}

func (j *cutoverJournal) advanceFence(event cutoverFenceEvent) error {
	if j.state.Manifest.ReplayDigest != "" && j.state.Replay == nil {
		return errCutoverJournalState
	}
	if validateCutoverJournalFence(event.Receipt) != nil || event.Source < 0 || event.Source >= len(event.Receipt.Sources) || event.Object < 0 || event.Object > 3 {
		return errCutoverJournalState
	}
	if event.Kind == "prepared" {
		if j.state.Fence != nil || j.state.Direction != "" || event.Source != 0 || event.Object != 0 || event.Flags != 0 || event.Receipt.Complete || event.Receipt.RollbackStarted || event.Receipt.RollbackComplete || len(event.Receipt.Sources) != len(j.state.Manifest.Sources) {
			return errCutoverJournalState
		}
		for i, s := range event.Receipt.Sources {
			if s.FreezeIntent != ([4]bool{}) || s.RollbackIntent != ([4]bool{}) || s.RollbackDone != ([4]bool{}) {
				return errCutoverJournalState
			}
			m := j.state.Manifest.Sources[i].Source
			if s.Files[0].Path != m.Path {
				return errCutoverJournalState
			}
			for k, file := range s.Files {
				if file.File != m.Files[k] {
					return errCutoverJournalState
				}
			}
		}
	} else {
		if j.state.Fence == nil {
			return errCutoverJournalState
		}
		expected := cloneCutoverFenceReceipt(*j.state.Fence)
		source := &expected.Sources[event.Source]
		node := source.Parent
		if event.Object != 0 {
			node = source.Files[event.Object-1]
		}
		switch event.Kind {
		case "set_intent":
			if j.state.Direction != "" || expected.Complete || source.FreezeIntent[event.Object] || !node.Present || event.Flags != node.OriginalFlags|0x10 {
				return errCutoverJournalState
			}
			source.FreezeIntent[event.Object] = true
		case "fenced":
			if j.state.Direction != "" || expected.Complete || event.Source != 0 || event.Object != 0 || event.Flags != 0 {
				return errCutoverJournalState
			}
			for _, s := range expected.Sources {
				for k := 0; k < 4; k++ {
					if (k == 0 || s.Files[k-1].Present) && !s.FreezeIntent[k] {
						return errCutoverJournalState
					}
				}
			}
			expected.Complete = true
		case "rollback_started":
			if j.state.Direction != "rollback_selected" || expected.RollbackStarted || event.Source != 0 || event.Object != 0 || event.Flags != 0 {
				return errCutoverJournalState
			}
			expected.RollbackStarted = true
		case "rollback_intent", "rollback_done":
			if j.state.Direction != "rollback_selected" || !expected.RollbackStarted || expected.RollbackComplete || !source.FreezeIntent[event.Object] || event.Flags != node.OriginalFlags {
				return errCutoverJournalState
			}
			if event.Kind == "rollback_intent" {
				if source.RollbackIntent[event.Object] {
					return errCutoverJournalState
				}
				source.RollbackIntent[event.Object] = true
			} else {
				if !source.RollbackIntent[event.Object] || source.RollbackDone[event.Object] {
					return errCutoverJournalState
				}
				source.RollbackDone[event.Object] = true
			}
		case "rolled_back":
			if j.state.Direction != "rollback_selected" || !expected.RollbackStarted || expected.RollbackComplete || event.Source != 0 || event.Object != 0 || event.Flags != 0 {
				return errCutoverJournalState
			}
			expected.RollbackComplete = true
		default:
			return errCutoverJournalState
		}
		if !reflect.DeepEqual(expected, event.Receipt) {
			return errCutoverJournalState
		}
	}
	receipt := cloneCutoverFenceReceipt(event.Receipt)
	j.state.Fence = &receipt
	if receipt.RollbackComplete {
		j.state.Active = false
	}
	return nil
}

func cutoverJournalRecordName(sequence uint64) string { return fmt.Sprintf("%08d.record", sequence) }
