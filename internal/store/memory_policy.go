package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/memorypolicy"
	"github.com/ajadi/quipu3/internal/retrieval"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// These hooks compose an incoming candidate and the durable consumer receipt
// into the existing independently authorized relation command transaction.
// They are private; public commands keep their original admission/replay paths.
type memoryTransactionHooks struct {
	prepare  func(context.Context, *sql.Tx) error
	mutated  func(context.Context, *sql.Tx) error
	finalize func(context.Context, *sql.Tx) error
}

// MemoryCandidateID is an identity, not authority. Source namespaces keep
// independent intake events independent, even when their content is equal.
func MemoryCandidateID(source, event string) string {
	sum := sha256.Sum256([]byte("memory-policy/v1\x00" + source + "\x00" + event))
	sum[6] = (sum[6] & 15) | 64
	sum[8] = (sum[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

type memoryWork struct {
	solo           *soloMemoryApply
	id             string
	binding        memoryBinding
	parsed         intake.Parsed
	candidate      memorypolicy.Candidate
	extracted      bool
	compared       []memorypolicy.RetainedCandidate
	selected       *memorypolicy.RetainedCandidate
	effect         memorypolicy.Effect
	config         memorypolicy.Configuration
	principal      string
	admission      scopepolicy.Admission
	soloGrant      *clientGrant
	soloEpochDelta int64
}

func memorySourceAuthority(ctx context.Context, tx *sql.Tx, snapshot scopepolicy.Snapshot, principal string, selector *scopepolicy.Selector, sources []memorypolicy.Reference) error {
	read, err := snapshot.Resolve(principal, selector, "get", time.Now().UTC())
	if err != nil {
		return err
	}
	if len(sources) == 0 || len(sources) > 16 {
		return domain.Fail("not_available", "candidate evidence is unavailable")
	}
	seen := map[string]bool{}
	for _, ref := range sources {
		if ref.Kind != "evidence" || ref.Version != 1 || seen[ref.ID] {
			return domain.Fail("not_available", "candidate evidence binding is invalid")
		}
		seen[ref.ID] = true
		var raw, trusted string
		var version int64
		if tx.QueryRowContext(ctx, "SELECT memberships,trusted_source,evidence_version FROM evidence_records WHERE evidence_id=?", ref.ID).Scan(&raw, &trusted, &version) != nil || version != ref.Version || !ValidIntakeNamespace(trusted) {
			return domain.Fail("not_available", "candidate evidence is unavailable")
		}
		var scopes []string
		if json.Unmarshal([]byte(raw), &scopes) != nil || len(scopes) < 1 || len(scopes) > 16 {
			return domain.Fail("not_available", "candidate evidence scopes invalid")
		}
		for _, scope := range scopes {
			if _, ok := read.Grants[scope]; !ok {
				return domain.Fail("policy_rejected", "candidate evidence disclosure denied")
			}
		}
	}
	return nil
}

// memoryAuthority is always called before retained content is loaded. Admission
// epochs are historical provenance; current decisions and exact original write
// grants constrain processing. Own writes may legitimately advance the epoch.
func (s *Store) memoryAuthority(ctx context.Context, tx *sql.Tx, w *memoryWork) (*authorizedAccess, error) {
	if err := s.soloMemoryAuthority(ctx, tx, w); err != nil {
		return nil, err
	}
	if err := authorizationContextError(ctx); err != nil {
		return nil, err
	}
	var current memoryBinding
	if err := readMemoryBinding(ctx, tx, w.id, &current); err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(current, w.binding) || current.Principal != w.principal || current.ConfigurationRevision != w.config.Revision || current.ConfigurationFingerprint != memoryConfigurationFingerprint(w.config) || current.CurrentProject != w.config.CurrentProject {
		return nil, domain.Fail("conflict", "memory processing binding differs")
	}
	snapshot, _, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return nil, err
	}
	selector := memorySelector(current.CurrentProject, current.Memberships)
	decision, err := snapshot.Resolve(w.principal, selector, "write", time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if err = decision.InitialMemberships(current.Memberships); err != nil {
		return nil, err
	}
	// Admission grants are historical provenance. Processing requires a fresh
	// authorized decision; a benign renewal does not rebind the original event.
	read, err := snapshot.Resolve(w.principal, selector, "get", time.Now().UTC())
	if err != nil {
		return nil, err
	}
	for _, scope := range current.Memberships {
		if _, ok := read.Grants[scope]; !ok {
			return nil, domain.Fail("policy_rejected", "memory source disclosure is not granted")
		}
	}
	var source, scopes string
	var version int64
	err = tx.QueryRowContext(ctx, "SELECT trusted_source,memberships,evidence_version FROM evidence_records WHERE evidence_id=?", w.id).Scan(&source, &scopes, &version)
	encoded, _ := json.Marshal(current.Memberships)
	if err != nil || source != current.Source || version != 1 || scopes != string(encoded) {
		return nil, domain.Fail("policy_rejected", "memory source binding changed")
	}
	return &authorizedAccess{store: s, snapshot: snapshot, decision: decision}, nil
}

func (s *Store) loadMemoryWork(ctx context.Context, principal string, c memorypolicy.Configuration, admission scopepolicy.Admission) (*memoryWork, error) {
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	w := &memoryWork{config: c, principal: principal, admission: admission}
	err = tx.QueryRowContext(ctx, `SELECT o.receipt_id FROM intake_outbox o JOIN memory_ingest_bindings b ON b.receipt_id=o.receipt_id WHERE o.consumer='memory_policy' AND o.delivered_at IS NULL AND b.principal=? AND b.current_project=? ORDER BY o.sequence LIMIT 1`, principal, c.CurrentProject).Scan(&w.id)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err = readMemoryBinding(ctx, tx, w.id, &w.binding); err != nil {
		return nil, err
	}
	access, err := s.memoryAuthority(ctx, tx, w)
	if err != nil {
		return nil, err
	}
	var envelope string
	if err = tx.QueryRowContext(ctx, "SELECT envelope FROM intake_events WHERE receipt_id=? AND source_namespace=?", w.id, w.binding.Source).Scan(&envelope); err != nil {
		return nil, err
	}
	w.parsed, err = intake.Parse([]byte(envelope))
	if err != nil || w.parsed.Fingerprint != w.binding.Fingerprint {
		return nil, domain.Fail("not_available", "exact retained intake source is unavailable")
	}
	w.candidate, w.extracted, err = memorypolicy.Extract(w.parsed, c)
	if err != nil {
		return nil, err
	}
	if err = access.currentUsing(ctx, tx); err != nil {
		return nil, err
	}
	w.effect = memorypolicy.Effect{ReceiptID: w.id, ConfigurationRevision: c.Revision, ConfigurationFingerprint: w.binding.ConfigurationFingerprint, Action: "ignore", Reason: "no_configured_extraction", Sources: []memorypolicy.Reference{{Kind: "evidence", ID: w.id, Version: 1}}, Comparison: memorypolicy.Comparison{Status: "completed"}}
	if w.extracted {
		w.effect.Action = "write"
		w.effect.Reason = w.candidate.Reason
		w.effect.CandidateID = MemoryCandidateID(w.binding.Source, w.parsed.Envelope.EventID)
		w.effect.CandidateRevision = 1
	}
	return w, nil
}

// nominateMemory uses TASK-046's real stable-ID nomination and authorization
// loader. Payload selection happens only after metadata permissions filtering.
func (s *Store) nominateMemory(ctx context.Context, w *memoryWork) error {
	prepared, err := s.PrepareCandidateDedup(ctx, w.principal, memorySelector(w.binding.CurrentProject, w.binding.Memberships))
	if err != nil {
		return err
	}
	access := prepared.(*candidateDedupAccess).access
	s.authority.RLock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.authority.RUnlock()
		return err
	}
	if err = s.soloMemoryAuthority(ctx, tx, w); err != nil {
		tx.Rollback()
		s.authority.RUnlock()
		return err
	}
	rows, err := tx.QueryContext(ctx, "SELECT atom_id FROM memory_policy_candidates ORDER BY atom_id")
	ids := []string{}
	if err == nil {
		for rows.Next() {
			var id string
			if err = rows.Scan(&id); err != nil {
				break
			}
			if _, visible := access.decision.Permissions[id]; visible {
				if len(ids) >= memorypolicy.MaxCandidates {
					err = domain.Fail("not_available", "visible memory candidates exceed bound")
					break
				}
				ids = append(ids, id)
			}
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
	}
	if err == nil {
		for _, id := range ids {
			var raw string
			var refs []memorypolicy.Reference
			if err = tx.QueryRowContext(ctx, "SELECT source_references FROM memory_policy_candidates WHERE atom_id=?", id).Scan(&raw); err != nil {
				break
			}
			if json.Unmarshal([]byte(raw), &refs) != nil {
				err = domain.Fail("not_available", "candidate sources unavailable")
				break
			}
			if err = memorySourceAuthority(ctx, tx, access.snapshot, w.principal, memorySelector(w.binding.CurrentProject, w.binding.Memberships), refs); err != nil {
				break
			}
		}
	}
	tx.Rollback()
	s.authority.RUnlock()
	if err != nil {
		return err
	}
	result, err := s.readSoloMemoryCandidates(ctx, w, prepared.(*candidateDedupAccess), domain.CandidateDedupQuery{Version: domain.CandidateDedupVersion, IDs: ids})
	if err != nil {
		return err
	}
	return prepared.Publish(ctx, func(action context.Context) error {
		tx, err := s.db.BeginTx(action, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err = s.soloMemoryAuthority(action, tx, w); err != nil {
			return err
		}
		for _, record := range result.Records {
			var raw, sourceRaw string
			if err = tx.QueryRowContext(action, "SELECT source_references FROM memory_policy_candidates WHERE atom_id=?", record.Atom.ID).Scan(&sourceRaw); err != nil {
				return err
			}
			var sourceRefs []memorypolicy.Reference
			if json.Unmarshal([]byte(sourceRaw), &sourceRefs) != nil {
				return domain.Fail("conflict", "retained source binding differs")
			}
			if err = memorySourceAuthority(action, tx, access.snapshot, w.principal, memorySelector(w.binding.CurrentProject, w.binding.Memberships), sourceRefs); err != nil {
				return err
			}
			if err = tx.QueryRowContext(action, "SELECT candidate,source_references FROM memory_policy_candidates WHERE atom_id=?", record.Atom.ID).Scan(&raw, &sourceRaw); err != nil {
				return err
			}
			retained := memorypolicy.RetainedCandidate{ID: record.Atom.ID, Revision: record.Atom.Revision, Memberships: record.Memberships, Guard: access.snapshot.Objects[record.Atom.ID].Guard}
			if json.Unmarshal([]byte(raw), &retained.Candidate) != nil || json.Unmarshal([]byte(sourceRaw), &retained.Sources) != nil || retained.Candidate.Text != record.Atom.Content || retained.Candidate.Kind != record.Atom.Kind {
				return domain.Fail("conflict", "retained candidate source revision differs")
			}
			w.compared = append(w.compared, retained)
			incomingGuard := scopepolicy.Guard{EvidenceState: "available", Restrictions: slices.Clone(w.binding.Memberships)}
			if memorypolicy.ExactDuplicate(w.candidate, w.binding.Memberships, incomingGuard, retained) {
				w.effect.Action = "ignore"
				w.effect.Reason = "exact_content_kind_membership_restriction_duplicate"
				w.effect.CandidateID = retained.ID
				w.effect.CandidateRevision = retained.Revision
				w.selected = &w.compared[len(w.compared)-1]
				return nil
			}
			decision, err := retrieval.ClassifyStructuredFactPair(action, retained.Candidate.Kind, retained.Candidate.Text, w.candidate.Kind, w.candidate.Text)
			if err != nil {
				return err
			}
			classification := &memorypolicy.Classification{Left: memorypolicy.Reference{Kind: "atom", ID: retained.ID, Version: retained.Revision}, Right: memorypolicy.Reference{Kind: "atom", ID: w.effect.CandidateID, Version: 1}, Classifier: retrieval.StructuredConflictClassifier, Status: decision.Status, Reason: decision.Reason, Sources: append(slices.Clone(retained.Sources), w.effect.Sources...)}
			if w.effect.Classification == nil {
				w.effect.Classification = classification
			}
			for _, replacement := range w.config.Replacements {
				if replacement.NewID == w.effect.CandidateID && replacement.NewRevision == 1 && replacement.OldID == retained.ID && replacement.OldRevision == retained.Revision {
					w.effect.Action = "supersede"
					w.effect.Reason = replacement.Reason
					w.effect.Classification = classification
					w.selected = &w.compared[len(w.compared)-1]
					return nil
				}
			}
			if decision.Status == "contradiction" {
				w.effect.Action = "contradict"
				w.effect.Reason = decision.Reason
				w.effect.Classification = classification
				w.selected = &w.compared[len(w.compared)-1]
				return nil
			}
		}
		return nil
	})
}

func (s *Store) memoryPrepare(ctx context.Context, tx *sql.Tx, w *memoryWork) error {
	access, err := s.memoryAuthority(ctx, tx, w)
	if err != nil {
		return err
	}
	var pending int
	if tx.QueryRowContext(ctx, "SELECT count(*) FROM intake_outbox WHERE receipt_id=? AND consumer='memory_policy' AND delivered_at IS NULL", w.id).Scan(&pending) != nil || pending != 1 {
		return domain.Fail("conflict", "memory delivery already applied")
	}
	read, err := access.snapshot.Resolve(w.principal, memorySelector(w.binding.CurrentProject, w.binding.Memberships), "candidate", time.Now().UTC())
	if err != nil {
		return err
	}
	for _, retained := range w.compared {
		if err = memorySourceAuthority(ctx, tx, access.snapshot, w.principal, memorySelector(w.binding.CurrentProject, w.binding.Memberships), retained.Sources); err != nil {
			return err
		}
		o, ok := access.snapshot.Objects[retained.ID]
		if !ok || o.Revision != retained.Revision || !reflect.DeepEqual(o.Guard, retained.Guard) {
			return domain.Fail("conflict", "memory comparison revision changed")
		}
		if _, ok = read.Permissions[retained.ID]; !ok {
			return domain.Fail("policy_rejected", "memory comparison disclosure revoked")
		}
	}
	if err = s.prepareSoloMemory(ctx, tx, w); err != nil {
		return err
	}
	if !w.extracted || w.effect.Action == "ignore" {
		return nil
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	candidate := w.candidate
	atom := domain.Atom{ID: w.effect.CandidateID, Content: candidate.Text, MemoryClass: "semantic", Kind: candidate.Kind, Tags: slices.Clone(candidate.Tags), Provenance: domain.Provenance{Author: w.principal, SourceAct: "memory_policy", Reference: w.id}, Value: domain.NewValueProfile(domain.ValueInputs{Durability: &candidate.Durability, Utility: &candidate.Utility}, "write_policy", "internal_evidence", w.principal, w.id+": "+candidate.Reason), CreatedAt: at, UpdatedAt: at, Status: "active", Revision: 1}
	_, err = access.createUsing(ctx, tx, scopepolicy.Creation{Atom: atom, EventID: MemoryCandidateID("event", w.id), Memberships: w.binding.Memberships, Reason: candidate.Reason}, s.soloMemoryAdmission(ctx, tx, w), w.binding.Memberships, func() error {
		w.soloEpochDelta += 1 + int64(len(w.binding.Memberships))
		return s.soloMemoryAuthority(ctx, tx, w)
	})
	return err
}

func (s *Store) memoryFinalize(ctx context.Context, tx *sql.Tx, w *memoryWork) error {
	access, err := s.memoryAuthority(ctx, tx, w)
	if err != nil {
		return err
	}
	for _, retained := range w.compared {
		if err = memorySourceAuthority(ctx, tx, access.snapshot, w.principal, memorySelector(w.binding.CurrentProject, w.binding.Memberships), retained.Sources); err != nil {
			return err
		}
	}
	if w.extracted {
		if err = tx.QueryRowContext(ctx, "SELECT revision FROM atoms WHERE id=?", w.effect.CandidateID).Scan(&w.effect.CandidateRevision); err != nil {
			return err
		}
		if err = s.memoryApplyEntities(ctx, tx, w); err != nil {
			return err
		}
		// Graph creation legitimately advances the policy epoch in this TX.
		if access, err = s.memoryAuthority(ctx, tx, w); err != nil {
			return err
		}
	}
	sources := w.effect.Sources
	candidateJSON, _ := json.Marshal(w.candidate)
	sourceJSON, _ := json.Marshal(sources)
	at := time.Now().UTC().Truncate(time.Microsecond)
	payload := struct {
		Effect           memorypolicy.Effect      `json:"effect"`
		Candidate        *memorypolicy.Candidate  `json:"candidate,omitempty"`
		CandidateSources []memorypolicy.Reference `json:"candidate_sources,omitempty"`
		AppliedAt        time.Time                `json:"applied_at"`
		Acknowledgement  struct {
			ReceiptID   string    `json:"receipt_id"`
			Consumer    string    `json:"consumer"`
			DeliveredAt time.Time `json:"delivered_at"`
		} `json:"acknowledgement"`
	}{Effect: w.effect, AppliedAt: at}
	payload.Acknowledgement.ReceiptID = w.id
	payload.Acknowledgement.Consumer = "memory_policy"
	payload.Acknowledgement.DeliveredAt = at
	if w.extracted && w.effect.Action != "ignore" {
		payload.Candidate = &w.candidate
		payload.CandidateSources = sources
	}
	if err = admitAuthorization(ctx, w.admission, payload); err != nil {
		return err
	}
	// An admission callback can expire a lease. Resolve again after it, never
	// reuse an old epoch after creation or relation mutations in this transaction.
	if access, err = s.memoryAuthority(ctx, tx, w); err != nil {
		return err
	}
	if err = s.memoryGraphPublication(ctx, tx, w); err != nil {
		return err
	}
	for _, retained := range w.compared {
		if err = memorySourceAuthority(ctx, tx, access.snapshot, w.principal, memorySelector(w.binding.CurrentProject, w.binding.Memberships), retained.Sources); err != nil {
			return err
		}
	}
	if err = access.currentUsing(ctx, tx); err != nil {
		return err
	}
	if payload.Candidate != nil {
		if _, err = tx.ExecContext(ctx, "INSERT INTO memory_policy_candidates(atom_id,receipt_id,candidate,source_references) VALUES(?,?,?,?)", w.effect.CandidateID, w.id, string(candidateJSON), string(sourceJSON)); err != nil {
			return err
		}
	}
	effectJSON, _ := json.Marshal(w.effect)
	if _, err = tx.ExecContext(ctx, "INSERT INTO memory_policy_effects(receipt_id,effect,applied_at) VALUES(?,?,?)", w.id, string(effectJSON), at.UnixMicro()); err != nil {
		return err
	}
	if err = s.completeSoloMemory(ctx, tx, w, at); err != nil {
		return err
	}
	updated, err := tx.ExecContext(ctx, "UPDATE intake_outbox SET delivered_at=?,leased_until=NULL WHERE receipt_id=? AND consumer='memory_policy' AND delivered_at IS NULL", at.UnixMicro(), w.id)
	if err != nil {
		return err
	}
	n, err := updated.RowsAffected()
	if err != nil || n != 1 {
		return domain.Fail("conflict", "memory acknowledgement changed")
	}
	if err = s.soloMemoryAuthority(ctx, tx, w); err != nil {
		return err
	}
	return access.currentUsing(ctx, tx)
}

// ProcessMemoryPolicy applies one configured delivery. It never invokes a model
// or dispatches external work. The original request deadline bounds nomination,
// classification, all authority checks, transaction and response publication.
func (s *Store) ProcessMemoryPolicy(parent context.Context, principal string, c memorypolicy.Configuration, admission scopepolicy.Admission) (memorypolicy.Effect, bool, error) {
	var zero memorypolicy.Effect
	if c.Validate() != nil || !scopepolicy.Text(principal) || admission == nil {
		return zero, false, domain.Invalid("trusted memory policy composition is required")
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	w, err := s.loadMemoryWork(ctx, principal, c, admission)
	if err != nil || w == nil {
		return zero, false, err
	}
	if w.extracted {
		if err = s.nominateMemory(ctx, w); err != nil {
			return zero, false, err
		}
	}
	var commandTX *sql.Tx
	commandAdmission := scopepolicy.Admission(func(callbackCtx context.Context, raw json.RawMessage) error {
		if commandTX == nil {
			return admitAuthorization(callbackCtx, admission, raw)
		}
		return s.soloMemoryAdmission(callbackCtx, commandTX, w)(callbackCtx, raw)
	})
	hooks := &memoryTransactionHooks{prepare: func(ctx context.Context, tx *sql.Tx) error { commandTX = tx; return s.memoryPrepare(ctx, tx, w) }, mutated: func(ctx context.Context, tx *sql.Tx) error {
		w.soloEpochDelta += 3 + int64(len(w.binding.Memberships))
		return s.soloMemoryAuthority(ctx, tx, w)
	}, finalize: func(ctx context.Context, tx *sql.Tx) error { return s.memoryFinalize(ctx, tx, w) }}
	selector := memorySelector(c.CurrentProject, w.binding.Memberships)
	commandID := MemoryCandidateID("command", w.id)
	evidence := w.id + ":1"
	if w.selected != nil {
		for _, source := range w.selected.Sources {
			evidence += " " + source.ID + ":1"
		}
	}
	if w.effect.Classification != nil {
		evidence += " " + w.effect.Classification.Classifier + " " + w.effect.Classification.Reason
	}
	switch w.effect.Action {
	case "contradict":
		var receipt domain.ContradictionReceipt
		// Finalize needs the relation ID in the same receipt; deterministic command
		// relation ID is captured by querying its authoritative TX command record.
		hooks.finalize = func(ctx context.Context, tx *sql.Tx) error {
			if err := tx.QueryRowContext(ctx, "SELECT relation_id FROM contradiction_commands WHERE principal=? AND command_id=?", principal, commandID).Scan(&w.effect.RelationID); err != nil {
				return err
			}
			return s.memoryFinalize(ctx, tx, w)
		}
		receipt, err = s.contradictMemory(ctx, principal, selector, domain.ContradictionCommand{CommandID: commandID, LeftID: w.selected.ID, LeftRevision: w.selected.Revision, RightID: w.effect.CandidateID, RightRevision: 1, Memberships: w.binding.Memberships, Reason: w.effect.Reason, Evidence: evidence}, commandAdmission, hooks)
		_ = receipt
	case "supersede":
		hooks.finalize = func(ctx context.Context, tx *sql.Tx) error {
			if err := tx.QueryRowContext(ctx, "SELECT relation_id FROM supersession_commands WHERE principal=? AND command_id=?", principal, commandID).Scan(&w.effect.RelationID); err != nil {
				return err
			}
			return s.memoryFinalize(ctx, tx, w)
		}
		_, err = s.supersedeMemory(ctx, principal, selector, domain.SupersessionCommand{Version: 1, CommandID: commandID, OldID: w.selected.ID, OldRevision: w.selected.Revision, NewID: w.effect.CandidateID, NewRevision: 1, Signal: "explicit_replacement", Memberships: w.binding.Memberships, Reason: w.effect.Reason, Evidence: evidence}, commandAdmission, false, hooks)
	default:
		s.authority.Lock()
		var tx *sql.Tx
		tx, err = s.db.BeginTx(ctx, nil)
		if err == nil {
			err = hooks.prepare(ctx, tx)
			if err == nil {
				err = hooks.finalize(ctx, tx)
			}
			if err == nil {
				err = tx.Commit()
			}
			tx.Rollback()
		}
		s.authority.Unlock()
	}
	if err != nil {
		return zero, false, err
	}
	s.authority.RLock()
	defer s.authority.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, false, err
	}
	defer tx.Rollback()
	access, err := s.memoryAuthority(ctx, tx, w)
	if err != nil {
		return zero, false, err
	}
	for _, retained := range w.compared {
		if err = memorySourceAuthority(ctx, tx, access.snapshot, w.principal, selector, retained.Sources); err != nil {
			return zero, false, err
		}
	}
	get, err := access.snapshot.Resolve(principal, selector, "get", time.Now().UTC())
	if err != nil {
		return zero, false, err
	}
	for _, id := range []string{w.effect.CandidateID, w.effect.RelationID} {
		if id != "" {
			if _, ok := get.Permissions[id]; !ok {
				return zero, false, domain.Fail("policy_rejected", "memory result publication rejected")
			}
		}
	}
	if err = s.memoryGraphPublication(ctx, tx, w); err != nil {
		return zero, false, err
	}
	if err = access.currentUsing(ctx, tx); err != nil {
		return zero, false, err
	}
	return w.effect, true, nil
}
