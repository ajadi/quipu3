package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
)

type soloCompensationStateReceipt struct {
	Version           string            `json:"version"`
	CommandID         string            `json:"command_id"`
	EffectOrdinal     int64             `json:"effect_ordinal"`
	EventID           string            `json:"event_id"`
	Target            domain.SoloTarget `json:"target"`
	OriginalReceiptID string            `json:"original_receipt_id"`
	Before            soloStateImage    `json:"before"`
	After             soloStateImage    `json:"after"`
}

// Replay authenticates the immutable command, manifest, inverse and append.
// Caller holds project read authority before passing an already parsed body.
// Bounded memoization prevents nested inverses from multiplying history reads.
func soloStateCompensationReplay(ctx context.Context, tx *sql.Tx, parsed intake.Parsed, receipt string, seq, observed int64, current *StateView) (StateView, error) {
	p := soloStateCompensationProof{ctx: ctx, tx: tx, remaining: stateRetentionEvents, images: map[int64]soloStateImage{}}
	image, target, err := p.compensation(parsed, receipt, seq, observed)
	if err != nil {
		return StateView{}, err
	}
	if current != nil {
		prior, e := p.previous(target, seq)
		if e != nil || current.ProjectScope != target.ProjectScope || current.Kind != target.StateKind || current.EntityID != target.EntityID || soloStateViewImage(*current) != prior {
			return StateView{}, soloIntegritySafeWorkError(ctx, e, soloCompensationRecovery())
		}
	}
	availability := "current"
	if !image.Present {
		availability = "absent"
	}
	return StateView{Availability: availability, ProjectScope: target.ProjectScope, Kind: target.StateKind, EntityID: target.EntityID, Revision: image.Revision, Status: image.Status, Detail: image.Detail, SourceSequence: image.Sequence, ObservedAt: time.UnixMicro(image.UpdatedAt).UTC()}, nil
}

func soloStateViewImage(v StateView) soloStateImage {
	return soloStateImage{Present: v.Status != "", Revision: v.Revision, Status: v.Status, Detail: v.Detail, Sequence: v.SourceSequence, UpdatedAt: func() int64 {
		if v.ObservedAt.IsZero() {
			return 0
		}
		return v.ObservedAt.UnixMicro()
	}()}
}

type soloStateCompensationProof struct {
	ctx       context.Context
	tx        *sql.Tx
	remaining int
	images    map[int64]soloStateImage
	commands  map[string]bool
	histories map[domain.SoloTarget]int64
	priors    map[int64]soloStateImage
	active    bool
}

// This authenticates historical admission without borrowing its author's
// current grant. The caller's project read fence remains the serving authority.
func (p *soloStateCompensationProof) command(id, preview, core, principal, project string, epoch int64) error {
	if p.commands[id] {
		return nil
	}
	bad := soloCompensationRecovery()
	var requestID, requestDigest, witnessID, selectorID, coverageID, digest, frontier string
	var admitted, count, initial int64
	if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT c.request_payload_id,c.request_digest,c.admitted_at,p.witness_payload_id,p.selector_payload_id,z.coverage_payload_id,z.manifest_count,z.manifest_digest,z.dependency_frontier_digest,i.step FROM solo_commands c JOIN solo_previews p ON p.preview_id=c.preview_id JOIN solo_preview_seals z ON z.preview_id=c.preview_id JOIN solo_command_initial_steps i ON i.command_id=c.command_id WHERE c.command_id=? AND c.preview_id=? AND c.core_id=? AND c.principal=? AND c.project_scope=? AND c.policy_epoch=? AND c.operation='withdraw.apply'`, id, preview, core, principal, project, epoch).Scan(&requestID, &requestDigest, &admitted, &witnessID, &selectorID, &coverageID, &count, &digest, &frontier, &initial); scanErr != nil || initial != 1 || count < 1 || count > int64(p.remaining) {
		return soloIntegritySafeWorkError(p.ctx, scanErr, bad)
	}
	check := func(payloadID string, expectedEpoch int64, out any) (soloPayload, error) {
		m, _, err := p.payload(payloadID, out)
		if err != nil || m.Core != core || m.Principal != principal || m.Project != project || m.Epoch != expectedEpoch {
			return m, soloIntegritySafeWorkError(p.ctx, err, bad)
		}
		return m, nil
	}
	// Authorize the complete mixed manifest before even its source-free header
	// is decoded: a state reader must not borrow the original writer's atom get.
	preflight, err := p.tx.QueryContext(p.ctx, `SELECT payload_id FROM solo_preview_effects WHERE preview_id=? ORDER BY ordinal`, preview)
	if err != nil {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	ids := []string{}
	for preflight.Next() {
		var payloadID string
		if scanErr := preflight.Scan(&payloadID); scanErr != nil || len(ids) >= int(count) {
			preflight.Close()
			return soloIntegritySafeWorkError(p.ctx, scanErr, bad)
		}
		ids = append(ids, payloadID)
	}
	err = preflight.Err()
	preflight.Close()
	if err != nil || len(ids) != int(count) {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	for _, payloadID := range ids {
		if err := p.authorizePayload(payloadID); err != nil {
			return err
		}
	}
	var request json.RawMessage
	m, err := check(requestID, epoch, &request)
	if err != nil || m.Digest != requestDigest || m.SourceCount != 0 {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	var witness soloWithdrawalWitness
	if _, err = check(witnessID, epoch, &witness); err != nil || witness.Epoch != epoch || witness.Count != int(count) || witness.Digest != digest || witness.FrontierDigest != frontier || witness.Selector.CurrentProject != project {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	var args domain.SoloWithdrawPreviewArguments
	var coverage json.RawMessage
	if _, err = check(selectorID, epoch, &args); err != nil || !reflect.DeepEqual(args, witness.Arguments) {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	if _, err = check(coverageID, epoch, &coverage); err != nil {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	rows, err := p.tx.QueryContext(p.ctx, `SELECT ordinal,payload_id,payload_digest FROM solo_preview_effects WHERE preview_id=? ORDER BY ordinal`, preview)
	if err != nil {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	type entry struct {
		ordinal    int64
		id, digest string
	}
	entries := []entry{}
	for rows.Next() {
		var e entry
		if scanErr := rows.Scan(&e.ordinal, &e.id, &e.digest); scanErr != nil || len(entries) >= int(count) {
			rows.Close()
			return soloIntegritySafeWorkError(p.ctx, scanErr, bad)
		}
		entries = append(entries, e)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(entries) != int(count) {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	p.remaining -= int(count)
	effects := []soloWithdrawalEffect{}
	frontiers := []json.RawMessage{}
	for i, e := range entries {
		var effect soloWithdrawalEffect
		m, err := check(e.id, epoch, &effect)
		if err != nil || e.ordinal != int64(i+1) || m.Digest != e.digest || effect.Target.Validate() != nil || effect.ExpectedHead < 1 || effect.TargetRevision < 1 || (effect.Disposition != "apply" && effect.Disposition != "preserve") {
			return soloIntegritySafeWorkError(p.ctx, err, bad)
		}
		effects = append(effects, effect)
		frontiers = append(frontiers, effect.Frontier)
	}
	raw, _ := json.Marshal(effects)
	f, _ := json.Marshal(frontiers)
	if len(raw) > 262144 || soloDigest(raw) != digest || soloDigest(f) != frontier {
		return bad
	}
	rows, err = p.tx.QueryContext(p.ctx, `SELECT step,previous_digest,step_digest,state,next_effect_ordinal,policy_epoch,postcondition_payload_id,result_payload_id,occurred_at FROM solo_command_steps WHERE command_id=? ORDER BY step`, id)
	if err != nil {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	steps := []soloWithdrawalRetainedStep{}
	for rows.Next() {
		var v soloWithdrawalRetainedStep
		if len(steps) >= stateRetentionEvents {
			rows.Close()
			return bad
		}
		if scanErr := rows.Scan(&v.Number, &v.Previous, &v.Digest, &v.State, &v.Cursor, &v.Epoch, &v.PostID, &v.ResultID, &v.At); scanErr != nil {
			rows.Close()
			return soloIntegritySafeWorkError(p.ctx, scanErr, bad)
		}
		steps = append(steps, v)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || !soloWithdrawalChainValid(id, steps, epoch, admitted, count) {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	for _, step := range steps {
		for _, payloadID := range []string{step.PostID, step.ResultID} {
			var value json.RawMessage
			if _, err = check(payloadID, step.Epoch, &value); err != nil {
				return soloIntegritySafeWorkError(p.ctx, err, bad)
			}
		}
		var missing int
		if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT count(*) FROM solo_preview_effects e WHERE e.preview_id=? AND e.disposition='apply' AND e.ordinal<? AND NOT EXISTS(SELECT 1 FROM solo_compensation_receipts r WHERE r.command_id=? AND r.preview_id=e.preview_id AND r.effect_ordinal=e.ordinal AND r.target_ref_id=e.target_ref_id)`, preview, step.Cursor, id).Scan(&missing); scanErr != nil || missing != 0 {
			return soloIntegritySafeWorkError(p.ctx, scanErr, bad)
		}
		if step.State == "barrier_committed" {
			if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT count(*) FROM solo_preview_effects e WHERE e.preview_id=? AND e.disposition='apply' AND (NOT EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=? AND b.target_ref_id=e.target_ref_id AND b.revision=e.target_revision) OR EXISTS(SELECT 1 FROM solo_payload_sources s WHERE s.payload_id=e.payload_id AND s.role='support' AND NOT EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=? AND b.target_ref_id=s.target_ref_id AND b.revision=s.revision)))`, preview, id, id).Scan(&missing); scanErr != nil || missing != 0 {
				return soloIntegritySafeWorkError(p.ctx, scanErr, bad)
			}
		}
	}
	if p.commands == nil {
		p.commands = map[string]bool{}
	}
	p.commands[id] = true
	return nil
}

// Metadata and erasure closure are inspected before hydrating any payload.
func (p *soloStateCompensationProof) payload(id string, out any) (soloPayload, []soloPayloadSource, error) {
	if err := p.authorizePayload(id); err != nil {
		return soloPayload{}, nil, err
	}
	m, retained, err := soloPayloadMetadata(p.ctx, p.tx, id)
	if err != nil || m.State != "present" {
		return m, nil, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	if proofErr := erasureIdentityAvailable(p.ctx, p.tx, "solo_payload", id); proofErr != nil {
		return m, nil, soloIntegritySafeWorkError(p.ctx, proofErr, soloCompensationRecovery())
	}
	sources := make([]soloPayloadSource, 0, len(retained))
	for _, source := range retained {
		if source.Target.Kind == "state" {
			if proofErr := erasureStateAvailable(p.ctx, p.tx, source.Target.ProjectScope, source.Target.StateKind, source.Target.EntityID); proofErr != nil {
				return m, nil, soloIntegritySafeWorkError(p.ctx, proofErr, soloCompensationRecovery())
			}
		} else {
			kind := source.Target.Kind
			if kind == "relation" {
				kind = "atom"
			}
			if proofErr := erasureIdentityAvailable(p.ctx, p.tx, kind, source.Target.ID); proofErr != nil {
				return m, nil, soloIntegritySafeWorkError(p.ctx, proofErr, soloCompensationRecovery())
			}
		}
		sources = append(sources, source.soloPayloadSource)
	}
	raw, err := soloCorrectPayloadContent(p.ctx, p.tx, id)
	if err != nil || soloDigest(raw) != m.Digest {
		return m, nil, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	var envelope struct {
		Version string              `json:"version"`
		Value   json.RawMessage     `json:"value"`
		Sources []soloPayloadSource `json:"sources"`
	}
	if json.Unmarshal(raw, &envelope) != nil || envelope.Version != "solo-payload/v1" || !reflect.DeepEqual(envelope.Sources, sources) || soloCompensationDecode(envelope.Value, out) != nil {
		return m, nil, soloCompensationRecovery()
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || string(canonical) != string(raw) {
		return m, nil, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	value, err := json.Marshal(out)
	if err != nil || string(value) != string(envelope.Value) {
		return m, nil, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	return m, sources, nil
}

func (p *soloStateCompensationProof) previous(t domain.SoloTarget, before int64) (soloStateImage, error) {
	if v, ok := p.priors[before]; ok {
		return v, nil
	}
	if err := p.history(t, before-1); err != nil {
		return soloStateImage{}, err
	}
	var seq int64
	if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT coalesce(max(sequence),0) FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND outcome='accepted' AND sequence<?`, t.ProjectScope, t.StateKind, t.EntityID, before).Scan(&seq); scanErr != nil {
		return soloStateImage{}, soloIntegritySafeWorkError(p.ctx, scanErr, soloCompensationRecovery())
	}
	if seq == 0 {
		return soloStateImage{}, nil
	}
	return p.image(t, seq)
}

func (p *soloStateCompensationProof) image(t domain.SoloTarget, seq int64) (soloStateImage, error) {
	if v, ok := p.images[seq]; ok {
		return v, nil
	}
	if p.active {
		// An original outside the retained suffix needs its own earlier proof;
		// it cannot borrow an unverified MAX(sequence) or a supplied inverse.
		q := *p
		q.images, q.histories, q.priors, q.active = map[int64]soloStateImage{}, nil, nil, false
		err := q.history(t, seq)
		p.remaining = q.remaining
		if err != nil {
			return soloStateImage{}, err
		}
		v, ok := q.images[seq]
		if !ok {
			return soloStateImage{}, soloCompensationRecovery()
		}
		p.images[seq] = v
		if prior, ok := q.priors[seq]; ok {
			p.priors[seq] = prior
		}
		return v, nil
	}
	if err := p.history(t, seq); err != nil {
		return soloStateImage{}, err
	}
	if v, ok := p.images[seq]; ok {
		return v, nil
	}
	return soloStateImage{}, soloCompensationRecovery()
}

// history proves a bounded contiguous intake suffix. Checkpoint bodies are
// metadata-bound seeds, never a shortcut for authenticating an inverse receipt.
// Earlier compensation seeds/originals use a strictly earlier independent proof.
func (p *soloStateCompensationProof) history(t domain.SoloTarget, through int64) error {
	bad := soloCompensationRecovery()
	if through < 0 {
		return bad
	}
	if e := soloIntegrityContextError(p.ctx); e != nil {
		return soloIntegritySafeWorkError(p.ctx, e, bad)
	}
	if p.histories == nil {
		p.histories = map[domain.SoloTarget]int64{}
		p.priors = map[int64]soloStateImage{}
	}
	if done, ok := p.histories[t]; ok && done >= through {
		return nil
	}
	var horizon int64
	if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT coalesce(max(horizon_sequence),0) FROM state_retention_checkpoints WHERE horizon_sequence<?`, through).Scan(&horizon); scanErr != nil || through-horizon > stateRetentionEvents || through-horizon > int64(p.remaining) {
		return soloIntegritySafeWorkError(p.ctx, scanErr, bad)
	}
	var current soloStateImage
	if horizon > 0 {
		bindings, err := stateRetentionManifest(p.ctx, p.tx, horizon)
		if err != nil {
			return soloIntegritySafeWorkError(p.ctx, err, bad)
		}
		for _, b := range bindings {
			if b.Project != t.ProjectScope || b.Kind != t.StateKind || b.Entity != t.EntityID {
				continue
			}
			var eventType string
			if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT event_type FROM intake_events WHERE rowid=?`, b.Sequence).Scan(&eventType); scanErr != nil {
				return soloIntegritySafeWorkError(p.ctx, scanErr, bad)
			}
			var image soloStateImage
			if eventType == "state.compensation/1" {
				q := *p
				q.images, q.histories, q.priors, q.active = map[int64]soloStateImage{}, nil, nil, false
				err = q.history(t, b.Sequence)
				p.remaining = q.remaining
				if err != nil {
					return soloIntegritySafeWorkError(p.ctx, err, bad)
				}
				image = q.images[b.Sequence]
			} else {
				if p.remaining <= 0 {
					return bad
				}
				p.remaining--
				image, err = p.readImage(t, b.Sequence)
			}
			if err != nil {
				return soloIntegritySafeWorkError(p.ctx, err, bad)
			}
			var body string
			var v StateView
			if e := authorizationContextError(p.ctx); e != nil {
				return soloIntegritySafeWorkError(p.ctx, e, bad)
			}
			if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT payload FROM state_retention_views WHERE horizon_sequence=? AND project_scope=? AND kind=? AND entity_id=?`, horizon, b.Project, b.Kind, b.Entity).Scan(&body); scanErr != nil || len(body) != b.Bytes || knowledgeHash([]byte(body)) != b.Hash || json.Unmarshal([]byte(body), &v) != nil || v.ProjectScope != b.Project || v.Kind != b.Kind || v.EntityID != b.Entity || v.Revision != b.Revision || v.SourceSequence != b.Sequence || (v.Availability != "current" && v.Availability != "absent") {
				return soloIntegritySafeWorkError(p.ctx, scanErr, bad)
			}
			canonical, _ := json.Marshal(v)
			if string(canonical) != body {
				return bad
			}
			if err != nil || image != soloStateViewImage(v) {
				return soloIntegritySafeWorkError(p.ctx, err, bad)
			}
			current = image
			p.images[b.Sequence] = image
		}
	}
	type row struct {
		seq                                               int64
		receipt, event, fingerprint                       string
		delivered                                         sql.NullInt64
		outcome, project, kind, entity, effectFingerprint sql.NullString
		revision                                          sql.NullInt64
	}
	rows, err := p.tx.QueryContext(p.ctx, `SELECT e.rowid,e.receipt_id,e.event_type,e.fingerprint,o.delivered_at,x.outcome,x.project_scope,x.kind,x.entity_id,x.revision,x.fingerprint FROM intake_events e LEFT JOIN intake_outbox o ON o.receipt_id=e.receipt_id AND o.consumer='state' LEFT JOIN state_effects x ON x.sequence=e.rowid AND x.receipt_id=e.receipt_id WHERE e.rowid>? AND e.rowid<=? ORDER BY e.rowid`, horizon, through)
	if err != nil {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	entries := []row{}
	for rows.Next() {
		var r row
		if len(entries) >= stateRetentionEvents {
			rows.Close()
			return bad
		}
		if scanErr := rows.Scan(&r.seq, &r.receipt, &r.event, &r.fingerprint, &r.delivered, &r.outcome, &r.project, &r.kind, &r.entity, &r.revision, &r.effectFingerprint); scanErr != nil {
			rows.Close()
			return soloIntegritySafeWorkError(p.ctx, scanErr, bad)
		}
		entries = append(entries, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || int64(len(entries)) != through-horizon {
		return soloIntegritySafeWorkError(p.ctx, err, bad)
	}
	wasActive := p.active
	p.active = true
	defer func() { p.active = wasActive }()
	for i, r := range entries {
		if r.seq != horizon+int64(i)+1 || !r.delivered.Valid || r.delivered.Int64 <= 0 || p.remaining <= 0 {
			return bad
		}
		if e := soloIntegrityContextError(p.ctx); e != nil {
			return soloIntegritySafeWorkError(p.ctx, e, bad)
		}
		p.remaining--
		if r.event != "state.change/1" && r.event != "state.compensation/1" {
			if r.outcome.Valid {
				return bad
			}
			continue
		}
		if !r.outcome.Valid || !r.project.Valid || !r.kind.Valid || !r.entity.Valid || !r.revision.Valid || r.effectFingerprint.String != r.fingerprint {
			return bad
		}
		if r.outcome.String != "accepted" && r.outcome.String != "unauthorized" && r.outcome.String != "stale" && r.outcome.String != "conflict" && r.outcome.String != "out_of_order" {
			return bad
		}
		if r.project.String != t.ProjectScope || r.kind.String != t.StateKind || r.entity.String != t.EntityID || r.outcome.String != "accepted" {
			continue
		}
		p.priors[r.seq] = current
		image, e := p.readImage(t, r.seq)
		if e != nil {
			return soloIntegritySafeWorkError(p.ctx, e, bad)
		}
		if r.event == "state.change/1" {
			change := intake.StateChange{Kind: t.StateKind, EntityID: t.EntityID, Revision: image.Revision, Status: image.Status, Detail: image.Detail}
			if stateOutcome(change, StateView{Revision: current.Revision, Status: current.Status, Detail: current.Detail}) != "accepted" {
				return bad
			}
		}
		current = image
	}
	p.histories[t] = through
	return nil
}

// readImage is called only by the contiguous history verifier after metadata
// closure and the previous canonical image have been established.
func (p *soloStateCompensationProof) readImage(t domain.SoloTarget, seq int64) (soloStateImage, error) {
	var receipt, fingerprint, eventType, project, kind, entity string
	var revision, observed int64
	var raw []byte
	err := p.tx.QueryRowContext(p.ctx, `SELECT e.receipt_id,e.fingerprint,e.event_type,e.observed_at,x.project_scope,x.kind,x.entity_id,x.revision FROM intake_events e JOIN state_effects x ON x.sequence=e.rowid AND x.receipt_id=e.receipt_id JOIN state_authority a ON a.receipt_id=e.receipt_id WHERE e.rowid=? AND x.outcome='accepted' AND x.fingerprint=e.fingerprint AND a.fingerprint=e.fingerprint AND a.project_scope=x.project_scope AND a.policy_epoch>0 AND length(a.principal)>0`, seq).Scan(&receipt, &fingerprint, &eventType, &observed, &project, &kind, &entity, &revision)
	if err != nil || project != t.ProjectScope || kind != t.StateKind || entity != t.EntityID || revision < 1 || observed < 1 {
		return soloStateImage{}, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	if proofErr := erasureStateAvailable(p.ctx, p.tx, project, kind, entity); proofErr != nil {
		return soloStateImage{}, soloIntegritySafeWorkError(p.ctx, proofErr, soloCompensationRecovery())
	}
	if proofErr := erasureIdentityAvailable(p.ctx, p.tx, "evidence", receipt); proofErr != nil {
		return soloStateImage{}, soloIntegritySafeWorkError(p.ctx, proofErr, soloCompensationRecovery())
	}
	if proofErr := erasureIdentityAvailable(p.ctx, p.tx, "state_effect", receipt); proofErr != nil {
		return soloStateImage{}, soloIntegritySafeWorkError(p.ctx, proofErr, soloCompensationRecovery())
	}
	if eventType == "state.compensation/1" {
		if err := soloStateCompensationReadPreflight(p.ctx, p.tx, receipt); err != nil {
			return soloStateImage{}, err
		}
	}
	if scanErr := p.tx.QueryRowContext(p.ctx, "SELECT envelope FROM intake_events WHERE rowid=?", seq).Scan(&raw); scanErr != nil {
		return soloStateImage{}, soloIntegritySafeWorkError(p.ctx, scanErr, soloCompensationRecovery())
	}
	parsed, err := intake.Parse(raw)
	if err != nil || parsed.Fingerprint != fingerprint || parsed.ProjectScope() != project {
		return soloStateImage{}, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	var image soloStateImage
	if eventType == "state.compensation/1" {
		var target domain.SoloTarget
		image, target, err = p.compensation(parsed, receipt, seq, observed)
		if err != nil || target != t {
			return soloStateImage{}, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
		}
	} else {
		change, e := intake.StatePayload(parsed)
		if e != nil || change.Kind != kind || change.EntityID != entity || change.Revision != revision {
			return soloStateImage{}, soloIntegritySafeWorkError(p.ctx, e, soloCompensationRecovery())
		}
		image = soloStateImage{Present: true, Revision: revision, Status: change.Status, Detail: change.Detail, Sequence: seq, UpdatedAt: observed}
	}
	p.images[seq] = image
	return image, nil
}

func (p *soloStateCompensationProof) compensation(parsed intake.Parsed, receipt string, seq, observed int64) (soloStateImage, domain.SoloTarget, error) {
	var zero soloStateImage
	c, err := intake.StateCompensationPayload(parsed)
	t := domain.SoloTarget{Kind: "state", ProjectScope: parsed.ProjectScope(), StateKind: c.Kind, EntityID: c.EntityID}
	if err != nil || t.Validate() != nil || seq < 1 || observed < 1 || domain.ValidateSoloID(c.CommandID) != nil || domain.ValidateSoloID(c.PreviewID) != nil || domain.ValidateSoloID(receipt) != nil || parsed.Envelope.EventID != receipt {
		return zero, t, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	if !p.active {
		if err = p.history(t, seq-1); err != nil {
			return zero, t, err
		}
	}
	var resultID, effectID, effectDigest, core, principal, project string
	var revision, commandEpoch int64
	err = p.tx.QueryRowContext(p.ctx, `SELECT r.result_payload_id,e.payload_id,e.payload_digest,r.resulting_revision,c.core_id,c.principal,c.project_scope,c.policy_epoch FROM solo_compensation_receipts r JOIN solo_commands c ON c.command_id=r.command_id JOIN solo_preview_effects e ON e.preview_id=r.preview_id AND e.ordinal=r.effect_ordinal WHERE r.command_id=? AND r.effect_ordinal=? AND r.preview_id=? AND r.event_id=? AND c.operation='withdraw.apply' AND c.preview_id=r.preview_id AND e.disposition='apply' AND e.inverse_kind='state' AND e.target_ref_id=r.target_ref_id AND EXISTS(SELECT 1 FROM solo_support_barriers b WHERE b.command_id=r.command_id AND b.target_ref_id=r.target_ref_id AND b.revision=e.target_revision)`, c.CommandID, c.EffectOrdinal, c.PreviewID, receipt).Scan(&resultID, &effectID, &effectDigest, &revision, &core, &principal, &project, &commandEpoch)
	if err != nil || revision != c.Revision || project != t.ProjectScope {
		return zero, t, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	if err = p.command(c.CommandID, c.PreviewID, core, principal, project, commandEpoch); err != nil {
		return zero, t, err
	}
	// Direct latest/checkpoint replay must prove the same accepted append as
	// recursive history replay before it reads the retained inverse.
	var appendBound bool
	err = p.tx.QueryRowContext(p.ctx, `SELECT EXISTS(SELECT 1 FROM intake_events e JOIN state_effects x ON x.sequence=e.rowid AND x.receipt_id=e.receipt_id JOIN state_authority a ON a.receipt_id=e.receipt_id WHERE e.rowid=? AND e.receipt_id=? AND e.event_id=? AND e.source_namespace=? AND e.event_type='state.compensation/1' AND e.fingerprint=? AND e.envelope=? AND e.observed_at=? AND x.outcome='accepted' AND x.fingerprint=e.fingerprint AND x.project_scope=? AND x.kind=? AND x.entity_id=? AND x.revision=? AND a.fingerprint=e.fingerprint AND a.project_scope=x.project_scope AND a.principal=? AND a.policy_epoch>0)`, seq, receipt, receipt, "solo:"+c.CommandID, parsed.Fingerprint, string(parsed.Canonical), observed, project, t.StateKind, t.EntityID, revision, principal).Scan(&appendBound)
	if err != nil || !appendBound {
		return zero, t, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	if proofErr := erasureStateAvailable(p.ctx, p.tx, project, t.StateKind, t.EntityID); proofErr != nil {
		return zero, t, soloIntegritySafeWorkError(p.ctx, proofErr, soloCompensationRecovery())
	}
	if proofErr := erasureIdentityAvailable(p.ctx, p.tx, "evidence", receipt); proofErr != nil {
		return zero, t, soloIntegritySafeWorkError(p.ctx, proofErr, soloCompensationRecovery())
	}
	if proofErr := erasureIdentityAvailable(p.ctx, p.tx, "state_effect", receipt); proofErr != nil {
		return zero, t, soloIntegritySafeWorkError(p.ctx, proofErr, soloCompensationRecovery())
	}
	var result soloCompensationStateReceipt
	rm, rs, err := p.payload(resultID, &result)
	if err != nil || rm.Core != core || rm.Principal != principal || rm.Project != project || result.Version != "solo-compensation-state/v1" || result.CommandID != c.CommandID || result.EffectOrdinal != c.EffectOrdinal || result.EventID != receipt || result.Target != t || result.OriginalReceiptID != c.OriginalReceiptID {
		return zero, t, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	var effect soloWithdrawalEffect
	em, es, err := p.payload(effectID, &effect)
	if err != nil || em.Core != core || em.Principal != principal || em.Project != project || em.Epoch != commandEpoch || em.Digest != effectDigest || effect.Target != t || effect.Kind != "state" || effect.Disposition != "apply" || effect.OriginKind != "intake" || effect.OriginID != c.OriginalReceiptID || !reflect.DeepEqual(effect.Sources, es) {
		return zero, t, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	wantSources := append(slices.Clone(es), soloPayloadSource{TargetRefID: effect.TargetRefID, Revision: revision, Role: "privacy"})
	slices.SortFunc(wantSources, compareSoloPayloadSource)
	wantSources = slices.Compact(wantSources)
	if !reflect.DeepEqual(rs, wantSources) {
		return zero, t, soloCompensationRecovery()
	}
	var bound bool
	err = p.tx.QueryRowContext(p.ctx, `SELECT EXISTS(SELECT 1 FROM solo_preview_effects e JOIN solo_targets t USING(target_ref_id) JOIN solo_session_effects o ON o.session_id=e.session_id AND o.ordinal=e.session_effect_ordinal WHERE e.preview_id=? AND e.ordinal=? AND e.session_id=? AND e.session_effect_ordinal=? AND e.target_ref_id=? AND e.target_revision=? AND e.expected_head=? AND o.origin_kind='intake' AND o.origin_id=? AND o.effect_kind='state' AND o.target_ref_id=e.target_ref_id AND o.target_revision=e.target_revision AND t.target_kind='state' AND t.project_scope=? AND t.state_kind=? AND t.entity_id=?)`, c.PreviewID, c.EffectOrdinal, effect.SessionID, effect.SessionOrdinal, effect.TargetRefID, effect.TargetRevision, effect.ExpectedHead, c.OriginalReceiptID, project, t.StateKind, t.EntityID).Scan(&bound)
	if err != nil || !bound {
		return zero, t, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	// The result must belong to a retained authorized command step epoch.
	if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT EXISTS(SELECT 1 FROM solo_command_steps WHERE command_id=? AND policy_epoch=? AND state IN ('barrier_committed','running') AND next_effect_ordinal<=? AND ?<next_effect_ordinal+16)`, c.CommandID, rm.Epoch, c.EffectOrdinal, c.EffectOrdinal).Scan(&bound); scanErr != nil || !bound {
		return zero, t, soloIntegritySafeWorkError(p.ctx, scanErr, soloCompensationRecovery())
	}
	var inverse soloTypedInverse
	if soloCompensationDecode(effect.Inverse, &inverse) != nil || inverse.Kind != "state" || inverse.Target != t || inverse.ExpectedHead != effect.ExpectedHead || inverse.State == nil || inverse.Atom != nil {
		return zero, t, soloCompensationRecovery()
	}
	var originalSeq int64
	if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT sequence FROM state_effects WHERE receipt_id=? AND project_scope=? AND kind=? AND entity_id=? AND revision=? AND outcome='accepted'`, c.OriginalReceiptID, project, t.StateKind, t.EntityID, effect.TargetRevision).Scan(&originalSeq); scanErr != nil || originalSeq >= seq {
		return zero, t, soloIntegritySafeWorkError(p.ctx, scanErr, soloCompensationRecovery())
	}
	original, err := p.image(t, originalSeq)
	if err != nil || !original.Present {
		return zero, t, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	originalBefore, err := p.previous(t, originalSeq)
	if err != nil || originalBefore != *inverse.State {
		return zero, t, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	prior, err := p.previous(t, seq)
	if err != nil || prior != result.Before || prior.Revision != c.ExpectedRevision {
		return zero, t, soloIntegritySafeWorkError(p.ctx, err, soloCompensationRecovery())
	}
	// Earlier inverses in this command may advance a grouped target's head.
	// A foreign append is never an allowed explanation for that advancement.
	var earlier int64
	var previousReceipt string
	if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT count(*),coalesce((SELECT r.event_id FROM solo_compensation_receipts r WHERE r.command_id=? AND r.target_ref_id=? AND r.effect_ordinal<? ORDER BY r.effect_ordinal DESC LIMIT 1),'') FROM solo_compensation_receipts WHERE command_id=? AND target_ref_id=? AND effect_ordinal<?`, c.CommandID, effect.TargetRefID, c.EffectOrdinal, c.CommandID, effect.TargetRefID, c.EffectOrdinal).Scan(&earlier, &previousReceipt); scanErr != nil || c.ExpectedRevision != effect.ExpectedHead+earlier {
		return zero, t, soloIntegritySafeWorkError(p.ctx, scanErr, soloCompensationRecovery())
	}
	if earlier > 0 {
		var priorReceipt string
		if scanErr := p.tx.QueryRowContext(p.ctx, `SELECT receipt_id FROM state_effects WHERE sequence=?`, prior.Sequence).Scan(&priorReceipt); scanErr != nil || priorReceipt != previousReceipt {
			return zero, t, soloIntegritySafeWorkError(p.ctx, scanErr, soloCompensationRecovery())
		}
	}
	after := soloStateImage{Present: c.Present, Revision: c.Revision, Status: c.Status, Detail: c.Detail, Sequence: seq, UpdatedAt: observed}
	if result.After != after || c.Present != inverse.State.Present || c.Status != inverse.State.Status || c.Detail != inverse.State.Detail {
		return zero, t, soloCompensationRecovery()
	}
	p.images[seq] = after
	return after, t, nil
}
