package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/maintenance"
	"github.com/ajadi/quipu3/internal/memorypolicy"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Authority contributors are deliberately separate from copies. Referencing an
// independent source constrains erasure but does not make that source a target.
func (p *erasureSeeds) operationalAuthority(ctx context.Context, tx *sql.Tx, kind, id string, revision int64) error {
	if domain.ValidateID(id) != nil || revision < 1 {
		return erasureNotFound()
	}
	switch kind {
	case "atom":
		object, ok := p.snapshot.Objects[id]
		if !ok || revision > object.Revision {
			return erasureNotFound()
		}
		var found int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE atom_id=? AND atom_revision=? AND payload_version=1`, id, revision).Scan(&found); err != nil {
			return err
		}
		if found != 1 {
			return erasureNotFound()
		}
		if !p.authority[id] && len(p.authority) >= domain.ErasureMaxObjects {
			return erasureBound()
		}
		p.authority[id] = true
		return p.addAuthoritySubject("atom", id, revision)
	case "evidence":
		var members, trusted string
		var version int64
		if err := tx.QueryRowContext(ctx, `SELECT memberships,trusted_source,evidence_version FROM evidence_records WHERE evidence_id=?`, id).Scan(&members, &trusted, &version); err != nil {
			return err
		}
		if revision != 1 || version != revision || !ValidIntakeNamespace(trusted) {
			return erasureNotFound()
		}
		return p.structuredAuthority("evidence", id, members, 1)
	case "assertion":
		var source knowledgeSource
		source.ref.AssertionID, source.ref.Version = id, int(revision)
		var version int64
		if err := tx.QueryRowContext(ctx, `SELECT e.evidence_id,e.memberships,e.evidence_version
		 FROM assertion_versions v LEFT JOIN evidence_records e ON e.evidence_id=v.evidence_id
		 WHERE v.assertion_id=? AND v.version=?`, id, revision).Scan(&source.evidence, &source.scopes, &version); err != nil {
			return err
		}
		if version != 1 || domain.ValidateID(source.evidence) != nil {
			return erasureNotFound()
		}
		return p.structuredSource(ctx, tx, source)
	case "knowledge":
		if revision > domain.MaxKnowledgeRevisions {
			return erasureNotFound()
		}
		m, err := loadKnowledgeMetadata(ctx, tx, id, int(revision))
		if err != nil {
			return err
		}
		for _, item := range append([]knowledgeMetadata{m}, m.ancestors...) {
			if err = p.structuredAuthority("knowledge", item.id, item.members, int64(item.revision)); err != nil {
				return err
			}
			for _, source := range item.sources {
				if err = p.structuredSource(ctx, tx, source); err != nil {
					return err
				}
			}
		}
		return nil
	case "temporal":
		var root string
		var current int64
		if err := tx.QueryRowContext(ctx, `SELECT root_evidence_id,current_revision FROM temporal_assertions WHERE timeline_id=?`, id).Scan(&root, &current); err != nil {
			return err
		}
		if revision > current {
			return erasureNotFound()
		}
		deps, err := erasureDependencies(ctx, tx, `SELECT assertion_id,assertion_version FROM temporal_segments WHERE timeline_id=? AND revision=? ORDER BY ordinal`, id, revision)
		if err != nil {
			return err
		}
		if len(deps) < 1 || len(deps) > 64 {
			return erasureNotFound()
		}
		if err = p.operationalAuthority(ctx, tx, "evidence", root, 1); err != nil {
			return err
		}
		for _, d := range deps {
			if err = p.operationalAuthority(ctx, tx, "assertion", d.id, d.revision); err != nil {
				return err
			}
		}
		return nil
	default:
		return erasureNotFound()
	}
}

func (p *erasureSeeds) operationalAtom(ctx context.Context, tx *sql.Tx, id string) ([]erasureObjectKey, error) {
	object, ok := p.snapshot.Objects[id]
	if !ok {
		return nil, erasureNotFound()
	}
	if _, found := p.objects[erasureObjectKey{"atom", id, object.Revision}]; !found {
		if err := p.atom(ctx, tx, domain.ErasureTarget{Kind: "atom", ID: id, ExpectedRevision: object.Revision}); err != nil {
			return nil, err
		}
	}
	keys := make([]erasureObjectKey, 0, object.Revision)
	for revision := int64(1); revision <= object.Revision; revision++ {
		keys = append(keys, erasureObjectKey{"atom", id, revision})
	}
	return keys, nil
}

type erasureMemoryBinding struct {
	Principal, Namespace, Fingerprint, Memberships, Project, Configuration string
	Epoch, ConfigurationRevision, Admitted, Applied                        int64
}

func (p *erasureSeeds) operationalMemoryBinding(ctx context.Context, tx *sql.Tx, id string) (erasureMemoryBinding, error) {
	var b erasureMemoryBinding
	var source, fingerprint string
	err := tx.QueryRowContext(ctx, `SELECT b.principal,b.source_namespace,b.fingerprint,b.memberships,b.current_project,
	 b.configuration_fingerprint,b.policy_epoch,b.configuration_revision,b.admitted_at,e.applied_at,i.source_namespace,i.fingerprint
	 FROM memory_ingest_bindings b JOIN intake_events i ON i.receipt_id=b.receipt_id
	 JOIN memory_policy_effects e ON e.receipt_id=b.receipt_id WHERE b.receipt_id=?`, id).
		Scan(&b.Principal, &b.Namespace, &b.Fingerprint, &b.Memberships, &b.Project, &b.Configuration,
			&b.Epoch, &b.ConfigurationRevision, &b.Admitted, &b.Applied, &source, &fingerprint)
	if err != nil {
		return b, err
	}
	if !scopepolicy.Text(b.Principal) || len(b.Principal) > 256 || !ValidIntakeNamespace(b.Namespace) ||
		b.Namespace != source || b.Fingerprint != fingerprint || !validSHA256(b.Fingerprint) ||
		!validSHA256(b.Configuration) || !scopepolicy.ScopeID(b.Project) || b.Epoch < 1 || b.ConfigurationRevision < 1 || b.Admitted <= 0 || b.Applied <= 0 {
		return b, erasureNotFound()
	}
	if err = p.structuredAuthority("evidence", id, b.Memberships, 1); err != nil {
		return b, err
	}
	return b, p.operationalAuthority(ctx, tx, "evidence", id, 1)
}

func (p *erasureSeeds) operationalCandidate(ctx context.Context, tx *sql.Tx, id string) (erasureObjectKey, error) {
	key := erasureObjectKey{"memory_candidate", id, 1}
	if _, ok := p.objects[key]; ok {
		return key, nil
	}
	var receipt, raw string
	if err := tx.QueryRowContext(ctx, `SELECT receipt_id,source_references FROM memory_policy_candidates WHERE atom_id=?`, id).Scan(&receipt, &raw); err != nil {
		return key, err
	}
	var refs []memorypolicy.Reference
	if domain.ValidateID(receipt) != nil || json.Unmarshal([]byte(raw), &refs) != nil || len(refs) < 1 || len(refs) > 16 {
		return key, erasureNotFound()
	}
	b, err := p.operationalMemoryBinding(ctx, tx, receipt)
	if err != nil {
		return key, err
	}
	seen := map[string]bool{}
	for _, ref := range refs {
		if ref.Kind != "evidence" || seen[ref.ID] {
			return key, erasureNotFound()
		}
		seen[ref.ID] = true
		if err = p.operationalAuthority(ctx, tx, ref.Kind, ref.ID, ref.Version); err != nil {
			return key, err
		}
	}
	if !seen[receipt] {
		return key, erasureNotFound()
	}
	keys, err := p.operationalAtom(ctx, tx, id)
	if err != nil {
		return key, err
	}
	key, err = p.addObject("memory_candidate", id, 1, struct {
		Receipt string
		Binding erasureMemoryBinding
		Sources []memorypolicy.Reference
	}{receipt, b, refs})
	if err != nil {
		return key, err
	}
	for _, atom := range keys {
		if err = p.addEdge(key, atom); err != nil {
			return key, err
		}
	}
	return key, nil
}

func (p *erasureSeeds) operationalEffect(ctx context.Context, tx *sql.Tx, id string) (erasureObjectKey, error) {
	key := erasureObjectKey{"memory_effect", id, 1}
	if _, ok := p.objects[key]; ok {
		return key, nil
	}
	b, err := p.operationalMemoryBinding(ctx, tx, id)
	if err != nil {
		return key, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT r.kind,r.target_id,r.revision,EXISTS(SELECT 1 FROM memory_effect_outputs o
	 WHERE o.receipt_id=r.receipt_id AND r.kind='atom' AND o.atom_id=r.target_id AND o.revision=r.revision)
	 FROM memory_effect_references r WHERE r.receipt_id=? ORDER BY r.kind,r.target_id,r.revision LIMIT 257`, id)
	if err != nil {
		return key, err
	}
	var refs []memorypolicy.Reference
	var outputs []memorypolicy.Reference
	for rows.Next() {
		var ref memorypolicy.Reference
		var output bool
		if err = rows.Scan(&ref.Kind, &ref.ID, &ref.Version, &output); err != nil {
			break
		}
		refs = append(refs, ref)
		if output {
			outputs = append(outputs, ref)
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return key, err
	}
	if len(refs) < 1 || len(refs) > 256 || !slices.Contains(refs, memorypolicy.Reference{Kind: "evidence", ID: id, Version: 1}) {
		return key, erasureNotFound()
	}
	for _, ref := range refs {
		if err = p.operationalAuthority(ctx, tx, ref.Kind, ref.ID, ref.Version); err != nil {
			return key, err
		}
	}
	key, err = p.addObject("memory_effect", id, 1, struct {
		Binding erasureMemoryBinding
		Sources []memorypolicy.Reference
		Outputs []memorypolicy.Reference
	}{b, refs, outputs})
	if err != nil {
		return key, err
	}
	for _, output := range outputs {
		keys, err := p.operationalAtom(ctx, tx, output.ID)
		if err != nil {
			return key, err
		}
		for _, atom := range keys {
			if err = p.addEdge(key, atom); err != nil {
				return key, err
			}
		}
	}
	return key, nil
}

func (p *erasureSeeds) operationalJob(ctx context.Context, tx *sql.Tx, id string) (erasureObjectKey, error) {
	key := erasureObjectKey{"maintenance_job", id, 1}
	if _, ok := p.objects[key]; ok {
		return key, nil
	}
	var principal, selector, members, handler, command, fingerprint, sources, token string
	var version, priority, created int64
	err := tx.QueryRowContext(ctx, `SELECT principal,selector,scopes,handler,handler_version,idempotency_key,fingerprint,sources,dependency_token,priority,created_at
	 FROM maintenance_jobs WHERE job_id=?`, id).
		Scan(&principal, &selector, &members, &handler, &version, &command, &fingerprint, &sources, &token, &priority, &created)
	if err != nil {
		return key, err
	}
	var refs []maintenance.Source
	var selection scopepolicy.Selector
	if !scopepolicy.Text(principal) || len(principal) > 256 || !validSHA256(fingerprint) ||
		!scopepolicy.Text(handler) || len(handler) > 128 || version < 1 || version > 65535 ||
		!scopepolicy.Text(command) || len(command) > 128 || len(token) > 1024 || priority < 0 || priority > 3 || created <= 0 ||
		json.Unmarshal([]byte(selector), &selection) != nil || json.Unmarshal([]byte(sources), &refs) != nil || len(refs) < 1 || len(refs) > 32 {
		return key, erasureNotFound()
	}
	if err = p.structuredAuthority("maintenance_job", id, members, 1); err != nil {
		return key, err
	}
	seen := map[string]bool{}
	for _, ref := range refs {
		namespace := ref.Kind + ":" + ref.ID
		if seen[namespace] {
			return key, erasureNotFound()
		}
		seen[namespace] = true
		if err = p.operationalAuthority(ctx, tx, ref.Kind, ref.ID, ref.Revision); err != nil {
			return key, err
		}
	}
	return p.addObject("maintenance_job", id, 1, struct {
		Principal, Selector, Memberships, Handler, Command, Fingerprint, Sources, Token string
		Version, Priority, Created                                                      int64
	}{principal, selector, members, handler, command, fingerprint, sources, token, version, priority, created})
}

type erasureStateMetadata struct {
	Sequence, Revision, Decided                          int64
	Receipt, Project, Kind, Entity, Outcome, Fingerprint string
}

func erasureStateID(project, kind, entity string) string {
	raw, _ := json.Marshal([]string{project, kind, entity})
	return knowledgeHash(raw)
}

func (p *erasureSeeds) operationalStateAuthority(ctx context.Context, tx *sql.Tx, m erasureStateMetadata) error {
	if domain.ValidateID(m.Receipt) != nil || m.Sequence < 1 || m.Revision < 1 || m.Decided <= 0 ||
		!validSHA256(m.Fingerprint) || !scopepolicy.ScopeID(m.Project) || !scopepolicy.Text(m.Entity) || len(m.Entity) > 128 ||
		!stateKind(m.Kind) || !slices.Contains([]string{"accepted", "unauthorized", "stale", "conflict", "out_of_order"}, m.Outcome) {
		return erasureNotFound()
	}
	identity, err := stateIntakeIdentity(ctx, tx, m.Receipt)
	if err != nil {
		return err
	}
	if identity.Sequence != m.Sequence || identity.Fingerprint != m.Fingerprint || identity.Project != m.Project ||
		identity.Kind != m.Kind || identity.Entity != m.Entity || identity.Revision != m.Revision {
		return erasureNotFound()
	}
	if err := p.operationalAuthority(ctx, tx, "evidence", m.Receipt, 1); err != nil {
		return err
	}
	members, _ := json.Marshal([]string{m.Project})
	return p.structuredAuthority("evidence", m.Receipt, string(members), 1)
}

type erasureStateViewBinding struct {
	Project, Kind, Entity, Hash string
	Revision, Source            int64
	Effect                      erasureStateMetadata
}

// A checkpoint binds every retained entity. Independent entities remain
// authority requirements, rather than becoming copies of the removed source.
func (p *erasureSeeds) operationalCheckpointAuthority(ctx context.Context, tx *sql.Tx, horizon, count int64) ([]erasureStateViewBinding, error) {
	rows, err := tx.QueryContext(ctx, `SELECT v.project_scope,v.kind,v.entity_id,v.payload_hash,v.revision,v.source_sequence,
	 x.sequence,x.receipt_id,x.project_scope,x.kind,x.entity_id,x.revision,x.outcome,x.fingerprint,x.decided_at,
	 (SELECT max(sequence) FROM state_effects WHERE project_scope=v.project_scope AND kind=v.kind AND entity_id=v.entity_id AND outcome='accepted' AND sequence<=v.horizon_sequence)
	 FROM state_retention_views v LEFT JOIN state_effects x ON x.sequence=v.source_sequence
	 WHERE v.horizon_sequence=? ORDER BY v.project_scope,v.kind,v.entity_id LIMIT ?`, horizon, stateRetentionEntities+1)
	if err != nil {
		return nil, err
	}
	var bindings []erasureStateViewBinding
	for rows.Next() {
		var b erasureStateViewBinding
		var latest int64
		err = rows.Scan(&b.Project, &b.Kind, &b.Entity, &b.Hash, &b.Revision, &b.Source,
			&b.Effect.Sequence, &b.Effect.Receipt, &b.Effect.Project, &b.Effect.Kind, &b.Effect.Entity,
			&b.Effect.Revision, &b.Effect.Outcome, &b.Effect.Fingerprint, &b.Effect.Decided, &latest)
		if err != nil {
			break
		}
		if !validSHA256(b.Hash) || b.Project != b.Effect.Project || b.Kind != b.Effect.Kind || b.Entity != b.Effect.Entity ||
			b.Revision != b.Effect.Revision || b.Source != b.Effect.Sequence || b.Source > horizon ||
			b.Source != latest || b.Effect.Outcome != "accepted" {
			err = erasureNotFound()
			break
		}
		bindings = append(bindings, b)
		if len(bindings) > stateRetentionEntities {
			err = erasureBound()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	var entities int64
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT project_scope,kind,entity_id FROM state_effects
	 WHERE outcome='accepted' AND sequence<=? GROUP BY project_scope,kind,entity_id)`, horizon).Scan(&entities); err != nil {
		return nil, err
	}
	if int64(len(bindings)) != count || entities != count {
		return nil, erasureNotFound()
	}
	for _, b := range bindings {
		if err = p.operationalStateAuthority(ctx, tx, b.Effect); err != nil {
			return nil, err
		}
	}
	return bindings, supersessionContextCurrent(ctx)
}

func (p *erasureSeeds) operationalState(ctx context.Context, tx *sql.Tx, receipt string) ([]erasureObjectKey, error) {
	var event string
	var hasState bool
	err := tx.QueryRowContext(ctx, `SELECT event_type,
	 EXISTS(SELECT 1 FROM state_authority WHERE receipt_id=i.receipt_id) OR
	 EXISTS(SELECT 1 FROM state_intake_identities WHERE receipt_id=i.receipt_id) OR
	 EXISTS(SELECT 1 FROM state_effects WHERE receipt_id=i.receipt_id)
	 FROM intake_events i WHERE receipt_id=?`, receipt).Scan(&event, &hasState)
	if err != nil {
		return nil, err
	}
	if event != "state.change/1" {
		if hasState {
			return nil, erasureNotFound()
		}
		return nil, nil
	}
	root, err := stateIntakeIdentity(ctx, tx, receipt)
	if err != nil {
		return nil, err
	}
	family := erasureStateID(root.Project, root.Kind, root.Entity)
	if sequence, ok := p.stateFamilies[family]; ok && sequence <= root.Sequence {
		return nil, nil
	}
	// Unprocessed transitions are also durable originals of this identity.
	// Bind their source chains before any envelope or projection is hydrated.
	rows, err := tx.QueryContext(ctx, `SELECT receipt_id FROM state_intake_identities
	 WHERE project_scope=? AND kind=? AND entity_id=? AND sequence>=? ORDER BY sequence LIMIT ?`,
		root.Project, root.Kind, root.Entity, root.Sequence, domain.ErasureMaxObjects+1)
	if err != nil {
		return nil, err
	}
	var receipts []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		receipts = append(receipts, id)
		if len(receipts) > domain.ErasureMaxObjects {
			err = erasureBound()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	var keys []erasureObjectKey
	for _, id := range receipts {
		m, err := stateIntakeIdentity(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		if err = p.operationalAuthority(ctx, tx, "evidence", id, 1); err != nil {
			return nil, err
		}
		members, _ := json.Marshal([]string{m.Project})
		if err = p.structuredAuthority("evidence", id, string(members), 1); err != nil {
			return nil, err
		}
		var assertion sql.NullString
		var version, current sql.NullInt64
		var count int64
		if err = tx.QueryRowContext(ctx, `SELECT min(v.assertion_id),min(v.version),min(a.current_version),count(DISTINCT v.assertion_id)
		 FROM assertion_versions v JOIN assertions a ON a.assertion_id=v.assertion_id WHERE v.evidence_id=?`, id).
			Scan(&assertion, &version, &current, &count); err != nil {
			return nil, err
		}
		if count != 1 || !assertion.Valid || !version.Valid || !current.Valid || version.Int64 < 1 || current.Int64 < version.Int64 {
			return nil, erasureNotFound()
		}
		if err = p.sourceFrom(ctx, tx, domain.ErasureTarget{ID: assertion.String, ExpectedRevision: current.Int64}, version.Int64); err != nil {
			return nil, err
		}
		if id != receipt {
			keys = append(keys, erasureObjectKey{"evidence", id, 1})
		}
	}
	// Replay is a history dependency: a removed earlier transition must not be
	// reconstructed by its later projection or retained checkpoint generation.
	rows, err = tx.QueryContext(ctx, `SELECT sequence,receipt_id,project_scope,kind,entity_id,revision,outcome,fingerprint,decided_at
	 FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND sequence>=? ORDER BY sequence LIMIT ?`,
		root.Project, root.Kind, root.Entity, root.Sequence, domain.ErasureMaxObjects+1)
	if err != nil {
		return nil, err
	}
	var effects []erasureStateMetadata
	for rows.Next() {
		var m erasureStateMetadata
		if err = rows.Scan(&m.Sequence, &m.Receipt, &m.Project, &m.Kind, &m.Entity, &m.Revision, &m.Outcome, &m.Fingerprint, &m.Decided); err != nil {
			break
		}
		effects = append(effects, m)
		if len(effects) > domain.ErasureMaxObjects {
			err = erasureBound()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	bySequence := map[int64]erasureObjectKey{}
	metadata := map[int64]erasureStateMetadata{}
	var previous erasureObjectKey
	for _, m := range effects {
		if err = p.operationalStateAuthority(ctx, tx, m); err != nil {
			return nil, err
		}
		key, err := p.addObject("state_effect", m.Receipt, m.Sequence, m)
		if err != nil {
			return nil, err
		}
		bySequence[m.Sequence] = key
		metadata[m.Sequence] = m
		if previous.ID != "" {
			if err = p.addEdge(previous, key); err != nil {
				return nil, err
			}
		}
		keys = append(keys, key)
		previous = key
	}
	var revision, source, updated int64
	err = tx.QueryRowContext(ctx, `SELECT revision,source_sequence,updated_at FROM state_projection WHERE project_scope=? AND kind=? AND entity_id=?`, root.Project, root.Kind, root.Entity).
		Scan(&revision, &source, &updated)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	if err == nil && source >= root.Sequence {
		from, ok := bySequence[source]
		if !ok || revision < 1 || updated <= 0 || metadata[source].Revision != revision || metadata[source].Outcome != "accepted" {
			return nil, erasureNotFound()
		}
		key, err := p.addObject("state_projection", erasureStateID(root.Project, root.Kind, root.Entity), revision, struct {
			Project, Kind, Entity     string
			Revision, Source, Updated int64
		}{root.Project, root.Kind, root.Entity, revision, source, updated})
		if err != nil {
			return nil, err
		}
		if err = p.addEdge(from, key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	rows, err = tx.QueryContext(ctx, `SELECT v.horizon_sequence,v.revision,v.source_sequence,v.payload_hash,c.view_count,c.content_bytes,c.bindings_hash,c.recorded_at
	 FROM state_retention_views v LEFT JOIN state_retention_checkpoints c ON c.horizon_sequence=v.horizon_sequence
	 WHERE v.project_scope=? AND v.kind=? AND v.entity_id=? AND v.source_sequence>=? ORDER BY v.horizon_sequence LIMIT ?`,
		root.Project, root.Kind, root.Entity, root.Sequence, domain.ErasureMaxObjects+1)
	if err != nil {
		return nil, err
	}
	type view struct {
		Horizon, Revision, Source, Count, Bytes, Recorded int64
		Hash, Bindings                                    string
	}
	var views []view
	for rows.Next() {
		var v view
		if err = rows.Scan(&v.Horizon, &v.Revision, &v.Source, &v.Hash, &v.Count, &v.Bytes, &v.Bindings, &v.Recorded); err != nil {
			break
		}
		views = append(views, v)
		if len(views) > domain.ErasureMaxObjects {
			err = erasureBound()
			break
		}
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, v := range views {
		from, ok := bySequence[v.Source]
		if !ok || metadata[v.Source].Revision != v.Revision || metadata[v.Source].Outcome != "accepted" || v.Horizon < v.Source || v.Revision < 1 || v.Recorded <= 0 || v.Count < 1 || v.Count > 256 || v.Bytes < 1 || v.Bytes > 65536 || !validSHA256(v.Hash) || !validSHA256(v.Bindings) {
			return nil, erasureNotFound()
		}
		bindings, err := p.operationalCheckpointAuthority(ctx, tx, v.Horizon, v.Count)
		if err != nil {
			return nil, err
		}
		key, err := p.addObject("state_view", erasureStateID(root.Project, root.Kind, root.Entity), v.Horizon, struct {
			Project, Kind, Entity     string
			Horizon, Revision, Source int64
			Hash                      string
		}{root.Project, root.Kind, root.Entity, v.Horizon, v.Revision, v.Source, v.Hash})
		if err != nil {
			return nil, err
		}
		checkpoint, err := p.addObject("state_checkpoint", strconv.FormatInt(v.Horizon, 10), v.Horizon, struct {
			Horizon, Count, Bytes, Recorded int64
			Bindings                        string
			Views                           []erasureStateViewBinding
		}{v.Horizon, v.Count, v.Bytes, v.Recorded, v.Bindings, bindings})
		if err != nil {
			return nil, err
		}
		if err = p.addEdge(from, key); err != nil {
			return nil, err
		}
		if err = p.addEdge(key, checkpoint); err != nil {
			return nil, err
		}
		keys = append(keys, key, checkpoint)
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return nil, err
	}
	if p.stateFamilies == nil {
		p.stateFamilies = map[string]int64{}
	}
	p.stateFamilies[family] = root.Sequence
	return keys, nil
}

func (p *erasureSeeds) operationalCopies(ctx context.Context, tx *sql.Tx) error {
	// Retellings introduce new Evidence/Assertion roots. Process each newly found
	// object through every relevant family, including structured descendants.
	processed := map[erasureObjectKey]bool{}
	episodes := map[string][]erasureObjectKey{}
	for {
		queue := p.copyQueue(processed)
		if len(queue) == 0 {
			return nil
		}
		for _, from := range queue {
			if err := supersessionContextCurrent(ctx); err != nil {
				return err
			}
			processed[from] = true
			if err := p.usageOutcomeCopies(ctx, tx, from); err != nil {
				return err
			}
			if err := p.procedureCopies(ctx, tx, from); err != nil {
				return err
			}
			if err := p.workingContextCopies(ctx, tx, from); err != nil {
				return err
			}
			if err := p.soloPayloadCopies(ctx, tx, from); err != nil {
				return err
			}
			if err := p.structuredCopy(ctx, tx, from, episodes); err != nil {
				return err
			}
			if err := p.temporalCopies(ctx, tx, from); err != nil {
				return err
			}
			if err := p.compositionCopies(ctx, tx, from); err != nil {
				return err
			}
			if err := p.selectionCopies(ctx, tx, from); err != nil {
				return err
			}
			if err := p.consolidationCopies(ctx, tx, from); err != nil {
				return err
			}
			if err := p.rebuildCopies(ctx, tx, from); err != nil {
				return err
			}
			if err := p.cutoverCopies(ctx, tx, from); err != nil {
				return err
			}
			if from.Kind != "atom" && from.Kind != "evidence" && from.Kind != "assertion" && from.Kind != "knowledge" && from.Kind != "temporal" {
				continue
			}
			if err := p.historicalCopies(ctx, tx, from); err != nil {
				return err
			}
			// Current guards identify direct dependencies, not authority edges.
			for id, object := range p.snapshot.Objects {
				dependent := from.Kind == "atom" && slices.Contains(object.Guard.Endpoints, from.ID)
				for _, source := range object.Guard.Sources {
					if source.ID == from.ID && source.Revision == from.Revision {
						dependent = true
					}
				}
				if dependent {
					keys, err := p.operationalAtom(ctx, tx, id)
					if err != nil {
						return err
					}
					for _, key := range keys {
						if err = p.addEdge(from, key); err != nil {
							return err
						}
					}
				}
			}
			if from.Kind == "atom" || from.Kind == "evidence" {
				candidates, err := erasureDependencies(ctx, tx, `SELECT atom_id,1 FROM memory_policy_candidates c WHERE
				 (?='atom' AND c.atom_id=?) OR EXISTS(SELECT 1 FROM json_each(c.source_references) r WHERE
				 json_extract(r.value,'$.kind')=? AND json_extract(r.value,'$.id')=? AND json_extract(r.value,'$.version')=?) ORDER BY atom_id`,
					from.Kind, from.ID, from.Kind, from.ID, from.Revision)
				if err != nil {
					return err
				}
				for _, d := range candidates {
					key, err := p.operationalCandidate(ctx, tx, d.id)
					if err != nil {
						return err
					}
					if err = p.addEdge(from, key); err != nil {
						return err
					}
				}
				effects, err := erasureDependencies(ctx, tx, `SELECT receipt_id,1 FROM memory_effect_references WHERE kind=? AND target_id=? AND revision=? ORDER BY receipt_id`, from.Kind, from.ID, from.Revision)
				if err != nil {
					return err
				}
				for _, d := range effects {
					key, err := p.operationalEffect(ctx, tx, d.id)
					if err != nil {
						return err
					}
					if err = p.addEdge(from, key); err != nil {
						return err
					}
				}
			}
			jobs, err := erasureDependencies(ctx, tx, `SELECT job_id,1 FROM maintenance_jobs j WHERE EXISTS(SELECT 1 FROM json_each(j.sources) r WHERE
			 json_extract(r.value,'$.kind')=? AND json_extract(r.value,'$.id')=? AND json_extract(r.value,'$.revision')=?) ORDER BY job_id`, from.Kind, from.ID, from.Revision)
			if err != nil {
				return err
			}
			for _, d := range jobs {
				key, err := p.operationalJob(ctx, tx, d.id)
				if err != nil {
					return err
				}
				if err = p.addEdge(from, key); err != nil {
					return err
				}
			}
			if from.Kind == "evidence" {
				keys, err := p.operationalState(ctx, tx, from.ID)
				if err != nil {
					return err
				}
				for _, key := range keys {
					if err = p.addEdge(from, key); err != nil {
						return err
					}
				}
			}
		}
	}
}

// Private and incomplete until the remaining S2 families and admission barriers
// are implemented. The caller holds the authority write lock and a fresh tx.
func (s *Store) erasureOperationalSeeds(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, request domain.ErasureRequest) (*erasureSeeds, error) {
	p, err := s.erasureRootSeeds(ctx, tx, principal, selector, request)
	if err != nil {
		return nil, err
	}
	if err = p.operationalCopies(ctx, tx); err != nil {
		return nil, err
	}
	p.access = knowledgeAccess{}
	if err = p.authorize(ctx, principal, selector); err != nil {
		return nil, err
	}
	for _, access := range p.access.decisions {
		access.store = s
		if err = access.currentUsing(ctx, tx); err != nil {
			return nil, err
		}
	}
	return p, nil
}
