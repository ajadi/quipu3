package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type soloRetainedSource struct {
	soloPayloadSource
	Target domain.SoloTarget
}

// Read only retained metadata. Discovery and exact retries must not hydrate a
// payload after its logical erasure barrier, even before physical cleanup.
func soloPayloadMetadata(ctx context.Context, tx *sql.Tx, id string) (soloPayload, []soloRetainedSource, error) {
	var p soloPayload
	p.ID = id
	err := tx.QueryRowContext(ctx, `SELECT p.core_id,p.principal,p.project_scope,p.policy_epoch,p.payload_state,p.content_digest,p.admitted_at,s.source_count,s.sources_digest
	 FROM solo_payloads p JOIN solo_payload_seals s ON s.payload_id=p.payload_id WHERE p.payload_id=?`, id).
		Scan(&p.Core, &p.Principal, &p.Project, &p.Epoch, &p.State, &p.Digest, &p.At, &p.SourceCount, &p.SourcesDigest)
	if err != nil || domain.ValidateSoloID(id) != nil || domain.ValidateSoloID(p.Core) != nil || !scopepolicy.Text(p.Principal) ||
		!scopepolicy.ScopeID(p.Project) || p.Epoch < 1 || p.At < 1 || !validSHA256(p.Digest) || !validSHA256(p.SourcesDigest) ||
		p.SourceCount < 0 || p.SourceCount > 256 || (p.State != "present" && p.State != "receipt_redacted") {
		return p, nil, soloIntegritySafeWorkError(ctx, err, erasureNotFound())
	}
	var sources []soloRetainedSource
	err = erasureRows(ctx, tx, `SELECT s.target_ref_id,s.revision,s.role,t.target_kind,coalesce(t.target_id,''),coalesce(t.project_scope,''),coalesce(t.state_kind,''),coalesce(t.entity_id,'')
	 FROM solo_payload_sources s LEFT JOIN solo_targets t ON t.target_ref_id=s.target_ref_id
	 WHERE s.payload_id=? ORDER BY s.target_ref_id,s.revision,s.role`, 256, func(rows *sql.Rows) error {
		var source soloRetainedSource
		if e := rows.Scan(&source.TargetRefID, &source.Revision, &source.Role, &source.Target.Kind, &source.Target.ID, &source.Target.ProjectScope, &source.Target.StateKind, &source.Target.EntityID); e != nil {
			return e
		}
		if domain.ValidateSoloID(source.TargetRefID) != nil || source.Revision < 1 || source.Target.Validate() != nil ||
			(source.Role != "privacy" && source.Role != "support") ||
			(len(sources) > 0 && compareSoloPayloadSource(sources[len(sources)-1].soloPayloadSource, source.soloPayloadSource) >= 0) {
			return erasureNotFound()
		}
		sources = append(sources, source)
		return nil
	}, id)
	if err != nil {
		return p, nil, err
	}
	declarations := make([]soloPayloadSource, 0, len(sources))
	for _, source := range sources {
		declarations = append(declarations, source.soloPayloadSource)
	}
	raw, err := json.Marshal(declarations)
	if err != nil || len(sources) != p.SourceCount || soloDigest(raw) != p.SourcesDigest {
		return p, nil, soloIntegritySafeWorkError(ctx, err, erasureNotFound())
	}
	if p.State == "receipt_redacted" {
		var valid bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_payload_redactions m
		 JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind='solo_payload' AND o.object_id=m.payload_id AND o.object_revision=1
		 JOIN erasure_receipts r ON r.receipt_id=m.receipt_id WHERE m.payload_id=? AND m.original_digest=? AND o.binding_hash=? AND r.core_id=?
		 AND r.policy_epoch>=? AND m.redacted_at>=?)`, id, p.Digest, p.Digest, p.Core, p.Epoch, p.At).Scan(&valid)
		if err != nil || !valid {
			return p, nil, soloIntegritySafeWorkError(ctx, err, erasureNotFound())
		}
	}
	return p, sources, nil
}

func (p *erasureSeeds) soloSourceAuthority(ctx context.Context, tx *sql.Tx, source soloRetainedSource) error {
	t := source.Target
	switch t.Kind {
	case "state":
		var m erasureStateMetadata
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND revision=? AND outcome='accepted'`, t.ProjectScope, t.StateKind, t.EntityID, source.Revision).Scan(&count); err != nil || count != 1 {
			return soloIntegritySafeWorkError(ctx, err, erasureNotFound())
		}
		// An accepted historical effect, not the mutable current projection,
		// provides the exact revision's immutable authority and source identity.
		err := tx.QueryRowContext(ctx, `SELECT sequence,receipt_id,project_scope,kind,entity_id,revision,outcome,fingerprint,decided_at
		 FROM state_effects WHERE project_scope=? AND kind=? AND entity_id=? AND revision=? AND outcome='accepted'`,
			t.ProjectScope, t.StateKind, t.EntityID, source.Revision).
			Scan(&m.Sequence, &m.Receipt, &m.Project, &m.Kind, &m.Entity, &m.Revision, &m.Outcome, &m.Fingerprint, &m.Decided)
		if err != nil {
			return soloIntegritySafeWorkError(ctx, err, erasureNotFound())
		}
		return p.operationalStateAuthority(ctx, tx, m)
	case "working_context", "procedure":
		var members string
		var head int64
		query := `SELECT r.memberships,r.head_revision FROM working_context_records r JOIN working_context_versions v ON v.context_id=r.context_id WHERE r.context_id=? AND v.revision=?`
		if t.Kind == "procedure" {
			query = `SELECT r.memberships,r.head_revision FROM procedure_records r JOIN procedure_versions v ON v.candidate_id=r.candidate_id WHERE r.candidate_id=? AND v.revision=?`
		}
		if err := tx.QueryRowContext(ctx, query, t.ID, source.Revision).Scan(&members, &head); err != nil || source.Revision > head || head > domain.MaxKnowledgeRevisions {
			return soloIntegritySafeWorkError(ctx, err, erasureNotFound())
		}
		// These authority namespaces bind whole histories at the current head.
		return p.structuredAuthority(t.Kind, t.ID, members, head)
	case "relation":
		object, found := p.snapshot.Objects[t.ID]
		if !found || len(object.Guard.Endpoints) != 2 || !scopepolicy.ValidRelationType(object.Guard.RelationType) {
			return erasureNotFound()
		}
		return p.operationalAuthority(ctx, tx, "atom", t.ID, source.Revision)
	default:
		return p.operationalAuthority(ctx, tx, t.Kind, t.ID, source.Revision)
	}
}

func (p *erasureSeeds) soloPayloadObject(ctx context.Context, tx *sql.Tx, id string) (erasureObjectKey, error) {
	key := erasureObjectKey{"solo_payload", id, 1}
	metadata, sources, err := soloPayloadMetadata(ctx, tx, id)
	if err != nil {
		return key, err
	}
	members, _ := json.Marshal([]string{metadata.Project})
	if err = p.structuredAuthority("solo_payload", id, string(members), 1); err != nil {
		return key, err
	}
	for _, source := range sources {
		if err = p.soloSourceAuthority(ctx, tx, source); err != nil {
			return key, err
		}
	}
	// The schema redaction trigger requires the original content digest exactly;
	// addObject's wrapper digest intentionally has a different binding format.
	object := erasureObject{key, metadata.Digest}
	if previous, found := p.objects[key]; found {
		if previous != object {
			return key, erasureNotFound()
		}
	} else {
		if len(p.objects) >= domain.ErasureMaxObjects {
			return key, erasureBound()
		}
		p.objects[key] = object
	}
	return key, nil
}

func (p *erasureSeeds) soloPayloadCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	var deps []erasureDependency
	var err error
	switch from.Kind {
	case "evidence":
		return p.soloIntakeOriginCopies(ctx, tx, from)
	case "atom", "assertion", "knowledge", "working_context", "procedure":
		kind := from.Kind
		if kind == "atom" {
			// Relations use their own Solo namespace but retain atom event identity.
			deps, err = erasureDependencies(ctx, tx, `SELECT DISTINCT s.payload_id,1 FROM solo_payload_sources s JOIN solo_targets t ON t.target_ref_id=s.target_ref_id
			 WHERE t.target_kind IN ('atom','relation') AND t.target_id=? AND s.revision=? ORDER BY s.payload_id`, from.ID, from.Revision)
		} else if kind == "working_context" || kind == "procedure" {
			// These erasure identities cover the whole retained history. A copy
			// of an earlier version is still within the admitted history root.
			deps, err = erasureDependencies(ctx, tx, `SELECT DISTINCT s.payload_id,1 FROM solo_payload_sources s JOIN solo_targets t ON t.target_ref_id=s.target_ref_id
			 WHERE t.target_kind=? AND t.target_id=? AND s.revision<=? ORDER BY s.payload_id`, kind, from.ID, from.Revision)
		} else {
			deps, err = erasureDependencies(ctx, tx, `SELECT DISTINCT s.payload_id,1 FROM solo_payload_sources s JOIN solo_targets t ON t.target_ref_id=s.target_ref_id
			 WHERE t.target_kind=? AND t.target_id=? AND s.revision=? ORDER BY s.payload_id`, kind, from.ID, from.Revision)
		}
	case "state_effect":
		// Sequence and receipt bind the erased effect; source references bind its
		// typed family and accepted revision, including later before-images.
		deps, err = erasureDependencies(ctx, tx, `SELECT DISTINCT s.payload_id,1 FROM state_effects e JOIN solo_targets t
		 ON t.target_kind='state' AND t.project_scope=e.project_scope AND t.state_kind=e.kind AND t.entity_id=e.entity_id
		 JOIN solo_payload_sources s ON s.target_ref_id=t.target_ref_id AND s.revision=e.revision
		 WHERE e.receipt_id=? AND e.sequence=? AND e.outcome='accepted' ORDER BY s.payload_id`, from.ID, from.Revision)
	default:
		return nil
	}
	if err != nil {
		return err
	}
	for _, dependency := range deps {
		if p.skipSoloPayload[erasureObjectKey{"solo_payload", dependency.id, 1}] {
			continue
		}
		key, e := p.soloPayloadObject(ctx, tx, dependency.id)
		if e != nil {
			return e
		}
		if e = p.addEdge(from, key); e != nil {
			return e
		}
	}
	return supersessionContextCurrent(ctx)
}

// Intake origins deliberately have no target sources: the immutable admission
// registry, rather than an untrusted envelope declaration, binds this copy.
func (p *erasureSeeds) soloIntakeOriginCopies(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	if from.Revision != 1 {
		return erasureNotFound()
	}
	admissions, err := erasureDependencies(ctx, tx, `SELECT admission_id,1 FROM solo_session_admissions
	 WHERE origin_kind='intake' AND origin_id=? ORDER BY admission_id`, from.ID)
	if err != nil {
		return err
	}
	for _, admission := range admissions {
		var m soloIntakeAdmission
		var payloadID, fingerprint, namespace string
		var observed int64
		err = tx.QueryRowContext(ctx, `SELECT a.session_id,s.principal,s.binding_kind,s.binding_id,a.source_scope,a.origin_payload_id,i.fingerprint,i.source_namespace,i.observed_at
		 FROM solo_session_admissions a JOIN solo_sessions s ON s.session_id=a.session_id
		 JOIN core_metadata c ON c.core_id=s.core_id JOIN intake_events i ON i.receipt_id=a.origin_id
		 WHERE a.admission_id=? AND a.origin_kind='intake' AND a.origin_id=?`, admission.id, from.ID).
			Scan(&m.id, &m.principal, &m.kind, &m.binding, &m.selector.CurrentProject, &payloadID, &fingerprint, &namespace, &observed)
		if err != nil || domain.ValidateSoloID(m.id) != nil || domain.ValidateSoloID(payloadID) != nil ||
			!scopepolicy.Text(m.principal) || !scopepolicy.Text(m.binding) || len(m.binding) > 128 ||
			(m.kind != "local" && m.kind != "client") || !scopepolicy.ScopeID(m.selector.CurrentProject) ||
			!validSHA256(fingerprint) || !ValidIntakeNamespace(namespace) || observed < 1 {
			return erasureNotFound()
		}
		// A nil parsed envelope checks the complete retained root/seal and client
		// attribution proof without hydrating content behind the erasure barrier.
		r := intake.Receipt{ReceiptID: from.ID, SourceNamespace: namespace, ObservedAt: time.UnixMicro(observed)}
		if err = m.recoverEnrollment(ctx, tx, r, fingerprint, nil); err != nil {
			return err
		}
		key, e := p.soloPayloadObject(ctx, tx, payloadID)
		if e != nil {
			return e
		}
		if e = p.addEdge(from, key); e != nil {
			return e
		}
	}
	return supersessionContextCurrent(ctx)
}
