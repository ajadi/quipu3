package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// These are admission seeds, not a complete deletion closure. No exported
// erasure writer exists until dependent-copy discovery, publication barriers,
// payload cleanup and recovery are implemented.
type erasureObjectKey struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

type erasureObject struct {
	erasureObjectKey
	BindingHash string `json:"binding_hash"`
}

type erasureEdge struct {
	From erasureObjectKey `json:"from"`
	To   erasureObjectKey `json:"to"`
}

type erasureAuthority struct {
	erasureObjectKey
	Scopes      []string `json:"scopes,omitempty"`
	BindingHash string   `json:"binding_hash"`
}

type erasureSeeds struct {
	request              domain.ErasureRequest
	intent               json.RawMessage
	fingerprint          string
	objects              map[erasureObjectKey]erasureObject
	edges                map[erasureEdge]bool
	authority            map[string]bool
	subjects             map[erasureObjectKey]erasureAuthority
	snapshot             scopepolicy.Snapshot
	access               knowledgeAccess
	consolidationChecked bool
	rebuildChecked       bool
	cutoverChecked       bool
	stateFamilies        map[string]int64
	// Trusted Solo planning only: omit exact serialization copies when
	// recompiling a canonical dependency frontier, never for erasure admission.
	skipSoloPayload map[erasureObjectKey]bool
}

func erasureNotFound() error { return domain.Fail("not_found", "erasure target is unavailable") }

func erasureBound() error { return domain.Fail("not_available", "erasure metadata bound exceeded") }

// The canonical command binds authenticated principal, complete selector and
// normalized typed targets. It contains neither free-text reasons nor payloads.
func erasureIntent(principal string, selector *scopepolicy.Selector, request domain.ErasureRequest) (domain.ErasureRequest, json.RawMessage, string, error) {
	request, err := domain.NormalizeErasure(request)
	if err != nil {
		return request, nil, "", err
	}
	raw, fingerprint, err := knowledgeRequest(principal, selector, "erase", request)
	if err != nil {
		return request, nil, "", err
	}
	if len(raw) > domain.ErasureMaxRequestBytes {
		return request, nil, "", domain.Invalid("erasure command exceeds bounded envelope")
	}
	return request, raw, fingerprint, nil
}

func (p *erasureSeeds) addObject(kind, id string, revision int64, binding any) (erasureObjectKey, error) {
	key := erasureObjectKey{kind, id, revision}
	raw, err := json.Marshal(struct {
		Object  erasureObjectKey `json:"object"`
		Binding any              `json:"binding"`
	}{key, binding})
	if err != nil {
		return key, err
	}
	object := erasureObject{key, knowledgeHash(raw)}
	if previous, ok := p.objects[key]; ok {
		if previous != object {
			return key, erasureNotFound()
		}
		return key, nil
	}
	if len(p.objects) >= domain.ErasureMaxObjects {
		return key, erasureBound()
	}
	p.objects[key] = object
	return key, nil
}

func (p *erasureSeeds) addEdge(from, to erasureObjectKey) error {
	if _, ok := p.objects[from]; !ok {
		return erasureNotFound()
	}
	if _, ok := p.objects[to]; !ok {
		return erasureNotFound()
	}
	edge := erasureEdge{from, to}
	if p.edges[edge] {
		return nil
	}
	if len(p.edges) >= domain.ErasureMaxEdges {
		return erasureBound()
	}
	p.edges[edge] = true
	return nil
}

// Evidence and atoms occupy separate durable namespaces. A collision in the
// authority evaluator's UUID namespace must fail, never replace an atom guard.
func (p *erasureSeeds) addEvidenceAuthority(id string, scopes []string) error {
	if err := p.addProvenanceAuthority(id, scopes); err != nil {
		return err
	}
	return p.addAuthoritySubject("evidence", id, 1)
}

func (p *erasureSeeds) addProvenanceAuthority(id string, scopes []string) error {
	raw, _ := json.Marshal(scopes)
	object, err := provenanceObject(id, string(raw))
	if err != nil {
		return erasureNotFound()
	}
	if previous, ok := p.snapshot.Objects[id]; ok {
		a, _ := json.Marshal(previous)
		b, _ := json.Marshal(object)
		if string(a) != string(b) {
			return erasureNotFound()
		}
	} else {
		p.snapshot.Objects[id] = object
	}
	p.authority[id] = true
	return nil
}

// Typed lookups, rather than a cached policy snapshot, survive payload GC and
// let exact retries resolve every authority subject from current metadata.
func (p *erasureSeeds) addAuthoritySubject(kind, id string, revision int64) error {
	if domain.ValidateID(id) != nil || revision < 1 || !slices.Contains([]string{"atom", "evidence", "assertion", "knowledge", "episode", "maintenance_job", "selection", "working_context", "procedure", "solo_payload"}, kind) {
		return erasureNotFound()
	}
	if p.subjects == nil {
		p.subjects = map[erasureObjectKey]erasureAuthority{}
	}
	key := erasureObjectKey{kind, id, revision}
	subject := erasureAuthority{erasureObjectKey: key}
	if kind != "atom" {
		for _, member := range p.snapshot.Objects[id].Memberships {
			subject.Scopes = append(subject.Scopes, member.Scope)
		}
		slices.Sort(subject.Scopes)
		if len(subject.Scopes) == 0 || len(subject.Scopes) > 16 {
			return erasureNotFound()
		}
	}
	raw, err := json.Marshal(struct {
		Subject erasureObjectKey `json:"subject"`
		Scopes  []string         `json:"scopes,omitempty"`
	}{key, subject.Scopes})
	if err != nil {
		return err
	}
	subject.BindingHash = knowledgeHash(raw)
	if previous, ok := p.subjects[key]; ok {
		if previous.BindingHash != subject.BindingHash {
			return erasureNotFound()
		}
		return nil
	}
	if len(p.subjects) >= domain.ErasureMaxObjects {
		return erasureBound()
	}
	p.subjects[key] = subject
	return nil
}

func (p *erasureSeeds) source(ctx context.Context, tx *sql.Tx, target domain.ErasureTarget) error {
	return p.sourceFrom(ctx, tx, target, 1)
}

// A retelling may be attached to a correction. Validate and authorize its whole
// source chain, but only discover copies of that correction and its successors.
func (p *erasureSeeds) sourceFrom(ctx context.Context, tx *sql.Tx, target domain.ErasureTarget, first int64) error {
	var current int64
	var namespace string
	var erased bool
	err := tx.QueryRowContext(ctx, `SELECT a.current_version,a.source_namespace,
	 EXISTS(SELECT 1 FROM erasure_source_roots WHERE source_receipt_id=a.assertion_id)
	 FROM assertions a WHERE a.assertion_id=?`, target.ID).Scan(&current, &namespace, &erased)
	if err != nil || erased || current != target.ExpectedRevision || current < 1 || current > 1024 || first < 1 || first > current {
		return erasureNotFound()
	}
	rows, err := tx.QueryContext(ctx, `SELECT v.version,v.evidence_id,e.evidence_version,e.memberships,
	 v.parent_version,v.supporting_roots,v.opposing_roots,i.fingerprint,i.source_namespace,e.trusted_source,i.scopes
	 FROM assertion_versions v JOIN evidence_records e ON e.evidence_id=v.evidence_id
	 JOIN intake_events i ON i.receipt_id=e.evidence_id WHERE v.assertion_id=? ORDER BY v.version LIMIT 1025`, target.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var founding []string
	var previous erasureObjectKey
	count := int64(0)
	for rows.Next() {
		var version int64
		var evidenceVersion int
		var evidence, members, supporting, opposing, fingerprint, source, trusted, intakeScopes string
		var parent sql.NullInt64
		if err = rows.Scan(&version, &evidence, &evidenceVersion, &members, &parent, &supporting, &opposing, &fingerprint, &source, &trusted, &intakeScopes); err != nil {
			return err
		}
		count++
		roots, _ := json.Marshal([]struct {
			EvidenceID string `json:"evidence_id"`
			Version    int    `json:"version"`
		}{{evidence, 1}})
		scopes, scopeErr := knowledgeScopes(members)
		intakeMemberships, intakeErr := knowledgeScopes(intakeScopes)
		if version != count || version > current || domain.ValidateID(evidence) != nil || evidenceVersion != 1 ||
			version == 1 && (evidence != target.ID || parent.Valid) ||
			version > 1 && (!parent.Valid || parent.Int64 != version-1) || supporting != string(roots) || opposing != "[]" ||
			source != namespace || trusted != namespace || !ValidIntakeNamespace(namespace) || !validSHA256(fingerprint) ||
			scopeErr != nil || intakeErr != nil || !slices.Equal(scopes, intakeMemberships) {
			return erasureNotFound()
		}
		if version == 1 {
			founding = scopes
		} else if !slices.Equal(founding, scopes) {
			return erasureNotFound()
		}
		if err = p.addEvidenceAuthority(evidence, scopes); err != nil {
			return err
		}
		if version < first {
			continue
		}
		binding := struct {
			Fingerprint string   `json:"fingerprint"`
			Namespace   string   `json:"namespace"`
			Memberships []string `json:"memberships"`
		}{fingerprint, namespace, scopes}
		original, err := p.addObject("source", evidence, 1, binding)
		if err != nil {
			return err
		}
		evidenceKey, err := p.addObject("evidence", evidence, 1, binding)
		if err != nil {
			return err
		}
		assertionKey, err := p.addObject("assertion", target.ID, version, struct {
			Evidence erasureObjectKey `json:"evidence"`
			Parent   sql.NullInt64    `json:"parent"`
		}{evidenceKey, parent})
		if err != nil {
			return err
		}
		if err = p.addEdge(original, evidenceKey); err == nil {
			err = p.addEdge(evidenceKey, assertionKey)
		}
		if err == nil && version > first {
			err = p.addEdge(previous, assertionKey)
		}
		if err != nil {
			return err
		}
		previous = assertionKey
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if count != current {
		return erasureNotFound()
	}
	if err = p.addAuthoritySubject("assertion", target.ID, current); err != nil {
		return err
	}
	return supersessionContextCurrent(ctx)
}

func (p *erasureSeeds) atom(ctx context.Context, tx *sql.Tx, target domain.ErasureTarget) error {
	object, ok := p.snapshot.Objects[target.ID]
	if !ok || object.Revision != target.ExpectedRevision {
		return erasureNotFound()
	}
	var model string
	var erased bool
	if err := tx.QueryRowContext(ctx, `SELECT authorization_model,
	 EXISTS(SELECT 1 FROM erasure_atom_roots WHERE atom_id=atoms.id) FROM atoms WHERE id=?`, target.ID).Scan(&model, &erased); err != nil || erased || model != scopepolicy.Version {
		return erasureNotFound()
	}
	p.authority[target.ID] = true
	if err := p.addAuthoritySubject("atom", target.ID, object.Revision); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,atom_revision,kind,payload_version,occurred_at FROM events
	 WHERE atom_id=? ORDER BY atom_revision LIMIT ?`, target.ID, domain.ErasureMaxObjects+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := int64(0)
	for rows.Next() {
		var event string
		var revision int64
		var kind string
		var payloadVersion int
		var occurred int64
		if err = rows.Scan(&event, &revision, &kind, &payloadVersion, &occurred); err != nil {
			return err
		}
		count++
		if revision != count || revision > object.Revision || domain.ValidateID(event) != nil || payloadVersion != 1 || occurred <= 0 ||
			!slices.Contains([]string{"created", "updated", "superseded", "contradicted", "merged", "invalidated", "expired", "adopted"}, kind) {
			return erasureNotFound()
		}
		atomKey, err := p.addObject("atom", target.ID, revision, object)
		if err != nil {
			return err
		}
		eventKey, err := p.addObject("atom_event", event, revision, struct {
			Atom       erasureObjectKey `json:"atom"`
			Kind       string           `json:"kind"`
			OccurredAt int64            `json:"occurred_at"`
		}{atomKey, kind, occurred})
		if err != nil {
			return err
		}
		if err = p.addEdge(atomKey, eventKey); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if count != object.Revision {
		return erasureNotFound()
	}
	return supersessionContextCurrent(ctx)
}

// Require both endpoints and every contributor's current membership, even if
// normal GET can expose the object through one membership or a promotion.
func (p *erasureSeeds) validateAuthority(ctx context.Context) error {
	queue := make([]string, 0, len(p.authority))
	for id := range p.authority {
		queue = append(queue, id)
	}
	for i := 0; i < len(queue); i++ {
		object, ok := p.snapshot.Objects[queue[i]]
		if !ok || len(object.Memberships) == 0 {
			return erasureNotFound()
		}
		required := slices.Clone(object.Guard.Endpoints)
		for _, source := range object.Guard.Sources {
			if contributor, ok := p.snapshot.Objects[source.ID]; !ok || contributor.Revision != source.Revision {
				return erasureNotFound()
			}
			required = append(required, source.ID)
		}
		for _, id := range required {
			if !p.authority[id] {
				if len(p.authority) >= domain.ErasureMaxObjects {
					return erasureBound()
				}
				p.authority[id] = true
				if err := p.addAuthoritySubject("atom", id, p.snapshot.Objects[id].Revision); err != nil {
					return err
				}
				queue = append(queue, id)
			}
		}
	}
	return supersessionContextCurrent(ctx)
}

func (p *erasureSeeds) authorize(ctx context.Context, principal string, selector *scopepolicy.Selector) error {
	if err := p.validateAuthority(ctx); err != nil {
		return err
	}
	issued := time.Now().UTC()
	for _, operation := range []string{"write", "get"} {
		decision, err := p.snapshot.Resolve(principal, selector, operation, issued)
		if err != nil {
			return erasureNotFound()
		}
		for id := range p.authority {
			object := p.snapshot.Objects[id]
			if !episodePermitted(p.snapshot, decision, object) {
				return erasureNotFound()
			}
			permission := decision.Permissions[id]
			for _, membership := range object.Memberships {
				if !slices.ContainsFunc(permission.Witnesses, func(w scopepolicy.Witness) bool {
					grant, granted := decision.Grants[membership.Scope]
					return granted && w.Scope == membership.Scope && w.MembershipRevision == membership.Revision &&
						w.GrantID == grant.ID && w.GrantRevision == grant.Revision
				}) {
					return erasureNotFound()
				}
			}
		}
		p.access.decisions = append(p.access.decisions, &authorizedAccess{decision: decision})
		if p.access.expires.IsZero() || decision.ExpiresAt.Before(p.access.expires) {
			p.access.expires = decision.ExpiresAt
		}
	}
	return supersessionContextCurrent(ctx)
}

func validSHA256(value string) bool {
	return len(value) == 64 && strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' && r < 'a' || r > 'f' }) == -1
}

// The caller must hold the store's authority write lock and fresh transaction.
// This helper is read-only. Root discovery is deliberately not treated as the
// complete closure, or accepted by the public service as a deletion candidate.
func (s *Store) erasureRootSeeds(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, request domain.ErasureRequest) (*erasureSeeds, error) {
	r, intent, fingerprint, err := erasureIntent(principal, selector, request)
	if err != nil {
		return nil, err
	}
	snapshot, _, err := s.erasureAuthoritySnapshot(ctx, tx)
	if err != nil {
		return nil, err
	}
	p := &erasureSeeds{request: r, intent: intent, fingerprint: fingerprint, snapshot: snapshot,
		objects: map[erasureObjectKey]erasureObject{}, edges: map[erasureEdge]bool{}, authority: map[string]bool{}}
	for _, target := range r.Targets {
		if target.Kind == "source_root" {
			err = p.source(ctx, tx, target)
		} else if target.Kind == "working_context" {
			err = p.workingContext(ctx, tx, target)
		} else if target.Kind == "procedure" {
			err = p.procedure(ctx, tx, target)
		} else {
			err = p.atom(ctx, tx, target)
		}
		if err != nil {
			return nil, err
		}
	}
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
