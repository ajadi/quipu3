package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const knowledgeTimeout = 30 * time.Second

// TASK-114 seams are private test support; real lease admission always uses real time.
var knowledgeClockSeam func() time.Time
var knowledgeFaultSeam func(string) error

func knowledgeNow() time.Time {
	if knowledgeClockSeam != nil {
		return knowledgeClockSeam().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func knowledgeFault(phase string) error {
	if knowledgeFaultSeam != nil {
		return knowledgeFaultSeam(phase)
	}
	return nil
}

func knowledgeNotFound() error { return domain.Fail("not_found", "Knowledge is unavailable") }
func knowledgeSaturated() error {
	return domain.Fail("not_available", "Knowledge resource ceiling reached")
}

func knowledgeContext(parent context.Context) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(knowledgeTimeout)
	if caller, ok := parent.Deadline(); ok {
		deadline = minTime(deadline, caller)
	}
	// Equality with an earlier caller installs a fresh native timer even if its Err lags.
	return context.WithDeadline(parent, deadline)
}

func knowledgeFailure(parent, work context.Context, expiry time.Time, err error) error {
	if err == nil {
		return nil
	}
	if current := supersessionContextCurrent(parent); current != nil {
		return current
	}
	if !expiry.IsZero() && !time.Now().Before(expiry) {
		return domain.Fail("policy_rejected", "authorization lease expired")
	}
	if supersessionContextCurrent(work) != nil {
		return domain.Fail("not_available", "Knowledge execution is unavailable")
	}
	return err
}

func knowledgeHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type knowledgeIntent struct {
	Principal string               `json:"principal"`
	Operation string               `json:"operation"`
	Selector  scopepolicy.Selector `json:"selector"`
	Request   json.RawMessage      `json:"request"`
}

func knowledgeRequest(principal string, selector *scopepolicy.Selector, operation string, request any) ([]byte, string, error) {
	if !scopepolicy.Text(principal) || len(principal) > 256 || selector == nil {
		return nil, "", domain.Invalid("Knowledge actor and explicit selector are required")
	}
	canonical := *selector
	canonical.RelatedScopes = slices.Clone(selector.RelatedScopes)
	slices.Sort(canonical.RelatedScopes)
	rawRequest, err := json.Marshal(request)
	if err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(knowledgeIntent{principal, operation, canonical, rawRequest})
	if err != nil || len(raw) > domain.MaxContentBytes {
		return nil, "", domain.Invalid("Knowledge command exceeds bounded envelope")
	}
	return raw, knowledgeHash(raw), nil
}

// No source interpretation or Knowledge body is loaded by these metadata helpers.
type knowledgeSource struct {
	ref                        domain.KnowledgeSource
	evidence, scopes, founding string
	current                    int
	retention                  *domain.SourceLifecycleReceipt
	lifecycle                  *domain.SourceLifecycleReceipt
	retracted                  bool
	withdrawn                  bool
}

func knowledgeScopes(raw string) ([]string, error) {
	var scopes []string
	if len(raw) > 16*1024 || json.Unmarshal([]byte(raw), &scopes) != nil || len(scopes) < 1 || len(scopes) > 16 {
		return nil, knowledgeNotFound()
	}
	slices.Sort(scopes)
	for i, scope := range scopes {
		// Use the same domain membership validation, without defaulting taxonomy.
		parts := strings.Split(scope, ":")
		if len(parts) != 2 || !slices.Contains([]string{"user", "project", "domain"}, parts[0]) || !scopepolicy.Text(parts[1]) || len(scope) > 512 || i > 0 && scopes[i-1] == scope {
			return nil, knowledgeNotFound()
		}
	}
	return scopes, nil
}

func knowledgeEvidenceShape(ctx context.Context, tx *sql.Tx, id string, version int) (string, string, int, error) {
	if err := supersessionContextCurrent(ctx); err != nil {
		return "", "", 0, err
	}
	var evidence, scopes, supporting, opposing string
	var current, evidenceVersion int
	err := tx.QueryRowContext(ctx, `SELECT v.evidence_id,e.memberships,e.evidence_version,a.current_version,v.supporting_roots,v.opposing_roots
	 FROM assertion_versions v JOIN assertions a ON a.assertion_id=v.assertion_id JOIN evidence_records e ON e.evidence_id=v.evidence_id
	 WHERE v.assertion_id=? AND v.version=?`, id, version).Scan(&evidence, &scopes, &evidenceVersion, &current, &supporting, &opposing)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = knowledgeNotFound()
		}
		return "", "", 0, err
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return "", "", 0, err
	}
	canonical, _ := json.Marshal([]struct {
		EvidenceID string `json:"evidence_id"`
		Version    int    `json:"version"`
	}{{evidence, 1}})
	if domain.ValidateID(id) != nil || domain.ValidateID(evidence) != nil || evidenceVersion != 1 || current < version || current > 1024 || supporting != string(canonical) || opposing != "[]" {
		return "", "", 0, knowledgeNotFound()
	}
	return evidence, scopes, current, nil
}

func knowledgeLoadSource(ctx context.Context, tx *sql.Tx, ref domain.KnowledgeSource) (knowledgeSource, error) {
	info := knowledgeSource{ref: ref}
	var err error
	info.evidence, info.scopes, info.current, err = knowledgeEvidenceShape(ctx, tx, ref.AssertionID, ref.Version)
	if err != nil {
		return info, err
	}
	var foundingVersion int
	if err = tx.QueryRowContext(ctx, "SELECT memberships,evidence_version FROM evidence_records WHERE evidence_id=?", ref.AssertionID).Scan(&info.founding, &foundingVersion); err != nil {
		return info, soloIntegritySafeWorkError(ctx, err, knowledgeNotFound())
	}
	original, err := knowledgeScopes(info.founding)
	if err != nil || foundingVersion != 1 {
		return info, knowledgeNotFound()
	}
	selected, err := knowledgeScopes(info.scopes)
	if err != nil || !slices.Equal(original, selected) {
		return info, knowledgeNotFound()
	}
	// A missing/rewound/malformed live head is unavailable, never a stale fallback.
	_, live, current, err := knowledgeEvidenceShape(ctx, tx, ref.AssertionID, info.current)
	liveScopes, scopeErr := knowledgeScopes(live)
	if err != nil || scopeErr != nil || current != info.current || !slices.Equal(original, liveScopes) {
		return info, knowledgeNotFound()
	}
	canonical, _ := json.Marshal(original)
	info.founding, info.scopes = string(canonical), string(canonical)
	if err = sourceLifecycleMetadata(ctx, tx, &info); err != nil {
		return info, err
	}
	info.withdrawn, err = soloSupportWithdrawn(ctx, tx, domain.SoloTarget{Kind: "assertion", ID: ref.AssertionID}, int64(ref.Version))
	if err != nil {
		return info, err
	}
	return info, nil
}

type knowledgeMetadata struct {
	membersHash, sourcesHash                                    string
	id, members, creator                                        string
	head, revision, bytes, sourceCount                          int
	recorded, created                                           int64
	status, acceptedBy, operation, principal, command, bodyHash string
	derivation                                                  int
	fixed                                                       []string
	sources                                                     []knowledgeSource
	parents                                                     []domain.KnowledgeParent
	ancestors                                                   []knowledgeMetadata
	lineageStale                                                bool
	withdrawn                                                   bool
}

func knowledgeMetadataFault(ctx context.Context, tx *sql.Tx, id string, revision int) error {
	// Only normalized scalar identities, commands, source rows and hashes belong
	// to the pre-authority proof. No protected body/request column is touched.
	const query = `SELECT
	 NOT EXISTS(SELECT 1 FROM knowledge_versions v JOIN knowledge_commands c ON c.knowledge_id=v.knowledge_id AND c.revision=v.revision
	 WHERE v.knowledge_id=?1 AND v.revision=?2 AND c.principal=v.principal AND c.command_id=v.command_id AND c.operation=v.operation AND c.recorded_at=v.recorded_at)
	 OR NOT EXISTS(SELECT 1 FROM knowledge_heads h JOIN knowledge_versions v ON v.knowledge_id=h.knowledge_id AND v.revision=h.revision
	 JOIN knowledge_commands c ON c.knowledge_id=v.knowledge_id AND c.revision=v.revision
	 WHERE h.knowledge_id=?1 AND h.recorded_at=v.recorded_at AND c.principal=v.principal AND c.command_id=v.command_id AND c.operation=v.operation AND c.recorded_at=v.recorded_at)
	 OR NOT EXISTS(SELECT 1 FROM knowledge_records r JOIN knowledge_versions v ON v.knowledge_id=r.knowledge_id AND v.revision=1
	 WHERE r.knowledge_id=?1 AND r.creator=v.principal AND r.recorded_at=v.recorded_at AND v.operation='derive')
	 OR EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=?1 AND v.revision=?2 AND v.operation='accept' AND
	 NOT EXISTS(SELECT 1 FROM knowledge_versions p WHERE p.knowledge_id=v.knowledge_id AND p.revision=v.parent_revision AND p.status='proposed' AND p.body_hash=v.body_hash AND p.sources_hash=v.sources_hash AND p.derivation_revision=v.derivation_revision))
	 OR EXISTS(SELECT 1 FROM knowledge_versions v JOIN knowledge_sources s ON s.knowledge_id=v.knowledge_id AND s.revision=v.revision WHERE v.knowledge_id=?1 AND v.revision=?2 AND v.operation='accept' AND
	 NOT EXISTS(SELECT 1 FROM knowledge_sources p WHERE p.knowledge_id=s.knowledge_id AND p.revision=v.parent_revision AND p.assertion_id=s.assertion_id AND p.assertion_version=s.assertion_version AND p.role=s.role AND p.evidence_id=s.evidence_id))`
	var faulty bool
	if err := tx.QueryRowContext(ctx, query, id, revision).Scan(&faulty); err != nil {
		return err
	}
	if faulty {
		return knowledgeNotFound()
	}
	return supersessionContextCurrent(ctx)
}

func knowledgeVersionFault(ctx context.Context, tx *sql.Tx, id string, revision int) error {
	// SQLite returns only reference/binding facts; it never returns body/request text here.
	const query = `SELECT NOT EXISTS(SELECT 1 FROM knowledge_versions v JOIN knowledge_commands c ON c.knowledge_id=v.knowledge_id AND c.revision=v.revision
	 WHERE v.knowledge_id=?1 AND v.revision=?2 AND c.principal=v.principal AND c.command_id=v.command_id AND c.operation=v.operation AND c.recorded_at=v.recorded_at)
	 OR EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=?1 AND v.revision=?2 AND (
	 EXISTS(SELECT 1 FROM json_tree(v.body) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1)
	 OR EXISTS(SELECT 1 FROM json_tree(v.body) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*'))
	 OR coalesce(json_type(v.body,'$.sources'),'')<>'array'
	 OR json_array_length(v.body,'$.sources') IS NOT (SELECT source_count FROM knowledge_records WHERE knowledge_id=?1)
	 OR (SELECT count(*) FROM knowledge_sources WHERE knowledge_id=?1 AND revision=?2) IS NOT (SELECT source_count FROM knowledge_records WHERE knowledge_id=?1)
	 OR EXISTS(SELECT 1 FROM json_each(v.body,'$.sources') r WHERE NOT EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=v.knowledge_id AND s.revision=v.revision AND s.assertion_id=json_extract(r.value,'$.assertion_id') AND s.assertion_version=json_extract(r.value,'$.version') AND s.role=json_extract(r.value,'$.role')))
	 OR EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=v.knowledge_id AND s.revision=v.revision AND NOT EXISTS(SELECT 1 FROM json_each(v.body,'$.sources') r WHERE s.assertion_id=json_extract(r.value,'$.assertion_id') AND s.assertion_version=json_extract(r.value,'$.version') AND s.role=json_extract(r.value,'$.role')))
	 OR v.operation='accept' AND NOT EXISTS(SELECT 1 FROM knowledge_versions p WHERE p.knowledge_id=v.knowledge_id AND p.revision=v.parent_revision AND p.status='proposed' AND p.body_hash=v.body_hash AND p.sources_hash=v.sources_hash AND p.derivation_revision=v.derivation_revision)
	 OR v.operation='accept' AND EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=v.knowledge_id AND s.revision=v.revision AND NOT EXISTS(SELECT 1 FROM knowledge_sources p WHERE p.knowledge_id=s.knowledge_id AND p.revision=v.parent_revision AND p.assertion_id=s.assertion_id AND p.assertion_version=s.assertion_version AND p.role=s.role AND p.evidence_id=s.evidence_id))
	 )) OR EXISTS(SELECT 1 FROM knowledge_commands c WHERE c.knowledge_id=?1 AND c.revision=?2 AND (
	 EXISTS(SELECT 1 FROM json_tree(c.request) j WHERE j.parent IS NOT NULL GROUP BY j.parent,j.key HAVING count(*)>1)
	 OR EXISTS(SELECT 1 FROM json_tree(c.request) j WHERE typeof(j.key)='text' AND (j.key='' OR instr(CAST(j.key AS BLOB),x'00')>0 OR j.key GLOB '*[^a-z_]*'))
	 OR json_extract(c.request,'$.principal') IS NOT c.principal OR json_extract(c.request,'$.operation') IS NOT c.operation
	 OR json_extract(c.request,'$.request.knowledge_id') IS NOT c.knowledge_id OR json_extract(c.request,'$.request.command_id') IS NOT c.command_id
	 OR json_extract(c.request,'$.request.version') IS NOT 1 OR json_extract(c.request,'$.request.expected_revision') IS NOT c.revision-1
	 OR c.operation='derive' AND (json_extract(c.request,'$.request.memberships') IS NOT (SELECT memberships FROM knowledge_records WHERE knowledge_id=?1) OR json_extract(c.request,'$.request.body') IS NOT (SELECT body FROM knowledge_versions WHERE knowledge_id=?1 AND revision=?2))
	 ))`
	var faulty bool
	if err := tx.QueryRowContext(ctx, query, id, revision).Scan(&faulty); err != nil {
		return err
	}
	if faulty {
		return knowledgeNotFound()
	}
	return supersessionContextCurrent(ctx)
}

func loadKnowledgeMetadata(ctx context.Context, tx *sql.Tx, id string, revision int) (knowledgeMetadata, error) {
	if admit, ok := ctx.Value(knowledgeStateAdmissionKey{}).(func(context.Context, string, int) error); ok {
		if err := admit(ctx, id, revision); err != nil {
			return knowledgeMetadata{}, err
		}
	}
	m := knowledgeMetadata{id: id}
	if err := supersessionContextCurrent(ctx); err != nil {
		return m, err
	}
	err := tx.QueryRowContext(ctx, `SELECT r.creator,r.memberships,r.memberships_hash,r.source_count,r.recorded_at,h.revision,h.payload_bytes
	 FROM knowledge_records r JOIN knowledge_heads h ON h.knowledge_id=r.knowledge_id WHERE r.knowledge_id=?`, id).
		Scan(&m.creator, &m.members, &m.membersHash, &m.sourceCount, &m.created, &m.head, &m.bytes)
	if errors.Is(err, sql.ErrNoRows) {
		return m, knowledgeNotFound()
	}
	if err != nil {
		return m, err
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return m, err
	}
	if _, err = knowledgeScopes(m.members); err != nil || knowledgeHash([]byte(m.members)) != m.membersHash || m.head < 1 || m.head > domain.MaxKnowledgeRevisions || m.bytes < 1 || m.bytes > domain.MaxKnowledgeBytes || m.sourceCount < 1 || m.sourceCount > domain.MaxKnowledgeSources {
		return m, knowledgeNotFound()
	}
	if revision == 0 {
		revision = m.head
	}
	m.revision = revision
	if revision < 1 || revision > m.head {
		return m, knowledgeNotFound()
	}
	m.withdrawn, err = soloSupportWithdrawn(ctx, tx, domain.SoloTarget{Kind: "knowledge", ID: id}, int64(revision))
	if err != nil {
		return m, err
	}
	err = tx.QueryRowContext(ctx, `SELECT status,accepted_by,operation,principal,command_id,body_hash,sources_hash,derivation_revision,recorded_at FROM knowledge_versions WHERE knowledge_id=? AND revision=?`, id, revision).
		Scan(&m.status, &m.acceptedBy, &m.operation, &m.principal, &m.command, &m.bodyHash, &m.sourcesHash, &m.derivation, &m.recorded)
	if err != nil {
		return m, knowledgeNotFound()
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return m, err
	}
	if m.recorded < m.created || (m.operation == "derive" && (m.status != "proposed" || m.acceptedBy != "" || m.derivation != revision)) || (m.operation == "accept" && (m.status != "accepted" || m.acceptedBy != m.principal || m.derivation >= revision || m.derivation < 1)) || !slices.Contains([]string{"derive", "accept"}, m.operation) {
		return m, knowledgeNotFound()
	}
	rows, err := tx.QueryContext(ctx, "SELECT assertion_id,founding_evidence_id FROM knowledge_source_identities WHERE knowledge_id=? ORDER BY assertion_id LIMIT 17", id)
	if err != nil {
		return m, err
	}
	for rows.Next() {
		var assertion, founding string
		if err = rows.Scan(&assertion, &founding); err != nil || founding != assertion || assertion == id || domain.ValidateID(assertion) != nil {
			rows.Close()
			return m, knowledgeNotFound()
		}
		m.fixed = append(m.fixed, assertion)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return m, err
	}
	if len(m.fixed) != m.sourceCount {
		return m, knowledgeNotFound()
	}
	if err = supersessionContextCurrent(ctx); err != nil {
		return m, err
	}
	rows, err = tx.QueryContext(ctx, "SELECT assertion_id,assertion_version,role,evidence_id FROM knowledge_sources WHERE knowledge_id=? AND revision=? ORDER BY assertion_id LIMIT 17", id, revision)
	if err != nil {
		return m, err
	}
	var refs []domain.KnowledgeSource
	var evidence []string
	for rows.Next() {
		var ref domain.KnowledgeSource
		var root string
		if err = rows.Scan(&ref.AssertionID, &ref.Version, &ref.Role, &root); err != nil {
			rows.Close()
			return m, err
		}
		refs, evidence = append(refs, ref), append(evidence, root)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return m, err
	}
	if len(refs) != len(m.fixed) {
		return m, knowledgeNotFound()
	}
	for i, ref := range refs {
		if ref.AssertionID != m.fixed[i] || ref.Version < 1 || ref.Version > 1024 || !slices.Contains([]string{"substantive", "reference_only", "unknown"}, ref.Role) {
			return m, knowledgeNotFound()
		}
		info, err := knowledgeLoadSource(ctx, tx, ref)
		if err != nil {
			return m, err
		}
		if info.evidence != evidence[i] || info.evidence == id {
			return m, knowledgeNotFound()
		}
		m.sources = append(m.sources, info)
	}
	if knowledgeSourceHash(m) != m.sourcesHash {
		return m, knowledgeNotFound()
	}
	if err = knowledgeMetadataFault(ctx, tx, id, revision); err != nil {
		return m, err
	}
	if err = knowledgeInvalidationProof(ctx, tx, m); err != nil {
		return m, err
	}
	if err = knowledgeLineageProof(ctx, tx, &m); err != nil {
		return m, err
	}
	return m, nil
}

type knowledgeAccess struct {
	decisions []*authorizedAccess
	expires   time.Time
}

func (a knowledgeAccess) current(ctx context.Context, q epochQuerier, transaction *leaseTransaction) error {
	if err := transaction.check(); err != nil {
		return err
	}
	for _, access := range a.decisions {
		if err := access.currentUsing(ctx, q); err != nil {
			return transaction.contextError(err)
		}
	}
	return transaction.check()
}

func (a knowledgeAccess) advanced() knowledgeAccess {
	updated := make([]*authorizedAccess, len(a.decisions))
	for i, prior := range a.decisions {
		copy := prior.clone()
		copy.decision.Epoch++ // Exactly one head trigger; keep every original time/grant.
		updated[i] = copy
	}
	a.decisions = updated
	return a
}

func (s *Store) knowledgeAuthority(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, m knowledgeMetadata, operation string, historical bool) (knowledgeAccess, error) {
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	if err != nil {
		return knowledgeAccess{}, err
	}
	return s.knowledgeAuthorityAt(ctx, tx, principal, selector, m, operation, historical, snapshot, soloAuthorityNow(ctx))
}

// Composition supplies its original authority and issue time. Extending the
// metadata object set never renews grants or mutates the search snapshot.
func (s *Store) knowledgeAuthorityAt(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, m knowledgeMetadata, operation string, historical bool, snapshot scopepolicy.Snapshot, issued time.Time) (knowledgeAccess, error) {
	var zero knowledgeAccess
	if err := erasureIdentityAvailable(ctx, tx, "knowledge", m.id); err != nil {
		return zero, err
	}
	if err := supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	snapshot.Objects = maps.Clone(snapshot.Objects)
	objects := map[string][]string{}
	add := func(id, raw string) error {
		scopes, err := knowledgeScopes(raw)
		if err != nil || id == m.id {
			return knowledgeNotFound()
		}
		objects[id] = append(objects[id], scopes...)
		return nil
	}
	own, err := provenanceObject(m.id, m.members)
	if err != nil {
		return zero, knowledgeNotFound()
	}
	snapshot.Objects[m.id] = own
	for _, info := range m.sources {
		if err = erasureIdentityAvailable(ctx, tx, "assertion", info.ref.AssertionID); err != nil {
			return zero, err
		}
		if err = erasureIdentityAvailable(ctx, tx, "evidence", info.evidence); err != nil {
			return zero, err
		}
		if err = add(info.ref.AssertionID, info.founding); err != nil {
			return zero, err
		}
		if err = add(info.evidence, info.scopes); err != nil {
			return zero, err
		}
		if info.current != info.ref.Version {
			live, err := knowledgeLoadSource(ctx, tx, domain.KnowledgeSource{AssertionID: info.ref.AssertionID, Version: info.current, Role: info.ref.Role})
			if err != nil {
				return zero, err
			}
			if err = erasureIdentityAvailable(ctx, tx, "evidence", live.evidence); err != nil {
				return zero, err
			}
			if err = add(live.evidence, live.scopes); err != nil {
				return zero, err
			}
		}
	}
	for _, ancestor := range m.ancestors {
		if err = erasureIdentityAvailable(ctx, tx, "knowledge", ancestor.id); err != nil {
			return zero, err
		}
		if err = add(ancestor.id, ancestor.members); err != nil {
			return zero, err
		}
	}
	for id, scopes := range objects {
		slices.Sort(scopes)
		raw, _ := json.Marshal(slices.Compact(scopes))
		object, err := provenanceObject(id, string(raw))
		if err != nil {
			return zero, knowledgeNotFound()
		}
		snapshot.Objects[id] = object
	}
	access := knowledgeAccess{}
	resolve := func(op string, ownRequired, sourcesRequired bool) error {
		decision, err := resolvePacketAuthority(ctx, snapshot, principal, selector, op, issued)
		if err != nil {
			return knowledgeNotFound()
		}
		if ownRequired && !episodePermitted(snapshot, decision, own) {
			return knowledgeNotFound()
		}
		if sourcesRequired {
			for id := range objects {
				if !episodePermitted(snapshot, decision, snapshot.Objects[id]) {
					return knowledgeNotFound()
				}
			}
		}
		access.decisions = append(access.decisions, &authorizedAccess{store: s, decision: decision})
		if access.expires.IsZero() || decision.ExpiresAt.Before(access.expires) {
			access.expires = decision.ExpiresAt
		}
		return nil
	}
	if err = resolve(operation, true, operation == "get"); err != nil {
		return zero, err
	}
	if operation != "get" {
		if err = resolve("get", false, true); err != nil {
			return zero, err
		}
	}
	if historical {
		if err = resolve("history", true, true); err != nil {
			return zero, err
		}
	}
	return access, supersessionContextCurrent(ctx)
}

func knowledgeRootsCurrent(m knowledgeMetadata) bool {
	for _, info := range m.sources {
		if info.ref.Version != info.current || info.retracted {
			return false
		}
	}
	return true
}

func knowledgeSourcesCurrent(m knowledgeMetadata) bool {
	return knowledgeRootsCurrent(m) && !m.lineageStale && !knowledgeWithdrawnSupport(m)
}

func knowledgeRecheckHeads(ctx context.Context, tx *sql.Tx, m knowledgeMetadata) error {
	for _, selected := range append([]knowledgeMetadata{m}, m.ancestors...) {
		// New derivations and source-only proofs have no retained generation yet.
		if selected.revision == 0 {
			continue
		}
		withdrawn, err := soloSupportWithdrawn(ctx, tx, domain.SoloTarget{Kind: "knowledge", ID: selected.id}, int64(selected.revision))
		if err != nil {
			return err
		}
		if withdrawn != selected.withdrawn {
			return knowledgeNotFound()
		}
	}
	for _, ancestor := range m.ancestors {
		var head int
		if err := tx.QueryRowContext(ctx, "SELECT revision FROM knowledge_heads WHERE knowledge_id=?", ancestor.id).Scan(&head); err != nil || head != ancestor.head {
			return knowledgeNotFound()
		}
	}
	for _, info := range m.sources {
		var head int
		if err := tx.QueryRowContext(ctx, "SELECT current_version FROM assertions WHERE assertion_id=?", info.ref.AssertionID).Scan(&head); err != nil || head != info.current {
			return knowledgeNotFound()
		}
		current := info
		withdrawn, err := soloSupportWithdrawn(ctx, tx, domain.SoloTarget{Kind: "assertion", ID: info.ref.AssertionID}, int64(info.ref.Version))
		if err != nil {
			return err
		}
		if withdrawn != info.withdrawn {
			return knowledgeNotFound()
		}
		if err := sourceLifecycleMetadata(ctx, tx, &current); err != nil || current.retracted != info.retracted || (current.retention == nil) != (info.retention == nil) || (current.lifecycle == nil) != (info.lifecycle == nil) {
			return knowledgeNotFound()
		}
		if current.retention != nil && *current.retention != *info.retention {
			return knowledgeNotFound()
		}
		if current.lifecycle != nil && *current.lifecycle != *info.lifecycle {
			return knowledgeNotFound()
		}
	}
	if err := sourceLifecyclePayloadProof(ctx, tx, m); err != nil {
		return err
	}
	return supersessionContextCurrent(ctx)
}

func knowledgeLoadBody(ctx context.Context, transaction *leaseTransaction, access knowledgeAccess, m knowledgeMetadata) (domain.KnowledgeBody, string, error) {
	var body domain.KnowledgeBody
	if err := access.current(ctx, transaction.tx, transaction); err != nil {
		return body, "", err
	}
	if err := sourceLifecyclePayloadProof(ctx, transaction.tx, m); err != nil {
		return body, "", err
	}
	if err := knowledgeVersionFault(ctx, transaction.tx, m.id, m.revision); err != nil {
		return body, "", transaction.contextError(err)
	}
	if err := access.current(ctx, transaction.tx, transaction); err != nil {
		return body, "", err
	}
	if err := knowledgeFault("before_body"); err != nil {
		return body, "", err
	}
	if err := access.current(ctx, transaction.tx, transaction); err != nil {
		return body, "", err
	}
	var raw string
	if err := transaction.tx.QueryRowContext(ctx, "SELECT body FROM knowledge_versions WHERE knowledge_id=? AND revision=?", m.id, m.revision).Scan(&raw); err != nil {
		return body, "", err
	}
	if err := access.current(ctx, transaction.tx, transaction); err != nil {
		return body, "", err
	}
	if len(raw) > domain.MaxKnowledgeBodyBytes || knowledgeHash([]byte(raw)) != m.bodyHash || json.Unmarshal([]byte(raw), &body) != nil {
		return body, "", knowledgeNotFound()
	}
	normalized, err := domain.NormalizeKnowledgeBody(body)
	if err != nil {
		return body, "", knowledgeNotFound()
	}
	canonical, _ := json.Marshal(normalized)
	if string(canonical) != raw || len(normalized.Sources) != len(m.sources) {
		return body, "", knowledgeNotFound()
	}
	for i, ref := range normalized.Sources {
		if ref != m.sources[i].ref {
			return body, "", knowledgeNotFound()
		}
	}
	if !slices.Equal(normalized.Parents, m.parents) {
		return body, "", knowledgeNotFound()
	}
	return normalized, raw, nil
}

func (s *Store) knowledgeRetry(ctx context.Context, transaction *leaseTransaction, principal string, selector *scopepolicy.Selector, command string, intent []byte, fingerprint string) (domain.KnowledgeReceipt, bool, error) {
	var zero domain.KnowledgeReceipt
	var id string
	var revision int
	err := transaction.tx.QueryRowContext(ctx, "SELECT knowledge_id,revision FROM knowledge_commands WHERE principal=? AND command_id=?", principal, command).Scan(&id, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, err
	}
	m, err := loadKnowledgeMetadata(ctx, transaction.tx, id, revision)
	if err != nil {
		return zero, true, err
	}
	access, err := s.knowledgeAuthority(ctx, transaction.tx, principal, selector, m, "write", false)
	if err != nil {
		return zero, true, err
	}
	work, err := transaction.arm(access.expires)
	if err != nil {
		return zero, true, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, true, err
	}
	// Compare the immutable canonical intent hash after full authority. Neither
	// stored request nor old body is needed for this original scalar receipt.
	var identical bool
	err = transaction.tx.QueryRowContext(work, "SELECT fingerprint=? FROM knowledge_commands WHERE principal=? AND command_id=?", fingerprint, principal, command).Scan(&identical)
	if err != nil {
		return zero, true, transaction.contextError(err)
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, true, err
	}
	if !identical {
		return zero, true, domain.Fail("conflict", "Knowledge command has different input")
	}
	if err = transaction.close(); err != nil {
		return zero, true, err
	}
	if err = access.current(transaction.parent, s.db, transaction); err != nil {
		return zero, true, err
	}
	return domain.KnowledgeReceipt{Version: 1, KnowledgeID: m.id, Revision: m.revision, Status: m.status, RecordedAt: time.UnixMicro(m.recorded).UTC()}, true, nil
}

type knowledgeCandidate struct {
	Intent               json.RawMessage                     `json:"intent"`
	Receipt              domain.KnowledgeReceipt             `json:"receipt"`
	Memberships          []string                            `json:"memberships"`
	Sources              []domain.KnowledgeEvidenceReference `json:"sources"`
	AcceptedBody         *domain.KnowledgeBody               `json:"accepted_body,omitempty"`
	BodyHash             string                              `json:"body_hash"`
	MembershipsHash      string                              `json:"memberships_hash"`
	SourcesHash          string                              `json:"sources_hash"`
	DerivationRevision   int                                 `json:"derivation_revision"`
	AccumulatedBodyBytes int                                 `json:"accumulated_body_bytes"`
	PolicyEpoch          int64                               `json:"policy_epoch"`
}

func knowledgeSourceViews(m knowledgeMetadata) []domain.KnowledgeEvidenceReference {
	refs := make([]domain.KnowledgeEvidenceReference, 0, len(m.sources))
	for _, info := range m.sources {
		ref := domain.KnowledgeEvidenceReference{AssertionID: info.ref.AssertionID, Version: info.ref.Version, Role: info.ref.Role, EvidenceID: info.evidence, EvidenceVer: 1, Retention: info.retention, Lifecycle: info.lifecycle, Retracted: info.retracted}
		if info.retention != nil {
			ref.PayloadAvailability = "receipt_only"
		}
		if info.lifecycle != nil {
			switch info.lifecycle.Operation {
			case "age":
				ref.PayloadAvailability = "aged_original"
			case "archive":
				ref.PayloadAvailability = "archived_original"
			case "expire":
				ref.PayloadAvailability = "expired_retained"
			case "delete":
				ref.PayloadAvailability = "deleted_receipt"
			}
		}
		refs = append(refs, ref)
	}
	return refs
}

func knowledgeSourceHash(m knowledgeMetadata) string {
	type binding struct {
		Reference    domain.KnowledgeEvidenceReference `json:"reference"`
		Restrictions []string                          `json:"restrictions"`
	}
	bindings := make([]binding, 0, len(m.sources))
	refs := knowledgeSourceViews(m)
	for i, info := range m.sources {
		// Lifecycle is live metadata, not part of the frozen derivation digest.
		refs[i].Retention, refs[i].Lifecycle, refs[i].Retracted, refs[i].PayloadAvailability = nil, nil, false, ""
		var scopes []string
		if json.Unmarshal([]byte(info.scopes), &scopes) != nil {
			return ""
		}
		bindings = append(bindings, binding{refs[i], scopes})
	}
	raw, err := json.Marshal(bindings)
	if err != nil {
		return ""
	}
	return knowledgeHash(raw)
}

func (s *Store) persistKnowledge(work context.Context, transaction *leaseTransaction, access knowledgeAccess, m knowledgeMetadata, principal, command, operation string, intent []byte, fingerprint, rawBody string, derivation int, admit scopepolicy.Admission, acceptedBody *domain.KnowledgeBody) (domain.KnowledgeReceipt, error) {
	return s.persistKnowledgeWithHook(work, transaction, access, m, principal, command, operation, intent, fingerprint, rawBody, derivation, admit, acceptedBody, nil)
}

func (s *Store) persistKnowledgeWithHook(work context.Context, transaction *leaseTransaction, access knowledgeAccess, m knowledgeMetadata, principal, command, operation string, intent []byte, fingerprint, rawBody string, derivation int, admit scopepolicy.Admission, acceptedBody *domain.KnowledgeBody, hook func(context.Context, *sql.Tx, domain.KnowledgeReceipt) error) (domain.KnowledgeReceipt, error) {
	return s.persistKnowledgeMode(work, transaction, access, m, principal, command, operation, intent, fingerprint, rawBody, derivation, admit, acceptedBody, hook, true)
}

// A bounded compound derivation stages every node in the caller's single transaction.
// Each node still passes complete Knowledge authority, admission and head checks.
func (s *Store) persistKnowledgeMode(work context.Context, transaction *leaseTransaction, access knowledgeAccess, m knowledgeMetadata, principal, command, operation string, intent []byte, fingerprint, rawBody string, derivation int, admit scopepolicy.Admission, acceptedBody *domain.KnowledgeBody, hook func(context.Context, *sql.Tx, domain.KnowledgeReceipt) error, commit bool) (domain.KnowledgeReceipt, error) {
	var zero domain.KnowledgeReceipt
	if !knowledgeSourcesCurrent(m) {
		return zero, domain.Fail("conflict", "Knowledge source revision changed")
	}
	if m.head >= domain.MaxKnowledgeRevisions || m.bytes+len(rawBody) > domain.MaxKnowledgeBytes {
		return zero, knowledgeSaturated()
	}
	now := knowledgeNow()
	if now.IsZero() || now.Year() < 1 || now.Year() > 9999 || now.UnixMicro() < m.recorded {
		return zero, domain.Fail("not_available", "Knowledge recorded clock is unavailable")
	}
	status, acceptedBy := "proposed", ""
	if operation == "accept" {
		status, acceptedBy = "accepted", principal
	}
	receipt := domain.KnowledgeReceipt{Version: 1, KnowledgeID: m.id, Revision: m.head + 1, Status: status, RecordedAt: now}
	if operation == "derive" {
		derivation = receipt.Revision
	}
	var members []string
	if json.Unmarshal([]byte(m.members), &members) != nil {
		return zero, knowledgeNotFound()
	}
	candidate := knowledgeCandidate{Intent: json.RawMessage(intent), Receipt: receipt, Memberships: members, Sources: knowledgeSourceViews(m), AcceptedBody: acceptedBody, BodyHash: knowledgeHash([]byte(rawBody)), MembershipsHash: knowledgeHash([]byte(m.members)), SourcesHash: knowledgeSourceHash(m), DerivationRevision: derivation, AccumulatedBodyBytes: m.bytes + len(rawBody), PolicyEpoch: access.decisions[0].decision.Epoch + 1}
	if err := access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if err := admitAuthorization(work, admit, candidate); err != nil {
		return zero, transaction.contextError(err)
	}
	if err := access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if err := knowledgeRecheckHeads(work, transaction.tx, m); err != nil {
		return zero, err
	}
	if m.head == 0 {
		if _, err := transaction.tx.ExecContext(work, "INSERT INTO knowledge_records VALUES(?,?,?,?,?,?)", m.id, principal, m.members, candidate.MembershipsHash, len(m.sources), now.UnixMicro()); err != nil {
			return zero, err
		}
		for _, info := range m.sources {
			if _, err := transaction.tx.ExecContext(work, "INSERT INTO knowledge_source_identities VALUES(?,?,?)", m.id, info.ref.AssertionID, info.ref.AssertionID); err != nil {
				return zero, err
			}
		}
	}
	if _, err := transaction.tx.ExecContext(work, "INSERT INTO knowledge_versions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", m.id, receipt.Revision, m.head, derivation, operation, principal, command, status, rawBody, candidate.BodyHash, candidate.SourcesHash, acceptedBy, now.UnixMicro()); err != nil {
		return zero, err
	}
	for _, info := range m.sources {
		if _, err := transaction.tx.ExecContext(work, "INSERT INTO knowledge_sources VALUES(?,?,?,?,?,?)", m.id, receipt.Revision, info.ref.AssertionID, info.ref.Version, info.ref.Role, info.evidence); err != nil {
			return zero, err
		}
	}
	if err := knowledgePersistParents(work, transaction.tx, m.id, receipt.Revision, m.parents); err != nil {
		return zero, err
	}
	if _, err := transaction.tx.ExecContext(work, "INSERT INTO knowledge_commands VALUES(?,?,?,?,?,?,?,?)", principal, command, m.id, receipt.Revision, operation, fingerprint, string(intent), now.UnixMicro()); err != nil {
		return zero, err
	}
	if m.head == 0 {
		if _, err := transaction.tx.ExecContext(work, "INSERT INTO knowledge_heads VALUES(?,?,?,?)", m.id, receipt.Revision, candidate.AccumulatedBodyBytes, now.UnixMicro()); err != nil {
			return zero, err
		}
	} else {
		result, err := transaction.tx.ExecContext(work, "UPDATE knowledge_heads SET revision=?,payload_bytes=?,recorded_at=? WHERE knowledge_id=? AND revision=?", receipt.Revision, candidate.AccumulatedBodyBytes, now.UnixMicro(), m.id, m.head)
		if err != nil {
			return zero, err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return zero, domain.Fail("conflict", "Knowledge revision changed")
		}
	}
	if hook != nil {
		if err := hook(work, transaction.tx, receipt); err != nil {
			return zero, err
		}
	}
	access = access.advanced()
	if err := knowledgeFault("before_commit"); err != nil {
		return zero, err
	}
	if err := access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if !commit {
		return receipt, nil
	}
	if err := transaction.commit(); err != nil {
		return zero, err
	}
	if err := knowledgeFault("after_commit"); err != nil {
		return zero, err
	}
	if err := transaction.close(); err != nil {
		return zero, err
	}
	if err := access.current(transaction.parent, s.db, transaction); err != nil {
		return zero, err
	}
	return receipt, nil
}

func (s *Store) DeriveKnowledge(parent context.Context, principal string, selector *scopepolicy.Selector, request domain.KnowledgeDerive, admit scopepolicy.Admission) (_ domain.KnowledgeReceipt, retErr error) {
	var zero domain.KnowledgeReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete Knowledge admission is required")
	}
	request, err := domain.NormalizeKnowledgeDerive(request)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(principal, selector, "derive", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(parent, ctx, expiry, retErr); s.recordAuthorizationDenial(retErr) }()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	s.authority.Lock()
	defer s.authority.Unlock()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	if receipt, found, err := s.knowledgeRetry(ctx, transaction, principal, selector, request.CommandID, intent, fingerprint); found || err != nil {
		return receipt, err
	}
	// A direct derivation is the one path whose roles are chosen in this call;
	// it must acknowledge every downgrade exactly (SOLO-04).
	return s.deriveKnowledgeMode(ctx, transaction, principal, selector, request, intent, fingerprint, admit, knowledgeAccess{}, nil, &expiry, true, true)
}

// A rebuild proposal's roles were fixed in its owner-admitted plan and the
// handler cannot change them; its downgrades are reported by every read and
// by the review listing (knowledgeReviewFlags) instead of being refused here,
// so historical plans keep completing.
func (s *Store) deriveKnowledgeInTx(ctx context.Context, transaction *leaseTransaction, principal string, selector *scopepolicy.Selector, request domain.KnowledgeDerive, intent []byte, fingerprint string, admit scopepolicy.Admission, extra knowledgeAccess, hook func(context.Context, *sql.Tx, domain.KnowledgeReceipt) error, expiry *time.Time) (domain.KnowledgeReceipt, error) {
	return s.deriveKnowledgeMode(ctx, transaction, principal, selector, request, intent, fingerprint, admit, extra, hook, expiry, true, false)
}

func (s *Store) deriveKnowledgeMode(ctx context.Context, transaction *leaseTransaction, principal string, selector *scopepolicy.Selector, request domain.KnowledgeDerive, intent []byte, fingerprint string, admit scopepolicy.Admission, extra knowledgeAccess, hook func(context.Context, *sql.Tx, domain.KnowledgeReceipt) error, expiry *time.Time, commit bool, roles bool) (domain.KnowledgeReceipt, error) {
	var zero domain.KnowledgeReceipt
	var err error
	rawMembers, _ := json.Marshal(request.Memberships)
	m := knowledgeMetadata{id: request.KnowledgeID, members: string(rawMembers), sourceCount: len(request.Body.Sources)}
	var priorAccess knowledgeAccess
	// The previous revision's roles are kept for the downgrade rule (SOLO-04):
	// a lowered role must be acknowledged exactly, never silently replaced.
	var priorSources []domain.KnowledgeSource
	var priorParents []domain.KnowledgeParent
	if request.ExpectedRevision > 0 {
		m, err = loadKnowledgeMetadata(ctx, transaction.tx, request.KnowledgeID, 0)
		if err != nil {
			return zero, err
		}
		priorAccess, err = s.knowledgeAuthority(ctx, transaction.tx, principal, selector, m, "write", false)
		if err != nil {
			return zero, err
		}
		for _, info := range m.sources {
			priorSources = append(priorSources, info.ref)
		}
		if priorParents, err = knowledgeLoadParents(ctx, transaction.tx, m); err != nil {
			return zero, err
		}
		m.sources = nil
	}
	for _, ref := range request.Body.Sources {
		info, err := knowledgeLoadSource(ctx, transaction.tx, ref)
		if err != nil || info.evidence == m.id {
			return zero, knowledgeNotFound()
		}
		m.sources = append(m.sources, info)
	}
	if err = knowledgeResolveLineage(ctx, transaction.tx, &m, request.Body.Parents); err != nil {
		return zero, err
	}
	access, err := s.knowledgeAuthority(ctx, transaction.tx, principal, selector, m, "write", false)
	if err != nil {
		return zero, err
	}
	if len(priorAccess.decisions) > 0 {
		access.decisions = append(access.decisions, priorAccess.decisions...)
		access.expires = minTime(access.expires, priorAccess.expires)
	}
	*expiry = access.expires
	access.decisions = append(access.decisions, extra.decisions...)
	if !extra.expires.IsZero() {
		access.expires = minTime(access.expires, extra.expires)
		*expiry = access.expires
	}
	var work context.Context
	if transaction.ctx == nil {
		work, err = transaction.arm(*expiry)
	} else if expiry.Before(transaction.expires) {
		return zero, domain.Fail("policy_rejected", "rebuild authority shortened before publication")
	} else {
		work, err = transaction.ctx, transaction.check()
	}
	if err != nil {
		return zero, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if request.ExpectedRevision > 0 {
		ids := make([]string, 0, len(request.Body.Sources))
		for _, ref := range request.Body.Sources {
			ids = append(ids, ref.AssertionID)
		}
		if m.members != string(rawMembers) || !slices.Equal(ids, m.fixed) {
			return zero, domain.Fail("conflict", "Knowledge memberships and source identities are immutable")
		}
		if request.ExpectedRevision != m.head {
			return zero, domain.Fail("conflict", "Knowledge revision changed")
		}
		// Checked after full authority: the refusal names no role or source.
		if roles && !slices.Equal(domain.KnowledgeRoleDowngrades(priorSources, priorParents, request.Body.Sources, request.Body.Parents), request.AcknowledgedDowngrades) {
			return zero, domain.Fail("conflict", "Knowledge role downgrade requires its exact acknowledgement")
		}
	} else {
		var collision bool
		err = transaction.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM atoms WHERE id=?1 UNION ALL SELECT 1 FROM evidence_records WHERE evidence_id=?1 UNION ALL SELECT 1 FROM assertions WHERE assertion_id=?1 UNION ALL SELECT 1 FROM episodes WHERE episode_id=?1 UNION ALL SELECT 1 FROM temporal_assertions WHERE timeline_id=?1 UNION ALL SELECT 1 FROM knowledge_records WHERE knowledge_id=?1)`, m.id).Scan(&collision)
		if err != nil {
			return zero, err
		}
		if collision {
			return zero, knowledgeNotFound()
		}
		var creatorCount, totalCount int
		if err = transaction.tx.QueryRowContext(work, "SELECT count(*) FROM (SELECT 1 FROM knowledge_records WHERE creator=? LIMIT ?)", principal, domain.MaxKnowledgePerCreator).Scan(&creatorCount); err != nil {
			return zero, err
		}
		if err = transaction.tx.QueryRowContext(work, "SELECT count(*) FROM (SELECT 1 FROM knowledge_records LIMIT ?)", domain.MaxKnowledgePerStore).Scan(&totalCount); err != nil {
			return zero, err
		}
		if err = access.current(work, transaction.tx, transaction); err != nil {
			return zero, err
		}
		if creatorCount >= domain.MaxKnowledgePerCreator || totalCount >= domain.MaxKnowledgePerStore {
			return zero, knowledgeSaturated()
		}
	}
	rawBody, _ := json.Marshal(request.Body)
	return s.persistKnowledgeMode(work, transaction, access, m, principal, request.CommandID, "derive", intent, fingerprint, string(rawBody), 0, admit, nil, hook, commit)
}

func (s *Store) AcceptKnowledge(parent context.Context, principal string, selector *scopepolicy.Selector, request domain.KnowledgeAccept, admit scopepolicy.Admission) (_ domain.KnowledgeReceipt, retErr error) {
	var zero domain.KnowledgeReceipt
	if admit == nil {
		return zero, domain.Fail("policy_rejected", "complete Knowledge admission is required")
	}
	request, err := domain.NormalizeKnowledgeAccept(request)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(principal, selector, "accept", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	var expiry time.Time
	defer func() { retErr = knowledgeFailure(parent, ctx, expiry, retErr); s.recordAuthorizationDenial(retErr) }()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	s.authority.Lock()
	defer s.authority.Unlock()
	if err = supersessionContextCurrent(ctx); err != nil {
		return zero, err
	}
	transaction, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer transaction.close()
	if receipt, found, err := s.knowledgeRetry(ctx, transaction, principal, selector, request.CommandID, intent, fingerprint); found || err != nil {
		return receipt, err
	}
	m, err := loadKnowledgeMetadata(ctx, transaction.tx, request.KnowledgeID, 0)
	if err != nil {
		return zero, err
	}
	access, err := s.knowledgeAuthority(ctx, transaction.tx, principal, selector, m, "write", false)
	if err != nil {
		return zero, err
	}
	expiry = access.expires
	work, err := transaction.arm(expiry)
	if err != nil {
		return zero, err
	}
	if err = access.current(work, transaction.tx, transaction); err != nil {
		return zero, err
	}
	if request.ExpectedRevision != m.head || m.status != "proposed" {
		return zero, domain.Fail("conflict", "Knowledge proposal revision changed")
	}
	if !knowledgeSourcesCurrent(m) {
		return zero, domain.Fail("conflict", "Knowledge source revision changed")
	}
	body, raw, err := knowledgeLoadBody(work, transaction, access, m)
	if err != nil {
		return zero, err
	}
	return s.persistKnowledge(work, transaction, access, m, principal, request.CommandID, "accept", intent, fingerprint, raw, m.derivation, admit, &body)
}
