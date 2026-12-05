package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var errErasureBasisStructured = errors.New("invalid native structured erasure basis")

// Metadata is generated solely by the closed projections below. Validate all
// retained identity/commitment fields before publishing even a partial fact.
func erasureBasisStructuredMetadata(raw []byte) error {
	var values map[string]json.RawMessage
	if json.Unmarshal(raw, &values) != nil {
		return errErasureBasisStructured
	}
	for name, value := range values {
		if strings.HasSuffix(name, "_id") || name == "founding_evidence_id" {
			var id string
			if json.Unmarshal(value, &id) != nil || domain.ValidateID(id) != nil {
				return errErasureBasisStructured
			}
		}
		if strings.HasSuffix(name, "_hash") || name == "fingerprint" {
			var hash string
			if json.Unmarshal(value, &hash) != nil || !cutoverHashValid(hash) {
				return errErasureBasisStructured
			}
		}
		if slices.Contains([]string{"principal", "actor", "creator", "accepted_by"}, name) {
			var actor string
			if json.Unmarshal(value, &actor) != nil || len(actor) > 256 || (actor != "" && !scopepolicy.Text(actor)) || (name != "accepted_by" && actor == "") {
				return errErasureBasisStructured
			}
		}
		if name == "recorded_at" {
			var n int64
			if json.Unmarshal(value, &n) != nil || !selectionEventTime(n) {
				return errErasureBasisStructured
			}
		}
	}
	if value, ok := values["memberships"]; ok {
		var rawScopes string
		if json.Unmarshal(value, &rawScopes) != nil {
			return errErasureBasisStructured
		}
		scopes, err := knowledgeScopes(rawScopes)
		if err != nil {
			return err
		}
		canonical, _ := json.Marshal(scopes)
		if !bytes.Equal(canonical, []byte(rawScopes)) {
			return errErasureBasisStructured
		}
		if hash, ok := values["memberships_hash"]; ok {
			var expected string
			_ = json.Unmarshal(hash, &expected)
			if knowledgeHash(canonical) != expected {
				return errErasureBasisStructured
			}
		}
	}
	return nil
}

// This reads a selected immutable version and its frozen cohort. It deliberately
// does not use loadKnowledgeMetadata: mutable heads, grants and lifecycle are
// evaluated by the publisher/admission path, not substituted for old versions.
func erasureBasisStructuredKnowledge(ctx context.Context, tx erasureBasisReader, id string, revision int) (knowledgeMetadata, error) {
	m := knowledgeMetadata{id: id, revision: revision}
	d := erasureBasisStructuredDescriptors["knowledge_versions"]
	var count, size, valid int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(`+d.projection+` AS BLOB))),0),coalesce(min(CASE WHEN `+d.valid+` THEN 1 ELSE 0 END),0) FROM knowledge_versions n WHERE `+d.where, id, revision).Scan(&count, &size, &valid); err != nil {
		return m, err
	}
	if count != 1 || size > 32768 || valid != 1 {
		return m, errErasureBasisStructured
	}
	if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(memberships AS BLOB)),length(CAST(memberships_hash AS BLOB)))),0) FROM knowledge_records WHERE knowledge_id=?`, 16384, id); err != nil {
		return m, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT r.memberships,r.memberships_hash,r.source_count,v.body_hash,v.sources_hash,v.status,v.operation,v.principal,v.command_id,v.accepted_by,v.derivation_revision,v.recorded_at FROM knowledge_records r JOIN knowledge_versions v USING(knowledge_id) WHERE v.knowledge_id=? AND v.revision=?`, id, revision).Scan(&m.members, &m.membersHash, &m.sourceCount, &m.bodyHash, &m.sourcesHash, &m.status, &m.operation, &m.principal, &m.command, &m.acceptedBy, &m.derivation, &m.recorded); err != nil {
		return m, err
	}
	var err error
	m.fixed, err = knowledgeScopes(m.members)
	canonical, _ := json.Marshal(m.fixed)
	if err != nil || !bytes.Equal(canonical, []byte(m.members)) || knowledgeHash(canonical) != m.membersHash || m.sourceCount < 1 || m.sourceCount > 16 || !cutoverHashValid(m.bodyHash) || !cutoverHashValid(m.sourcesHash) {
		return m, errErasureBasisStructured
	}
	// Native scalar checks bound every text field of the at-most-16 source rows.
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(CAST(assertion_id AS BLOB)),length(CAST(evidence_id AS BLOB)),length(CAST(role AS BLOB)))),0) FROM (SELECT * FROM knowledge_sources WHERE knowledge_id=? AND revision=? LIMIT 17)`, id, revision).Scan(&count, &size); err != nil {
		return m, err
	}
	if count != int64(m.sourceCount) || size > 36 {
		return m, errErasureBasisStructured
	}
	var cohort bool
	if err = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM knowledge_source_identities WHERE knowledge_id=?1)=?3 AND NOT EXISTS(SELECT 1 FROM knowledge_sources s WHERE s.knowledge_id=?1 AND s.revision=?2 AND NOT EXISTS(SELECT 1 FROM knowledge_source_identities i WHERE i.knowledge_id=s.knowledge_id AND i.assertion_id=s.assertion_id AND i.founding_evidence_id=s.assertion_id))`, id, revision, m.sourceCount).Scan(&cohort); err != nil {
		return m, err
	}
	if !cohort {
		return m, errErasureBasisStructured
	}
	rows, err := tx.QueryContext(ctx, `SELECT assertion_id,assertion_version,role,evidence_id FROM knowledge_sources WHERE knowledge_id=? AND revision=? ORDER BY assertion_id LIMIT 17`, id, revision)
	if err != nil {
		return m, err
	}
	for rows.Next() {
		var s knowledgeSource
		if err = rows.Scan(&s.ref.AssertionID, &s.ref.Version, &s.ref.Role, &s.evidence); err != nil {
			rows.Close()
			return m, err
		}
		m.sources = append(m.sources, s)
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil {
		return m, err
	}
	for i := range m.sources {
		s := &m.sources[i]
		a, _, e := erasureBasisReadAssertionVersion(ctx, tx, s.ref.AssertionID, int64(s.ref.Version))
		if e != nil || a.EvidenceID != s.evidence || !slices.Contains([]string{"substantive", "reference_only", "unknown"}, s.ref.Role) {
			return m, errErasureBasisStructured
		}
		selected, _, e := erasureBasisReadEvidence(ctx, tx, s.evidence)
		if e != nil {
			return m, e
		}
		founding, _, e := erasureBasisReadEvidence(ctx, tx, s.ref.AssertionID)
		if e != nil {
			return m, e
		}
		scopes, e := knowledgeScopes(selected.Memberships)
		original, oe := knowledgeScopes(founding.Memberships)
		if e != nil || oe != nil || !slices.Equal(scopes, original) {
			return m, errErasureBasisStructured
		}
		encoded, _ := json.Marshal(scopes)
		s.scopes = string(encoded)
		s.founding = s.scopes
	}
	if knowledgeSourceHash(m) != m.sourcesHash {
		return m, errErasureBasisStructured
	}
	if err = tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(max(length(CAST(parent_id AS BLOB)),length(CAST(role AS BLOB)))),0) FROM (SELECT * FROM knowledge_parent_edges WHERE knowledge_id=? AND revision=? LIMIT 17)`, id, revision).Scan(&count, &size); err != nil {
		return m, err
	}
	if count > 16 || size > 36 {
		return m, errErasureBasisStructured
	}
	if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(parents_hash AS BLOB))),0) FROM knowledge_parent_bindings WHERE knowledge_id=? AND revision=? AND parent_count BETWEEN 0 AND 16`, 64, id, revision); err != nil {
		return m, err
	}
	var edgeBindings bool
	if err = tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM knowledge_parent_edges e WHERE e.knowledge_id=?1 AND e.revision=?2 AND (NOT EXISTS(SELECT 1 FROM knowledge_versions p WHERE p.knowledge_id=e.parent_id AND p.revision=e.parent_revision) OR NOT EXISTS(SELECT 1 FROM knowledge_sources p WHERE p.knowledge_id=e.parent_id AND p.revision=e.parent_revision) OR EXISTS(SELECT 1 FROM knowledge_sources p WHERE p.knowledge_id=e.parent_id AND p.revision=e.parent_revision AND NOT EXISTS(SELECT 1 FROM knowledge_sources c WHERE c.knowledge_id=?1 AND c.revision=?2 AND c.assertion_id=p.assertion_id AND c.assertion_version=p.assertion_version AND c.evidence_id=p.evidence_id))))`, id, revision).Scan(&edgeBindings); err != nil {
		return m, err
	}
	if !edgeBindings {
		return m, errErasureBasisStructured
	}
	m.parents, err = erasureBasisReaderKnowledgeLoadParents(ctx, tx, m)
	return m, err
}

func erasureBasisStructuredSemantic(ctx context.Context, tx erasureBasisReader, parts []any, f *erasureBasisSourceFact) error {
	var meta struct {
		KnowledgeID      string `json:"knowledge_id"`
		Revision         int    `json:"revision"`
		AssertionID      string `json:"assertion_id"`
		AssertionVersion int64  `json:"assertion_version"`
		EvidenceID       string `json:"evidence_id"`
		PayloadState     string `json:"payload_state"`
	}
	if json.Unmarshal(f.Metadata, &meta) != nil {
		return errErasureBasisStructured
	}
	switch f.Family {
	case "knowledge_versions", "knowledge_commands", "knowledge_sources", "knowledge_parent_edges", "knowledge_parent_bindings":
		m, err := erasureBasisStructuredKnowledge(ctx, tx, meta.KnowledgeID, meta.Revision)
		if err != nil {
			return err
		}
		if f.Family == "knowledge_versions" && meta.PayloadState == "original" {
			var raw string
			if err = tx.QueryRowContext(ctx, `SELECT body FROM knowledge_versions WHERE knowledge_id=? AND revision=? AND length(CAST(body AS BLOB))<=32768`, m.id, m.revision).Scan(&raw); err != nil {
				return err
			}
			var body domain.KnowledgeBody
			if json.Unmarshal([]byte(raw), &body) != nil {
				return errErasureBasisStructured
			}
			canonical, _ := json.Marshal(body)
			refs := make([]domain.KnowledgeSource, 0, len(m.sources))
			for _, s := range m.sources {
				refs = append(refs, s.ref)
			}
			normalized, e := domain.NormalizeKnowledgeDerive(domain.KnowledgeDerive{Version: domain.KnowledgeVersion, KnowledgeID: m.id, CommandID: m.command, ExpectedRevision: m.revision - 1, Memberships: m.fixed, Body: body})
			if e != nil {
				return e
			}
			normalizedBody, _ := json.Marshal(normalized.Body)
			if !bytes.Equal(canonical, []byte(raw)) || !bytes.Equal(normalizedBody, canonical) || !slices.Equal(body.Sources, refs) || !slices.Equal(body.Parents, m.parents) {
				return errErasureBasisStructured
			}
		}
		if f.Family == "knowledge_commands" && meta.PayloadState == "original" {
			return erasureBasisStructuredCommand(ctx, tx, m)
		}
	case "knowledge_source_identities":
		_, _, err := erasureBasisReadAssertionVersion(ctx, tx, meta.AssertionID, 1)
		return err
	case "episode_sources", "episode_entry_sources":
		_, _, err := erasureBasisReadEvidence(ctx, tx, meta.EvidenceID)
		return err
	case "episodes", "episode_entries":
		return erasureBasisStructuredEpisode(ctx, tx, parts, f, meta.PayloadState == "redacted")
	case "representations", "representation_derivations":
		return erasureBasisStructuredRepresentation(ctx, tx, parts[0].(string), f, meta.PayloadState == "redacted")
	}
	return nil
}

func erasureBasisStructuredCommand(ctx context.Context, tx erasureBasisReader, m knowledgeMetadata) error {
	var raw, fp string
	if err := tx.QueryRowContext(ctx, `SELECT request,fingerprint FROM knowledge_commands WHERE principal=? AND command_id=? AND length(CAST(request AS BLOB))<=65536`, m.principal, m.command).Scan(&raw, &fp); err != nil {
		return err
	}
	var intent knowledgeIntent
	if json.Unmarshal([]byte(raw), &intent) != nil || intent.Principal != m.principal || intent.Operation != m.operation {
		return errErasureBasisStructured
	}
	var request any
	switch m.operation {
	case "derive":
		var r domain.KnowledgeDerive
		if json.Unmarshal(intent.Request, &r) != nil {
			return errErasureBasisStructured
		}
		r, err := domain.NormalizeKnowledgeDerive(r)
		if err != nil || r.KnowledgeID != m.id || r.CommandID != m.command || r.ExpectedRevision != m.revision-1 || !slices.Equal(r.Memberships, m.fixed) {
			return errErasureBasisStructured
		}
		body, _ := json.Marshal(r.Body)
		if knowledgeHash(body) != m.bodyHash {
			return errErasureBasisStructured
		}
		request = r
	case "accept":
		var r domain.KnowledgeAccept
		if json.Unmarshal(intent.Request, &r) != nil {
			return errErasureBasisStructured
		}
		r, err := domain.NormalizeKnowledgeAccept(r)
		if err != nil || r.KnowledgeID != m.id || r.CommandID != m.command || r.ExpectedRevision != m.revision-1 {
			return errErasureBasisStructured
		}
		request = r
	default:
		return errErasureBasisStructured
	}
	canonical, digest, err := knowledgeRequest(m.principal, &intent.Selector, m.operation, request)
	if err != nil || !bytes.Equal(canonical, []byte(raw)) || digest != fp {
		return errErasureBasisStructured
	}
	return nil
}

func erasureBasisStructuredEpisode(ctx context.Context, tx erasureBasisReader, parts []any, f *erasureBasisSourceFact, redacted bool) error {
	id := parts[0].(string)
	var sequence int64
	if f.Family == "episode_entries" {
		sequence = parts[1].(int64)
	}
	var count, size int64
	sourceTable, where := "episode_sources", "episode_id=? AND first_sequence=0"
	args := []any{id}
	if sequence > 0 {
		sourceTable, where = "episode_entry_sources", "episode_id=? AND sequence=?"
		args = append(args, sequence)
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(evidence_id AS BLOB))),0) FROM (SELECT evidence_id FROM `+sourceTable+` WHERE `+where+` LIMIT 17)`, args...).Scan(&count, &size); err != nil {
		return err
	}
	if count < 1 || count > 16 || size > 36 {
		return errErasureBasisStructured
	}
	rows, err := tx.QueryContext(ctx, `SELECT evidence_id,version FROM `+sourceTable+` WHERE `+where+` ORDER BY evidence_id LIMIT 17`, args...)
	if err != nil {
		return err
	}
	refs := []domain.EpisodeReference{}
	for rows.Next() {
		var ref domain.EpisodeReference
		if err = rows.Scan(&ref.EvidenceID, &ref.Version); err != nil {
			rows.Close()
			return err
		}
		refs = append(refs, ref)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, ref := range refs {
		if ref.Version != 1 {
			return errErasureBasisStructured
		}
		if _, _, err = erasureBasisReadEvidence(ctx, tx, ref.EvidenceID); err != nil {
			return err
		}
	}
	if redacted {
		return nil
	}
	if sequence == 0 {
		if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(header AS BLOB)),length(CAST(memberships AS BLOB)))),0) FROM episodes WHERE episode_id=?`, 16384, id); err != nil {
			return err
		}
		var raw, members, command string
		if err = tx.QueryRowContext(ctx, `SELECT header,memberships,command_id FROM episodes WHERE episode_id=?`, id).Scan(&raw, &members, &command); err != nil {
			return err
		}
		var header domain.EpisodeHeader
		if json.Unmarshal([]byte(raw), &header) != nil {
			return errErasureBasisStructured
		}
		fixed, e := knowledgeScopes(members)
		if e != nil {
			return e
		}
		normal, e := domain.NormalizeEpisodeCreate(domain.EpisodeCreate{Version: domain.EpisodeVersion, EpisodeID: id, CommandID: command, Memberships: fixed, Header: header})
		canonical, _ := json.Marshal(normal.Header)
		if e != nil || !bytes.Equal(canonical, []byte(raw)) || !slices.Equal(normal.Header.Sources, refs) {
			return errErasureBasisStructured
		}
	} else {
		if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(entry AS BLOB))),0) FROM episode_entries WHERE episode_id=? AND sequence=?`, 16384, id, sequence); err != nil {
			return err
		}
		var raw, entryID, command string
		if err = tx.QueryRowContext(ctx, `SELECT entry,entry_id,command_id FROM episode_entries WHERE episode_id=? AND sequence=?`, id, sequence).Scan(&raw, &entryID, &command); err != nil {
			return err
		}
		var entry domain.EpisodeEntry
		if json.Unmarshal([]byte(raw), &entry) != nil {
			return errErasureBasisStructured
		}
		normal, e := domain.NormalizeEpisodeAppend(domain.EpisodeAppend{Version: domain.EpisodeVersion, EpisodeID: id, CommandID: command, ExpectedRevision: int(sequence), Entry: entry})
		canonical, _ := json.Marshal(normal.Entry)
		if e != nil || normal.Entry.EntryID != entryID || !bytes.Equal(canonical, []byte(raw)) || !slices.Equal(normal.Entry.Sources, refs) {
			return errErasureBasisStructured
		}
	}
	return nil
}

func erasureBasisStructuredRepresentation(ctx context.Context, tx erasureBasisReader, id string, f *erasureBasisSourceFact, redacted bool) error {
	d := erasureBasisStructuredDescriptors["representations"]
	var count, size, valid int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(`+d.projection+` AS BLOB))),0),coalesce(min(CASE WHEN `+d.valid+` THEN 1 ELSE 0 END),0) FROM representations n WHERE n.representation_id=?`, id).Scan(&count, &size, &valid); err != nil {
		return err
	}
	if count != 1 || size > 32768 || valid != 1 {
		return errErasureBasisStructured
	}
	r, found, err := erasureBasisReaderRepresentationLoad(ctx, tx, "representation_id=?", id)
	if err != nil {
		return err
	}
	if !found {
		return errErasureBasisStructured
	}
	m, err := erasureBasisStructuredKnowledge(ctx, tx, r.knowledge, r.revision)
	if err != nil {
		return err
	}
	// Independently validate both native copy states, including partial GC pages.
	other := erasureBasisSourceFact{Metadata: []byte(`{}`), Relations: []erasureBasisSourceRelation{}}
	otherFamily := "representation_derivations"
	if f.Family == otherFamily {
		otherFamily = "representations"
	}
	if err = erasureBasisStructuredPayload(ctx, tx, otherFamily, []any{id}, &other); err != nil {
		return err
	}
	var state struct {
		PayloadState string `json:"payload_state"`
	}
	if json.Unmarshal(other.Metadata, &state) != nil {
		return errErasureBasisStructured
	}
	bodyRedacted, witnessRedacted := redacted, state.PayloadState == "redacted"
	if f.Family == "representation_derivations" {
		bodyRedacted, witnessRedacted = witnessRedacted, bodyRedacted
	}
	var binding representationBinding
	if !witnessRedacted {
		// Scalar admission precedes witness materialization, even if the sibling
		// payload has already been replaced by its legitimate first GC seal.
		if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(intent AS BLOB)),length(CAST(binding AS BLOB)))),0) FROM representation_derivations WHERE representation_id=? AND length(CAST(intent AS BLOB))<=16384`, 32768, id); err != nil {
			return err
		}
		binding, err = erasureBasisReaderRepresentationWitnessReferences(ctx, tx, r, m, func(a, b domain.KnowledgeEvidenceReference) bool { return a == b })
		if err != nil {
			return err
		}
	}
	if !bodyRedacted {
		if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(length(CAST(body AS BLOB))),0) FROM representations WHERE representation_id=?`, 131072, id); err != nil {
			return err
		}
		if !witnessRedacted {
			_, err = erasureBasisReaderRepresentationBody(ctx, tx, r, binding)
			return err
		}
		// A retained body remains independently checkable when the witness was
		// GC'd first. Original receipt byte counters cannot be reconstructed.
		var raw string
		if err = tx.QueryRowContext(ctx, `SELECT body FROM representations WHERE representation_id=?`, id).Scan(&raw); err != nil {
			return err
		}
		var body domain.RepresentationBody
		if json.Unmarshal([]byte(raw), &body) != nil {
			return errErasureBasisStructured
		}
		canonical, _ := json.Marshal(body)
		refs := knowledgeSourceViews(m)
		if !bytes.Equal(canonical, []byte(raw)) || knowledgeHash([]byte(raw)) != r.bodyHash || len(body.Summary) != len(refs) || len(body.Detail) != len(refs) {
			return errErasureBasisStructured
		}
		for i, ref := range refs {
			ref = representationReference(ref)
			detail, summary := body.Detail[i], body.Summary[i]
			if detail.Source != ref || summary.Source != ref {
				return errErasureBasisStructured
			}
			var fp, trusted string
			if err = tx.QueryRowContext(ctx, `SELECT fingerprint,source_namespace FROM intake_events WHERE receipt_id=? AND length(CAST(source_namespace AS BLOB))<=2048 AND length(CAST(fingerprint AS BLOB))=64`, ref.EvidenceID).Scan(&fp, &trusted); err != nil {
				return err
			}
			if knowledgeHash(detail.Envelope) != fp {
				return errErasureBasisStructured
			}
			projection, _, e := representationProjection(ref, detail.Envelope, trusted, summary.StatementKind)
			left, _ := json.Marshal(projection)
			right, _ := json.Marshal(summary)
			if e != nil || !bytes.Equal(left, right) {
				return errErasureBasisStructured
			}
		}
	}
	return nil
}

// Every descriptor below is compiled into the adapter. Callers supply only an
// authenticated native tuple; they cannot supply SQL, columns or JSON metadata.
// The projections deliberately exclude bodies, requests and witness text.
type erasureBasisStructuredDescriptor struct {
	where, projection, valid, relations string
	limit                               int
}

func captureErasureBasisStructuredUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	d, ok := erasureBasisStructuredDescriptors[family]
	if tx == nil || !ok {
		return zero, errErasureBasisStructured
	}
	parts, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	for i, part := range parts {
		switch v := part.(type) {
		case string:
			principal := (family == "knowledge_commands" || family == "episode_commands") && i == 0
			if !principal && domain.ValidateID(v) != nil {
				return zero, errErasureBasisStructured
			}
			if principal && (len(v) == 0 || len(v) > 256 || !scopepolicy.Text(v)) {
				return zero, errErasureBasisStructured
			}
		case int64:
			if v < 1 || v > 1024 {
				return zero, errErasureBasisStructured
			}
		}
	}
	// The aggregate admission query is scalar. No native text is materialized
	// before its byte bound and exact-one-row identity have been established.
	var count, size, valid int64
	query := `SELECT count(*),coalesce(max(length(CAST(` + d.projection + ` AS BLOB))),0),coalesce(min(CASE WHEN ` + d.valid + ` THEN 1 ELSE 0 END),0) FROM ` + family + ` n WHERE ` + d.where
	if err = tx.QueryRowContext(ctx, query, parts...).Scan(&count, &size, &valid); err != nil {
		return zero, err
	}
	if count != 1 || size < 2 || size > 32768 || valid != 1 {
		return zero, errErasureBasisStructured
	}
	var raw string
	if err = tx.QueryRowContext(ctx, `SELECT `+d.projection+` FROM `+family+` n WHERE `+d.where, parts...).Scan(&raw); err != nil {
		return zero, err
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Metadata: []byte(raw), MetadataHash: knowledgeHash([]byte(raw)), Relations: []erasureBasisSourceRelation{}}
	if err = erasureBasisStructuredMetadata(f.Metadata); err != nil {
		return zero, err
	}
	if family == "knowledge_versions" || family == "knowledge_sources" || family == "knowledge_parent_edges" || family == "knowledge_parent_bindings" || family == "episode_entries" || family == "episode_entry_sources" {
		f.NativeRevision = parts[1].(int64)
	}
	if family == "episode_entries" || family == "episode_entry_sources" {
		f.NativeRevision++
	}
	if family == "episodes" || family == "episode_sources" {
		f.NativeRevision = 1
	}
	if family == "knowledge_heads" || family == "knowledge_commands" || family == "episode_heads" || family == "episode_commands" || family == "representations" {
		var metadata struct {
			Revision int64 `json:"revision"`
		}
		if json.Unmarshal(f.Metadata, &metadata) != nil {
			return zero, errErasureBasisStructured
		}
		f.NativeRevision = metadata.Revision
	}
	if family == "representation_derivations" {
		if err = tx.QueryRowContext(ctx, `SELECT revision FROM representations WHERE representation_id=?`, parts...).Scan(&f.NativeRevision); err != nil {
			return zero, err
		}
	}
	if err = erasureBasisStructuredRelations(ctx, tx, d, parts, &f); err != nil {
		return zero, err
	}
	if err = erasureBasisStructuredPayload(ctx, tx, family, parts, &f); err != nil {
		return zero, err
	}
	if err = erasureBasisStructuredSemantic(ctx, tx, parts, &f); err != nil {
		return zero, err
	}
	return f, nil
}

func erasureBasisStructuredRelations(ctx context.Context, tx erasureBasisReader, d erasureBasisStructuredDescriptor, parts []any, f *erasureBasisSourceFact) error {
	if d.relations == "" {
		return nil
	}
	var count, size int64
	// Explicit names are supplied by this adapter; scalar length guards run on
	// the same bounded cohort before any relation key is returned to Go.
	q := `WITH selected AS (SELECT * FROM ` + f.Family + ` n WHERE ` + d.where + `), relations(predicate,family,revision,native_key) AS (` + d.relations + `) SELECT predicate,family,revision,native_key FROM relations ORDER BY family,native_key,predicate LIMIT ` + strconv.Itoa(d.limit+1)
	pre := `WITH selected AS (SELECT * FROM ` + f.Family + ` n WHERE ` + d.where + `), relations(predicate,family,revision,native_key) AS (` + d.relations + `) SELECT count(*),coalesce(max(length(CAST(native_key AS BLOB))),0) FROM (SELECT native_key FROM relations LIMIT ` + strconv.Itoa(d.limit+1) + `)`
	if err := tx.QueryRowContext(ctx, pre, parts...).Scan(&count, &size); err != nil {
		return err
	}
	if count > int64(d.limit) || size > erasureBasisNativeKeyBytes {
		return errErasureBasisStructured
	}
	rows, err := tx.QueryContext(ctx, q, parts...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if len(f.Relations) >= d.limit {
			return errErasureBasisStructured
		}
		var predicate, family, key string
		var revision int64
		if err = rows.Scan(&predicate, &family, &revision, &key); err != nil {
			return err
		}
		if len(key) > erasureBasisNativeKeyBytes {
			return errErasureBasisStructured
		}
		var tuple []any
		if json.Unmarshal([]byte(key), &tuple) != nil {
			return errErasureBasisStructured
		}
		for i, part := range tuple {
			if number, ok := part.(float64); ok {
				if number != float64(int64(number)) {
					return errErasureBasisStructured
				}
				tuple[i] = int64(number)
			}
		}
		if revision < 0 || revision > 1024 {
			return errErasureBasisStructured
		}
		for i, part := range tuple {
			if v, ok := part.(string); ok {
				principal := (family == "knowledge_commands" || family == "episode_commands") && i == 0
				if principal {
					if len(v) == 0 || len(v) > 256 || !scopepolicy.Text(v) {
						return errErasureBasisStructured
					}
				} else if domain.ValidateID(v) != nil {
					return errErasureBasisStructured
				}
			}
		}
		relation, encodeErr := erasureBasisRelation(ctx, predicate, family, revision, tuple...)
		if encodeErr != nil {
			return encodeErr
		}
		f.Relations = append(f.Relations, relation)
	}
	return rows.Err()
}

// Native copy keys differ from object keys for Knowledge commands. The first
// global copy seal is the authority, including for overlapping later receipts.
func erasureBasisStructuredPayload(ctx context.Context, tx erasureBasisReader, family string, parts []any, f *erasureBasisSourceFact) error {
	var kind, id, native, payload, originalHash string
	var revision int64
	var args []any
	switch family {
	case "knowledge_versions":
		kind, id, revision, native, payload, originalHash = "knowledge", parts[0].(string), parts[1].(int64), "knowledge_versions", "body", "body_hash"
		args = parts
	case "knowledge_commands":
		kind, native, payload, originalHash = "knowledge_command", "knowledge_commands", "request", "fingerprint"
		if err := tx.QueryRowContext(ctx, `SELECT knowledge_id,revision FROM knowledge_commands WHERE principal=? AND command_id=?`, parts...).Scan(&id, &revision); err != nil {
			return err
		}
		args = []any{id, revision}
	case "representations":
		kind, id, native, payload, originalHash = "representation", parts[0].(string), "representations", "body", "body_hash"
		if err := tx.QueryRowContext(ctx, `SELECT revision FROM representations WHERE representation_id=?`, id).Scan(&revision); err != nil {
			return err
		}
		args = []any{id, revision}
	case "representation_derivations":
		kind, id, native, payload = "representation_derivation", parts[0].(string), "representation_derivations", "intent"
		if err := tx.QueryRowContext(ctx, `SELECT revision FROM representations WHERE representation_id=?`, id).Scan(&revision); err != nil {
			return err
		}
		args = []any{id, revision}
	case "episodes":
		kind, id, revision, native, payload = "episode_header", parts[0].(string), 1, "episodes", "header"
		args = []any{id, revision}
	case "episode_entries":
		kind, id, revision, native, payload = "episode_entry", parts[0].(string), parts[1].(int64)+1, "episode_entries", "entry"
		args = []any{id, revision}
	default:
		return nil
	}
	where := "n.knowledge_id=? AND n.revision=?"
	if native == "representations" {
		where = "n.representation_id=? AND n.revision=?"
	}
	if native == "representation_derivations" {
		where = "n.representation_id=? AND EXISTS(SELECT 1 FROM representations r WHERE r.representation_id=n.representation_id AND r.revision=?)"
	}
	if native == "episodes" {
		where = "n.episode_id=? AND ?=1"
	}
	if native == "episode_entries" {
		where = "n.episode_id=? AND n.sequence+1=?"
	}
	var seals int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM erasure_copy_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?`, kind, id, revision).Scan(&seals); err != nil {
		return err
	}
	limit := int64(131072)
	switch kind {
	case "knowledge":
		limit = 32768
	case "knowledge_command":
		limit = 65536
	case "episode_header", "episode_entry", "representation_derivation":
		limit = 16384
	}
	state := "original"
	if seals != 0 {
		if seals != 1 {
			return errErasureBasisStructured
		}
		marker := "m.marker"
		if kind == "representation" {
			marker = "json_set(m.marker,'$.selection_summary',json_array(json(m.marker)),'$.applicable_detail',json_array(json(m.marker)))"
		}
		if kind == "episode_entry" {
			marker = "json_set(m.marker,'$.entry_id',n.entry_id)"
		}
		matched := "m.marker IS json_object('type','quipu.erasure-redaction/1','receipt_id',m.receipt_id) AND n." + payload + " IS " + marker
		if kind == "representation_derivation" {
			matched += " AND n.binding IS json_set(m.marker,'$.sources',json_array(json(m.marker)))"
		}
		var valid bool
		q := `SELECT EXISTS(SELECT 1 FROM erasure_copy_redactions m JOIN erasure_receipts r ON r.receipt_id=m.receipt_id JOIN erasure_objects o ON o.receipt_id=m.receipt_id AND o.object_kind=m.object_kind AND o.object_id=m.object_id AND o.object_revision=m.object_revision JOIN erasure_structured_copies c ON c.receipt_id=m.receipt_id AND c.object_kind=m.object_kind AND c.object_id=m.object_id AND c.object_revision=m.object_revision AND c.copy_kind=m.copy_kind AND c.copy_id=m.copy_id AND c.copy_revision=m.copy_revision JOIN ` + native + ` n ON ` + where + ` WHERE m.copy_kind=? AND m.copy_id=? AND m.copy_revision=? AND m.redacted_at>=r.recorded_at AND m.payload_bytes BETWEEN 0 AND 131072 AND m.object_revision=m.copy_revision AND EXISTS(SELECT 1 FROM erasure_gc g WHERE g.receipt_id=m.receipt_id) AND ` + matched + `)`
		all := append(append([]any{}, args...), kind, id, revision)
		if err := tx.QueryRowContext(ctx, q, all...).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errErasureBasisStructured
		}
		state = "redacted"
		r, err := erasureBasisRelation(ctx, "redaction", "erasure_copy_redactions", 0, kind, id, revision)
		if err != nil {
			return err
		}
		f.Relations = append(f.Relations, r)
	} else {
		var size int64
		if err := tx.QueryRowContext(ctx, `SELECT length(CAST(`+payload+` AS BLOB)) FROM `+native+` n WHERE `+where, args...).Scan(&size); err != nil {
			return err
		}
		if size < 1 || size > limit {
			return errErasureBasisStructured
		}
		var raw string
		if err := tx.QueryRowContext(ctx, `SELECT `+payload+` FROM `+native+` n WHERE `+where, args...).Scan(&raw); err != nil {
			return err
		}
		var redaction bool
		if err := tx.QueryRowContext(ctx, `SELECT json_extract(?,'$.type') IS 'quipu.erasure-redaction/1'`, raw).Scan(&redaction); err != nil {
			return err
		}
		if redaction {
			return errErasureBasisStructured
		}
		if originalHash != "" {
			var expected string
			if err := tx.QueryRowContext(ctx, `SELECT `+originalHash+` FROM `+native+` n WHERE `+where, args...).Scan(&expected); err != nil {
				return err
			}
			if knowledgeHash([]byte(raw)) != expected {
				return errErasureBasisStructured
			}
		}
	}
	// The payload itself is never returned; marker state is typed metadata.
	var metadata map[string]json.RawMessage
	if json.Unmarshal(f.Metadata, &metadata) != nil {
		return errErasureBasisStructured
	}
	metadata["payload_state"], _ = json.Marshal(state)
	f.Metadata, _ = json.Marshal(metadata)
	f.MetadataHash = knowledgeHash(f.Metadata)
	return nil
}

var erasureBasisStructuredDescriptors = map[string]erasureBasisStructuredDescriptor{
	"knowledge_records": {
		where: "n.knowledge_id=?", projection: `json_object('knowledge_id',n.knowledge_id,'creator',n.creator,'memberships',n.memberships,'memberships_hash',n.memberships_hash,'source_count',n.source_count,'recorded_at',n.recorded_at)`,
		valid:     `length(CAST(n.memberships AS BLOB))<=16384 AND n.source_count BETWEEN 1 AND 16 AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=n.knowledge_id AND v.revision=1 AND v.principal=n.creator AND v.recorded_at=n.recorded_at AND v.operation='derive') AND (SELECT count(*) FROM knowledge_source_identities s WHERE s.knowledge_id=n.knowledge_id)=n.source_count`,
		relations: `SELECT 'version','knowledge_versions',v.revision,json_array(v.knowledge_id,v.revision) FROM knowledge_versions v JOIN selected s USING(knowledge_id) UNION ALL SELECT 'source_identity','knowledge_source_identities',0,json_array(i.knowledge_id,i.assertion_id) FROM knowledge_source_identities i JOIN selected s USING(knowledge_id)`, limit: 1040,
	},
	"knowledge_heads": {
		where: "n.knowledge_id=?", projection: `json_object('knowledge_id',n.knowledge_id,'revision',n.revision,'payload_bytes',n.payload_bytes,'recorded_at',n.recorded_at)`,
		valid:     `n.revision BETWEEN 1 AND 1024 AND n.payload_bytes BETWEEN 1 AND 1048576 AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=n.knowledge_id AND v.revision=n.revision AND v.recorded_at=n.recorded_at) AND (SELECT count(*) FROM knowledge_versions v WHERE v.knowledge_id=n.knowledge_id)=n.revision AND NOT EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=n.knowledge_id AND (v.revision<1 OR v.revision>n.revision))`,
		relations: `SELECT 'head','knowledge_versions',s.revision,json_array(s.knowledge_id,s.revision) FROM selected s`, limit: 1,
	},
	"knowledge_versions": {
		where: "n.knowledge_id=? AND n.revision=?", projection: `json_object('knowledge_id',n.knowledge_id,'revision',n.revision,'parent_revision',n.parent_revision,'derivation_revision',n.derivation_revision,'operation',n.operation,'principal',n.principal,'command_id',n.command_id,'status',n.status,'body_hash',n.body_hash,'sources_hash',n.sources_hash,'accepted_by',n.accepted_by,'recorded_at',n.recorded_at)`,
		valid:     `n.revision BETWEEN 1 AND 1024 AND n.parent_revision=n.revision-1 AND n.derivation_revision BETWEEN 1 AND n.revision AND EXISTS(SELECT 1 FROM knowledge_records r WHERE r.knowledge_id=n.knowledge_id) AND EXISTS(SELECT 1 FROM knowledge_commands c WHERE c.knowledge_id=n.knowledge_id AND c.revision=n.revision AND c.principal=n.principal AND c.command_id=n.command_id AND c.operation=n.operation AND c.recorded_at=n.recorded_at) AND (n.revision=1 OR EXISTS(SELECT 1 FROM knowledge_versions p WHERE p.knowledge_id=n.knowledge_id AND p.revision=n.parent_revision)) AND ((n.operation='derive' AND n.status='proposed' AND n.accepted_by='' AND n.derivation_revision=n.revision) OR (n.operation='accept' AND n.status='accepted' AND n.accepted_by=n.principal AND EXISTS(SELECT 1 FROM knowledge_versions p WHERE p.knowledge_id=n.knowledge_id AND p.revision=n.parent_revision AND p.status='proposed' AND p.body_hash=n.body_hash AND p.sources_hash=n.sources_hash AND p.derivation_revision=n.derivation_revision))) AND (SELECT count(*) FROM knowledge_sources x WHERE x.knowledge_id=n.knowledge_id AND x.revision=n.revision) BETWEEN 1 AND 16`,
		relations: `SELECT 'record','knowledge_records',0,json_array(s.knowledge_id) FROM selected s UNION ALL SELECT 'command','knowledge_commands',s.revision,json_array(s.principal,s.command_id) FROM selected s UNION ALL SELECT 'previous','knowledge_versions',s.parent_revision,json_array(s.knowledge_id,s.parent_revision) FROM selected s WHERE s.parent_revision>0 UNION ALL SELECT 'source','knowledge_sources',x.revision,json_array(x.knowledge_id,x.revision,x.assertion_id) FROM knowledge_sources x JOIN selected s USING(knowledge_id,revision) UNION ALL SELECT 'parent_binding','knowledge_parent_bindings',s.revision,json_array(s.knowledge_id,s.revision) FROM selected s`, limit: 20,
	},
	"knowledge_sources": {
		where: "n.knowledge_id=? AND n.revision=? AND n.assertion_id=?", projection: `json_object('knowledge_id',n.knowledge_id,'revision',n.revision,'assertion_id',n.assertion_id,'assertion_version',n.assertion_version,'role',n.role,'evidence_id',n.evidence_id)`,
		valid:     `n.assertion_version BETWEEN 1 AND 1024 AND n.role IN ('substantive','reference_only','unknown') AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=n.knowledge_id AND v.revision=n.revision) AND EXISTS(SELECT 1 FROM knowledge_source_identities i WHERE i.knowledge_id=n.knowledge_id AND i.assertion_id=n.assertion_id AND i.founding_evidence_id=n.assertion_id) AND EXISTS(SELECT 1 FROM assertion_versions a JOIN evidence_records e ON e.evidence_id=a.evidence_id WHERE a.assertion_id=n.assertion_id AND a.version=n.assertion_version AND a.evidence_id=n.evidence_id AND e.evidence_version=1)`,
		relations: `SELECT 'version','knowledge_versions',s.revision,json_array(s.knowledge_id,s.revision) FROM selected s UNION ALL SELECT 'source_identity','knowledge_source_identities',0,json_array(s.knowledge_id,s.assertion_id) FROM selected s UNION ALL SELECT 'assertion','assertion_versions',s.assertion_version,json_array(s.assertion_id,s.assertion_version) FROM selected s UNION ALL SELECT 'evidence','evidence_records',1,json_array(s.evidence_id) FROM selected s`, limit: 4,
	},
	"knowledge_source_identities": {
		where: "n.knowledge_id=? AND n.assertion_id=?", projection: `json_object('knowledge_id',n.knowledge_id,'assertion_id',n.assertion_id,'founding_evidence_id',n.founding_evidence_id)`,
		valid:     `n.assertion_id=n.founding_evidence_id AND n.knowledge_id<>n.assertion_id AND EXISTS(SELECT 1 FROM knowledge_records r WHERE r.knowledge_id=n.knowledge_id) AND EXISTS(SELECT 1 FROM assertions a JOIN evidence_records e ON e.evidence_id=a.assertion_id WHERE a.assertion_id=n.assertion_id AND e.evidence_version=1)`,
		relations: `SELECT 'record','knowledge_records',0,json_array(s.knowledge_id) FROM selected s UNION ALL SELECT 'founding_assertion','assertions',0,json_array(s.assertion_id) FROM selected s UNION ALL SELECT 'founding_evidence','evidence_records',1,json_array(s.founding_evidence_id) FROM selected s`, limit: 3,
	},
	"knowledge_commands": {
		where: "n.principal=? AND n.command_id=?", projection: `json_object('principal',n.principal,'command_id',n.command_id,'knowledge_id',n.knowledge_id,'revision',n.revision,'operation',n.operation,'fingerprint',n.fingerprint,'recorded_at',n.recorded_at)`,
		valid:     `EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=n.knowledge_id AND v.revision=n.revision AND v.principal=n.principal AND v.command_id=n.command_id AND v.operation=n.operation AND v.recorded_at=n.recorded_at)`,
		relations: `SELECT 'version','knowledge_versions',s.revision,json_array(s.knowledge_id,s.revision) FROM selected s`, limit: 1,
	},
	"knowledge_parent_edges": {
		where: "n.knowledge_id=? AND n.revision=? AND n.parent_id=?", projection: `json_object('knowledge_id',n.knowledge_id,'revision',n.revision,'parent_id',n.parent_id,'parent_revision',n.parent_revision,'role',n.role)`,
		valid:     `n.knowledge_id<>n.parent_id AND n.parent_revision BETWEEN 1 AND 1024 AND n.role IN ('substantive','reference_only','unknown') AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=n.knowledge_id AND v.revision=n.revision) AND EXISTS(SELECT 1 FROM knowledge_versions p WHERE p.knowledge_id=n.parent_id AND p.revision=n.parent_revision) AND EXISTS(SELECT 1 FROM knowledge_parent_bindings b WHERE b.knowledge_id=n.knowledge_id AND b.revision=n.revision) AND NOT EXISTS(SELECT 1 FROM knowledge_sources p WHERE p.knowledge_id=n.parent_id AND p.revision=n.parent_revision AND NOT EXISTS(SELECT 1 FROM knowledge_sources c WHERE c.knowledge_id=n.knowledge_id AND c.revision=n.revision AND c.assertion_id=p.assertion_id AND c.assertion_version=p.assertion_version AND c.evidence_id=p.evidence_id))`,
		relations: `SELECT 'child','knowledge_versions',s.revision,json_array(s.knowledge_id,s.revision) FROM selected s UNION ALL SELECT 'parent','knowledge_versions',s.parent_revision,json_array(s.parent_id,s.parent_revision) FROM selected s UNION ALL SELECT 'parent_binding','knowledge_parent_bindings',s.revision,json_array(s.knowledge_id,s.revision) FROM selected s`, limit: 3,
	},
	"knowledge_parent_bindings": {
		where: "n.knowledge_id=? AND n.revision=?", projection: `json_object('knowledge_id',n.knowledge_id,'revision',n.revision,'parent_count',n.parent_count,'parents_hash',n.parents_hash)`,
		valid:     `n.parent_count BETWEEN 0 AND 16 AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=n.knowledge_id AND v.revision=n.revision) AND (SELECT count(*) FROM knowledge_parent_edges e WHERE e.knowledge_id=n.knowledge_id AND e.revision=n.revision)=n.parent_count`,
		relations: `SELECT 'version','knowledge_versions',s.revision,json_array(s.knowledge_id,s.revision) FROM selected s UNION ALL SELECT 'parent_edge','knowledge_parent_edges',e.revision,json_array(e.knowledge_id,e.revision,e.parent_id) FROM knowledge_parent_edges e JOIN selected s USING(knowledge_id,revision)`, limit: 17,
	},
	"episodes": {
		where: "n.episode_id=?", projection: `json_object('episode_id',n.episode_id,'creator',n.creator,'command_id',n.command_id,'memberships',n.memberships,'recorded_at',n.recorded_at)`,
		valid:     `length(CAST(n.memberships AS BLOB))<=16384 AND EXISTS(SELECT 1 FROM episode_commands c WHERE c.episode_id=n.episode_id AND c.principal=n.creator AND c.command_id=n.command_id AND c.operation='create' AND c.sequence=0 AND c.revision=1 AND c.recorded_at=n.recorded_at) AND (SELECT count(*) FROM episode_sources s WHERE s.episode_id=n.episode_id AND s.first_sequence=0) BETWEEN 1 AND 16`,
		relations: `SELECT 'command','episode_commands',1,json_array(s.creator,s.command_id) FROM selected s UNION ALL SELECT 'source','episode_sources',1,json_array(x.episode_id,x.evidence_id) FROM episode_sources x JOIN selected s USING(episode_id) WHERE x.first_sequence=0`, limit: 17,
	},
	"episode_heads": {
		where: "n.episode_id=?", projection: `json_object('episode_id',n.episode_id,'revision',n.revision,'entry_count',n.entry_count,'source_count',n.source_count,'payload_bytes',n.payload_bytes,'recorded_at',n.recorded_at)`,
		valid:     `n.entry_count BETWEEN 0 AND 256 AND n.revision=n.entry_count+1 AND n.source_count BETWEEN 1 AND 128 AND n.payload_bytes BETWEEN 1 AND 1048576 AND EXISTS(SELECT 1 FROM episodes e WHERE e.episode_id=n.episode_id) AND (SELECT count(*) FROM episode_entries e WHERE e.episode_id=n.episode_id)=n.entry_count AND NOT EXISTS(SELECT 1 FROM episode_entries e WHERE e.episode_id=n.episode_id AND (e.sequence<1 OR e.sequence>n.entry_count)) AND (SELECT count(*) FROM episode_sources s WHERE s.episode_id=n.episode_id)=n.source_count AND EXISTS(SELECT 1 FROM episode_commands c WHERE c.episode_id=n.episode_id AND c.revision=n.revision AND c.recorded_at=n.recorded_at)`,
		relations: `SELECT 'record','episodes',1,json_array(s.episode_id) FROM selected s UNION ALL SELECT 'entry','episode_entries',e.sequence+1,json_array(e.episode_id,e.sequence) FROM episode_entries e JOIN selected s USING(episode_id) UNION ALL SELECT 'source','episode_sources',1,json_array(x.episode_id,x.evidence_id) FROM episode_sources x JOIN selected s USING(episode_id)`, limit: 385,
	},
	"episode_sources": {
		where: "n.episode_id=? AND n.evidence_id=?", projection: `json_object('episode_id',n.episode_id,'evidence_id',n.evidence_id,'evidence_version',n.version,'first_sequence',n.first_sequence)`,
		valid:     `n.version=1 AND n.first_sequence BETWEEN 0 AND 256 AND EXISTS(SELECT 1 FROM episodes e WHERE e.episode_id=n.episode_id) AND EXISTS(SELECT 1 FROM evidence_records e WHERE e.evidence_id=n.evidence_id AND e.evidence_version=n.version) AND (n.first_sequence=0 OR n.first_sequence=(SELECT min(e.sequence) FROM episode_entry_sources e WHERE e.episode_id=n.episode_id AND e.evidence_id=n.evidence_id))`,
		relations: `SELECT 'record','episodes',1,json_array(s.episode_id) FROM selected s UNION ALL SELECT 'evidence','evidence_records',1,json_array(s.evidence_id) FROM selected s UNION ALL SELECT 'first_entry','episode_entries',s.first_sequence+1,json_array(s.episode_id,s.first_sequence) FROM selected s WHERE s.first_sequence>0`, limit: 3,
	},
	"episode_entries": {
		where: "n.episode_id=? AND n.sequence=?", projection: `json_object('episode_id',n.episode_id,'sequence',n.sequence,'entry_id',n.entry_id,'principal',n.principal,'command_id',n.command_id,'recorded_at',n.recorded_at)`,
		valid:     `n.sequence BETWEEN 1 AND 256 AND EXISTS(SELECT 1 FROM episodes e WHERE e.episode_id=n.episode_id) AND EXISTS(SELECT 1 FROM episode_commands c WHERE c.episode_id=n.episode_id AND c.sequence=n.sequence AND c.revision=n.sequence+1 AND c.operation='append' AND c.principal=n.principal AND c.command_id=n.command_id AND c.recorded_at=n.recorded_at) AND (SELECT count(*) FROM episode_entry_sources s WHERE s.episode_id=n.episode_id AND s.sequence=n.sequence) BETWEEN 1 AND 16`,
		relations: `SELECT 'record','episodes',1,json_array(s.episode_id) FROM selected s UNION ALL SELECT 'command','episode_commands',s.sequence+1,json_array(s.principal,s.command_id) FROM selected s UNION ALL SELECT 'source','episode_entry_sources',x.sequence+1,json_array(x.episode_id,x.sequence,x.evidence_id) FROM episode_entry_sources x JOIN selected s USING(episode_id,sequence)`, limit: 18,
	},
	"episode_entry_sources": {
		where: "n.episode_id=? AND n.sequence=? AND n.evidence_id=?", projection: `json_object('episode_id',n.episode_id,'sequence',n.sequence,'evidence_id',n.evidence_id,'evidence_version',n.version)`,
		valid:     `n.version=1 AND EXISTS(SELECT 1 FROM episode_entries e WHERE e.episode_id=n.episode_id AND e.sequence=n.sequence) AND EXISTS(SELECT 1 FROM episode_sources s WHERE s.episode_id=n.episode_id AND s.evidence_id=n.evidence_id AND s.version=n.version AND s.first_sequence<=n.sequence) AND EXISTS(SELECT 1 FROM evidence_records e WHERE e.evidence_id=n.evidence_id AND e.evidence_version=1)`,
		relations: `SELECT 'entry','episode_entries',s.sequence+1,json_array(s.episode_id,s.sequence) FROM selected s UNION ALL SELECT 'episode_source','episode_sources',1,json_array(s.episode_id,s.evidence_id) FROM selected s UNION ALL SELECT 'evidence','evidence_records',1,json_array(s.evidence_id) FROM selected s`, limit: 3,
	},
	"episode_commands": {
		where: "n.principal=? AND n.command_id=?", projection: `json_object('principal',n.principal,'command_id',n.command_id,'episode_id',n.episode_id,'operation',n.operation,'fingerprint',n.fingerprint,'revision',n.revision,'sequence',n.sequence,'recorded_at',n.recorded_at)`,
		valid:     `n.revision=n.sequence+1 AND ((n.operation='create' AND n.sequence=0 AND EXISTS(SELECT 1 FROM episodes e WHERE e.episode_id=n.episode_id AND e.creator=n.principal AND e.command_id=n.command_id AND e.recorded_at=n.recorded_at)) OR (n.operation='append' AND n.sequence BETWEEN 1 AND 256 AND EXISTS(SELECT 1 FROM episode_entries e WHERE e.episode_id=n.episode_id AND e.sequence=n.sequence AND e.principal=n.principal AND e.command_id=n.command_id AND e.recorded_at=n.recorded_at)))`,
		relations: `SELECT 'record','episodes',1,json_array(s.episode_id) FROM selected s WHERE s.sequence=0 UNION ALL SELECT 'entry','episode_entries',s.revision,json_array(s.episode_id,s.sequence) FROM selected s WHERE s.sequence>0`, limit: 1,
	},
	"representations": {
		where: "n.representation_id=?", projection: `json_object('representation_id',n.representation_id,'knowledge_id',n.knowledge_id,'revision',n.revision,'actor',n.actor,'command_id',n.command_id,'fingerprint',n.fingerprint,'body_hash',n.body_hash,'binding_hash',n.binding_hash,'recorded_at',n.recorded_at)`,
		valid:     `n.command_id=n.representation_id AND n.revision BETWEEN 1 AND 1024 AND EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=n.knowledge_id AND v.revision=n.revision) AND EXISTS(SELECT 1 FROM representation_derivations d WHERE d.representation_id=n.representation_id AND d.binding_hash=n.binding_hash)`,
		relations: `SELECT 'knowledge','knowledge_versions',s.revision,json_array(s.knowledge_id,s.revision) FROM selected s UNION ALL SELECT 'derivation','representation_derivations',s.revision,json_array(s.representation_id) FROM selected s`, limit: 2,
	},
	"representation_derivations": {
		where: "n.representation_id=?", projection: `json_object('representation_id',n.representation_id,'binding_hash',n.binding_hash)`,
		valid:     `EXISTS(SELECT 1 FROM representations r WHERE r.representation_id=n.representation_id AND r.binding_hash=n.binding_hash)`,
		relations: `SELECT 'representation','representations',r.revision,json_array(r.representation_id) FROM representations r JOIN selected s USING(representation_id)`, limit: 1,
	},
}

func captureErasureBasisStructured(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisStructuredUsing(ctx, reader, family, nativeKey)
}
