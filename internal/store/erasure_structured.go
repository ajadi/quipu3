package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type erasureDependency struct {
	id       string
	revision int64
}

// Collect and close the cursor before following any dependency. Each caller
// supplies a fixed metadata-only query; an orphan or excess fan-out fails closed.
func erasureDependencies(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]erasureDependency, error) {
	args = append(args, domain.ErasureMaxObjects+1)
	rows, err := tx.QueryContext(ctx, query+" LIMIT ?", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []erasureDependency
	for rows.Next() {
		var d erasureDependency
		var revision sql.NullInt64
		if err = rows.Scan(&d.id, &revision); err != nil {
			return nil, err
		}
		if domain.ValidateID(d.id) != nil || !revision.Valid || revision.Int64 < 1 || revision.Int64 > domain.MaxKnowledgeRevisions {
			return nil, erasureNotFound()
		}
		d.revision = revision.Int64
		result = append(result, d)
		if len(result) > domain.ErasureMaxObjects {
			return nil, erasureBound()
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return result, supersessionContextCurrent(ctx)
}

func (p *erasureSeeds) structuredAuthority(kind, id, members string, revision int64) error {
	if !p.authority[id] && len(p.authority) >= domain.ErasureMaxObjects {
		return erasureBound()
	}
	scopes, err := knowledgeScopes(members)
	if err != nil {
		return erasureNotFound()
	}
	// Only Evidence uses the evidence lookup. Other immutable membership rows
	// share the evaluator's provenance shape, but have their own durable table.
	if err = p.addProvenanceAuthority(id, scopes); err != nil {
		return err
	}
	return p.addAuthoritySubject(kind, id, revision)
}

func (p *erasureSeeds) structuredSource(ctx context.Context, tx *sql.Tx, source knowledgeSource) error {
	if err := p.structuredAuthority("assertion", source.ref.AssertionID, source.scopes, int64(source.ref.Version)); err != nil {
		return err
	}
	if err := p.structuredAuthority("evidence", source.evidence, source.scopes, 1); err != nil {
		return err
	}
	var currentID, members string
	var version int
	err := tx.QueryRowContext(ctx, `SELECT e.evidence_id,e.evidence_version,e.memberships
	 FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version
	 JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE a.assertion_id=?`, source.ref.AssertionID).
		Scan(&currentID, &version, &members)
	if err != nil {
		return err
	}
	a, aErr := knowledgeScopes(members)
	b, bErr := knowledgeScopes(source.scopes)
	if domain.ValidateID(currentID) != nil || version != 1 || aErr != nil || bErr != nil || !slices.Equal(a, b) {
		return erasureNotFound()
	}
	return p.structuredAuthority("evidence", currentID, members, 1)
}

// Commands are namespaced by principal in SQLite. A bare command UUID would
// conflate distinct durable requests from two independently authenticated actors.
func erasureKnowledgeCommandID(principal, command string) string {
	raw, _ := json.Marshal([]string{principal, command})
	return knowledgeHash(raw)
}

func (p *erasureSeeds) structuredKnowledge(ctx context.Context, tx *sql.Tx, d erasureDependency) (erasureObjectKey, error) {
	key := erasureObjectKey{"knowledge", d.id, d.revision}
	if _, ok := p.objects[key]; ok {
		return key, nil
	}
	m, err := loadKnowledgeMetadata(ctx, tx, d.id, int(d.revision))
	if err != nil {
		return key, err
	}
	if domain.ValidateID(m.command) != nil || !scopepolicy.Text(m.principal) || len(m.principal) > 256 ||
		!scopepolicy.Text(m.creator) || len(m.creator) > 256 || m.created <= 0 || !validSHA256(m.bodyHash) || !validSHA256(m.sourcesHash) {
		return key, erasureNotFound()
	}
	for _, item := range append([]knowledgeMetadata{m}, m.ancestors...) {
		if err = p.structuredAuthority("knowledge", item.id, item.members, int64(item.revision)); err != nil {
			return key, err
		}
		for _, source := range item.sources {
			if err = p.structuredSource(ctx, tx, source); err != nil {
				return key, err
			}
		}
	}
	var fingerprint string
	err = tx.QueryRowContext(ctx, `SELECT fingerprint FROM knowledge_commands
	 WHERE principal=? AND command_id=? AND knowledge_id=? AND revision=?`, m.principal, m.command, m.id, m.revision).Scan(&fingerprint)
	if err != nil {
		return key, err
	}
	if !validSHA256(fingerprint) {
		return key, erasureNotFound()
	}
	// Bind immutable rows only. A later independent derivation must not change
	// the identity or binding of an affected historical version.
	binding := struct {
		Creator, Principal, Command, Fingerprint, MembershipsHash, BodyHash, SourcesHash string
		Status, Operation, AcceptedBy                                                    string
		Derivation                                                                       int
		Created, Recorded                                                                int64
		Parents                                                                          []domain.KnowledgeParent
	}{m.creator, m.principal, m.command, fingerprint, m.membersHash, m.bodyHash, m.sourcesHash,
		m.status, m.operation, m.acceptedBy, m.derivation, m.created, m.recorded, m.parents}
	key, err = p.addObject("knowledge", m.id, int64(m.revision), binding)
	if err != nil {
		return key, err
	}
	command, err := p.addObject("knowledge_command", erasureKnowledgeCommandID(m.principal, m.command), int64(m.revision), binding)
	if err != nil {
		return key, err
	}
	return key, p.addEdge(key, command)
}

func (p *erasureSeeds) structuredRepresentations(ctx context.Context, tx *sql.Tx, from erasureObjectKey) error {
	deps, err := erasureDependencies(ctx, tx, `SELECT representation_id,revision FROM representations
	 WHERE knowledge_id=? AND revision=? ORDER BY representation_id`, from.ID, from.Revision)
	if err != nil {
		return err
	}
	for _, d := range deps {
		r, found, err := representationLoad(ctx, tx, "representation_id=?", d.id)
		if err != nil {
			return err
		}
		if !found || r.knowledge != from.ID || int64(r.revision) != from.Revision {
			return erasureNotFound()
		}
		var derivationHash string
		if err = tx.QueryRowContext(ctx, `SELECT binding_hash FROM representation_derivations WHERE representation_id=?`, r.id).Scan(&derivationHash); err != nil {
			return err
		}
		if derivationHash != r.bindingHash {
			return erasureNotFound()
		}
		binding := struct {
			Knowledge                                          erasureObjectKey
			Actor, Command, Fingerprint, BodyHash, BindingHash string
			Recorded                                           int64
		}{from, r.actor, r.command, r.fingerprint, r.bodyHash, r.bindingHash, r.recorded}
		key, err := p.addObject("representation", r.id, d.revision, binding)
		if err != nil {
			return err
		}
		derivation, err := p.addObject("representation_derivation", r.id, d.revision, binding)
		if err != nil {
			return err
		}
		if err = p.addEdge(from, key); err == nil {
			err = p.addEdge(key, derivation)
		}
		if err != nil {
			return err
		}
	}
	return supersessionContextCurrent(ctx)
}

type erasureEpisodeCommand struct {
	principal, command, fingerprint, operation string
	entry                                      sql.NullString
	revision, sequence                         int
	recorded                                   int64
}

func (p *erasureSeeds) structuredEpisode(ctx context.Context, tx *sql.Tx, id string) ([]erasureObjectKey, error) {
	var creator, command, members string
	var created, recorded int64
	var revision, entries, sources, payloadBytes int
	err := tx.QueryRowContext(ctx, `SELECT e.creator,e.command_id,e.memberships,e.recorded_at,
	 h.revision,h.entry_count,h.source_count,h.payload_bytes,h.recorded_at
	 FROM episodes e JOIN episode_heads h ON h.episode_id=e.episode_id WHERE e.episode_id=?`, id).
		Scan(&creator, &command, &members, &created, &revision, &entries, &sources, &payloadBytes, &recorded)
	if err != nil {
		return nil, err
	}
	if domain.ValidateID(id) != nil || domain.ValidateID(command) != nil || !scopepolicy.Text(creator) || len(creator) > 256 ||
		created <= 0 || recorded < created || revision < 1 || revision > 257 || entries != revision-1 ||
		sources < 1 || sources > 128 || payloadBytes < 1 || payloadBytes > 1048576 {
		return nil, erasureNotFound()
	}
	if err = p.structuredAuthority("episode", id, members, 1); err != nil {
		return nil, err
	}
	// Existing Episode delivery validation reads header/entry JSON. Erasure
	// discovery instead proves normalized identities and complete row counts.
	rows, err := tx.QueryContext(ctx, `SELECT c.principal,c.command_id,c.fingerprint,c.operation,c.revision,c.sequence,c.recorded_at,e.entry_id,
	 e.principal,e.command_id,e.recorded_at FROM episode_commands c
	 LEFT JOIN episode_entries e ON e.episode_id=c.episode_id AND e.sequence=c.sequence
	 WHERE c.episode_id=? ORDER BY c.sequence LIMIT 258`, id)
	if err != nil {
		return nil, err
	}
	var commands []erasureEpisodeCommand
	for rows.Next() {
		var c erasureEpisodeCommand
		var entryPrincipal, entryCommand sql.NullString
		var entryTime sql.NullInt64
		if err = rows.Scan(&c.principal, &c.command, &c.fingerprint, &c.operation, &c.revision, &c.sequence, &c.recorded,
			&c.entry, &entryPrincipal, &entryCommand, &entryTime); err != nil {
			break
		}
		seq := len(commands)
		if c.sequence != seq || c.revision != seq+1 || c.revision > revision || domain.ValidateID(c.command) != nil ||
			!scopepolicy.Text(c.principal) || len(c.principal) > 256 || !validSHA256(c.fingerprint) || c.recorded < created ||
			seq == 0 && (c.operation != "create" || c.principal != creator || c.command != command || c.recorded != created || c.entry.Valid) ||
			seq > 0 && (c.operation != "append" || !c.entry.Valid || domain.ValidateID(c.entry.String) != nil ||
				!entryPrincipal.Valid || entryPrincipal.String != c.principal || !entryCommand.Valid || entryCommand.String != c.command ||
				!entryTime.Valid || entryTime.Int64 != c.recorded || c.recorded < commands[seq-1].recorded) {
			err = erasureNotFound()
			break
		}
		commands = append(commands, c)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM episode_entries WHERE episode_id=?`, id).Scan(&count); err != nil {
		return nil, err
	}
	if len(commands) != revision || count != entries || commands[revision-1].recorded != recorded {
		return nil, erasureNotFound()
	}
	rows, err = tx.QueryContext(ctx, `SELECT s.evidence_id,s.version,s.first_sequence,v.assertion_id,v.version FROM episode_sources s
	 LEFT JOIN assertion_versions v ON v.evidence_id=s.evidence_id AND v.version=
	 (SELECT min(first.version) FROM assertion_versions first WHERE first.evidence_id=s.evidence_id AND first.assertion_id=v.assertion_id)
	 WHERE s.episode_id=? ORDER BY s.evidence_id LIMIT 129`, id)
	if err != nil {
		return nil, err
	}
	type episodeSource struct {
		evidence, assertion string
		version, first      int
	}
	var refs []episodeSource
	seen := map[string]bool{}
	headerCount := 0
	for rows.Next() {
		var r episodeSource
		var evidenceVersion int
		var assertion sql.NullString
		var assertionVersion sql.NullInt64
		if err = rows.Scan(&r.evidence, &evidenceVersion, &r.first, &assertion, &assertionVersion); err != nil {
			break
		}
		if domain.ValidateID(r.evidence) != nil || seen[r.evidence] || evidenceVersion != 1 || r.first < 0 || r.first > entries ||
			!assertion.Valid || domain.ValidateID(assertion.String) != nil || !assertionVersion.Valid || assertionVersion.Int64 < 1 || assertionVersion.Int64 > domain.MaxKnowledgeRevisions {
			err = erasureNotFound()
			break
		}
		seen[r.evidence] = true
		r.assertion, r.version = assertion.String, int(assertionVersion.Int64)
		if r.first == 0 {
			headerCount++
		}
		refs = append(refs, r)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(refs) != sources || headerCount < 1 || headerCount > 16 {
		return nil, erasureNotFound()
	}
	for _, ref := range refs {
		source, err := knowledgeLoadSource(ctx, tx, domain.KnowledgeSource{AssertionID: ref.assertion, Version: ref.version, Role: "substantive"})
		if err != nil {
			return nil, err
		}
		if source.evidence != ref.evidence {
			return nil, erasureNotFound()
		}
		if err = p.structuredSource(ctx, tx, source); err != nil {
			return nil, err
		}
	}
	var faulty bool
	err = tx.QueryRowContext(ctx, `SELECT
	 EXISTS(SELECT 1 FROM episode_entries e WHERE e.episode_id=?1 AND
	 (SELECT count(*) FROM episode_entry_sources s WHERE s.episode_id=e.episode_id AND s.sequence=e.sequence) NOT BETWEEN 1 AND 16)
	 OR EXISTS(SELECT 1 FROM episode_entry_sources s LEFT JOIN episode_entries e ON e.episode_id=s.episode_id AND e.sequence=s.sequence
	 LEFT JOIN episode_sources r ON r.episode_id=s.episode_id AND r.evidence_id=s.evidence_id
	 WHERE s.episode_id=?1 AND (e.entry_id IS NULL OR r.evidence_id IS NULL OR s.version<>r.version OR r.first_sequence>s.sequence))
	 OR EXISTS(SELECT 1 FROM episode_sources r WHERE r.episode_id=?1 AND r.first_sequence>0 AND
	 r.first_sequence IS NOT (SELECT min(s.sequence) FROM episode_entry_sources s WHERE s.episode_id=r.episode_id AND s.evidence_id=r.evidence_id))`, id).Scan(&faulty)
	if err != nil {
		return nil, err
	}
	if faulty {
		return nil, erasureNotFound()
	}
	var keys []erasureObjectKey
	for _, c := range commands {
		immutable := struct {
			Creator, CreateCommand, Memberships               string
			Created                                           int64
			Principal, Command, Fingerprint, Operation, Entry string
			Recorded                                          int64
		}{creator, command, members, created, c.principal, c.command, c.fingerprint, c.operation, c.entry.String, c.recorded}
		key, err := p.addObject("episode", id, int64(c.revision), immutable)
		if err != nil {
			return nil, err
		}
		if len(keys) > 0 {
			if err = p.addEdge(keys[len(keys)-1], key); err != nil {
				return nil, err
			}
		}
		keys = append(keys, key)
	}
	return keys, supersessionContextCurrent(ctx)
}

func (p *erasureSeeds) copyQueue(processed map[erasureObjectKey]bool) []erasureObjectKey {
	queue := make([]erasureObjectKey, 0, len(p.objects))
	for key := range p.objects {
		if !processed[key] {
			queue = append(queue, key)
		}
	}
	slices.SortFunc(queue, func(a, b erasureObjectKey) int {
		if a.Kind != b.Kind {
			if a.Kind < b.Kind {
				return -1
			}
			return 1
		}
		if a.ID != b.ID {
			if a.ID < b.ID {
				return -1
			}
			return 1
		}
		if a.Revision < b.Revision {
			return -1
		}
		if a.Revision > b.Revision {
			return 1
		}
		return 0
	})
	return queue
}

func (p *erasureSeeds) structuredCopy(ctx context.Context, tx *sql.Tx, from erasureObjectKey, episodes map[string][]erasureObjectKey) error {
	var deps []erasureDependency
	var err error
	switch from.Kind {
	case "evidence":
		deps, err = erasureDependencies(ctx, tx, `SELECT knowledge_id,revision FROM knowledge_sources WHERE evidence_id=? ORDER BY knowledge_id,revision`, from.ID)
		if err != nil {
			return err
		}
		ep, err := erasureDependencies(ctx, tx, `SELECT episode_id,1 FROM episode_sources WHERE evidence_id=? ORDER BY episode_id`, from.ID)
		if err != nil {
			return err
		}
		for _, d := range ep {
			keys, found := episodes[d.id]
			if !found {
				keys, err = p.structuredEpisode(ctx, tx, d.id)
				if err != nil {
					return err
				}
				episodes[d.id] = keys
			}
			for _, key := range keys {
				if err = p.addEdge(from, key); err != nil {
					return err
				}
			}
		}
	case "assertion":
		deps, err = erasureDependencies(ctx, tx, `SELECT knowledge_id,revision FROM knowledge_sources WHERE assertion_id=? AND assertion_version=?
		 UNION SELECT i.knowledge_id,v.revision FROM knowledge_source_identities i LEFT JOIN knowledge_versions v ON v.knowledge_id=i.knowledge_id
		 WHERE i.assertion_id=? AND ?=1 ORDER BY knowledge_id,revision`, from.ID, from.Revision, from.ID, from.Revision)
	case "knowledge":
		deps, err = erasureDependencies(ctx, tx, `SELECT knowledge_id,revision FROM knowledge_parent_edges WHERE parent_id=? AND parent_revision=?
		 UNION SELECT knowledge_id,revision FROM knowledge_versions WHERE knowledge_id=? AND parent_revision=? AND operation='accept'
		 ORDER BY knowledge_id,revision`, from.ID, from.Revision, from.ID, from.Revision)
		if err == nil {
			err = p.structuredRepresentations(ctx, tx, from)
		}
	case "source", "atom", "atom_event", "knowledge_command", "episode", "representation", "representation_derivation",
		"memory_candidate", "memory_effect", "maintenance_job", "state_effect", "state_projection", "state_view", "state_checkpoint",
		"contradiction_command", "supersession_command", "history_capture", "history_record", "temporal", "composition", "composition_notification",
		"selection", "selection_event", "cutover_receipt", "cutover_decision", "consolidation_plan", "consolidation_selection", "knowledge_rebuild_plan", "working_context", "usage_outcome", "procedure", "solo_payload":
		return nil
	default:
		return erasureNotFound()
	}
	if err != nil {
		return err
	}
	for _, d := range deps {
		key, err := p.structuredKnowledge(ctx, tx, d)
		if err != nil {
			return err
		}
		if err = p.addEdge(from, key); err != nil {
			return err
		}
	}
	return nil
}

func (p *erasureSeeds) structuredCopies(ctx context.Context, tx *sql.Tx) error {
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
			if err := p.structuredCopy(ctx, tx, from, episodes); err != nil {
				return err
			}
		}
	}
}

// This private read-only helper closes the known structured-copy metadata.
// The caller holds the authority write lock and a fresh transaction. Public
// erasure remains unavailable until denial, GC and restore are implemented.
func (s *Store) erasureStructuredSeeds(ctx context.Context, tx *sql.Tx, principal string, selector *scopepolicy.Selector, request domain.ErasureRequest) (*erasureSeeds, error) {
	p, err := s.erasureRootSeeds(ctx, tx, principal, selector, request)
	if err != nil {
		return nil, err
	}
	if err = p.structuredCopies(ctx, tx); err != nil {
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
