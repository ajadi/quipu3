package store

import (
	"context"
	"database/sql"
	"reflect"
	"time"
)

// Historical report authority follows retained revisions, while grants and
// erasure checks always come from the live database. Mutable heads may advance
// after the snapshot without changing the identity of a retained revision.
func (s *Store) soloIntegrityReportKnowledgeAuthority(ctx context.Context, live, artifact *sql.Tx, owner soloIntakeAdmission, walk func(string, func(int64) error) error, minimum func(time.Time) error) error {
	if s == nil || live == nil || artifact == nil || walk == nil || minimum == nil || owner.epoch < 1 {
		return soloIntegrityJobFailure()
	}
	if owner.kind == "client" {
		ctx = context.WithValue(ctx, clientProjectReadKey{}, owner.selector.CurrentProject)
	}
	for _, tx := range []*sql.Tx{live, artifact} {
		for _, query := range []string{
			`SELECT EXISTS(SELECT 1 FROM knowledge_records WHERE length(CAST(knowledge_id AS BLOB))!=36 OR length(CAST(creator AS BLOB)) NOT BETWEEN 1 AND 256 OR length(CAST(memberships AS BLOB))>16384 OR length(CAST(memberships_hash AS BLOB))!=64 OR source_count NOT BETWEEN 1 AND 16)`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_versions WHERE length(CAST(knowledge_id AS BLOB))!=36 OR length(CAST(command_id AS BLOB))!=36 OR length(CAST(principal AS BLOB)) NOT BETWEEN 1 AND 256 OR length(CAST(accepted_by AS BLOB))>256 OR length(CAST(status AS BLOB))>16 OR length(CAST(operation AS BLOB))>16 OR length(CAST(body_hash AS BLOB))!=64 OR length(CAST(sources_hash AS BLOB))!=64 OR revision NOT BETWEEN 1 AND 1024)`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_sources WHERE length(CAST(knowledge_id AS BLOB))!=36 OR length(CAST(assertion_id AS BLOB))!=36 OR length(CAST(evidence_id AS BLOB))!=36 OR length(CAST(role AS BLOB))>32)`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_source_identities WHERE length(CAST(knowledge_id AS BLOB))!=36 OR length(CAST(assertion_id AS BLOB))!=36 OR length(CAST(founding_evidence_id AS BLOB))!=36)`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_parent_edges WHERE length(CAST(knowledge_id AS BLOB))!=36 OR length(CAST(parent_id AS BLOB))!=36 OR length(CAST(role AS BLOB))>32)`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_parent_bindings WHERE length(CAST(knowledge_id AS BLOB))!=36 OR length(CAST(parents_hash AS BLOB))!=64)`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_records r WHERE NOT EXISTS(SELECT 1 FROM knowledge_heads h JOIN knowledge_versions v ON v.knowledge_id=h.knowledge_id AND v.revision=h.revision WHERE h.knowledge_id=r.knowledge_id))`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_heads h WHERE NOT EXISTS(SELECT 1 FROM knowledge_records r WHERE r.knowledge_id=h.knowledge_id) OR NOT EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=h.knowledge_id AND v.revision=h.revision))`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_versions v WHERE NOT EXISTS(SELECT 1 FROM knowledge_records r WHERE r.knowledge_id=v.knowledge_id) OR NOT EXISTS(SELECT 1 FROM knowledge_heads h WHERE h.knowledge_id=v.knowledge_id AND h.revision>=v.revision))`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_source_identities i WHERE NOT EXISTS(SELECT 1 FROM knowledge_records r WHERE r.knowledge_id=i.knowledge_id))`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_sources s WHERE NOT EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=s.knowledge_id AND v.revision=s.revision))`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_parent_edges e WHERE NOT EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=e.knowledge_id AND v.revision=e.revision) OR NOT EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=e.parent_id AND v.revision=e.parent_revision))`,
			`SELECT EXISTS(SELECT 1 FROM knowledge_parent_bindings b WHERE NOT EXISTS(SELECT 1 FROM knowledge_versions v WHERE v.knowledge_id=b.knowledge_id AND v.revision=b.revision))`,
		} {
			var bad bool
			if err := tx.QueryRowContext(ctx, query).Scan(&bad); err != nil {
				return err
			}
			if bad {
				return erasureBound()
			}
		}
	}
	return walk("knowledge_versions", func(row int64) error {
		var id string
		var revision int
		if err := artifact.QueryRowContext(ctx, `SELECT knowledge_id,revision FROM knowledge_versions WHERE rowid=?`, row).Scan(&id, &revision); err != nil {
			return err
		}
		retained, err := loadKnowledgeMetadata(ctx, artifact, id, revision)
		if err != nil {
			return err
		}
		current, err := loadKnowledgeMetadata(ctx, live, id, revision)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(soloIntegrityKnowledgeIdentity(retained), soloIntegrityKnowledgeIdentity(current)) {
			return erasureNotFound()
		}
		access, err := s.knowledgeAuthority(ctx, live, owner.principal, &owner.selector, current, "get", true)
		if err != nil {
			return err
		}
		for _, decision := range access.decisions {
			if decision.decision.Epoch != owner.epoch {
				return erasureNotFound()
			}
		}
		return minimum(access.expires)
	})
}

// Drop only live projections. All immutable version, source and lineage
// descriptors remain in the comparison; no Knowledge body is loaded.
func soloIntegrityKnowledgeIdentity(m knowledgeMetadata) knowledgeMetadata {
	m.head, m.bytes = 0, 0
	m.lineageStale, m.withdrawn = false, false
	m.sources = append([]knowledgeSource(nil), m.sources...)
	for i := range m.sources {
		m.sources[i].current = 0
		m.sources[i].retention, m.sources[i].lifecycle = nil, nil
		m.sources[i].retracted, m.sources[i].withdrawn = false, false
	}
	m.ancestors = append([]knowledgeMetadata(nil), m.ancestors...)
	for i := range m.ancestors {
		m.ancestors[i] = soloIntegrityKnowledgeIdentity(m.ancestors[i])
	}
	return m
}
