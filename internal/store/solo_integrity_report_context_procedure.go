package store

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

// Retained descriptors bind historical revisions; current policy controls their
// disclosure. Payload verification belongs to the physical integrity worker.
func (s *Store) soloIntegrityReportContextProcedureAuthority(ctx context.Context, live, artifact *sql.Tx, owner soloIntakeAdmission, walk func(string, func(int64) error) error, minimum func(time.Time) error) error {
	if s == nil || live == nil || artifact == nil || walk == nil || minimum == nil || owner.epoch < 1 {
		return soloIntegrityJobFailure()
	}
	if owner.kind == "client" {
		ctx = context.WithValue(ctx, clientProjectReadKey{}, owner.selector.CurrentProject)
	}
	type family struct {
		prefix, id, kind               string
		revisions, bytes, dependencies int
	}
	families := []family{{"working_context", "context_id", "working_context", 1024, 16384, 512}, {"procedure", "candidate_id", "procedure", 32, 32768, maxProcedureDependencies}}
	if err := soloIntegrityReportContextProcedureBounds(ctx, live, artifact); err != nil {
		return err
	}
	for _, f := range families {
		for _, descriptor := range []struct {
			suffix, columns string
			keys            int
		}{
			{"records", f.id + ",memberships,created_at", 1},
			{"versions", f.id + ",revision,payload_sha256,recorded_at,(SELECT count(*) FROM " + f.prefix + "_dependencies d WHERE d." + f.id + "=" + f.prefix + "_versions." + f.id + " AND d.revision=" + f.prefix + "_versions.revision)", 2},
			{"commands", f.id + ",revision,principal,command_id,command_fingerprint,recorded_at", 2},
			{"dependencies", f.id + ",revision,dependency_kind,dependency_id,dependency_revision", 5},
		} {
			table := f.prefix + "_" + descriptor.suffix
			if err := walk(table, func(row int64) error {
				columns := strings.Split(descriptor.columns, ",")
				retained, current := make([]any, len(columns)), make([]any, len(columns))
				scan := func(query *sql.Row, values []any) error {
					pointers := make([]any, len(values))
					for i := range values {
						pointers[i] = &values[i]
					}
					return query.Scan(pointers...)
				}
				prefix := "SELECT " + descriptor.columns + " FROM " + table + " WHERE "
				if err := scan(artifact.QueryRowContext(ctx, prefix+"rowid=?", row), retained); err != nil {
					return err
				}
				predicates := make([]string, descriptor.keys)
				for i := range predicates {
					predicates[i] = columns[i] + "=?"
				}
				if err := scan(live.QueryRowContext(ctx, prefix+strings.Join(predicates, " AND "), retained[:descriptor.keys]...), current); err != nil {
					return err
				}
				if !reflect.DeepEqual(retained, current) {
					return erasureNotFound()
				}
				if descriptor.suffix != "records" {
					return nil
				}
				id, ok := retained[0].(string)
				if !ok {
					return erasureNotFound()
				}
				var retainedHead, liveHead int64
				var retainedHash, liveHash string
				query := "SELECT head_revision,history_sha256 FROM " + table + " WHERE " + f.id + "=?"
				if err := artifact.QueryRowContext(ctx, query, id).Scan(&retainedHead, &retainedHash); err != nil {
					return err
				}
				if err := live.QueryRowContext(ctx, query, id).Scan(&liveHead, &liveHash); err != nil {
					return err
				}
				if liveHead < retainedHead || (liveHead == retainedHead && liveHash != retainedHash) {
					return erasureNotFound()
				}
				snapshot, _, err := s.erasureAuthoritySnapshot(ctx, live)
				if err != nil {
					return err
				}
				p := erasureSeeds{snapshot: snapshot, authority: map[string]bool{}}
				if err = p.structuredAuthority(f.kind, id, retained[1].(string), retainedHead); err != nil {
					return err
				}
				deps, err := artifact.QueryContext(ctx, "SELECT DISTINCT dependency_kind,dependency_id,dependency_revision FROM "+f.prefix+"_dependencies WHERE "+f.id+"=? ORDER BY dependency_kind,dependency_id,dependency_revision LIMIT ?", id, domain.ErasureMaxObjects+1)
				if err != nil {
					return err
				}
				var sources []erasureObjectKey
				for deps.Next() {
					var d erasureObjectKey
					if err = deps.Scan(&d.Kind, &d.ID, &d.Revision); err != nil {
						break
					}
					sources = append(sources, d)
					if len(sources) > domain.ErasureMaxObjects {
						err = erasureBound()
						break
					}
				}
				if err == nil {
					err = deps.Err()
				}
				deps.Close()
				if err != nil {
					return err
				}
				for _, d := range sources {
					if f.kind == "procedure" {
						err = p.procedureContributor(ctx, live, d)
					} else if d.Kind == "state_effect" {
						identity, e := stateIntakeIdentity(ctx, live, d.ID)
						if e != nil {
							return e
						}
						if identity.Sequence != d.Revision {
							return erasureNotFound()
						}
						if err = erasureIdentityAvailable(ctx, live, "state_effect", d.ID); err != nil {
							return err
						}
						err = p.operationalAuthority(ctx, live, "evidence", d.ID, 1)
					} else {
						err = p.operationalAuthority(ctx, live, d.Kind, d.ID, d.Revision)
					}
					if err != nil {
						return err
					}
				}
				if err = p.validateAuthority(ctx); err != nil {
					return err
				}
				for subject := range p.subjects {
					if err = erasureIdentityAvailable(ctx, live, subject.Kind, subject.ID); err != nil {
						return err
					}
				}
				for _, operation := range []string{"get", "history"} {
					decision, e := resolvePacketAuthority(ctx, p.snapshot, owner.principal, &owner.selector, operation, soloAuthorityNow(ctx))
					if e != nil || decision.Epoch != owner.epoch {
						return soloIntegritySafeWorkError(ctx, e, erasureNotFound())
					}
					for contributor := range p.authority {
						if !episodePermitted(p.snapshot, decision, p.snapshot.Objects[contributor]) {
							return erasureNotFound()
						}
					}
					if err = minimum(decision.ExpiresAt); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// Bound scalar metadata before any retained payload source can hydrate these families.
func soloIntegrityReportContextProcedureBounds(ctx context.Context, live, artifact *sql.Tx) error {
	if live == nil || artifact == nil {
		return soloIntegrityJobFailure()
	}
	type family struct {
		prefix, id, kind               string
		revisions, bytes, dependencies int
	}
	families := []family{{"working_context", "context_id", "working_context", 1024, 16384, 512}, {"procedure", "candidate_id", "procedure", 32, 32768, maxProcedureDependencies}}
	// Bound both sides before scanning memberships or following source metadata.
	for _, tx := range []*sql.Tx{live, artifact} {
		for _, f := range families {
			p, id := f.prefix, f.id
			queries := []string{
				fmt.Sprintf(`SELECT EXISTS(SELECT 1 FROM %[1]s_records r WHERE length(CAST(%[2]s AS BLOB))!=36 OR length(CAST(memberships AS BLOB)) NOT BETWEEN 1 AND %[4]d OR head_revision NOT BETWEEN 1 AND %[3]d OR length(history_sha256)!=64 OR history_sha256 GLOB '*[^0-9a-f]*' OR created_at<=0 OR (SELECT count(*) FROM %[1]s_versions v WHERE v.%[2]s=r.%[2]s)!=head_revision OR (SELECT count(*) FROM %[1]s_commands c WHERE c.%[2]s=r.%[2]s)!=head_revision)`, p, id, f.revisions, f.bytes),
				fmt.Sprintf(`SELECT EXISTS(SELECT 1 FROM %[1]s_versions v WHERE revision NOT BETWEEN 1 AND %[3]d OR length(CAST(payload AS BLOB)) NOT BETWEEN 1 AND %[4]d OR length(payload_sha256)!=64 OR payload_sha256 GLOB '*[^0-9a-f]*' OR recorded_at<=0 OR NOT EXISTS(SELECT 1 FROM %[1]s_records r WHERE r.%[2]s=v.%[2]s AND r.head_revision>=v.revision) OR (SELECT count(*) FROM %[1]s_commands c WHERE c.%[2]s=v.%[2]s AND c.revision=v.revision AND c.recorded_at=v.recorded_at)!=1 OR (SELECT count(*) FROM %[1]s_dependencies d WHERE d.%[2]s=v.%[2]s AND d.revision=v.revision)>%[5]d)`, p, id, f.revisions, f.bytes, f.dependencies),
				fmt.Sprintf(`SELECT EXISTS(SELECT 1 FROM %[1]s_commands c WHERE length(CAST(principal AS BLOB)) NOT BETWEEN 1 AND 256 OR length(CAST(command_id AS BLOB))!=36 OR length(command_fingerprint)!=64 OR command_fingerprint GLOB '*[^0-9a-f]*' OR length(CAST(payload AS BLOB)) NOT BETWEEN 1 AND 32768 OR NOT EXISTS(SELECT 1 FROM %[1]s_versions v WHERE v.%[2]s=c.%[2]s AND v.revision=c.revision AND v.recorded_at=c.recorded_at))`, p, id),
				fmt.Sprintf(`SELECT EXISTS(SELECT 1 FROM %[1]s_dependencies d WHERE length(CAST(dependency_kind AS BLOB)) NOT BETWEEN 1 AND 32 OR length(CAST(dependency_id AS BLOB)) NOT BETWEEN 1 AND 256 OR dependency_revision<1 OR NOT EXISTS(SELECT 1 FROM %[1]s_versions v WHERE v.%[2]s=d.%[2]s AND v.revision=d.revision))`, p, id),
			}
			for _, query := range queries {
				var bad bool
				if err := tx.QueryRowContext(ctx, query).Scan(&bad); err != nil {
					return err
				}
				if bad {
					return erasureBound()
				}
			}
		}
		for _, query := range []string{
			`SELECT EXISTS(SELECT 1 FROM evidence_records WHERE length(CAST(memberships AS BLOB))>4096 OR length(CAST(trusted_source AS BLOB)) NOT BETWEEN 3 AND 128)`,
			`SELECT EXISTS(SELECT 1 FROM assertion_versions WHERE length(CAST(supporting_roots AS BLOB))+length(CAST(opposing_roots AS BLOB))>65536)`,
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
	return nil
}
