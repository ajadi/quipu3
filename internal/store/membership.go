package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	vec "github.com/asg017/sqlite-vec-go-bindings/cgo"
)

// These types are a storage seam, not an authority issuer. TASK-064 must supply
// authenticated, operation-specific decisions and revalidate epoch/expiry before
// publication. There is deliberately no exported constructor or transport path.
type membershipGrant struct {
	ID       string
	Revision int64
}

type membershipWitness struct {
	AtomID        string `json:"atom_id"`
	ScopeID       string `json:"scope_id"`
	Revision      int64  `json:"revision"`
	GrantID       string `json:"grant_id"`
	GrantRevision int64  `json:"grant_revision"`
}

type membershipDecision struct {
	CoreID, Principal, SelectorFingerprint, Operation, PolicyVersion string
	Epoch                                                            int64
	IssuedAt, ExpiresAt                                              time.Time
	Grants                                                           []membershipGrant
	Witnesses                                                        []membershipWitness
}

type membershipQuery struct {
	Query, MemoryClass, Kind, SessionID string
	Tags                                []string
	Limit                               int
	Generation                          *domain.EmbeddingGeneration
	Vector                              []float32
}

type membershipHit struct {
	Atom      domain.Atom
	Witnesses []string
	Score     float64
}

type membershipResult struct {
	Hits      []membershipHit
	Epoch     int64
	ExpiresAt time.Time
}

func decisionText(s string) bool {
	return len(s) > 0 && len(s) <= 512 && strings.TrimSpace(s) == s && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func (s *Store) validateMembershipDecision(d *membershipDecision, now time.Time) error {
	if d == nil || d.CoreID != s.identity || !decisionText(d.Principal) || d.Operation != "search" ||
		d.PolicyVersion != "scope-policy-v1" || d.Epoch < 1 || d.Grants == nil || d.Witnesses == nil ||
		len(d.Grants) > 65536 || len(d.Witnesses) > 65536 {
		return domain.Invalid("invalid membership decision")
	}
	fingerprint, err := hex.DecodeString(d.SelectorFingerprint)
	if err != nil || len(fingerprint) != 32 {
		return domain.Invalid("invalid selector fingerprint")
	}
	if d.IssuedAt.IsZero() || now.Before(d.IssuedAt) || !d.ExpiresAt.After(now) ||
		!d.ExpiresAt.After(d.IssuedAt) || d.ExpiresAt.Sub(d.IssuedAt) > time.Minute {
		return domain.Fail("stale_policy", "membership decision lease is not current")
	}
	grants := make(map[string]int64, len(d.Grants))
	for _, g := range d.Grants {
		if !decisionText(g.ID) || g.Revision < 1 || grants[g.ID] != 0 {
			return domain.Invalid("invalid membership grant binding")
		}
		grants[g.ID] = g.Revision
	}
	seen := make(map[[2]string]bool, len(d.Witnesses))
	for _, w := range d.Witnesses {
		family, local, ok := strings.Cut(w.ScopeID, ":")
		key := [2]string{w.AtomID, w.ScopeID}
		if domain.ValidateID(w.AtomID) != nil || !ok || !decisionText(local) ||
			(family != "user" && family != "project" && family != "domain") ||
			w.Revision < 1 || w.GrantRevision < 1 || grants[w.GrantID] != w.GrantRevision || seen[key] {
			return domain.Invalid("invalid membership witness binding")
		}
		seen[key] = true
	}
	return nil
}

const membershipCTE = `WITH witnesses AS (
 SELECT json_extract(value,'$.atom_id') atom_id,json_extract(value,'$.scope_id') scope_id,
        json_extract(value,'$.revision') revision FROM json_each(?)
), permitted AS (
 SELECT m.atom_id,m.scope_id FROM atom_memberships m JOIN witnesses w
 ON m.atom_id=w.atom_id AND m.scope_id=w.scope_id AND m.revision=w.revision
 WHERE m.active=1
) `

// membershipSearch filters canonical objects before rank/LIMIT. It never calls
// indexTable: a read cannot mutate/rebuild an index as a side effect. Exact vector
// ranking uses canonical embeddings, preserving the full generation identity fence.
func (s *Store) membershipSearch(ctx context.Context, d *membershipDecision, q membershipQuery, now time.Time) (membershipResult, error) {
	var result membershipResult
	if err := s.validateMembershipDecision(d, now); err != nil {
		return result, err
	}
	// Normalize the shared text/filter fields only. This constant compatibility
	// scope is never used for authority or rendered into membership SQL.
	r, err := domain.NormalizeSearch(domain.SearchRequest{Scope: domain.Scope{Mode: "global"}, Query: q.Query,
		MemoryClass: q.MemoryClass, Kind: q.Kind, SessionID: q.SessionID, Tags: q.Tags, Limit: q.Limit})
	if err != nil {
		return result, err
	}
	if q.Generation == nil && q.Vector != nil {
		return result, domain.Invalid("vector requires an embedding generation")
	}
	witnessJSON, err := json.Marshal(d.Witnesses)
	if err != nil {
		return result, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	if err = tx.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&result.Epoch); err != nil {
		return membershipResult{}, domain.Fail("policy_unavailable", "membership policy epoch is unavailable")
	}
	if result.Epoch != d.Epoch {
		return membershipResult{}, domain.Fail("stale_policy", "membership policy epoch changed")
	}
	result.Hits = []membershipHit{}
	result.ExpiresAt = d.ExpiresAt
	stmt := membershipCTE + "SELECT " + atomColumns
	args := []any{string(witnessJSON)}
	order := "a.id"
	if q.Generation != nil {
		g, err := activeGenerationForClaim(ctx, tx, *q.Generation)
		if err != nil {
			return membershipResult{}, err
		}
		if err = domain.ValidateVector(q.Vector, g); err != nil {
			return membershipResult{}, err
		}
		blob, err := vec.SerializeFloat32(q.Vector)
		if err != nil {
			return membershipResult{}, domain.Invalid("vector cannot be serialized")
		}
		stmt += ",vec_distance_cosine(e.vector,?) AS score FROM atom_embeddings e JOIN atoms a ON a.id=e.atom_id JOIN scopes sc ON sc.scope_key=a.scope_key WHERE e.generation_id=?"
		args = append(args, blob, g.ID)
		order = "score,a.id"
	} else {
		// No global BM25 statistics: hidden documents cannot alter visible scores.
		stmt += ",1.0 AS score FROM atom_fts JOIN atoms a ON a.rowid=atom_fts.rowid JOIN scopes sc ON sc.scope_key=a.scope_key WHERE atom_fts MATCH ?"
		query := literalQuery(r.Query)
		if query == "" {
			query = `""`
		}
		args = append(args, query)
	}
	stmt += " AND EXISTS(SELECT 1 FROM permitted p WHERE p.atom_id=a.id) AND a.status='active' AND (a.valid_from IS NULL OR a.valid_from<=?) AND (a.valid_until IS NULL OR a.valid_until>?)"
	args = append(args, now.UnixMicro(), now.UnixMicro())
	filters, filterArgs := structuredFilters(r)
	stmt += filters + " ORDER BY " + order + " LIMIT ?"
	args = append(args, filterArgs...)
	args = append(args, r.Limit)
	rows, err := tx.QueryContext(ctx, stmt, args...)
	if err != nil {
		return membershipResult{}, err
	}
	for rows.Next() {
		var score float64
		a, err := scanAtom(rows, &score)
		if err != nil {
			rows.Close()
			return membershipResult{}, err
		}
		// Physical origin is historical and may be hidden. Only witness labels are
		// suitable for this boundary's output; never leak the compatibility scope.
		a.Scope = domain.Scope{}
		result.Hits = append(result.Hits, membershipHit{Atom: a, Score: score})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return membershipResult{}, err
	}
	for i := range result.Hits {
		h := &result.Hits[i]
		if h.Atom.Tags, err = membershipStrings(ctx, tx, "SELECT tag FROM atom_tags WHERE atom_id=? ORDER BY tag", h.Atom.ID); err != nil {
			return membershipResult{}, err
		}
		if h.Atom.Value, err = readValueProfile(ctx, tx, h.Atom.ID); err != nil {
			return membershipResult{}, err
		}
		if h.Witnesses, err = membershipStrings(ctx, tx, membershipCTE+"SELECT scope_id FROM permitted WHERE atom_id=? ORDER BY scope_id", string(witnessJSON), h.Atom.ID); err != nil {
			return membershipResult{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return membershipResult{}, err
	}
	return result, nil
}

func membershipStrings(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]string, error) {
	return membershipStringsPrepared(ctx, tx, nil, query, args...)
}

func membershipStringsPrepared(ctx context.Context, tx *sql.Tx, p *compositionPreparation, query string, args ...any) (values []string, retErr error) {
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			values = nil
			retErr = err
		}
	}()
	rows, err := compositionQueryRows(ctx, tx, p, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values = []string{}
	for rows.Next() {
		var value string
		if err = rows.Scan(&value); err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}
