package store

import (
	"context"
	"database/sql"

	"github.com/ajadi/quipu3/internal/domain"
)

type eligibleDocument struct{ ID, Folded string }
type rankedIdentity struct {
	ID    string
	Score float64
}

// rankEligibleLexical uses only the complete provider-filtered statistical
// corpus. Its private in-memory index cannot change main-store state or include
// hidden document statistics. The provider owns the snapshot and resource caps.
func rankEligibleLexical(ctx context.Context, documents []eligibleDocument, query string) ([]rankedIdentity, error) {
	result := []rankedIdentity{}
	match := literalQuery(query)
	if len(documents) == 0 || match == "" {
		return result, nil
	}
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "PRAGMA temp_store=MEMORY"); err != nil {
		return nil, err
	}
	if _, err = conn.ExecContext(ctx, "CREATE VIRTUAL TABLE query_fts USING fts5(id UNINDEXED,content_folded)"); err != nil {
		return nil, err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	insert, err := tx.PrepareContext(ctx, "INSERT INTO query_fts(id,content_folded) VALUES(?,?)")
	if err != nil {
		return nil, err
	}
	defer insert.Close()
	for _, document := range documents {
		if _, err = insert.ExecContext(ctx, document.ID, document.Folded); err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, "SELECT id,bm25(query_fts,0,1) FROM query_fts WHERE query_fts MATCH ? ORDER BY bm25(query_fts,0,1),id", match)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var hit rankedIdentity
		if err = rows.Scan(&hit.ID, &hit.Score); err != nil {
			rows.Close()
			return nil, err
		}
		// Match the existing positive lexical source-score convention.
		hit.Score = -hit.Score
		result = append(result, hit)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	return result, nil // rollback discards the transient index transaction
}

func searchAtoms(ctx context.Context, tx *sql.Tx, identities []rankedIdentity, cache map[string]domain.Atom) ([]domain.SearchHit, error) {
	hits := make([]domain.SearchHit, 0, len(identities))
	for _, identity := range identities {
		atom, ok := cache[identity.ID]
		if !ok {
			var err error
			atom, err = scanAtom(tx.QueryRowContext(ctx, "SELECT "+atomColumns+" FROM atoms a JOIN scopes sc ON sc.scope_key=a.scope_key WHERE a.id=? AND a.authorization_model='scope-policy-v1'", identity.ID))
			if err != nil {
				return nil, err
			}
			atom.Tags, err = membershipStrings(ctx, tx, "SELECT tag FROM atom_tags WHERE atom_id=? ORDER BY tag", identity.ID)
			if err == nil {
				atom.Value, err = readValueProfile(ctx, tx, identity.ID)
			}
			if err != nil {
				return nil, err
			}
			atom.Scope = domain.Scope{}
			cache[identity.ID] = atom
		}
		hits = append(hits, domain.SearchHit{Atom: atom, Score: identity.Score})
	}
	return hits, nil
}
