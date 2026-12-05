package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// withoutContradicted removes from the authorized, preflighted candidates of a
// search every memory an explicit condition contradicts, when the request set
// exclude_contradicted (SOLO-03). It runs before any corpus text or vector is
// evaluated and before ranking limits, so exact, word and meaning candidates
// are all held to it and a removed memory never takes a place of the limit.
// Only applies:/except: tags of the candidates are read.
func (a *authorizedAccess) withoutContradicted(ctx context.Context, tx *sql.Tx, ids []string, conditions *domain.SearchConditions) ([]string, error) {
	if !conditions.Excludes() || len(ids) == 0 {
		return ids, nil
	}
	if err := a.currentUsing(ctx, tx); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT atom_id,tag FROM atom_tags WHERE atom_id IN (SELECT value FROM json_each(?))
	 AND (substr(tag,1,8)='applies:' OR substr(tag,1,7)='except:') ORDER BY atom_id,tag`, string(raw))
	if err != nil {
		return nil, err
	}
	tags := map[string][]string{}
	for rows.Next() {
		var id, tag string
		if err = rows.Scan(&id, &tag); err != nil {
			rows.Close()
			return nil, err
		}
		tags[id] = append(tags[id], tag)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	kept := make([]string, 0, len(ids))
	for _, id := range ids {
		if !conditions.ExcludesTags(tags[id]) {
			kept = append(kept, id)
		}
	}
	return kept, a.currentUsing(ctx, tx)
}

// applyConditions annotates every record of a search with its applicability
// for the requested conditions and removes, as the last guard, any record an
// explicit condition contradicts when exclude_contradicted is set (records a
// graph stage added). Without applies or hints nothing changes.
func applyConditions(result *scopepolicy.Result, conditions *domain.SearchConditions, now time.Time) {
	if conditions == nil {
		return
	}
	kept := result.Records[:0]
	for _, record := range result.Records {
		if conditions.ExcludesTags(record.Atom.Tags) {
			continue
		}
		record.Applicability = domain.EvaluateApplicability(record.Atom.Tags, conditions, now)
		kept = append(kept, record)
	}
	result.Records = kept
	result.Count = len(result.Records)
}
