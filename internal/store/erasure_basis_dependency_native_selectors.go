package store

import (
	"fmt"
	"strings"
)

// Every predicate below is an inverse of an adapter read. Input parts are
// authenticated native PK scalars, never supplied SQL. Index names deliberately
// force the declared access path: LIMIT alone would not bound a table scan.
type erasureBasisInverseQuery struct {
	input, output, index, predicate string
	parts                           []int
}

// One bounded cursor hydrates only scalar PKs. CASE checks variable field sizes
// inside SQLite before the driver copies them. emit only extends the frontier;
// capture does not execute while this cursor is live.
func (p *erasureBasisPublication) dependencyNativeInverseQuery(query erasureBasisInverseQuery, args []any, emit func(erasureBasisPublicationIdentity) error) error {
	return p.dependencyNativeInverseRows(query, args, query.output, emit)
}

// An explicitly declared normalized projection may carry an existing native
// PK. The output codec remains authenticated; callers cannot name arbitrary
// source tables. All ordinary inverse queries keep their original access path.
func (p *erasureBasisPublication) dependencyNativeInverseRows(query erasureBasisInverseQuery, args []any, source string, emit func(erasureBasisPublicationIdentity) error) error {
	if source != query.output && !(source == "erasure_basis_procedure_environment_sources" && query.output == "procedure_versions") && !(source == "erasure_basis_solo_authority_objects" && query.output == "solo_historical_authority") {
		return errErasureBasisDependencyUncovered
	}
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	registry, err := erasureBasisNativeRegistry(p.ctx)
	if err != nil {
		return err
	}
	columns, exists := registry[query.output]
	if !exists || len(columns) == 0 || len(columns) > 64 {
		return errErasureBasisDependencyUncovered
	}
	// Reserve the two Scan vectors and canonical-key scratch BEFORE allocation.
	// SQLite bounds the aggregate raw scalar image; per-column bounds alone
	// permit 64 independently large keys to overrun a small admitted byte budget.
	fixedBytes := 512 + 96*(len(columns)+1) + len(query.output)
	if fixedBytes >= p.observer.maxBytes {
		return errErasureBasisMutationBudget
	}
	rawLimit := (p.observer.maxBytes - fixedBytes) / 16
	if rawLimit > 2048 {
		rawLimit = 2048
	}
	if rawLimit < 8 {
		return errErasureBasisMutationBudget
	}
	quote := func(value string) string { return `"` + strings.ReplaceAll(value, `"`, `""`) + `"` }
	lengths := make([]string, len(columns))
	types := make([]string, len(columns))
	for i, column := range columns {
		name := quote(column.name)
		switch column.kind {
		case "TEXT":
			lengths[i] = "length(CAST(" + name + " AS BLOB))"
			types[i] = "typeof(" + name + ")='text'"
		case "INTEGER":
			lengths[i] = "8"
			types[i] = "typeof(" + name + ")='integer'"
		default:
			return errErasureBasisDependencyUncovered
		}
	}
	withinImage := "(" + strings.Join(lengths, "+") + ")<=" + fmt.Sprint(rawLimit)
	// Keep malformed native types distinct from correctly typed oversized keys.
	// Only this bounded scalar crosses the driver when the image is too large.
	status := "CASE WHEN NOT (" + strings.Join(types, " AND ") + ") THEN -1 WHEN " + withinImage + " THEN 1 ELSE 0 END"
	selects := make([]string, len(columns)+1)
	selects[0] = status
	for i, column := range columns {
		name := quote(column.name)
		switch column.kind {
		case "TEXT":
			selects[i+1] = "CASE WHEN " + withinImage + " AND typeof(" + name + ")='text' THEN " + name + " END"
		case "INTEGER":
			selects[i+1] = "CASE WHEN " + withinImage + " AND typeof(" + name + ")='integer' THEN " + name + " END"
		default:
			return errErasureBasisDependencyUncovered
		}
	}
	from := quote(source)
	if query.index != "" {
		from += " INDEXED BY " + quote(query.index)
	}
	arguments := append(append([]any(nil), args...), p.observer.maxRows)
	// LIMIT is the exact admitted maximum; one additional probe below distinguishes
	// complete exhaustion from truncation without retaining an extra identity.
	rows, err := p.exec.QueryContext(p.ctx, "SELECT "+strings.Join(selects, ",")+" FROM "+from+" WHERE "+query.predicate+" LIMIT ?", arguments...)
	if err != nil {
		return err
	}
	defer rows.Close()
	count, retainedBytes := 0, 0
	for rows.Next() {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		values := make([]any, len(columns))
		var imageStatus int64
		destinations := make([]any, len(columns)+1)
		destinations[0] = &imageStatus
		for i := range values {
			destinations[i+1] = &values[i]
		}
		if err := rows.Scan(destinations...); err != nil {
			return err
		}
		switch imageStatus {
		case -1:
			return errErasureBasisNativeKey
		case 0:
			return errErasureBasisMutationBudget
		case 1:
		default:
			return errErasureBasisNativeKey
		}
		for i, column := range columns {
			if column.kind == "TEXT" {
				if _, ok := values[i].(string); !ok {
					return errErasureBasisNativeKey
				}
			}
			if column.kind == "INTEGER" {
				if _, ok := values[i].(int64); !ok {
					return errErasureBasisNativeKey
				}
			}
		}
		key, err := encodeErasureBasisNativeKey(p.ctx, query.output, values)
		if err != nil {
			return err
		}
		if len(key)+len(query.output) > p.observer.maxBytes-retainedBytes {
			return errErasureBasisMutationBudget
		}
		retainedBytes += len(key) + len(query.output)
		count++
		if err := emit(erasureBasisPublicationIdentity{family: query.output, key: key}); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if count == p.observer.maxRows {
		var more bool
		arguments = append(append([]any(nil), args...), count)
		if err := p.exec.QueryRowContext(p.ctx, "SELECT EXISTS(SELECT 1 FROM "+from+" WHERE "+query.predicate+" LIMIT 1 OFFSET ?)", arguments...).Scan(&more); err != nil {
			return err
		}
		if more {
			return fmt.Errorf("%w: native inverse %s", errErasureBasisMutationBudget, query.output)
		}
	}
	return nil
}
