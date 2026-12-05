package store

import "context"

// Extend the input graph with native first-seal/root reads. Preserve every
// existing completeness claim: receipts and CP rows have other consumers.
func erasureBasisComposeCPSealRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, family := range []string{"working_context_records", "working_context_versions", "working_context_dependencies", "working_context_commands", "procedure_records", "procedure_versions", "procedure_dependencies", "procedure_commands", "erasure_working_context_redactions", "erasure_procedure_redactions", "erasure_working_context_roots", "erasure_objects", "erasure_receipts"} {
		rule := out[family]
		rule.selectors = append(rule.selectors, erasureBasisCPSealDependents)
		out[family] = rule
	}
	return out, nil
}

func (p *erasureBasisPublication) publishCPSealChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeCPSealRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

func erasureBasisCPSealDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	queue := []erasureBasisPublicationIdentity{}
	seen := map[erasureBasisPublicationIdentity]bool{}
	scope := p.dependencyScope()
	defer scope.close()
	usedRows := 0
	add := func(next erasureBasisPublicationIdentity) error {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if _, err := decodeErasureBasisNativeKey(p.ctx, next.family, next.key); err != nil {
			return err
		}
		if seen[next] {
			return nil
		}
		cost := 192 + len(next.family) + len(next.key)
		if usedRows >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		usedRows++
		if err := scope.charge(int64(cost)); err != nil {
			return err
		}
		seen[next] = true
		queue = append(queue, next)
		return nil
	}
	query := func(output, index, predicate string, args ...any) error {
		return erasureBasisAuthorityBudgetQuery(p, scope, erasureBasisInverseQuery{output: output, index: index, predicate: predicate}, args, add)
	}
	if err := add(id); err != nil {
		return err
	}
	for n := 0; n < len(queue); n++ {
		current := queue[n]
		if n != 0 {
			if err := emit(current); err != nil {
				return err
			}
		}
		parts, err := decodeErasureBasisNativeKey(p.ctx, current.family, current.key)
		if err != nil {
			return err
		}
		if c, suffix, ok := erasureBasisCPFamily(current.family); ok {
			switch suffix {
			case "commands":
				// Native command PK differs from its candidate/revision unique key.
				if err = query(c.prefix+"_records", "", c.id+"=(SELECT "+c.id+" FROM "+c.prefix+"_commands WHERE principal=? AND command_id=?)", parts[0], parts[1]); err != nil {
					return err
				}
			case "redactions", "roots":
				// The key carries copy/context identity even for a removed first seal.
				if err = query(c.prefix+"_records", "", c.id+"=?", parts[1]); err != nil {
					return err
				}
			default:
				// Record and seal authentication reads the current head and matching
				// payload; record capture validates the entire immutable history.
				for _, member := range []string{"records", "versions", "dependencies", "commands"} {
					index := ""
					if member == "commands" {
						index = "sqlite_autoindex_" + c.prefix + "_commands_2"
					}
					if err = query(c.prefix+"_"+member, index, c.id+"=?", parts[0]); err != nil {
						return err
					}
				}
				// Fixed copy kind plus copy ID is the redaction PK prefix. The
				// copies views are derived joins, never mutation-observer families.
				for _, kind := range []string{"recipe", "command"} {
					if err = query("erasure_"+c.prefix+"_redactions", "", "copy_kind=? AND copy_id=?", kind, parts[0]); err != nil {
						return err
					}
				}
				if c.prefix == "working_context" {
					if err = query("erasure_working_context_roots", "sqlite_autoindex_erasure_working_context_roots_1", "context_id=?", parts[0]); err != nil {
						return err
					}
				}
			}
			continue
		}
		switch current.family {
		case "erasure_receipts":
			// Receipt sequence is the observer identity; receipt_id is unique.
			if err = query("erasure_objects", "", "receipt_id=(SELECT receipt_id FROM erasure_receipts WHERE sequence=?) AND object_kind IN ('working_context','procedure')", parts[0]); err != nil {
				return err
			}
			if err = query("erasure_working_context_roots", "", "receipt_id=(SELECT receipt_id FROM erasure_receipts WHERE sequence=?)", parts[0]); err != nil {
				return err
			}
		case "erasure_objects":
			prefix := parts[1].(string)
			if prefix != "working_context" && prefix != "procedure" {
				continue
			}
			c, _, _ := erasureBasisCPFamily(prefix + "_records")
			if err = query(prefix+"_records", "", c.id+"=?", parts[2]); err != nil {
				return err
			}
			if prefix == "working_context" {
				if err = query("erasure_working_context_roots", "", "receipt_id=? AND context_id=? AND expected_revision=?", parts[0], parts[2], parts[3]); err != nil {
					return err
				}
			}
		default:
			return errErasureBasisDependencyUncovered
		}
	}
	return nil
}
