package store

import "context"

// Add only proven CP native reader inverses. In particular this does not claim
// scope-membership or redaction completeness, nor replace other source consumers.
func erasureBasisComposeCPInputRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base))
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, family := range []string{"knowledge_versions", "assertion_versions", "evidence_records", "events", "state_effects", "state_intake_identities", "knowledge_selections", "selection_events", "usage_outcomes", "working_context_records", "working_context_versions", "working_context_dependencies", "working_context_commands", "procedure_records", "procedure_versions", "procedure_dependencies", "procedure_commands"} {
		rule := out[family]
		rule.selectors = append(rule.selectors, erasureBasisCPInputDependents)
		out[family] = rule
	}
	return out, nil
}

func (p *erasureBasisPublication) publishCPInputChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeCPInputRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

func erasureBasisCPInputDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if p == nil || p.ctx == nil || p.exec == nil || p.observer == nil || emit == nil || p.observer.maxRows < 1 || p.observer.maxBytes < 1 {
		return errErasureBasisMutationBudget
	}
	queue := []erasureBasisPublicationIdentity{}
	seen := map[string]bool{}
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
		key := next.family + "\x00" + next.key
		if seen[key] {
			return nil
		}
		cost := 192 + len(key)
		if usedRows >= p.observer.maxRows {
			return errErasureBasisMutationBudget
		}
		if err := scope.charge(int64(cost)); err != nil {
			return err
		}
		usedRows++
		seen[key] = true
		queue = append(queue, next)
		return nil
	}
	if err := add(id); err != nil {
		return err
	}
	query := func(output, index, predicate string, args ...any) error {
		return erasureBasisAuthorityBudgetQuery(p, scope, erasureBasisInverseQuery{output: output, index: index, predicate: predicate}, args, add)
	}
	dependency := func(prefix, kind string, args ...any) error {
		return query(prefix+"_dependencies", prefix+"_dependency_identity", "dependency_kind='"+kind+"' AND dependency_id=? AND dependency_revision=?", args...)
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
			if suffix != "records" && suffix != "versions" && suffix != "dependencies" && suffix != "commands" {
				return errErasureBasisDependencyUncovered
			}
			// Records validate the entire history, not only their latest revision.
			// Commands have a principal-first PK and an id/revision unique index.
			if current.family == c.prefix+"_commands" {
				if err = query(c.prefix+"_records", "", c.id+"=(SELECT "+c.id+" FROM "+c.prefix+"_commands WHERE principal=? AND command_id=?)", parts[0], parts[1]); err != nil {
					return err
				}
			} else {
				for _, suffix := range []string{"records", "versions", "dependencies", "commands"} {
					index := ""
					if suffix == "commands" {
						index = "sqlite_autoindex_" + c.prefix + "_commands_2"
					}
					if err = query(c.prefix+"_"+suffix, index, c.id+"=?", parts[0]); err != nil {
						return err
					}
				}
			}
			continue
		}
		switch current.family {
		case "knowledge_versions", "assertion_versions", "evidence_records":
			kind := "evidence"
			revision := int64(1)
			if current.family == "knowledge_versions" {
				kind = "knowledge"
				revision = parts[1].(int64)
			}
			if current.family == "assertion_versions" {
				kind = "assertion"
				revision = parts[1].(int64)
			}
			for _, prefix := range []string{"working_context", "procedure"} {
				if err = dependency(prefix, kind, parts[0], revision); err != nil {
					return err
				}
			}
		case "knowledge_selections", "selection_events", "usage_outcomes":
			kind := map[string]string{"knowledge_selections": "selection", "selection_events": "selection_event", "usage_outcomes": "usage_outcome"}[current.family]
			if err = dependency("procedure", kind, parts[0], int64(1)); err != nil {
				return err
			}
		case "events":
			// Semantic Atom revision is mapped through the event PK, exactly as the
			// CP reader does. An arbitrary current Atom head is not substituted.
			if err = query("working_context_dependencies", "working_context_dependency_identity", "dependency_kind='atom' AND (dependency_id,dependency_revision)=(SELECT atom_id,atom_revision FROM events WHERE id=?)", parts[0]); err != nil {
				return err
			}
		case "state_effects":
			// CP uses receipt ID + intake sequence, not the State effect's own revision.
			if err = query("working_context_dependencies", "working_context_dependency_identity", "dependency_kind='state_effect' AND (dependency_id,dependency_revision)=(SELECT receipt_id,sequence FROM state_effects WHERE sequence=?)", parts[0]); err != nil {
				return err
			}
		case "state_intake_identities":
			if err = query("working_context_dependencies", "working_context_dependency_identity", "dependency_kind='state_effect' AND dependency_id=?", parts[0]); err != nil {
				return err
			}
		default:
			return errErasureBasisDependencyUncovered
		}
	}
	return p.ctx.Err()
}
