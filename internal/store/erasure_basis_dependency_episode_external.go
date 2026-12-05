package store

import "context"

// These selectors close the Episode-facing Procedure and structured-redaction
// reads. Other consumers of Procedure, receipts and redactions remain owned by
// their composers; no completeness bit is manufactured here.
func erasureBasisComposeEpisodeExternalRegistry(base erasureBasisDependencyRegistry) (erasureBasisDependencyRegistry, error) {
	if base == nil || !base["episode_sources"].complete || !base["episode_entry_sources"].complete {
		return nil, errErasureBasisDependencyUncovered
	}
	out := make(erasureBasisDependencyRegistry, len(base)+9)
	for family, rule := range base {
		rule.selectors = append([]erasureBasisDependencySelector(nil), rule.selectors...)
		out[family] = rule
	}
	for _, family := range []string{"episodes", "episode_entries", "episode_commands", "erasure_copy_redactions", "erasure_receipts", "erasure_objects", "erasure_gc", "procedure_dependencies", "procedure_versions", "procedure_records", "procedure_commands"} {
		rule := out[family]
		rule.selectors = append(rule.selectors, erasureBasisEpisodeExternalDependents)
		out[family] = rule
	}
	return out, nil
}

func (p *erasureBasisPublication) publishEpisodeExternalChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error, base erasureBasisDependencyRegistry) error {
	if p == nil {
		return errErasureBasisPublication
	}
	registry, err := erasureBasisComposeEpisodeExternalRegistry(base)
	if err != nil {
		if p.failure == nil {
			p.failure = err
		}
		p.rollback()
		return err
	}
	return p.publishDependencyUsing(admit, registry)
}

func erasureBasisEpisodeExternalDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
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
		switch current.family {
		case "episodes", "episode_entries", "episode_heads", "episode_sources", "episode_entry_sources", "episode_commands":
			// Reuse the internal cohort so an absent command is discovered by its
			// native creator/entry identities, never by reading that absent row.
			if err := erasureBasisEpisodeDependents(p, current, add); err != nil {
				return err
			}
			if current.family == "episodes" {
				if err := query("procedure_dependencies", "procedure_dependency_identity", "dependency_kind='episode' AND dependency_id=?", parts[0]); err != nil {
					return err
				}
				if err := query("erasure_copy_redactions", "", "copy_kind='episode_header' AND copy_id=? AND copy_revision=1", parts[0]); err != nil {
					return err
				}
			}
			if current.family == "episode_entries" {
				revision := parts[1].(int64) + 1
				if revision < 2 {
					return errErasureBasisNativeKey
				}
				if err := query("procedure_dependencies", "procedure_dependency_identity", "dependency_kind='episode' AND dependency_id=? AND dependency_revision=?", parts[0], revision); err != nil {
					return err
				}
				if err := query("erasure_copy_redactions", "", "copy_kind='episode_entry' AND copy_id=? AND copy_revision=?", parts[0], revision); err != nil {
					return err
				}
			}
		case "procedure_dependencies", "procedure_versions", "procedure_records":
			// The record validates the whole history; versions consume that head
			// and matching command. All four cohorts have candidate-first indexes.
			for _, family := range []string{"procedure_records", "procedure_versions", "procedure_dependencies", "procedure_commands"} {
				index := ""
				if family == "procedure_commands" {
					index = "sqlite_autoindex_procedure_commands_2"
				}
				if err := query(family, index, "candidate_id=?", parts[0]); err != nil {
					return err
				}
			}
		case "procedure_commands":
			// Versions are addressed by candidate/revision, not command identity.
			// The command PK supplies the native candidate; a removed command's
			// consumers are obtained from the publisher's retained prior routes.
			if err := query("procedure_records", "", "candidate_id=(SELECT candidate_id FROM procedure_commands WHERE principal=? AND command_id=?)", parts[0], parts[1]); err != nil {
				return err
			}
		case "erasure_copy_redactions":
			switch parts[0] {
			case "episode_header":
				if parts[2] == int64(1) {
					if err := query("episodes", "", "episode_id=?", parts[1]); err != nil {
						return err
					}
				}
			case "episode_entry":
				if parts[2].(int64) > 1 {
					if err := query("episode_entries", "", "episode_id=? AND sequence=?", parts[1], parts[2].(int64)-1); err != nil {
						return err
					}
				}
			}
		case "erasure_receipts":
			if err := query("erasure_objects", "", "receipt_id=(SELECT receipt_id FROM erasure_receipts WHERE sequence=?) AND object_kind='episode'", parts[0]); err != nil {
				return err
			}
		case "erasure_gc":
			if err := query("erasure_objects", "", "receipt_id=? AND object_kind='episode'", parts[0]); err != nil {
				return err
			}
		case "erasure_objects":
			if parts[1] != "episode" {
				continue
			}
			if parts[3] == int64(1) {
				if err := query("episodes", "", "episode_id=?", parts[2]); err != nil {
					return err
				}
				if err := query("erasure_copy_redactions", "", "copy_kind='episode_header' AND copy_id=? AND copy_revision=1", parts[2]); err != nil {
					return err
				}
			} else if parts[3].(int64) > 1 {
				if err := query("episode_entries", "", "episode_id=? AND sequence=?", parts[2], parts[3].(int64)-1); err != nil {
					return err
				}
				if err := query("erasure_copy_redactions", "", "copy_kind='episode_entry' AND copy_id=? AND copy_revision=?", parts[2], parts[3]); err != nil {
					return err
				}
			}
		default:
			return errErasureBasisDependencyUncovered
		}
	}
	return p.ctx.Err()
}
