package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// publishHeadChangesUsing connects the observed native writes to the same exact
// fixed point and admission path as other dependency-aware producers. It does
// not authorize all writers or certify the still-pending family registry.
func (p *erasureBasisPublication) publishHeadChangesUsing(admit func(context.Context, erasureBasisExecutor, erasureBasisPublicationCost) error) error {
	return p.publishDependencyUsing(admit, erasureBasisHeadDependencyRegistry())
}

func erasureBasisHeadDependencyRegistry() erasureBasisDependencyRegistry {
	registry := make(erasureBasisDependencyRegistry)
	for _, family := range erasureBasisCaptureFamilies() {
		registry[family] = erasureBasisDependencyRule{} // Explicitly pending, never a certificate.
	}
	query := func(output, index, predicate string, parts ...int) erasureBasisInverseQuery {
		return erasureBasisInverseQuery{output: output, index: index, predicate: predicate, parts: parts}
	}
	set := func(input string, queries ...erasureBasisInverseQuery) {
		registry[input] = erasureBasisDependencyRule{complete: true, selectors: []erasureBasisDependencySelector{func(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
			scope := p.dependencyScope()
			defer scope.close()
			parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
			if err != nil || id.family != input {
				return errErasureBasisDependencyUncovered
			}
			for _, q := range queries {
				args := make([]any, len(q.parts))
				for i, part := range q.parts {
					if part < 0 || part >= len(parts) {
						return errErasureBasisDependencyUncovered
					}
					args[i] = parts[part]
				}
				if err := erasureBasisAuthorityBudgetQuery(p, scope, q, args, emit); err != nil {
					return err
				}
			}
			return p.ctx.Err()
		}}}
	}
	// Operational adapters and their invalidation proof read the whole bounded
	// current source cohort, including absence and equality of the source sets.
	set("knowledge_heads",
		query("knowledge_current_dependencies", "", "knowledge_id=?", 0),
		query("knowledge_invalidation_projection", "", "knowledge_id=?", 0),
		query("knowledge_lineage_barriers", "", "knowledge_id=?", 0))
	set("knowledge_current_dependencies",
		query("knowledge_current_dependencies", "", "knowledge_id=?", 0),
		query("knowledge_invalidation_projection", "", "knowledge_id=?", 0),
		query("knowledge_dependency_barriers", "", "assertion_id=?", 1))
	set("knowledge_invalidation_projection",
		query("knowledge_current_dependencies", "", "knowledge_id=?", 0))
	set("knowledge_dependency_barriers",
		query("knowledge_current_dependencies", "knowledge_current_by_assertion", "assertion_id=?", 0))
	// Neither has a direct native reader in any other capture adapter.
	set("knowledge_lineage_barriers")
	set("episode_heads")
	// The UNIQUE(project,revision) native index bounds every project cohort seek.
	// Both command capture and head capture validate the entire project history.
	set("procedure_environment_heads",
		query("procedure_environment_commands", "sqlite_autoindex_procedure_environment_commands_2", "project=?", 0))
	set("procedure_environment_commands",
		query("procedure_environment_heads", "", "project=(SELECT project FROM procedure_environment_commands WHERE principal=? AND command_id=?)", 0, 1),
		query("procedure_environment_commands", "sqlite_autoindex_procedure_environment_commands_2", "project=(SELECT project FROM procedure_environment_commands WHERE principal=? AND command_id=?)", 0, 1))
	commandRule := registry["procedure_environment_commands"]
	commandRule.selectors = append(commandRule.selectors, erasureBasisEnvironmentProcedureDependents)
	registry["procedure_environment_commands"] = commandRule
	// Actual head writes advance this singleton through native triggers. Its only
	// native adapter reader tests grant.policy_epoch <= policy_state.epoch.
	registry["policy_state"] = erasureBasisDependencyRule{complete: true, selectors: []erasureBasisDependencySelector{erasureBasisPolicyEpochDependents}}
	return registry
}

func erasureBasisEnvironmentProcedureDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	scope := p.dependencyScope()
	defer scope.close()
	// identities materializes an observer copy, a deduplication map and output
	// slice. Reserve both possible addresses per observed row before allocation.
	for _, mutation := range p.observer.rows {
		if err := scope.charge(512 + 2*int64(len(mutation.Family)) + int64(len(mutation.OldKey)) + int64(len(mutation.NewKey))); err != nil {
			return err
		}
	}
	dirty, err := p.identities()
	if err != nil {
		return err
	}
	for _, changed := range dirty {
		if changed.family != id.family || changed.key != id.key {
			continue
		}
		// Native schema057 forbids command UPDATE/DELETE. A derived recapture only
		// advances the command's relation to its head; procedure readers consume its
		// immutable project/revision/principal/command fields, never that relation.
		if !changed.inserted {
			return errErasureBasisDependencyUncovered
		}
		parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
		if err != nil {
			return err
		}
		return erasureBasisDependencyBudgetRows(p, scope, erasureBasisInverseQuery{output: "procedure_versions", index: "erasure_basis_procedure_environment_reverse", predicate: "(project,environment_revision)=(SELECT project,revision FROM procedure_environment_commands WHERE principal=? AND command_id=?)"}, []any{parts[0], parts[1]}, "erasure_basis_procedure_environment_sources", emit)
	}
	return p.ctx.Err()
}

func erasureBasisPolicyEpochDependents(p *erasureBasisPublication, id erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	scope := p.dependencyScope()
	defer scope.close()
	// Descriptor and digest scratch precede all retained singleton hydration.
	if err := scope.charge(512); err != nil {
		return err
	}
	parts, err := decodeErasureBasisNativeKey(p.ctx, id.family, id.key)
	if err != nil || id.family != "policy_state" || len(parts) != 1 || parts[0] != int64(1) {
		return errErasureBasisDependencyUncovered
	}
	// The authenticated historical singleton is small and exactly one chunk.
	// Refuse bootstrap gaps and corrupt framing before reading any metadata bytes.
	var sequence, ordinal, size, chunks, revision int64
	var digest, disposition string
	err = p.exec.QueryRowContext(p.ctx, `SELECT sequence,ordinal,byte_count,chunk_count,metadata_hash,disposition,native_revision FROM erasure_basis_facts WHERE family=? AND native_key=? AND sequence<? ORDER BY sequence DESC LIMIT 1`, id.family, id.key, p.sequence).Scan(&sequence, &ordinal, &size, &chunks, &digest, &disposition, &revision)
	if err != nil || sequence < 1 || ordinal < 1 || size < 1 || size > 4096 || size > int64(p.observer.maxBytes) || chunks != 1 || disposition != "live" || !validSHA256(digest) {
		return errErasureBasisDependencyUncovered
	}
	var length int64
	var count int
	if err = p.exec.QueryRowContext(p.ctx, `SELECT count(*),coalesce(max(length(bytes)),0) FROM (SELECT bytes FROM erasure_basis_chunks WHERE sequence=? AND ordinal=? LIMIT 2)`, sequence, ordinal).Scan(&count, &length); err != nil {
		return err
	}
	if count != 1 || length != size {
		return errErasureBasisDependencyUncovered
	}
	// raw, decoded metadata and canonical JSON overlap until validation ends.
	if err := scope.charge(512 + 8*size); err != nil {
		return err
	}
	var raw []byte
	if err = p.exec.QueryRowContext(p.ctx, `SELECT bytes FROM erasure_basis_chunks WHERE sequence=? AND ordinal=? AND chunk=1`, sequence, ordinal).Scan(&raw); err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if int64(len(raw)) != size || hex.EncodeToString(sum[:]) != digest {
		return errErasureBasisDependencyUncovered
	}
	var previous erasureBasisAuthorityMetadata
	if json.Unmarshal(raw, &previous) != nil || previous.Version != 1 || previous.Singleton != 1 || previous.Epoch < 1 || revision != 0 {
		return errErasureBasisDependencyUncovered
	}
	canonical, _ := json.Marshal(erasureBasisAuthorityMetadata{Version: 1, Singleton: 1, Epoch: previous.Epoch})
	if !bytes.Equal(canonical, raw) {
		return errErasureBasisDependencyUncovered
	}
	var current int64
	if err = p.exec.QueryRowContext(p.ctx, `SELECT epoch FROM policy_state WHERE singleton=1`).Scan(&current); err != nil {
		return err
	}
	if current < 1 {
		return errErasureBasisDependencyUncovered
	}
	lower, upper := previous.Epoch, current
	if lower > upper {
		lower, upper = upper, lower
	}
	var grants []erasureBasisPublicationIdentity
	err = erasureBasisAuthorityBudgetQuery(p, scope, erasureBasisInverseQuery{output: "client_grants", index: "erasure_basis_client_grants_epoch", predicate: "policy_epoch>? AND policy_epoch<=?"}, []any{lower, upper}, func(grant erasureBasisPublicationIdentity) error {
		if err := scope.charge(192 + int64(len(grant.family)) + int64(len(grant.key))); err != nil {
			return err
		}
		if err := emit(grant); err != nil {
			return err
		}
		grants = append(grants, grant)
		return nil
	})
	if err != nil {
		return err
	}
	// Close the range cursor before following event PK prefixes. Both branches
	// call Authority.client and perform exactly the same epoch threshold read.
	for _, grant := range grants {
		key, err := decodeErasureBasisNativeKey(p.ctx, grant.family, grant.key)
		if err != nil {
			return err
		}
		if err = erasureBasisAuthorityBudgetQuery(p, scope, erasureBasisInverseQuery{output: "client_grant_events", predicate: "grant_id=?"}, []any{key[0]}, emit); err != nil {
			return err
		}
	}
	return nil
}
