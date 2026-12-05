package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
)

// References are resolved by trusted operation code after checking exact retained
// source authority. They are persistence identities, never caller-supplied IDs.
type soloPayloadSource = domain.SoloWithdrawalSource

func compareSoloPayloadSource(a, b soloPayloadSource) int {
	if n := strings.Compare(a.TargetRefID, b.TargetRefID); n != 0 {
		return n
	}
	if a.Revision < b.Revision {
		return -1
	}
	if a.Revision > b.Revision {
		return 1
	}
	return strings.Compare(a.Role, b.Role)
}

func newSoloSourcedPayload(core, principal, project string, epoch, at int64, value any, sources []soloPayloadSource) (soloPayload, error) {
	if len(sources) > 256 {
		return soloPayload{}, domain.Invalid("Solo payload source limit exceeded")
	}
	sources = slices.Clone(sources)
	if sources == nil {
		sources = []soloPayloadSource{}
	}
	slices.SortFunc(sources, compareSoloPayloadSource)
	for i, source := range sources {
		if domain.ValidateSoloID(source.TargetRefID) != nil || source.Revision < 1 || (source.Role != "privacy" && source.Role != "support") || (i > 0 && source == sources[i-1]) {
			return soloPayload{}, domain.Invalid("invalid or duplicate Solo payload source")
		}
	}
	content, err := json.Marshal(struct {
		Version string              `json:"version"`
		Value   any                 `json:"value"`
		Sources []soloPayloadSource `json:"sources"`
	}{"solo-payload/v1", value, sources})
	if err != nil || len(content) > domain.SoloOperationsMaxBytes {
		return soloPayload{}, domain.Invalid("Solo payload exceeds bound")
	}
	rawSources, err := json.Marshal(sources)
	if err != nil {
		return soloPayload{}, err
	}
	id, err := newIntakeID()
	if err != nil {
		return soloPayload{}, err
	}
	return soloPayload{id, core, principal, project, epoch, "present", content, soloDigest(content), at, len(sources), soloDigest(rawSources)}, nil
}

// insertSoloPayload persists an already WritePolicy-admitted candidate inside
// its caller's transaction. It verifies the source declaration and closed SQL
// projection; source read authority remains the operation's responsibility.
func insertSoloPayload(ctx context.Context, tx *sql.Tx, p soloPayload) error {
	var envelope struct {
		Version string              `json:"version"`
		Value   json.RawMessage     `json:"value"`
		Sources []soloPayloadSource `json:"sources"`
	}
	if p.State != "present" || len(p.Content) > domain.SoloOperationsMaxBytes || json.Unmarshal(p.Content, &envelope) != nil || envelope.Version != "solo-payload/v1" || len(envelope.Value) == 0 || envelope.Sources == nil || len(envelope.Sources) > 256 || p.Digest != soloDigest(p.Content) || p.SourceCount != len(envelope.Sources) {
		return domain.Fail("integrity_failure", "Solo payload candidate is inconsistent")
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, p.Content) {
		return domain.Fail("integrity_failure", "Solo payload declaration is not canonical")
	}
	rawSources, err := json.Marshal(envelope.Sources)
	if err != nil || p.SourcesDigest != soloDigest(rawSources) {
		return domain.Fail("integrity_failure", "Solo payload source seal is inconsistent")
	}
	for i, source := range envelope.Sources {
		if domain.ValidateSoloID(source.TargetRefID) != nil || source.Revision < 1 || (source.Role != "privacy" && source.Role != "support") || (i > 0 && compareSoloPayloadSource(envelope.Sources[i-1], source) >= 0) {
			return domain.Fail("integrity_failure", "Solo payload source set is not canonical")
		}
		var target domain.SoloTarget
		if err = tx.QueryRowContext(ctx, `SELECT target_kind,coalesce(target_id,''),coalesce(project_scope,''),coalesce(state_kind,''),coalesce(entity_id,'') FROM solo_targets WHERE target_ref_id=?`, source.TargetRefID).Scan(&target.Kind, &target.ID, &target.ProjectScope, &target.StateKind, &target.EntityID); err != nil {
			return err
		}
		if err = target.Validate(); err != nil {
			return domain.Fail("integrity_failure", "Solo payload source target is invalid")
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO solo_payloads(payload_id,core_id,principal,project_scope,policy_epoch,payload_state,content,content_digest,admitted_at) VALUES(?,?,?,?,?,?,?,?,?)`, p.ID, p.Core, p.Principal, p.Project, p.Epoch, p.State, string(p.Content), p.Digest, p.At); err != nil {
		return err
	}
	for _, source := range envelope.Sources {
		if _, err = tx.ExecContext(ctx, `INSERT INTO solo_payload_sources(payload_id,target_ref_id,revision,role) VALUES(?,?,?,?)`, p.ID, source.TargetRefID, source.Revision, source.Role); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO solo_payload_seals(payload_id,source_count,sources_digest) VALUES(?,?,?)`, p.ID, p.SourceCount, p.SourcesDigest)
	return err
}
