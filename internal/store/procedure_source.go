package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const maxProcedureDependencies = 2048

// A private qualification proof is not authority to accept arbitrary steps.
// Callers hold the authority reservation and transaction, retain the collector
// and recheck through commit/publication. Complete Episode context heads are
// witnessed independently of the narrower outcome verification basis.
type procedureSourceProof struct {
	episode      episodeMetadata
	observation  string
	outcome      usageOutcomeProof
	verification string
	context      []knowledgeSource
}

func procedureVerification(out domain.UsageOutcomeReceipt) string {
	if out.Stage != "outcome" || out.Verification == nil {
		return "unknown"
	}
	if out.Verification.Justification == "refutes" || out.Outcome == "failure" {
		return "failed"
	}
	if out.Verification.Justification == "supports" && out.Application == "full" && out.Outcome == "success" {
		return "passed"
	}
	return "inconclusive"
}

func (s *Store) proveProcedureSource(a *selectionEventAccess, tx *sql.Tx, actor string, selector *scopepolicy.Selector, project string, ref domain.ProcedureSource) (procedureSourceProof, error) {
	var zero procedureSourceProof
	if domain.ValidateID(ref.EpisodeID) != nil || domain.ValidateID(ref.VerificationEvidenceID) != nil || ref.EpisodeID == ref.VerificationEvidenceID || ref.EpisodeRevision < 1 || ref.EpisodeRevision > domain.MaxEpisodeEntries+1 {
		return zero, domain.Invalid("invalid procedure source reference")
	}
	if err := knowledgeFault("procedure_source_before_proof"); err != nil {
		return zero, err
	}
	m, err := loadEpisodeMetadata(a.ctx, tx, ref.EpisodeID)
	if err != nil {
		return zero, err
	}
	access, err := s.episodeAuthority(a.ctx, tx, actor, selector, m, "get")
	if err != nil {
		return zero, err
	}
	if err = a.merge(tx, knowledgeAccess{decisions: []*authorizedAccess{access.own, access.source}, expires: access.expires}); err != nil {
		return zero, err
	}
	if m.revision != ref.EpisodeRevision {
		return zero, domain.Fail("conflict", "procedure Episode revision changed")
	}
	context, err := s.proveProcedureContext(a, tx, actor, selector, m)
	if err != nil {
		return zero, err
	}
	// Membership alone cannot turn a different project's Episode into a basis.
	// Ambiguous task boundaries remain reports, never automatically verified.
	var bound bool
	err = tx.QueryRowContext(a.ctx, `SELECT json_extract(header,'$.project')=? AND json_extract(header,'$.boundary')='declared'
	 FROM episodes WHERE episode_id=?`, project, m.id).Scan(&bound)
	if err != nil {
		return zero, err
	}
	if !bound {
		return zero, episodeNotFound()
	}
	var result bool
	err = tx.QueryRowContext(a.ctx, `SELECT EXISTS(SELECT 1 FROM episode_entries e
	 JOIN episode_entry_sources r ON r.episode_id=e.episode_id AND r.sequence=e.sequence
	 WHERE e.episode_id=? AND json_extract(e.entry,'$.role')='result' AND r.evidence_id=? AND r.version=1)`, m.id, ref.VerificationEvidenceID).Scan(&result)
	if err != nil {
		return zero, err
	}
	if !result {
		return zero, episodeNotFound()
	}
	var observation, output, command string
	err = tx.QueryRowContext(a.ctx, `SELECT observation_id,output_id,command_id FROM usage_outcomes WHERE event_id=?`, ref.VerificationEvidenceID).Scan(&observation, &output, &command)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, knowledgeNotFound()
	}
	if err != nil {
		return zero, err
	}
	out, _, verified, err := s.usageOutcomeStoredProof(a, tx, actor, selector, observation, ref.VerificationEvidenceID, output, command, false)
	if err != nil {
		return zero, err
	}
	if out.Stage != "outcome" || out.Verification == nil || verified.assessment == nil || len(verified.roots) == 0 {
		return zero, knowledgeNotFound()
	}
	for _, root := range verified.roots {
		if !slices.Contains(m.roots, domain.EpisodeReference{EvidenceID: root.EvidenceID, Version: root.EvidenceVersion}) {
			return zero, knowledgeNotFound()
		}
	}
	p := procedureSourceProof{episode: m, observation: observation, outcome: verified, verification: procedureVerification(out), context: context}
	if err = knowledgeFault("procedure_source_after_proof"); err != nil {
		return zero, err
	}
	if err = p.recheck(a, tx); err != nil {
		return zero, err
	}
	return p, nil
}

func (p procedureSourceProof) recheck(a *selectionEventAccess, tx *sql.Tx) error {
	if err := invalidationAccessCurrent(a.ctx, tx, a.access); err != nil {
		return err
	}
	if err := erasureIdentityAvailable(a.ctx, tx, "episode", p.episode.id); err != nil {
		return err
	}
	if err := erasureIdentityAvailable(a.ctx, tx, "usage_outcome", p.observation); err != nil {
		return err
	}
	for _, root := range p.episode.roots {
		if err := erasureIdentityAvailable(a.ctx, tx, "evidence", root.EvidenceID); err != nil {
			return err
		}
	}
	for _, info := range p.context {
		if err := erasureIdentityAvailable(a.ctx, tx, "assertion", info.ref.AssertionID); err != nil {
			return err
		}
		if err := erasureIdentityAvailable(a.ctx, tx, "evidence", info.ref.AssertionID); err != nil {
			return err
		}
	}
	var revision int
	if err := tx.QueryRowContext(a.ctx, `SELECT revision FROM episode_heads WHERE episode_id=?`, p.episode.id).Scan(&revision); err != nil {
		return err
	}
	if revision != p.episode.revision {
		return domain.Fail("conflict", "procedure Episode revision changed")
	}
	if err := knowledgeRecheckHeads(a.ctx, tx, knowledgeMetadata{sources: p.context}); err != nil {
		return err
	}
	return p.outcome.recheck(a, tx)
}

// This binding is distinct from the 512-witness UsageOutcome binding: 8 Episodes
// can contribute 1024 roots before their retained checked Knowledge is included.
func procedureDependencyBinding(deps []erasureObjectKey) ([]erasureObjectKey, string, error) {
	deps = slices.Clone(deps)
	slices.SortFunc(deps, erasureKeyOrder)
	deps = slices.Compact(deps)
	if len(deps) < 1 || len(deps) > maxProcedureDependencies {
		return nil, "", erasureBound()
	}
	for _, d := range deps {
		if domain.ValidateID(d.ID) != nil || d.Revision < 1 || !slices.Contains([]string{"evidence", "assertion", "knowledge", "selection", "selection_event", "episode", "usage_outcome"}, d.Kind) {
			return nil, "", erasureNotFound()
		}
		if d.Kind == "episode" {
			if d.Revision > domain.MaxEpisodeEntries+1 {
				return nil, "", erasureNotFound()
			}
		} else if d.Kind == "assertion" || d.Kind == "knowledge" {
			if d.Revision > domain.MaxKnowledgeRevisions {
				return nil, "", erasureNotFound()
			}
		} else if d.Revision != 1 {
			return nil, "", erasureNotFound()
		}
	}
	raw, err := json.Marshal(deps)
	if err != nil {
		return nil, "", err
	}
	return deps, knowledgeHash(raw), nil
}

func (p procedureSourceProof) dependencies() ([]erasureObjectKey, string, error) {
	deps, _, err := p.outcome.dependencies()
	if err != nil {
		return nil, "", err
	}
	deps = append(deps, erasureObjectKey{"episode", p.episode.id, int64(p.episode.revision)}, erasureObjectKey{"usage_outcome", p.observation, 1})
	for _, ref := range p.episode.roots {
		deps = append(deps, erasureObjectKey{"evidence", ref.EvidenceID, int64(ref.Version)})
	}
	for _, info := range p.context {
		deps = append(deps, erasureObjectKey{"assertion", info.ref.AssertionID, int64(info.ref.Version)}, erasureObjectKey{"evidence", info.ref.AssertionID, 1})
	}
	return procedureDependencyBinding(deps)
}

// Context can contain ordinary unversioned Evidence as well as exact Assertion
// revisions. Neither an old correction nor a denied founding identity may hide
// behind an otherwise permitted result event.
func (s *Store) proveProcedureContext(a *selectionEventAccess, tx *sql.Tx, actor string, selector *scopepolicy.Selector, m episodeMetadata) ([]knowledgeSource, error) {
	var sources []knowledgeSource
	authority := m
	authority.roots = slices.Clone(m.roots)
	for _, root := range m.roots {
		rows, err := tx.QueryContext(a.ctx, `SELECT DISTINCT v.assertion_id,a.current_version FROM assertion_versions v
		 JOIN assertions a ON a.assertion_id=v.assertion_id WHERE v.evidence_id=? ORDER BY v.assertion_id LIMIT 2`, root.EvidenceID)
		if err != nil {
			return nil, err
		}
		var refs []domain.KnowledgeSource
		for rows.Next() {
			ref := domain.KnowledgeSource{Role: "reference_only"}
			if err = rows.Scan(&ref.AssertionID, &ref.Version); err != nil {
				rows.Close()
				return nil, err
			}
			refs = append(refs, ref)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
		if len(refs) > 1 {
			return nil, knowledgeNotFound()
		}
		if len(refs) == 0 {
			var founding bool
			if err = tx.QueryRowContext(a.ctx, "SELECT EXISTS(SELECT 1 FROM assertions WHERE assertion_id=?)", root.EvidenceID).Scan(&founding); err != nil {
				return nil, err
			}
			if founding {
				return nil, knowledgeNotFound()
			}
			continue
		}
		info, err := knowledgeLoadSource(a.ctx, tx, refs[0])
		if err != nil {
			return nil, err
		}
		if info.evidence != root.EvidenceID {
			return nil, knowledgeNotFound()
		}
		if err = erasureIdentityAvailable(a.ctx, tx, "assertion", info.ref.AssertionID); err != nil {
			return nil, err
		}
		sources = append(sources, info)
		founding := domain.EpisodeReference{EvidenceID: info.ref.AssertionID, Version: 1}
		if !slices.Contains(authority.roots, founding) {
			authority.roots = append(authority.roots, founding)
		}
	}
	access, err := s.episodeAuthority(a.ctx, tx, actor, selector, authority, "get")
	if err != nil {
		return nil, err
	}
	if err = a.merge(tx, knowledgeAccess{decisions: []*authorizedAccess{access.own, access.source}, expires: access.expires}); err != nil {
		return nil, err
	}
	for _, info := range sources {
		if info.current != info.ref.Version || info.withdrawn || info.retracted || info.lifecycle != nil && sourceRetentionRank(info.lifecycle.Operation) >= 3 {
			return nil, knowledgeNotFound()
		}
	}
	if err = knowledgeRecheckHeads(a.ctx, tx, knowledgeMetadata{sources: sources}); err != nil {
		return nil, err
	}
	return sources, nil
}
