package domain

import (
	"encoding/json"
	"slices"
	"strings"
)

const (
	ProcedureVersion       = 1
	MaxProcedureSources    = 8
	MaxProcedureSteps      = 32
	MaxProcedureConditions = 16
	MaxProcedureText       = 2048
	MaxProcedureBytes      = 32 << 10
)

// A reference is a verification claim, not proof. Storage must resolve the
// retained Episode, independent outcome assessment and their current bases.
type ProcedureSource struct {
	EpisodeID              string `json:"episode_id"`
	EpisodeRevision        int    `json:"episode_revision"`
	VerificationEvidenceID string `json:"verification_evidence_id"`
}

type ProcedureEnvironment struct {
	Project  string `json:"project"`
	Revision int    `json:"revision"`
}

type ProcedureExceptions struct {
	State string   `json:"state"`
	Items []string `json:"items"`
}

type ProcedureBody struct {
	Environment    ProcedureEnvironment `json:"environment"`
	Sources        []ProcedureSource    `json:"sources"`
	Preconditions  []string             `json:"preconditions"`
	Steps          []string             `json:"steps"`
	ExpectedResult string               `json:"expected_result"`
	Checks         []string             `json:"checks"`
	Exceptions     ProcedureExceptions  `json:"exceptions"`
}

type ProcedureProposal struct {
	Version          int           `json:"version"`
	CandidateID      string        `json:"candidate_id"`
	CommandID        string        `json:"command_id"`
	ExpectedRevision int           `json:"expected_revision"`
	Memberships      []string      `json:"memberships"`
	Body             ProcedureBody `json:"body"`
}

// Decisions bind an existing recipe; callers cannot replace its verified body.
type ProcedureDecision struct {
	Version          int    `json:"version"`
	CandidateID      string `json:"candidate_id"`
	CommandID        string `json:"command_id"`
	ExpectedRevision int    `json:"expected_revision"`
	State            string `json:"state"`
}

func NormalizeProcedureDecision(r ProcedureDecision) (ProcedureDecision, error) {
	if r.Version != ProcedureVersion || ValidateID(r.CandidateID) != nil || ValidateID(r.CommandID) != nil || r.ExpectedRevision < 1 || r.ExpectedRevision >= 32 || !slices.Contains([]string{"approved", "review", "withdrawn"}, r.State) {
		return r, Invalid("invalid exact procedure decision")
	}
	return r, nil
}

func procedureText(text string) bool {
	return validText(text, MaxProcedureText) && strings.TrimSpace(text) != ""
}

func procedureTexts(texts []string, maximum int, required bool) ([]string, error) {
	if len(texts) > maximum || required && len(texts) == 0 {
		return nil, Invalid("invalid bounded procedure text list")
	}
	result := make([]string, len(texts))
	for i, text := range texts {
		if !procedureText(text) {
			return nil, Invalid("invalid procedure text")
		}
		// Preserve order, negation, numbers, versions and conditions byte for byte.
		result[i] = text
	}
	return result, nil
}

// Normalization never classifies meaning, verifies an episode or accepts a
// procedure. Unknown exceptions stay unknown even when a model is unavailable.
func NormalizeProcedureProposal(r ProcedureProposal) (ProcedureProposal, error) {
	bad := func() (ProcedureProposal, error) { return r, Invalid("invalid bounded procedure proposal") }
	if r.Version != ProcedureVersion || ValidateID(r.CandidateID) != nil || ValidateID(r.CommandID) != nil || r.ExpectedRevision < 0 || r.ExpectedRevision > 10000 || !strings.HasPrefix(r.Body.Environment.Project, "project:") || !episodeScope(r.Body.Environment.Project) || r.Body.Environment.Revision < 1 || r.Body.Environment.Revision > 10000 {
		return bad()
	}
	if len(r.Memberships) < 1 || len(r.Memberships) > MaxEpisodeMemberships || !slices.Contains(r.Memberships, r.Body.Environment.Project) {
		return bad()
	}
	r.Memberships = slices.Clone(r.Memberships)
	slices.Sort(r.Memberships)
	for i, scope := range r.Memberships {
		if !episodeScope(scope) || i > 0 && r.Memberships[i-1] == scope {
			return bad()
		}
	}
	if len(r.Body.Sources) < 1 || len(r.Body.Sources) > MaxProcedureSources {
		return bad()
	}
	r.Body.Sources = slices.Clone(r.Body.Sources)
	slices.SortFunc(r.Body.Sources, func(a, b ProcedureSource) int { return strings.Compare(a.EpisodeID, b.EpisodeID) })
	for i, ref := range r.Body.Sources {
		if ValidateID(ref.EpisodeID) != nil || ValidateID(ref.VerificationEvidenceID) != nil || ref.EpisodeID == ref.VerificationEvidenceID || ref.EpisodeRevision < 1 || ref.EpisodeRevision > MaxEpisodeEntries+1 || i > 0 && r.Body.Sources[i-1].EpisodeID == ref.EpisodeID {
			return bad()
		}
	}
	var err error
	if r.Body.Preconditions, err = procedureTexts(r.Body.Preconditions, MaxProcedureConditions, true); err != nil {
		return r, err
	}
	if r.Body.Steps, err = procedureTexts(r.Body.Steps, MaxProcedureSteps, true); err != nil {
		return r, err
	}
	if r.Body.Checks, err = procedureTexts(r.Body.Checks, MaxProcedureConditions, true); err != nil {
		return r, err
	}
	if !procedureText(r.Body.ExpectedResult) {
		return bad()
	}
	if !slices.Contains([]string{"unknown", "declared", "none"}, r.Body.Exceptions.State) || (r.Body.Exceptions.State == "declared") != (len(r.Body.Exceptions.Items) > 0) {
		return bad()
	}
	if r.Body.Exceptions.Items, err = procedureTexts(r.Body.Exceptions.Items, MaxProcedureConditions, false); err != nil {
		return r, err
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > MaxProcedureBytes {
		return bad()
	}
	return r, nil
}

// Verification is supplied only after storage proves retained independent
// evidence. This structural gate is never itself verification or authority.
func ValidateProcedureTransition(from, to, verification string) error {
	if !slices.Contains([]string{"unknown", "passed", "failed", "inconclusive"}, verification) {
		return Invalid("invalid procedure verification state")
	}
	allowed := from == "candidate" && slices.Contains([]string{"approved", "review", "withdrawn"}, to) || from == "approved" && slices.Contains([]string{"review", "withdrawn"}, to) || from == "review" && slices.Contains([]string{"approved", "withdrawn"}, to)
	if !allowed || to == "approved" && verification != "passed" {
		return Invalid("invalid procedure lifecycle transition")
	}
	return nil
}
