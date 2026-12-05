package domain

import "strings"

const MaxProcedureEnvironmentRevision = 10000

// The owner explicitly advances an applicability boundary. A revision neither
// describes the environment nor attests that a procedure works in it.
type ProcedureEnvironmentAdvance struct {
	Version          int    `json:"version"`
	CommandID        string `json:"command_id"`
	Project          string `json:"project"`
	ExpectedRevision int    `json:"expected_revision"`
}

func NormalizeProcedureEnvironmentAdvance(r ProcedureEnvironmentAdvance) (ProcedureEnvironmentAdvance, error) {
	if r.Version != ProcedureVersion || ValidateID(r.CommandID) != nil || !strings.HasPrefix(r.Project, "project:") || !episodeScope(r.Project) || r.ExpectedRevision < 0 || r.ExpectedRevision >= MaxProcedureEnvironmentRevision {
		return r, Invalid("invalid procedure environment advance")
	}
	return r, nil
}
