package domain

import "encoding/json"

// Proposal fixes every field except Content, supplied by an explicitly registered
// computation. Proposal.CommandID remains stable across result publication retries.
type KnowledgeRebuild struct {
	Version         int             `json:"version"`
	CommandID       string          `json:"command_id"`
	Proposal        KnowledgeDerive `json:"proposal"`
	Handler         string          `json:"handler"`
	HandlerVersion  int             `json:"handler_version"`
	DependencyToken string          `json:"dependency_token"`
	Input           json.RawMessage `json:"input"`
	Priority        int             `json:"priority"`
}
type KnowledgeRebuildReceipt struct {
	JobID       string `json:"job_id"`
	KnowledgeID string `json:"knowledge_id"`
	Revision    int    `json:"revision"`
}
type KnowledgeRebuildProposal struct {
	Version   int    `json:"version"`
	CommandID string `json:"command_id"`
}

func NormalizeKnowledgeRebuild(r KnowledgeRebuild) (KnowledgeRebuild, error) {
	if r.Version != 1 || ValidateID(r.CommandID) != nil || r.Proposal.ExpectedRevision < 1 || r.Proposal.Body.Content != "" || r.Handler == "" || r.HandlerVersion < 1 || !json.Valid(r.Input) || len(r.Input) > 32<<10 {
		return r, Invalid("invalid bounded Knowledge rebuild plan")
	}
	r.Proposal.Body.Content = "pending computation"
	var err error
	r.Proposal, err = NormalizeKnowledgeDerive(r.Proposal)
	r.Proposal.Body.Content = ""
	if err != nil {
		return r, err
	}
	meta := r
	meta.Input = nil
	b, _ := json.Marshal(meta)
	if len(b) > 32<<10 {
		return r, Invalid("Knowledge rebuild metadata exceeds bound")
	}
	return r, nil
}
