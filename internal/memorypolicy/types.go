// Package memorypolicy defines configured, bounded interpretation of retained
// intake Evidence. Claims and classifications never confer write authority.
package memorypolicy

import (
	"encoding/json"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
	"time"
)

const Operation = "memory.ingest/v1"
const MaxMemberships = 16
const MaxCandidates = 256

type Request struct {
	Operation   string          `json:"operation"`
	Envelope    json.RawMessage `json:"envelope"`
	Memberships []string        `json:"memberships"`
}
type Reference struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Version int64  `json:"version"`
}
type Failure struct {
	Code      string `json:"code"`
	Retryable bool   `json:"retryable"`
}
type Comparison struct {
	Status string   `json:"status"`
	Error  *Failure `json:"error,omitempty"`
}
type Response struct {
	Operation    string         `json:"operation"`
	Receipt      intake.Receipt `json:"receipt"`
	EvidenceRefs []Reference    `json:"evidence_refs"`
	Comparison   Comparison     `json:"comparison"`
}

// Configuration is injected by trusted composition, never decoded from ingest.
// A rule preserves the exact source text as a proposed claim. Durability is a
// configured utility decision, not evidence of the claim's truth.
type Rule struct {
	Kind          string  `json:"kind"`
	EventType     string  `json:"event_type"`
	StatementKind string  `json:"statement_kind,omitempty"`
	Durability    string  `json:"durability"`
	Utility       float64 `json:"utility"`
	Reason        string  `json:"reason"`
}
type Configuration struct {
	Version        int             `json:"version"`
	Revision       int64           `json:"revision"`
	CurrentProject string          `json:"current_project"`
	Rules          []Rule          `json:"rules"`
	Replacements   []Replacement   `json:"replacements,omitempty"`
	EntityRules    []EntityRule    `json:"entity_rules,omitempty"`
	EntityBindings []EntityBinding `json:"entity_bindings,omitempty"`
}
type Candidate struct {
	Kind            string   `json:"kind"`
	Text            string   `json:"text"`
	StatementKind   string   `json:"statement_kind"`
	Durability      string   `json:"durability"`
	Utility         float64  `json:"utility"`
	Reason          string   `json:"reason"`
	Tags            []string `json:"tags,omitempty"`
	CorrectsEventID string   `json:"corrects_event_id,omitempty"`
}
type RetainedCandidate struct {
	ID          string            `json:"id"`
	Revision    int64             `json:"revision"`
	Candidate   Candidate         `json:"candidate"`
	Memberships []string          `json:"memberships"`
	Guard       scopepolicy.Guard `json:"guard"`
	Sources     []Reference       `json:"sources"`
}
type Classification struct {
	Left       Reference   `json:"left"`
	Right      Reference   `json:"right"`
	Classifier string      `json:"classifier"`
	Status     string      `json:"status"`
	Reason     string      `json:"reason"`
	Sources    []Reference `json:"sources"`
}
type Effect struct {
	ReceiptID                string          `json:"receipt_id"`
	ConfigurationRevision    int64           `json:"configuration_revision"`
	ConfigurationFingerprint string          `json:"configuration_fingerprint"`
	Action                   string          `json:"action"`
	Reason                   string          `json:"reason"`
	CandidateID              string          `json:"candidate_id,omitempty"`
	CandidateRevision        int64           `json:"candidate_revision,omitempty"`
	Sources                  []Reference     `json:"sources"`
	Comparison               Comparison      `json:"comparison"`
	Classification           *Classification `json:"classification,omitempty"`
	RelationID               string          `json:"relation_id,omitempty"`
	Graph                    *GraphEffect    `json:"graph,omitempty"`
}

// EntityRule and EntityBinding are trusted composition, never payload authority.
// Labels are exact source strings, not globally canonical entity identities.
type EntityRule struct {
	Property      string   `json:"property"`
	SubjectKind   string   `json:"subject_kind"`
	ObjectKind    string   `json:"object_kind"`
	RelationType  string   `json:"relation_type"`
	Reason        string   `json:"reason"`
	RelatedScopes []string `json:"related_scopes,omitempty"`
}

type EntityBinding struct {
	Label    string `json:"label"`
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

type EntityLabel struct {
	Label string `json:"label"`
	Kind  string `json:"kind"`
}

type EntityProposal struct {
	Property     string      `json:"property"`
	Subject      EntityLabel `json:"subject"`
	Object       EntityLabel `json:"object"`
	RelationType string      `json:"relation_type"`
	ValidFrom    *time.Time  `json:"valid_from,omitempty"`
	ValidUntil   *time.Time  `json:"valid_until,omitempty"`
}

// GraphEffect records uncertainty as well as successful proposed graph writes.
// It never elevates a source assertion to verified Knowledge.
type GraphEffect struct {
	Version  int             `json:"version"`
	Status   string          `json:"status"`
	Reason   string          `json:"reason"`
	Proposal *EntityProposal `json:"proposal,omitempty"`
	Sources  []Reference     `json:"sources"`
	Entities []Reference     `json:"entities,omitempty"`
	Relation *Reference      `json:"relation,omitempty"`
}

type Replacement struct {
	OldID       string `json:"old_id"`
	OldRevision int64  `json:"old_revision"`
	NewID       string `json:"new_id"`
	NewRevision int64  `json:"new_revision"`
	Reason      string `json:"reason"`
}
