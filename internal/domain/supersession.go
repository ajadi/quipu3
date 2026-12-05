package domain

import (
	"math"
	"slices"
	"strings"
)

const SupersessionVersion = 1

// SupersessionCommand names roles, not an unordered endpoint pair. No score or
// confidence field can supply the explicit replacement signal.
type SupersessionCommand struct {
	Version     int      `json:"version"`
	CommandID   string   `json:"command_id"`
	OldID       string   `json:"old_id"`
	OldRevision int64    `json:"old_revision"`
	NewID       string   `json:"new_id"`
	NewRevision int64    `json:"new_revision"`
	Signal      string   `json:"signal"`
	Memberships []string `json:"memberships"`
	Reason      string   `json:"reason"`
	Evidence    string   `json:"evidence"`
}

// SupersessionReceipt is content-free. A private global change sequence is
// deliberately absent; it must not expose other scopes' command activity.
type SupersessionReceipt struct {
	Version       int    `json:"version"`
	CommandID     string `json:"command_id"`
	CorrelationID string `json:"correlation_id"`
	RelationID    string `json:"relation_id"`
	OldID         string `json:"old_id"`
	OldRevision   int64  `json:"old_revision"`
	NewID         string `json:"new_id"`
	NewRevision   int64  `json:"new_revision"`
	Duplicate     bool   `json:"duplicate"`
}

func NormalizeSupersession(c SupersessionCommand) (SupersessionCommand, error) {
	if c.Version != SupersessionVersion || c.Signal != "explicit_replacement" {
		return c, Invalid("supersession requires version 1 and an explicit replacement signal")
	}
	if ValidateID(c.CommandID) != nil || ValidateID(c.OldID) != nil || ValidateID(c.NewID) != nil || c.OldID == c.NewID {
		return c, Invalid("supersession requires a command and two distinct role UUIDs")
	}
	if c.OldRevision < 1 || c.NewRevision < 1 || c.OldRevision == math.MaxInt64 || c.NewRevision == math.MaxInt64 {
		return c, Invalid("supersession requires incrementable expected revisions")
	}
	if !validText(c.Reason, 2048) || !validText(c.Evidence, 2048) || strings.TrimSpace(c.Reason) == "" || strings.TrimSpace(c.Evidence) == "" {
		return c, Invalid("supersession requires bounded reason and evidence")
	}
	if len(c.Memberships) < 1 || len(c.Memberships) > 16 {
		return c, Invalid("supersession requires explicit bounded memberships")
	}
	c.Memberships = slices.Clone(c.Memberships)
	slices.Sort(c.Memberships)
	for i, scope := range c.Memberships {
		if !validText(scope, 256) || strings.TrimSpace(scope) == "" || i > 0 && scope == c.Memberships[i-1] {
			return c, Invalid("supersession memberships must be distinct bounded labels")
		}
	}
	return c, nil
}
