package domain

import (
	"math"
	"slices"
	"strings"
)

type ContradictionCommand struct {
	CommandID     string   `json:"command_id"`
	LeftID        string   `json:"left_id"`
	LeftRevision  int64    `json:"left_revision"`
	RightID       string   `json:"right_id"`
	RightRevision int64    `json:"right_revision"`
	Memberships   []string `json:"memberships"`
	Reason        string   `json:"reason"`
	Evidence      string   `json:"evidence"`
}

// ContradictionReceipt contains identity/version metadata, never old snapshots.
type ContradictionReceipt struct {
	CommandID     string `json:"command_id"`
	CorrelationID string `json:"correlation_id"`
	RelationID    string `json:"relation_id"`
	LeftID        string `json:"left_id"`
	LeftRevision  int64  `json:"left_revision"`
	RightID       string `json:"right_id"`
	RightRevision int64  `json:"right_revision"`
	Duplicate     bool   `json:"duplicate"`
}

func NormalizeContradiction(c ContradictionCommand) (ContradictionCommand, error) {
	if ValidateID(c.CommandID) != nil || ValidateID(c.LeftID) != nil || ValidateID(c.RightID) != nil || c.LeftID == c.RightID {
		return c, Invalid("contradiction requires a command and two distinct endpoint UUIDs")
	}
	if c.LeftRevision < 1 || c.RightRevision < 1 || c.LeftRevision == math.MaxInt64 || c.RightRevision == math.MaxInt64 {
		return c, Invalid("contradiction requires incrementable expected revisions")
	}
	if !validText(c.Reason, 2048) || !validText(c.Evidence, 2048) || strings.TrimSpace(c.Reason) == "" || strings.TrimSpace(c.Evidence) == "" {
		return c, Invalid("contradiction requires bounded reason and evidence")
	}
	if len(c.Memberships) < 1 || len(c.Memberships) > 16 {
		return c, Invalid("contradiction requires explicit bounded memberships")
	}
	c.Memberships = slices.Clone(c.Memberships)
	slices.Sort(c.Memberships)
	for i, scope := range c.Memberships {
		if !validText(scope, 256) || strings.TrimSpace(scope) == "" || i > 0 && scope == c.Memberships[i-1] {
			return c, Invalid("contradiction memberships must be distinct bounded labels")
		}
	}
	if c.LeftID > c.RightID {
		c.LeftID, c.RightID = c.RightID, c.LeftID
		c.LeftRevision, c.RightRevision = c.RightRevision, c.LeftRevision
	}
	return c, nil
}
