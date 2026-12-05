package domain

import "encoding/json"

const SupersessionTemporalVersion = 1

// SupersessionTemporalRole declares an operation-local association. The store
// verifies the immutable Assertion/Evidence binding; this is not authority.
type SupersessionTemporalRole struct {
	Role             string `json:"role"`
	AtomID           string `json:"atom_id"`
	BeforeRevision   int64  `json:"before_revision"`
	AssertionID      string `json:"assertion_id"`
	AssertionVersion int    `json:"assertion_version"`
	EvidenceID       string `json:"evidence_id"`
}

type SupersessionTemporalRoles [2]SupersessionTemporalRole

// A plain Go array silently discards extra JSON elements. Reject them instead
// of accepting an outer request whose declared associations were truncated.
func (r *SupersessionTemporalRoles) UnmarshalJSON(raw []byte) error {
	var roles []SupersessionTemporalRole
	if err := json.Unmarshal(raw, &roles); err != nil {
		return err
	}
	if len(roles) != 2 {
		return Invalid("exactly two ordered supersession temporal roles are required")
	}
	*r = SupersessionTemporalRoles{roles[0], roles[1]}
	return nil
}

type SupersessionTemporalCommand struct {
	Version      int                       `json:"version"`
	OperationID  string                    `json:"operation_id"`
	Supersession SupersessionCommand       `json:"supersession"`
	Temporal     TemporalRevision          `json:"temporal"`
	Roles        SupersessionTemporalRoles `json:"roles"`
}

type SupersessionTemporalReceipt struct {
	Version      int                 `json:"version"`
	Supersession SupersessionReceipt `json:"supersession"`
	Temporal     TemporalReceipt     `json:"temporal"`
}

func NormalizeSupersessionTemporal(c SupersessionTemporalCommand) (SupersessionTemporalCommand, error) {
	if c.Version != SupersessionTemporalVersion || ValidateID(c.OperationID) != nil {
		return c, Invalid("supported supersession temporal version and operation identity are required")
	}
	var err error
	c.Supersession, err = NormalizeSupersession(c.Supersession)
	if err != nil {
		return c, err
	}
	c.Temporal, err = NormalizeTemporalRevision(c.Temporal)
	if err != nil {
		return c, err
	}
	if c.Supersession.CommandID != c.OperationID || c.Temporal.CommandID != c.OperationID ||
		c.Temporal.ExpectedRevision < 1 || (c.Temporal.Kind != "correction" && c.Temporal.Kind != "world_change") {
		return c, Invalid("joint command requires one identity and an existing correction or world change")
	}
	for i, role := range c.Roles {
		label, atom, revision := "old", c.Supersession.OldID, c.Supersession.OldRevision
		if i == 1 {
			label, atom, revision = "new", c.Supersession.NewID, c.Supersession.NewRevision
		}
		if role.Role != label || role.AtomID != atom || role.BeforeRevision != revision ||
			ValidateID(role.AssertionID) != nil || ValidateID(role.EvidenceID) != nil ||
			role.AssertionVersion < 1 || role.AssertionVersion > MaxTemporalRevisions {
			return c, Invalid("supersession temporal role does not bind the exact ordered participant")
		}
	}
	if c.Roles[1].AssertionID != c.Temporal.Source.AssertionID || c.Roles[1].AssertionVersion != c.Temporal.Source.Version {
		return c, Invalid("successor role must bind the exact temporal source")
	}
	return c, nil
}
