package intake

// StateCompensation is an asserted inverse request. Its receipt and sealed
// effect references must be authenticated and proved by the state writer;
// parsing this event does not authorize a reverse transition.
// Kind and EntityID identify the target within the envelope's project scope.
type StateCompensation struct {
	CommandID         string `json:"command_id"`
	PreviewID         string `json:"preview_id"`
	EffectOrdinal     int64  `json:"effect_ordinal"`
	OriginalReceiptID string `json:"original_receipt_id"`
	Kind              string `json:"kind"`
	EntityID          string `json:"entity_id"`
	ExpectedRevision  int64  `json:"expected_revision"`
	Revision          int64  `json:"revision"`
	Present           bool   `json:"present"`
	Status            string `json:"status"`
	Detail            string `json:"detail,omitempty"`
}

func validStateCompensation(v *StateCompensation) bool {
	if !identifier.MatchString(v.CommandID) || !identifier.MatchString(v.PreviewID) ||
		!identifier.MatchString(v.OriginalReceiptID) || v.EffectOrdinal < 1 ||
		v.ExpectedRevision < 1 || v.ExpectedRevision >= 1<<31-1 || v.Revision != v.ExpectedRevision+1 {
		return false
	}
	if v.Present {
		return validState(&StateChange{Kind: v.Kind, EntityID: v.EntityID, Revision: v.Revision, Status: v.Status, Detail: v.Detail})
	}
	// Absence still has a canonical advancing head, but no state content. Use
	// the existing kind validator with one valid status to avoid a second grammar.
	if v.Status != "" || v.Detail != "" {
		return false
	}
	status := map[string]string{"project": "active", "task": "open", "execution": "queued", "endpoint": "online", "hypothesis": "open"}[v.Kind]
	return validState(&StateChange{Kind: v.Kind, EntityID: v.EntityID, Revision: v.Revision, Status: status})
}

// StateCompensationPayload returns the strictly validated typed inverse payload.
func StateCompensationPayload(p Parsed) (StateCompensation, error) {
	var v StateCompensation
	if p.Envelope.EventType != "state.compensation/1" || exact(p.Envelope.Payload, &v) != nil || !validStateCompensation(&v) {
		return StateCompensation{}, invalid("state compensation payload is invalid")
	}
	return v, nil
}
