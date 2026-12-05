package domain

// SoloKindSourceLifecycle is the owner-only correct kind that records an
// explicit lifecycle act on the current version of an Assertion, typically a
// reported note named by the assertion_id and version a quipu_notes_search
// result shows (FRESH-3). It calls the existing SourceLifecycle write
// unchanged, so it is a ledger kind: recorded only in that write's own
// receipts (source_lifecycle_receipts or source_retention_receipts), whose
// principal and command identity give exact replay; never session-enrolled.
const SoloKindSourceLifecycle = "source_lifecycle"

// SoloSourceLifecycle names exactly one existing operation and reason of
// NormalizeSourceLifecycle; no new lifecycle vocabulary is introduced:
//
//   - operation "expire", reason "retention_expired" (SourceLifecycle v2):
//     the note version has ended; its payload and history stay retained.
//   - operation "retract", reason "source_retracted" (SourceLifecycle v1):
//     the source withdrew the note version; payload and history stay retained.
//
// Payload-removing operations (retain_receipt, delete) and the aging/archive
// operations are not reachable through this kind.
type SoloSourceLifecycle struct {
	AssertionID     string `json:"assertion_id"`
	ExpectedVersion int    `json:"expected_version"`
	Operation       string `json:"operation"`
	Reason          string `json:"reason"`
}

// Request maps the Solo arguments onto the existing SourceLifecycle request
// with the envelope command identity, and validates it with the unchanged
// normalizer.
func (r SoloSourceLifecycle) Request(commandID string) (SourceLifecycle, error) {
	version := 0
	switch {
	case r.Operation == "expire" && r.Reason == "retention_expired":
		version = 2
	case r.Operation == "retract" && r.Reason == "source_retracted":
		version = 1
	default:
		return SourceLifecycle{}, Invalid("source_lifecycle accepts expire/retention_expired or retract/source_retracted")
	}
	if ValidateSoloID(r.AssertionID) != nil || ValidateSoloID(commandID) != nil {
		return SourceLifecycle{}, Invalid("source_lifecycle requires a lowercase assertion and command UUID")
	}
	return NormalizeSourceLifecycle(SourceLifecycle{Version: version, AssertionID: r.AssertionID, AssertionVersion: r.ExpectedVersion, CommandID: commandID, Operation: r.Operation, Reason: r.Reason})
}
