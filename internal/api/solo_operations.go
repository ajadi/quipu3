package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// SoloOperationRequest contains untrusted intent only. Parsing neither admits a
// command nor establishes a principal, grant, session binding or support claim.
type SoloOperationRequest struct {
	Version   string               `json:"version"`
	Operation string               `json:"operation"`
	Selector  scopepolicy.Selector `json:"selector"`
	Arguments json.RawMessage      `json:"arguments"`
	CommandID string               `json:"command_id,omitempty"`
	SessionID string               `json:"session_id,omitempty"`
}

type ParsedSoloOperation struct {
	Request   SoloOperationRequest
	Arguments any
	Canonical []byte
	Digest    string
}

// Keep assertion correction intent consistent with store.ValidIntakeNamespace.
var soloSourceNamespace = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:[A-Za-z0-9._-]{1,95}$`)

func ParseSoloOperation(raw []byte) (ParsedSoloOperation, error) {
	var r SoloOperationRequest
	var zero ParsedSoloOperation
	if err := domain.DecodeExactJSON(raw, &r, domain.SoloOperationsMaxBytes); err != nil {
		return zero, err
	}
	if r.Version != domain.SoloOperationsVersion {
		return zero, domain.Invalid("unsupported Solo operations version")
	}
	if !scopepolicy.ScopeID(r.Selector.CurrentProject) || !strings.HasPrefix(r.Selector.CurrentProject, "project:") || !scopepolicy.Text(r.Selector.Consumer) ||
		r.Selector.TaskID != "" && !scopepolicy.Text(r.Selector.TaskID) || r.Selector.SessionID != "" && !scopepolicy.Text(r.Selector.SessionID) {
		return zero, domain.Invalid("Solo operations require an explicit selector")
	}
	seen := map[string]bool{r.Selector.CurrentProject: true}
	for _, scope := range r.Selector.RelatedScopes {
		if !scopepolicy.ScopeID(scope) || strings.HasPrefix(scope, "user:") || seen[scope] {
			return zero, domain.Invalid("invalid related scope")
		}
		seen[scope] = true
	}
	r.Selector.RelatedScopes = slices.Clone(r.Selector.RelatedScopes)
	slices.Sort(r.Selector.RelatedScopes)
	arguments, readOnly, err := parseSoloArguments(r.Operation, r.Arguments)
	if err != nil {
		return zero, err
	}
	if readOnly && r.CommandID != "" || !readOnly && domain.ValidateSoloID(r.CommandID) != nil {
		return zero, domain.Invalid("Solo command identity does not match operation")
	}
	if r.SessionID != "" && (r.Operation != "correct" || domain.ValidateSoloID(r.SessionID) != nil) {
		return zero, domain.Invalid("session enrollment is permitted only for corrections")
	}
	if c, ok := arguments.(domain.SoloCorrectArguments); ok && domain.SoloLedgerKind(c.Kind) && (r.SessionID != "" || c.Contradiction != nil && c.Contradiction.CommandID != r.CommandID) {
		return zero, domain.Invalid("a ledger correct kind is never session-enrolled and retains the envelope command identity")
	}
	r.Arguments, err = json.Marshal(arguments)
	if err != nil {
		return zero, domain.Invalid("invalid Solo arguments")
	}
	canonical, err := json.Marshal(r)
	if err != nil || len(canonical) > domain.SoloOperationsMaxBytes {
		return zero, domain.Invalid("Solo canonical request exceeds bound")
	}
	digest := sha256.Sum256(canonical)
	return ParsedSoloOperation{Request: r, Arguments: arguments, Canonical: canonical, Digest: hex.EncodeToString(digest[:])}, nil
}

func soloText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func soloPage(cursor string, limit *int) bool {
	if !soloText(cursor, 2048) || *limit < 0 || *limit > 64 {
		return false
	}
	if *limit == 0 {
		*limit = 32
	}
	return true
}

func parseSoloArguments(operation string, raw []byte) (any, bool, error) {
	decode := func(v any) error { return domain.DecodeExactJSON(raw, v, domain.SoloOperationsMaxBytes) }
	invalid := domain.Invalid("invalid Solo operation arguments")
	switch operation {
	case "explain":
		var a domain.SoloExplainArguments
		if decode(&a) != nil {
			return nil, true, invalid
		}
		if a.Target.Kind == domain.SoloTargetTemporal {
			v, err := parseSoloTemporalExplain(a)
			return v, true, err
		}
		if a.Target.Validate() != nil || a.Revision < 0 || a.AsOf != nil {
			return nil, true, invalid
		}
		return a, true, nil
	case "history":
		var a domain.SoloHistoryArguments
		if decode(&a) != nil || a.Target.Validate() != nil || !soloPage(a.Cursor, &a.Limit) {
			return nil, true, invalid
		}
		return a, true, nil
	case "diff":
		var a domain.SoloDiffArguments
		if decode(&a) != nil || a.Target.Validate() != nil || a.FromRevision < 1 || a.ToRevision < 1 || !soloPage(a.Cursor, &a.Limit) {
			return nil, true, invalid
		}
		return a, true, nil
	case "session.begin":
		var a domain.SoloSessionBeginArguments
		if decode(&a) != nil || !soloText(a.Label, 128) {
			return nil, false, invalid
		}
		return a, false, nil
	case "session.seal":
		var a domain.SoloSessionSealArguments
		if decode(&a) != nil || domain.ValidateSoloID(a.SessionID) != nil {
			return nil, false, invalid
		}
		return a, false, nil
	case "withdraw.preview":
		var a domain.SoloWithdrawPreviewArguments
		if decode(&a) != nil || (a.SessionID != "") == (len(a.Targets) != 0) || len(a.Targets) > 32 || !soloText(a.Cursor, 2048) {
			return nil, false, invalid
		}
		if a.SessionID != "" && domain.ValidateSoloID(a.SessionID) != nil {
			return nil, false, invalid
		}
		seen := map[domain.SoloExactTarget]bool{}
		for _, t := range a.Targets {
			if t.Validate() != nil || seen[t] {
				return nil, false, invalid
			}
			seen[t] = true
		}
		return a, false, nil
	case "withdraw.apply", "rebuild.apply", "restore.apply":
		var a domain.SoloApplyArguments
		if decode(&a) != nil || domain.ValidateSoloID(a.PreviewID) != nil {
			return nil, false, invalid
		}
		return a, false, nil
	case "command.resume":
		var a domain.SoloResumeArguments
		if decode(&a) != nil || domain.ValidateSoloID(a.TargetCommandID) != nil {
			return nil, false, invalid
		}
		return a, false, nil
	case "command.status":
		var a domain.SoloStatusArguments
		if decode(&a) != nil || domain.ValidateSoloID(a.TargetCommandID) != nil || !soloPage(a.Cursor, &a.Limit) {
			return nil, true, invalid
		}
		return a, true, nil
	case "integrity.start", "snapshot":
		var a struct{}
		if decode(&a) != nil {
			return nil, false, invalid
		}
		return a, false, nil
	case "integrity.step":
		var a domain.SoloJobArguments
		if decode(&a) != nil || domain.ValidateSoloID(a.JobID) != nil {
			return nil, false, invalid
		}
		return a, false, nil
	case "integrity.report":
		var a domain.SoloReportArguments
		if decode(&a) != nil || domain.ValidateSoloID(a.JobID) != nil || !soloPage(a.Cursor, &a.Limit) {
			return nil, true, invalid
		}
		return a, true, nil
	case "rebuild.preview":
		var a domain.SoloRebuildPreviewArguments
		if decode(&a) != nil || domain.ValidateSoloID(a.JobID) != nil || len(a.Subsystems) < 1 || len(a.Subsystems) > 3 {
			return nil, false, invalid
		}
		slices.Sort(a.Subsystems)
		for i, v := range a.Subsystems {
			if !slices.Contains([]string{"fts", "vector", "state"}, v) || i > 0 && v == a.Subsystems[i-1] {
				return nil, false, invalid
			}
		}
		return a, false, nil
	case "restore.preview":
		var a domain.SoloRestorePreviewArguments
		if decode(&a) != nil || domain.ValidateSoloID(a.ArtifactID) != nil {
			return nil, false, invalid
		}
		return a, false, nil
	case "restore.disposition":
		var a domain.SoloRestoreDispositionArguments
		if decode(&a) != nil || domain.ValidateSoloID(a.RestoreCommandID) != nil || !slices.Contains([]string{"quarantine", "reset_grants"}, a.Decision) || !soloText(a.Reason, 2048) || strings.TrimSpace(a.Reason) == "" {
			return nil, false, invalid
		}
		return a, false, nil
	case "review":
		var a domain.SoloReviewArguments
		if decode(&a) != nil || !soloPage(a.Cursor, &a.Limit) {
			return nil, true, invalid
		}
		seen, err := domain.NormalizeSoloReviewSeen(a.Seen)
		if err != nil {
			return nil, true, err
		}
		a.Seen = seen
		return a, true, nil
	case "correct":
		var a domain.SoloCorrectArguments
		if decode(&a) != nil {
			return nil, false, invalid
		}
		if a.Kind == domain.SoloKindTemporal || a.Temporal != nil {
			v, err := parseSoloTemporalCorrect(a)
			return v, false, err
		}
		if a.Kind == domain.SoloKindEvidenceAssessment || a.EvidenceAssessment != nil {
			v, err := parseSoloEvidenceAssessment(a)
			return v, false, err
		}
		if domain.SoloLedgerKind(a.Kind) {
			v, err := parseSoloLedgerCorrect(a)
			return v, false, err
		}
		if a.Knowledge != nil || a.KnowledgeAccept != nil || a.Contradiction != nil || a.Selection != nil || a.SourceLifecycle != nil {
			return nil, false, invalid
		}
		switch {
		case a.Kind == "value" && a.Value != nil && a.Assertion == nil && a.Supersession == nil:
			if domain.ValidateSoloID(a.Value.ObjectID) != nil {
				return nil, false, invalid
			}
			v, err := domain.NormalizeValueRevision(*a.Value)
			if err != nil {
				return nil, false, err
			}
			a.Value = &v
		case a.Kind == "supersession" && a.Supersession != nil && a.Value == nil && a.Assertion == nil:
			if domain.ValidateSoloID(a.Supersession.CommandID) != nil || domain.ValidateSoloID(a.Supersession.OldID) != nil || domain.ValidateSoloID(a.Supersession.NewID) != nil {
				return nil, false, invalid
			}
			v, err := domain.NormalizeSupersession(*a.Supersession)
			if err != nil {
				return nil, false, err
			}
			a.Supersession = &v
		case a.Kind == "assertion" && a.Assertion != nil && a.Value == nil && a.Supersession == nil:
			v := a.Assertion
			byEvent := v.AssertionID == "" && soloSourceNamespace.MatchString(v.Source) && soloText(v.EventID, 128) && v.EventID != ""
			byID := v.AddressedByID() && domain.ValidateSoloID(v.AssertionID) == nil
			if !byEvent && !byID || v.ExpectedVersion < 1 || v.ExpectedVersion >= 1024 ||
				v.Status != "proposed" && v.Status != "accepted" || v.Status == "proposed" && (v.Interpretation == "" || !soloText(v.Interpretation, 32768) || v.AcknowledgeProtectedChanges) || v.Status == "accepted" && v.Interpretation != "" {
				return nil, false, invalid
			}
		default:
			return nil, false, invalid
		}
		return a, false, nil
	}
	return nil, false, domain.Invalid("unsupported Solo operation")
}
