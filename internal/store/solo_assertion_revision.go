package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// soloAssertionImage retains the exact canonical head and version, including
// nullable acceptance attribution. It does not turn a proposal into truth.
type soloAssertionImage struct {
	AssertionID    string          `json:"assertion_id"`
	Version        int             `json:"version"`
	EvidenceID     string          `json:"evidence_id"`
	Supporting     json.RawMessage `json:"supporting_roots"`
	Opposing       json.RawMessage `json:"opposing_roots"`
	Parent         sql.NullInt64   `json:"parent_version"`
	Status         string          `json:"status"`
	Interpretation string          `json:"interpretation"`
	AcceptedBy     sql.NullString  `json:"accepted_by"`
	AcceptedAt     sql.NullInt64   `json:"accepted_at"`
	CreatedAt      int64           `json:"created_at"`
}

func readSoloAssertionImage(ctx context.Context, tx *sql.Tx, id string) (soloAssertionImage, error) {
	var v soloAssertionImage
	var supporting, opposing string
	err := tx.QueryRowContext(ctx, `SELECT a.assertion_id,a.current_version,v.evidence_id,v.supporting_roots,v.opposing_roots,v.parent_version,v.status,v.interpretation,v.accepted_by,v.accepted_at,v.created_at FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version WHERE a.assertion_id=?`, id).Scan(&v.AssertionID, &v.Version, &v.EvidenceID, &supporting, &opposing, &v.Parent, &v.Status, &v.Interpretation, &v.AcceptedBy, &v.AcceptedAt, &v.CreatedAt)
	v.Supporting, v.Opposing = json.RawMessage(supporting), json.RawMessage(opposing)
	return v, err
}

// validSoloAssertionAddress accepts exactly one address form: the current
// intake event (source and event ID), or the Assertion ID alone.
func validSoloAssertionAddress(r domain.SoloAssertionRevision) bool {
	if r.AssertionID != "" {
		return r.AddressedByID() && domain.ValidateSoloID(r.AssertionID) == nil
	}
	return ValidIntakeNamespace(r.Source) && scopepolicy.Text(r.EventID) && len(r.EventID) <= 128
}

// soloAssertionEvent resolves an Assertion ID to the intake event that is the
// evidence of its current version: the same source and event ID a caller of
// the event form must name for that version. It reads metadata only; the
// revision then proves authority exactly as for the event form, and a missing
// or unresolvable ID is refused like an unknown event.
func soloAssertionEvent(ctx context.Context, tx *sql.Tx, id string) (string, string, error) {
	var source, event string
	if err := tx.QueryRowContext(ctx, `SELECT i.source_namespace,i.event_id FROM assertions a JOIN assertion_versions head ON head.assertion_id=a.assertion_id AND head.version=a.current_version JOIN intake_events i ON i.receipt_id=head.evidence_id WHERE a.assertion_id=?`, id).Scan(&source, &event); err != nil || !ValidIntakeNamespace(source) {
		return "", "", provenanceNotFound()
	}
	return source, event, nil
}

// reviseAssertionSoloUsing is called with authenticated composition and the
// caller's authority lock/TX. An operations credential never supplies ownership.
// request is the caller's act as recorded; target is the same act with the
// event address resolved, and only target reaches the canonical writer.
func (s *Store) reviseAssertionSoloUsing(ctx context.Context, tx *sql.Tx, request domain.SoloAssertionRevision, originalID string, binding soloIntakeAdmission, owner erasureOwner, admission scopepolicy.Admission) (int, error) {
	if admission == nil || domain.ValidateSoloID(originalID) != nil || !validSoloAssertionAddress(request) || request.ExpectedVersion < 1 || request.ExpectedVersion >= 1024 || request.Status != "proposed" && request.Status != "accepted" || request.Status == "proposed" && (request.Interpretation == "" || len(request.Interpretation) > 32768 || request.AcknowledgeProtectedChanges) || request.Status == "accepted" && request.Interpretation != "" {
		return 0, domain.Invalid("invalid Solo Assertion revision")
	}
	if err := binding.prepare(ctx, s, tx); err != nil {
		return 0, err
	}
	target := request
	if request.AddressedByID() {
		var err error
		if target.Source, target.EventID, err = soloAssertionEvent(ctx, tx, request.AssertionID); err != nil {
			return 0, err
		}
		target.AssertionID = ""
	}
	original := binding
	expectedHead := request.ExpectedVersion
	var id string
	if err := tx.QueryRowContext(ctx, `SELECT v.assertion_id FROM intake_events i JOIN assertion_versions v ON v.evidence_id=i.receipt_id JOIN assertions a ON a.assertion_id=v.assertion_id JOIN assertion_versions head ON head.assertion_id=a.assertion_id AND head.version=a.current_version WHERE i.source_namespace=? AND i.event_id=? AND head.evidence_id=i.receipt_id ORDER BY v.version DESC LIMIT 1`, target.Source, target.EventID).Scan(&id); err != nil {
		return 0, provenanceNotFound()
	}
	if request.AddressedByID() && id != request.AssertionID {
		return 0, provenanceNotFound()
	}
	// Resolve every retained ancestry evidence before reading content. Client
	// resolution stays within the original single project even for an owner.
	fence := func() error {
		fresh := original
		if err := fresh.prepare(ctx, s, tx); err != nil {
			return err
		}
		if fresh.principal != original.principal || fresh.kind != original.kind || fresh.binding != original.binding || fresh.epoch != original.epoch || !reflect.DeepEqual(fresh.grant, original.grant) {
			return domain.Fail("policy_rejected", "assertion Solo original authority changed")
		}
		if request.Status == "accepted" {
			if owner == nil {
				return domain.Fail("policy_rejected", "explicit acceptance requires trusted owner authority")
			}
			if err := owner(ctx, original.principal); err != nil {
				return err
			}
		}
		var currentEvidence string
		var currentVersion int
		if err := tx.QueryRowContext(ctx, `SELECT a.current_version,v.evidence_id FROM assertions a JOIN assertion_versions v ON v.assertion_id=a.assertion_id AND v.version=a.current_version WHERE a.assertion_id=?`, id).Scan(&currentVersion, &currentEvidence); err != nil {
			return err
		}
		if currentVersion != expectedHead {
			return domain.Fail("conflict", "Assertion version changed")
		}
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT v.evidence_id,e.memberships FROM assertion_versions v JOIN evidence_records e ON e.evidence_id=v.evidence_id WHERE v.assertion_id=?`, id)
		if err != nil {
			return err
		}
		type evidence struct{ id, scopes string }
		var roots []evidence
		for rows.Next() {
			var r evidence
			if err = rows.Scan(&r.id, &r.scopes); err != nil {
				rows.Close()
				return err
			}
			roots = append(roots, r)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if len(roots) == 0 || len(roots) > 127 {
			return domain.Fail("policy_rejected", "assertion Solo source closure unavailable")
		}
		for _, r := range roots {
			assertion, _, e := soloMemoryEvidence(ctx, tx, r.id)
			if e != nil {
				return e
			}
			if assertion != id {
				return domain.Fail("integrity_failure", "assertion Solo evidence binding differs")
			}
			if err = erasureIdentityAvailable(ctx, tx, "evidence", r.id); err != nil {
				return err
			}
			snapshot, e := s.provenanceSnapshot(ctx, tx, r.id, r.scopes)
			if e != nil {
				return e
			}
			for _, op := range []string{"get", "write"} {
				if op == "write" && r.id != currentEvidence { // Ancestry requires reads; only the current evidence supplies write authority.
					continue
				}
				var d scopepolicy.Decision
				if original.kind == "client" {
					d, e = snapshot.ResolveProjectOnly(original.principal, &original.selector, op, time.Now().UTC())
				} else {
					d, e = snapshot.Resolve(original.principal, &original.selector, op, time.Now().UTC())
				}
				if e != nil {
					return e
				}
				p, ok := d.Permissions[r.id]
				if !ok || p.ProvenanceState != "available" || len(p.Witnesses) == 0 {
					return provenanceNotFound()
				}
			}
		}
		return ctx.Err()
	}
	guarded := scopepolicy.Admission(func(c context.Context, raw json.RawMessage) error {
		if err := fence(); err != nil {
			return err
		}
		if err := admitAuthorization(c, admission, raw); err != nil {
			return err
		}
		return fence()
	})
	if err := fence(); err != nil {
		return 0, err
	}
	before, err := readSoloAssertionImage(ctx, tx, id)
	if err != nil {
		return 0, err
	}
	if before.Version != request.ExpectedVersion {
		return 0, domain.Fail("conflict", "Assertion version changed")
	}
	// Accepting an interpretation whose protected-condition report against its
	// note is not empty is an explicit act (SOLO-05). Checked after the full
	// authority fence; the refusal names classes, never content.
	if request.Status == "accepted" {
		changes, err := soloAssertionProtected(ctx, tx, id, before.Version)
		if err != nil {
			return 0, err
		}
		if len(changes) > 0 && !request.AcknowledgeProtectedChanges {
			return 0, domain.Fail("conflict", "accepting this interpretation requires acknowledge_protected_changes; flagged classes: "+strings.Join(domain.ProtectedClasses(changes), ","))
		}
	}
	ref, err := soloApplyTarget(ctx, tx, domain.SoloTarget{Kind: "assertion", ID: id}, guarded)
	if err != nil {
		return 0, err
	}
	// Each exact ancestor maps its evidence through erasure sourceFrom. New
	// request/after material gets privacy only, never invented support.
	var sources []soloPayloadSource
	for v := 1; v <= before.Version; v++ {
		sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: int64(v), Role: "privacy"})
	}
	sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: int64(before.Version), Role: "support"})
	_, evidenceVersion, err := soloMemoryEvidence(ctx, tx, before.EvidenceID)
	if err != nil {
		return 0, err
	}
	if evidenceVersion != int64(before.Version) {
		sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: evidenceVersion, Role: "support"})
	}
	if len(sources) > 254 {
		return 0, domain.Fail("policy_rejected", "assertion Solo source closure exceeds bound")
	}
	sources = append(sources, soloPayloadSource{TargetRefID: ref, Revision: int64(before.Version + 1), Role: "privacy"})
	work, err := enrollSoloDirect(ctx, s, tx, binding, originalID, request, sources, guarded)
	if err != nil {
		return 0, err
	}
	version, err := s.reviseAssertionUsing(ctx, tx, binding.principal, &binding.selector, target.Source, target.EventID, target.ExpectedVersion, target.Interpretation, target.Status, guarded)
	if err != nil {
		return 0, err
	}
	if version != request.ExpectedVersion+1 {
		return 0, domain.Fail("integrity_failure", "assertion Solo unexpected canonical receipt")
	}
	expectedHead = version
	after, err := readSoloAssertionImage(ctx, tx, id)
	if err != nil {
		return 0, err
	}
	if after.Version != version {
		return 0, domain.Fail("integrity_failure", "assertion Solo canonical version unavailable")
	}
	fields := []string{"assertion.current_version", "assertion.version"}
	if before.Parent != after.Parent {
		fields = append(fields, "assertion.parent_version")
	}
	if before.CreatedAt != after.CreatedAt {
		fields = append(fields, "assertion.created_at")
	}
	if before.Interpretation != after.Interpretation {
		fields = append(fields, "assertion.interpretation")
	}
	if before.Status != after.Status {
		fields = append(fields, "assertion.status")
	}
	if before.AcceptedBy != after.AcceptedBy {
		fields = append(fields, "assertion.accepted_by")
	}
	if before.AcceptedAt != after.AcceptedAt {
		fields = append(fields, "assertion.accepted_at")
	}
	slices.Sort(fields)
	m := soloApplyContext{AdmissionID: work.AdmissionID, SessionID: work.SessionID, Core: s.identity, Principal: binding.principal, Project: binding.selector.CurrentProject, WorkDigest: work.Digest, OriginKind: "direct", OriginID: originalID, Consumer: "direct", Epoch: binding.epoch, OriginRevision: 1, Admission: admission, Fence: fence}
	at := time.Now().UTC()
	if err = recordSoloApplyEffect(ctx, tx, m, "field", ref, int64(version), fields, before, after, sources, at); err != nil {
		return 0, err
	}
	if err = completeSoloApply(ctx, tx, m, map[string]any{"assertion_id": id, "version": version}, sources, at); err != nil {
		return 0, err
	}
	return version, fence()
}
