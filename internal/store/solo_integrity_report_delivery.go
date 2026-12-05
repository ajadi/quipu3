package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// Cursors name a position in an authenticated chain; they grant no authority.
type soloIntegrityReportCursor struct {
	Job     string `json:"job"`
	Witness string `json:"witness"`
	Tail    string `json:"tail"`
	Offset  int64  `json:"offset"`
}

func (s *Store) soloIntegrityReportDecode(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, id string, value any) error {
	var epoch, size int64
	err := tx.QueryRowContext(ctx, `SELECT p.policy_epoch,length(CAST(p.content AS BLOB)) FROM solo_payloads p JOIN solo_payload_seals z USING(payload_id) WHERE p.payload_id=? AND p.core_id=? AND p.principal=? AND p.project_scope=? AND z.source_count=0 AND NOT EXISTS(SELECT 1 FROM solo_payload_sources x WHERE x.payload_id=p.payload_id)`, id, s.identity, owner.principal, owner.selector.CurrentProject).Scan(&epoch, &size)
	if err != nil || epoch < 1 || size < 1 || size > 65536 {
		return soloIntegritySafeWorkError(ctx, err, soloIntegrityJobFailure())
	}
	owner.epoch = epoch
	return s.soloWithdrawalDecode(ctx, tx, owner, id, value)
}

func (s *Store) soloIntegrityReportCommand(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, command, operation, result string, request any) error {
	var malformed bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_commands c JOIN solo_command_steps z USING(command_id) WHERE c.command_id=? AND (length(CAST(c.request_payload_id AS BLOB))<>36 OR length(CAST(c.request_digest AS BLOB))<>64 OR length(CAST(z.step_digest AS BLOB))<>64 OR length(CAST(z.result_payload_id AS BLOB))<>36 OR length(CAST(z.postcondition_payload_id AS BLOB))<>36))`, command).Scan(&malformed); err != nil {
		return err
	}
	if malformed {
		return soloIntegrityJobFailure()
	}
	var requestID, digest, hash string
	var epoch, at int64
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT c.request_payload_id,c.request_digest,z.step_digest,z.policy_epoch,z.occurred_at,
 EXISTS(SELECT 1 FROM solo_command_initial_steps i WHERE i.command_id=c.command_id AND i.step=1)
 FROM solo_commands c JOIN solo_command_steps z USING(command_id) JOIN solo_payloads rp ON rp.payload_id=c.request_payload_id JOIN solo_payloads receipt ON receipt.payload_id=z.result_payload_id
 WHERE c.command_id=? AND c.operation=? AND c.core_id=? AND c.principal=? AND c.binding_kind='local' AND c.binding_id=? AND c.project_scope=?
 AND c.preview_id IS NULL AND c.grant_id IS NULL AND c.grant_revision IS NULL AND c.request_digest=rp.content_digest AND rp.policy_epoch=c.policy_epoch
 AND z.step=1 AND z.previous_digest IS NULL AND z.state='complete' AND z.next_effect_ordinal=1 AND z.policy_epoch=c.policy_epoch AND z.occurred_at>=c.admitted_at
 AND z.postcondition_payload_id=? AND z.result_payload_id=? AND receipt.policy_epoch=c.policy_epoch
 AND NOT EXISTS(SELECT 1 FROM solo_command_steps t WHERE t.command_id=c.command_id AND t.step<>1)`, command, operation, s.identity, owner.principal, owner.binding, owner.selector.CurrentProject, result, result).Scan(&requestID, &digest, &hash, &epoch, &at, &valid)
	if err != nil || !valid {
		return soloIntegritySafeWorkError(ctx, err, soloIntegrityJobFailure())
	}
	var body json.RawMessage
	if err = s.soloIntegrityReportDecode(ctx, tx, owner, requestID, &body); err != nil {
		return err
	}
	expected, err := json.Marshal(request)
	if err != nil || !soloIntegrityHex(digest) || soloDigest(body) != soloDigest(expected) {
		return soloIntegritySafeWorkError(ctx, err, soloIntegrityJobFailure())
	}
	raw, _ := json.Marshal(soloIntegrityCommandStep(command, result, epoch, at))
	if soloDigest(raw) != hash {
		return soloIntegrityJobFailure()
	}
	return nil
}

// Authenticate every retained page, including pages outside the requested slice.
// Only limit+1 findings remain in memory; a changing tail invalidates cursors.
func (s *Store) soloIntegrityReportPage(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, witness soloIntegrityJobWitness, args domain.SoloReportArguments) (domain.SoloIntegrityReportPage, error) {
	b, err := s.newSoloIntegrityReportBuilder(ctx, tx, witness, args)
	if err != nil {
		return b.out, err
	}
	for !b.done {
		if err = b.step(ctx, tx, owner, 4096); err != nil {
			return b.out, err
		}
	}
	return b.finish()
}

// soloIntegrityReportBuilder authenticates a report chain a bounded number of
// steps at a time. Its state is plain values and owned slices, so a unit
// checkpoint restores it exactly.
type soloIntegrityReportBuilder struct {
	s            *Store
	witness      soloIntegrityJobWitness
	args         domain.SoloReportArguments
	out          domain.SoloIntegrityReportPage
	position     soloIntegrityReportCursor
	latest       soloIntegrityJobPage
	previous     string
	cursor       SoloIntegrityScanCursor
	findingsSeen int64
	n            int
	done         bool
}

func (s *Store) newSoloIntegrityReportBuilder(ctx context.Context, tx *sql.Tx, witness soloIntegrityJobWitness, args domain.SoloReportArguments) (*soloIntegrityReportBuilder, error) {
	b := &soloIntegrityReportBuilder{s: s, witness: witness, args: args, cursor: witness.Snapshot.Cursor}
	b.out = domain.SoloIntegrityReportPage{Version: "solo-integrity-report/v1", JobID: args.JobID, Witness: domain.SoloIntegrityWitness{ArtifactID: witness.ArtifactID, WitnessDigest: witness.WitnessDigest, SHA256: witness.Snapshot.SHA256, Bytes: witness.Snapshot.Bytes, CoreID: witness.Snapshot.CoreID, SchemaVersion: witness.Snapshot.SchemaVersion}, State: "incomplete", Completed: []string{}, Pending: soloIntegrityUnion(soloIntegrityPhases, soloIntegrityPending), Findings: []domain.SoloIntegrityFinding{}}
	if witness.Resume != nil {
		b.out.Unproven = soloIntegrityUnprovenList(witness.Resume.Receipt.Unproven)
	}
	var total int
	var malformed bool
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(command_id AS BLOB))<>36 OR length(CAST(step_digest AS BLOB))<>64 OR (previous_digest IS NOT NULL AND length(CAST(previous_digest AS BLOB))<>64) OR length(CAST(subsystem AS BLOB))>128 OR length(CAST(range_payload_id AS BLOB))<>36 OR length(CAST(findings_payload_id AS BLOB))<>36 OR length(CAST(state AS BLOB))>16),0) FROM solo_integrity_steps WHERE job_id=?`, args.JobID).Scan(&total, &malformed); err != nil {
		return b, err
	}
	if malformed {
		return b, soloIntegrityJobFailure()
	}
	if total > 4096 {
		return b, domain.Fail("backpressure", "report chain exceeds bounded work")
	}
	b.position = soloIntegrityReportCursor{Job: args.JobID, Witness: witness.WitnessDigest}
	if args.Cursor != "" {
		if len(args.Cursor) > 2048 {
			return b, soloIntegrityJobFailure()
		}
		raw, err := base64.RawURLEncoding.DecodeString(args.Cursor)
		if err != nil || soloCompensationDecode(raw, &b.position) != nil || b.position.Job != args.JobID || b.position.Witness != witness.WitnessDigest || !soloIntegrityHex(b.position.Tail) || b.position.Offset < 1 || b.position.Offset > 4096*64 {
			return b, soloIntegritySafeWorkError(ctx, err, soloIntegrityJobFailure())
		}
	}
	return b, nil
}

func (b *soloIntegrityReportBuilder) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	saved := *b
	saved.out.Findings = slices.Clone(b.out.Findings)
	saved.latest.Completed = slices.Clone(b.latest.Completed)
	saved.latest.Pending = slices.Clone(b.latest.Pending)
	saved.latest.Findings = slices.Clone(b.latest.Findings)
	cp.add(func() { *b = saved }, nil)
}

// step authenticates at most limit further chain steps.
func (b *soloIntegrityReportBuilder) step(ctx context.Context, tx *sql.Tx, owner soloIntakeAdmission, limit int) error {
	s, args, witness := b.s, b.args, b.witness
	for taken := 0; taken < limit; taken++ {
		if err := soloIntegrityContextError(ctx); err != nil {
			return err
		}
		var step, at int64
		var command, hash, subsystem, rangeID, findingsID, state string
		var prior sql.NullString
		var count int
		err := tx.QueryRowContext(ctx, `SELECT step,command_id,previous_digest,step_digest,subsystem,range_payload_id,scanned_count,findings_payload_id,state,occurred_at FROM solo_integrity_steps WHERE job_id=? AND step>? ORDER BY step LIMIT 1`, args.JobID, b.latest.Step).Scan(&step, &command, &prior, &hash, &subsystem, &rangeID, &count, &findingsID, &state, &at)
		if errors.Is(err, sql.ErrNoRows) {
			b.done = true
			return nil
		}
		if err != nil {
			return err
		}
		if b.n >= 4096 {
			return domain.Fail("backpressure", "report chain exceeds bounded work")
		}
		var page soloIntegrityJobPage
		var findings []SoloIntegrityFinding
		if err = s.soloIntegrityReportDecode(ctx, tx, owner, rangeID, &page); err == nil {
			err = s.soloIntegrityReportDecode(ctx, tx, owner, findingsID, &findings)
		}
		if err != nil {
			return err
		}
		cursor := b.cursor
		raw, _ := json.Marshal(soloIntegrityPageRow(args.JobID, step, command, prior, subsystem, rangeID, count, findingsID, state, at))
		if step != b.latest.Step+1 || prior.String != b.previous || prior.Valid != (step > 1) || soloDigest(raw) != hash || page.JobID != args.JobID || page.CommandID != command || page.Step != step || page.WitnessDigest != witness.WitnessDigest || page.Before != cursor || page.CheckedRows != count || page.State != state || !reflect.DeepEqual(page.Findings, findings) || soloIntegritySubsystem(cursor.Phase) != subsystem {
			return soloIntegrityJobFailure()
		}
		if err = soloIntegrityValidateRetainedPage(cursor, page); err != nil {
			return err
		}
		if err = s.soloIntegrityReportCommand(ctx, tx, owner, command, "integrity.step", rangeID, map[string]any{"job_id": args.JobID, "before": cursor, "witness_digest": witness.WitnessDigest}); err != nil {
			return err
		}
		if b.latest.Step > 0 && (b.latest.State != "incomplete" || b.latest.Next == nil) {
			return soloIntegrityJobFailure()
		}
		// The same retained-chain rule as job load: coverage only grows, and a
		// mandatory caveat leaves Pending only once its own proof completed.
		if err = soloIntegrityCoverageTransitionMode(b.latest, page, true); err != nil {
			return err
		}
		for _, f := range findings {
			if b.findingsSeen >= b.position.Offset && len(b.out.Findings) < args.Limit+1 {
				b.out.Findings = append(b.out.Findings, domain.SoloIntegrityFinding{Code: f.Code, Row: f.Row})
			}
			b.findingsSeen++
		}
		b.previous, b.latest = hash, page
		if page.Next != nil {
			b.cursor = *page.Next
		}
		b.n++
	}
	return nil
}

// finish assembles the page from a completed walk; it reads nothing.
func (b *soloIntegrityReportBuilder) finish() (domain.SoloIntegrityReportPage, error) {
	out, position, args := b.out, b.position, b.args
	out.Findings = slices.Clone(b.out.Findings)
	if !b.done {
		return out, soloIntegrityJobFailure()
	}
	if args.Cursor != "" && (position.Tail != b.previous || position.Offset >= b.findingsSeen) {
		return out, domain.Fail("conflict", "report cursor no longer names this chain")
	}
	if b.latest.Step > 0 {
		out.State = b.latest.State
		out.Completed = slices.Clone(b.latest.Completed)
		out.Pending = slices.Clone(b.latest.Pending)
	}
	if len(out.Findings) > args.Limit {
		out.Findings = out.Findings[:args.Limit]
		position.Tail = b.previous
		position.Offset += int64(args.Limit)
		raw, _ := json.Marshal(position)
		out.NextCursor = base64.RawURLEncoding.EncodeToString(raw)
	}
	return out, nil
}

// soloReportBudget runs one report verification in bounded units. Each unit
// re-enters the verification, skips the rows earlier admitted units already
// verified (their decisions are registered and re-proved at every
// re-admission, and the observer's detector proves the store unchanged), and
// verifies at most limit more before yielding.
type soloReportBudget struct {
	done, limit, seen, verified int
	// Test-only observation of the exact successful budget-yield boundary.
	beforeYield func()
}

var errSoloReportYield = errors.New("report verification unit yielded")

type soloReportBudgetKey struct{}

func soloReportBudgetFrom(ctx context.Context) *soloReportBudget {
	b, _ := ctx.Value(soloReportBudgetKey{}).(*soloReportBudget)
	return b
}

// take reports whether the next row is verified in this unit; it yields once
// this unit's share is verified. Without a budget every row is verified.
func (b *soloReportBudget) take() (bool, error) {
	if b == nil {
		return true, nil
	}
	b.seen++
	if b.seen <= b.done {
		return false, nil
	}
	if b.verified == b.limit {
		if b.beforeYield != nil {
			b.beforeYield()
		}
		return false, errSoloReportYield
	}
	b.verified++
	return true, nil
}

func (b *soloReportBudget) unitCheckpoint(cp *soloIntegrityCheckpoint) {
	saved := *b
	cp.add(func() { *b = saved }, nil)
}

// Rows verified, and chain steps authenticated, per report unit.
const soloIntegrityReportUnitRows = 32

func (s *Store) DeliverSoloIntegrityReport(ctx context.Context, principal, binding string, selector scopepolicy.Selector, args domain.SoloReportArguments, current func(context.Context, string) error, publish func(context.Context, domain.SoloIntegrityReportPage) error) (err error) {
	if s == nil || current == nil || publish == nil || domain.ValidateSoloID(args.JobID) != nil || args.Limit < 1 || args.Limit > 64 || len(args.Cursor) > 2048 || !scopepolicy.Text(principal) || !scopepolicy.Text(binding) {
		return soloIntegrityJobFailure()
	}
	cfg, err := s.soloIntegrityDeliverySettings()
	if err != nil {
		return err
	}
	// The first admission identifies the sealed job and reads no artifact.
	var owner soloIntakeAdmission
	var witness soloIntegrityJobWitness
	if err = s.soloIntegrityReportAdmission(ctx, principal, binding, selector, args.JobID, current, func(ctx context.Context, read *leaseTransaction, o soloIntakeAdmission) error {
		owner = o
		witness, err = s.soloIntegrityReportIdentity(ctx, read.tx, o, args.JobID, "")
		return err
	}); err != nil {
		return err
	}
	// Every later phase runs on one read-only observer operation: bounded
	// units, each with a live owner sample, fresh decisions when due (every
	// used key re-resolved) and a store proven unchanged since the observer's
	// first unit. A unit outlasting its decision is restored and redone; no
	// phase is limited by one decision lifetime.
	observer, err := s.openSoloIntegrityObserver(ctx, owner, soloIntegrityDeliveryCurrent(owner, current))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, observer.close()) }()
	// Copying and hashing the sealed artifact into the report's private image
	// touches only private files, so no transaction or gate is held: the
	// observer renews the read authority over it.
	artifact, err := soloIntegrityRenewing(ctx, observer, args.JobID, func(work context.Context) (*soloIntegrityReportArtifact, error) {
		return soloIntegrityReportOpenArtifact(work, cfg.artifacts, witness)
	}, func(artifact *soloIntegrityReportArtifact) error { return artifact.close() })
	if err != nil {
		return errors.Join(err, artifact.close())
	}
	defer func() { err = errors.Join(err, artifact.close()) }()
	read := func(save func(*soloIntegrityCheckpoint), body func(context.Context) error) error {
		return observer.unit(ctx, soloIntegrityUnitRead, save, body)
	}
	same := func(ctx context.Context) error {
		again, err := s.soloIntegrityReportIdentity(ctx, observer.lease.tx, observer.fresh, args.JobID, "")
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(again, witness) || observer.fresh.id != owner.id {
			return soloIntegrityStoreChanged()
		}
		return nil
	}
	if err = read(nil, func(ctx context.Context) error {
		if err := same(ctx); err != nil {
			return err
		}
		// This private transaction outlives the unit; only the actual caller
		// may end it. Its later statements still use each unit's SQL context.
		return s.soloIntegrityReportAttachOpen(soloIntegrityCallerContext(ctx), artifact)
	}); err != nil {
		return err
	}
	// Verification of every retained source and atom, a bounded share per unit.
	budget := &soloReportBudget{limit: soloIntegrityReportUnitRows}
	for verified := false; !verified; {
		if err = read(budget.unitCheckpoint, func(ctx context.Context) error {
			budget.seen, budget.verified = 0, 0
			expires, e := s.soloIntegrityReportAttachVerify(context.WithValue(ctx, soloReportBudgetKey{}, budget), observer.lease.tx, observer.fresh, artifact, true)
			if !expires.IsZero() {
				if err := observer.narrowExpiry(expires); err != nil {
					// A completed source phase can be followed by a deadline or
					// successful budget yield in the atom phase. Only an
					// independently confirmed internal lapse, with the real
					// caller still live, permits discarding that control result.
					classified := soloIntegrityWorkError(ctx, e)
					if soloIntegrityLapsed(err) && leaseParentError(soloIntegrityCallerContext(ctx)) == nil && (e == nil || soloIntegrityLapsed(classified) || e == errSoloReportYield && budget.verified > 0) {
						return err
					}
					return errors.Join(classified, err)
				}
			}
			e = soloIntegrityWorkError(ctx, e)
			switch {
			case e == errSoloReportYield && budget.verified > 0:
				budget.done += budget.verified
				return nil
			case e != nil:
				return e
			}
			verified = true
			return nil
		}); err != nil {
			return err
		}
	}
	// The private image is no longer queried. Retire its SQL owner before
	// building/publishing; descriptors and authority fences remain live.
	if err = artifact.retireSQL(); err != nil {
		return err
	}

	// The retained chain, a bounded number of steps per unit.
	var builder *soloIntegrityReportBuilder
	if err = read(nil, func(ctx context.Context) (err error) {
		builder, err = s.newSoloIntegrityReportBuilder(ctx, observer.lease.tx, witness, args)
		return err
	}); err != nil {
		return err
	}
	for !builder.done {
		if err = read(builder.unitCheckpoint, func(ctx context.Context) error {
			return builder.step(ctx, observer.lease.tx, observer.fresh, soloIntegrityReportUnitRows)
		}); err != nil {
			return err
		}
	}
	page, err := builder.finish()
	if err != nil {
		return err
	}
	// Publication is one bounded unit under freshly re-proved decisions: the
	// sealed identity again, the artifact unchanged, the live owner, then the
	// sink. A page once handed to the sink is never redone.
	observer.renew = true
	return read(nil, func(ctx context.Context) error {
		if err := same(ctx); err != nil {
			return err
		}
		if err := artifact.fence(ctx); err != nil {
			return err
		}
		if err := current(ctx, principal); err != nil {
			return err
		}
		if err := observer.lease.check(); err != nil {
			return err
		}
		work, cancel := observer.lease.deadlineContext(ctx)
		defer cancel()
		err := publish(work, page)
		observer.committed = true
		observer.lease.unitCancellation.committed()
		if err != nil {
			return soloIntegrityPublished(err)
		}
		if err = current(ctx, principal); err != nil {
			return soloIntegrityPublished(err)
		}
		if err = artifact.fence(ctx); err != nil {
			return soloIntegrityPublished(err)
		}
		return soloIntegrityPublished(observer.lease.check())
	})
}

// soloIntegrityPublished makes a result after publication definitive: an
// expiry discovered after the sink ran refuses the delivery and is never
// restored, because the page cannot be withdrawn.
func soloIntegrityPublished(err error) error {
	if err != nil && soloIntegrityLapsed(err) {
		return domain.Fail("policy_rejected", "authorization lease expired before commit acknowledgement")
	}
	return err
}

// soloIntegrityReportAdmission admits one report phase in its own read lease:
// the live owner, the exact selected session, a fresh read decision, then use.
// It holds the authority gate only for that phase.
func (s *Store) soloIntegrityReportAdmission(ctx context.Context, principal, binding string, selector scopepolicy.Selector, job string, current func(context.Context, string) error, use func(context.Context, *leaseTransaction, soloIntakeAdmission) error) (err error) {
	if err = current(ctx, principal); err != nil {
		return err
	}
	if err = s.lockClientReadAuthority(ctx); err != nil {
		return err
	}
	defer s.authority.RUnlock()
	read, err := s.beginLeaseReadTransaction(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, read.close()) }()
	if err = soloIntegrityResumeSchema(ctx, read.tx); err != nil {
		return err
	}
	if err = soloOwnerControlBounds(ctx, read.tx); err != nil {
		return err
	}
	cfg, err := s.soloIntegrityDeliverySettings()
	if err != nil {
		return err
	}
	predicate := `core_id=? AND principal=? AND binding_kind='local' AND binding_id=? AND project_scope=?`
	values := []any{s.identity, principal, binding, selector.CurrentProject}
	if selected := cfg.sessions[soloIntegrityDeliveryBinding{principal, binding, selector.CurrentProject}]; selected != "" {
		predicate += ` AND session_id=?`
		values = append(values, selected)
	}
	var count, size int64
	if err = read.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(CAST(session_id AS BLOB))),0) FROM solo_sessions WHERE `+predicate, values...).Scan(&count, &size); err != nil {
		return err
	}
	if count != 1 || size != 36 {
		return soloIntegrityJobFailure()
	}
	owner := soloIntakeAdmission{principal: principal, binding: binding, selector: selector}
	owner.selector.RelatedScopes = slices.Clone(selector.RelatedScopes)
	if err = read.tx.QueryRowContext(ctx, `SELECT session_id FROM solo_sessions WHERE `+predicate, values...).Scan(&owner.id); err != nil {
		return err
	}
	if domain.ValidateSoloID(owner.id) != nil {
		return soloIntegrityJobFailure()
	}
	if err = s.soloIntegrityReportPrepare(ctx, read.tx, &owner); err != nil {
		return err
	}
	ctx, err = read.arm(owner.expiresAt)
	if err != nil {
		return err
	}
	return use(ctx, read, owner)
}

// Reports disclose retained findings without admitting new receipts. GET and
// the resolver's source HISTORY authority suffice; WRITE is not a read gate.
func (s *Store) soloIntegrityReportPrepare(ctx context.Context, tx *sql.Tx, owner *soloIntakeAdmission) error {
	snapshot, err := s.authorizationRootSnapshot(ctx, tx)
	if err != nil {
		return err
	}
	now := soloAuthorityNow(ctx)
	decision, err := snapshot.Resolve(owner.principal, &owner.selector, "get", now)
	if err != nil {
		return err
	}
	if _, ok := decision.Grants[owner.selector.CurrentProject]; !ok || !now.Before(decision.ExpiresAt) {
		return domain.Fail("policy_rejected", "Solo report authority is unavailable")
	}
	owner.kind, owner.epoch, owner.expiresAt = "local", decision.Epoch, decision.ExpiresAt
	return soloIntegrityContextError(ctx)
}
