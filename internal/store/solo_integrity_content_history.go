package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// This descriptor covers only terminal, finding-free local integrity job
// graphs (integrity.start/integrity.step) of the current owner and the
// identity-only restore.preview graphs bound to those jobs. It authorizes
// copying their immutable metadata rows. It is not a job admission, artifact
// proof, restore capability, verdict about those jobs or proof of who produced
// them, and it never opens their artifacts.
type soloIntegrityContentHistory struct {
	Core, Schema, AtomSources, Digest      string
	Epoch, Jobs, Pages, Previews, Payloads int64
}

// One job header or one retained page is proven per Step, under the fences
// of the pinned source transaction. Only bounded scalars, one payload body at
// a time (at most 64 KiB) and the current job's last page are resident.
type soloIntegrityHistoryCursor struct {
	guard, parent           *soloIntegrityAtomSourceCursor
	sources                 soloIntegrityAtomSources
	preflight, done         bool
	jobs, pages, previews   int64
	provenJobs, provenPages int64
	provenPreviews          int64
	previewPhase            bool
	lastJob, lastPreview    string
	job                     string
	jobPages, page          int64
	epoch, created          int64
	witness                 soloIntegrityJobWitness
	cursor                  SoloIntegrityScanCursor
	latest                  soloIntegrityJobPage
	previous                string
	previousAt              int64
}

// Shapes this first slice does not prove are named before any body read.
func soloIntegrityHistoryUnsupported() error {
	return domain.Fail("not_available", "integrity.start does not yet support unfinished, finding-bearing, legacy or foreign integrity command history")
}

func soloIntegrityHistoryUnproved() error {
	return domain.Fail("not_available", "integrity command history proof is unavailable")
}

func (s *Store) beginSoloIntegrityContentHistory(ctx context.Context, atoms *soloIntegrityAtomSourceCursor) (*soloIntegrityHistoryCursor, error) {
	if s == nil || atoms == nil || atoms.store != s {
		return nil, sanitationUnavailable()
	}
	work := ctx
	sources, err := atoms.Finalize(work)
	if err != nil {
		return nil, err
	}
	guard := *atoms
	guard.digest = sha256.New()
	c := &soloIntegrityHistoryCursor{guard: &guard, parent: atoms, sources: sources}
	if err = c.fence(work); err != nil {
		return nil, guard.reject(err)
	}
	// Preserve the historical static-zero field in the hash, without returning
	// an expiry or using it for authority; live expiry belongs to the lease.
	identity := struct {
		soloIntegrityAtomSources
		ExpiresAt time.Time
	}{sources, time.Time{}}
	if err = guard.encode([]any{"solo-content-integrity-history/v2", identity, guard.owner.principal, guard.owner.binding, guard.owner.kind, guard.owner.selector.CurrentProject}); err != nil {
		return nil, guard.reject(err)
	}
	return c, nil
}

// The fence requires current project GET, and HISTORY once any job exists,
// before any history body is read and again after every step.
func (c *soloIntegrityHistoryCursor) fence(ctx context.Context) error {
	if c == nil || c.guard == nil || c.parent == nil || !soloIntegrityCatalogSameSource(c.parent, c.guard) {
		return sanitationUnavailable()
	}
	g := c.guard
	if err := soloOwnerControlBounds(ctx, g.lease.tx); err != nil {
		return err
	}
	if err := g.fence(ctx); err != nil {
		return err
	}
	if err := soloSessionControlBounds(ctx, g.lease.tx); err != nil {
		return err
	}
	snapshot, err := g.store.authorizationRootSnapshot(ctx, g.lease.tx)
	if err != nil {
		return err
	}
	operations := []string{"get"}
	if c.jobs > 0 {
		if g.owner.kind != "local" || g.owner.token != "" {
			return soloIntegrityHistoryUnsupported()
		}
		operations = append(operations, "history")
	}
	for _, operation := range operations {
		d, err := soloResolve(ctx, snapshot, soloVariantRoot, g.owner.principal, &g.owner.selector, operation, soloAuthorityNow(ctx), false)
		if err != nil {
			return err
		}
		if _, ok := d.Grants[g.owner.selector.CurrentProject]; !ok {
			return sanitationUnavailable()
		}
		if err = g.lease.narrowExpiry(d.ExpiresAt); err != nil {
			return err
		}
	}
	return nil
}

func (c *soloIntegrityHistoryCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, sanitationUnavailable()
	}
	work := ctx
	defer func() {
		if err != nil {
			done = false
			err = c.guard.reject(err)
		}
	}()
	if err = c.fence(work); err != nil {
		return false, err
	}
	if c.done {
		return true, nil
	}
	switch {
	case !c.preflight:
		if err = c.bounds(work); err == nil {
			c.preflight = true
			c.done = c.jobs == 0
		}
	case c.previewPhase:
		err = c.preview(work)
	case c.job == "":
		err = c.header(work)
	default:
		err = c.nextPage(work)
	}
	if err != nil {
		return false, err
	}
	if err = c.fence(work); err != nil {
		return false, err
	}
	return c.done, nil
}

// bounds proves the shape of every history row from native scalars alone.
func (c *soloIntegrityHistoryCursor) bounds(ctx context.Context) error {
	g := c.guard
	count := func(query string, args ...any) (int64, error) {
		var n int64
		err := g.lease.tx.QueryRowContext(ctx, query, args...).Scan(&n)
		return n, err
	}
	var err error
	if c.jobs, err = count(`SELECT count(*) FROM solo_integrity_jobs`); err != nil {
		return err
	}
	if c.pages, err = count(`SELECT count(*) FROM solo_integrity_steps`); err != nil {
		return err
	}
	starts, err := count(`SELECT count(*) FROM solo_commands WHERE operation='integrity.start'`)
	if err != nil {
		return err
	}
	steps, err := count(`SELECT count(*) FROM solo_commands WHERE operation='integrity.step'`)
	if err != nil {
		return err
	}
	if c.previews, err = count(`SELECT count(*) FROM solo_previews`); err != nil {
		return err
	}
	restores, err := count(`SELECT count(*) FROM solo_commands WHERE operation='restore.preview'`)
	if err != nil {
		return err
	}
	// Every restore preview names one proven job's artifact, so none can
	// exist without job history.
	if starts != c.jobs || steps != c.pages || restores != c.previews || (c.jobs == 0 && c.previews != 0) {
		return soloIntegrityHistoryUnproved()
	}
	if c.jobs == 0 {
		return nil
	}
	// Same current local owner, binding and project; no preview or grant; and
	// no epoch later than the current authority epoch.
	owned, err := count(`SELECT count(*) FROM solo_commands WHERE operation IN ('integrity.start','integrity.step','restore.preview') AND core_id=? AND principal=? AND binding_kind='local' AND binding_id=? AND project_scope=?
 AND preview_id IS NULL AND grant_id IS NULL AND grant_revision IS NULL AND typeof(command_id)='text' AND length(CAST(command_id AS BLOB))=36
 AND typeof(request_payload_id)='text' AND length(CAST(request_payload_id AS BLOB))=36 AND typeof(request_digest)='text' AND length(CAST(request_digest AS BLOB))=64
 AND typeof(policy_epoch)='integer' AND policy_epoch BETWEEN 1 AND ? AND typeof(admitted_at)='integer' AND admitted_at>0`,
		g.core, g.owner.principal, g.owner.binding, g.owner.selector.CurrentProject, g.owner.epoch)
	if err != nil {
		return err
	}
	if owned != c.jobs+c.pages+c.previews {
		return soloIntegrityHistoryUnsupported()
	}
	jobs, err := count(`SELECT count(*) FROM solo_integrity_jobs j WHERE typeof(job_id)='text' AND length(CAST(job_id AS BLOB))=36
 AND typeof(command_id)='text' AND length(CAST(command_id AS BLOB))=36 AND typeof(artifact_id)='text' AND length(CAST(artifact_id AS BLOB))=36
 AND typeof(artifact_digest)='text' AND length(CAST(artifact_digest AS BLOB))=64 AND typeof(artifact_bytes)='integer' AND artifact_bytes BETWEEN 1 AND ?
 AND typeof(witness_payload_id)='text' AND length(CAST(witness_payload_id AS BLOB))=36 AND typeof(created_at)='integer' AND created_at>0
 AND EXISTS(SELECT 1 FROM solo_commands c WHERE c.command_id=j.command_id AND c.operation='integrity.start')
 AND EXISTS(SELECT 1 FROM solo_integrity_steps s WHERE s.job_id=j.job_id)`, soloIntegritySnapshotLimit)
	if err != nil {
		return err
	}
	// A job without a page is unfinished, and a failed page bears findings.
	pages, err := count(`SELECT count(*) FROM solo_integrity_steps s WHERE typeof(job_id)='text' AND length(CAST(job_id AS BLOB))=36
 AND typeof(step)='integer' AND step>0 AND typeof(command_id)='text' AND length(CAST(command_id AS BLOB))=36
 AND (previous_digest IS NULL OR (typeof(previous_digest)='text' AND length(CAST(previous_digest AS BLOB))=64))
 AND typeof(step_digest)='text' AND length(CAST(step_digest AS BLOB))=64 AND typeof(subsystem)='text' AND length(CAST(subsystem AS BLOB))<=16
 AND typeof(range_payload_id)='text' AND length(CAST(range_payload_id AS BLOB))=36 AND typeof(findings_payload_id)='text' AND length(CAST(findings_payload_id AS BLOB))=36
 AND typeof(scanned_count)='integer' AND scanned_count BETWEEN 0 AND 64 AND state IN ('incomplete','complete') AND typeof(occurred_at)='integer' AND occurred_at>0
 AND EXISTS(SELECT 1 FROM solo_integrity_jobs j WHERE j.job_id=s.job_id)
 AND EXISTS(SELECT 1 FROM solo_commands c WHERE c.command_id=s.command_id AND c.operation='integrity.step')`)
	if err != nil {
		return err
	}
	if jobs != c.jobs || pages != c.pages {
		return soloIntegrityHistoryUnsupported()
	}
	if c.previews > 0 {
		if err = c.previewBounds(ctx, count); err != nil {
			return err
		}
	}
	return g.encode([]any{"bounds", c.jobs, c.pages, c.previews})
}

// previewBounds proves every restore preview's scalar shape: identity-only
// kind, producer expiry bounds, one empty coverage seal and no effects. It
// also requires the retention triggers that keep the receipt sequences a
// preview cutoff may name from being updated or deleted.
func (c *soloIntegrityHistoryCursor) previewBounds(ctx context.Context, count func(string, ...any) (int64, error)) error {
	previews, err := count(`SELECT count(*) FROM solo_previews p WHERE typeof(preview_id)='text' AND length(CAST(preview_id AS BLOB))=36
 AND typeof(command_id)='text' AND length(CAST(command_id AS BLOB))=36 AND kind='restore'
 AND typeof(selector_payload_id)='text' AND length(CAST(selector_payload_id AS BLOB))=36 AND typeof(witness_payload_id)='text' AND length(CAST(witness_payload_id AS BLOB))=36
 AND typeof(witness_digest)='text' AND length(CAST(witness_digest AS BLOB))=64
 AND typeof(issued_at)='integer' AND issued_at>0 AND typeof(expires_at)='integer' AND expires_at>issued_at AND expires_at-issued_at<=300000000
 AND EXISTS(SELECT 1 FROM solo_commands c WHERE c.command_id=p.command_id AND c.operation='restore.preview')
 AND (SELECT count(*) FROM solo_preview_seals x WHERE x.preview_id=p.preview_id AND typeof(x.manifest_count)='integer' AND x.manifest_count=0 AND x.manifest_digest=?
  AND typeof(x.dependency_frontier_digest)='text' AND length(CAST(x.dependency_frontier_digest AS BLOB))=64
  AND typeof(x.coverage_payload_id)='text' AND length(CAST(x.coverage_payload_id AS BLOB))=36)=1
 AND NOT EXISTS(SELECT 1 FROM solo_preview_effects e WHERE e.preview_id=p.preview_id)`, soloDigest([]byte("[]")))
	if err != nil {
		return err
	}
	seals, err := count(`SELECT count(*) FROM solo_preview_seals`)
	if err != nil {
		return err
	}
	effects, err := count(`SELECT count(*) FROM solo_preview_effects`)
	if err != nil {
		return err
	}
	if previews != c.previews || seals != c.previews || effects != 0 {
		return soloIntegrityHistoryUnsupported()
	}
	retained, err := count(`SELECT count(*) FROM sqlite_master WHERE type='trigger' AND (
 (name='erasure_receipt_immutable' AND tbl_name='erasure_receipts') OR (name='erasure_receipt_required' AND tbl_name='erasure_receipts')
 OR (name='erasure_restore_history_update' AND tbl_name='erasure_restore_history') OR (name='erasure_restore_history_delete' AND tbl_name='erasure_restore_history'))`)
	if err != nil {
		return err
	}
	if retained != 4 {
		return soloIntegrityHistoryUnproved()
	}
	return nil
}

// payload returns one canonical source-free payload value of this history
// after its scalar bounds, exact owner, epoch, seal and logical-erasure
// absence are proven. Callers decode the value and re-encode it exactly.
func (c *soloIntegrityHistoryCursor) payload(ctx context.Context, id string, epoch int64) (json.RawMessage, int64, string, error) {
	g := c.guard
	if domain.ValidateSoloID(id) != nil {
		return nil, 0, "", soloIntegrityHistoryUnproved()
	}
	var valid bool
	err := g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM solo_payloads p WHERE payload_id=? AND core_id=? AND principal=? AND project_scope=? AND policy_epoch=?
 AND typeof(admitted_at)='integer' AND admitted_at>0 AND payload_state='present' AND typeof(content)='text' AND length(CAST(content AS BLOB)) BETWEEN 1 AND 65536
 AND typeof(content_digest)='text' AND length(CAST(content_digest AS BLOB))=64
 AND NOT EXISTS(SELECT 1 FROM erasure_objects e WHERE e.object_kind='solo_payload' AND e.object_id=p.payload_id)
 AND NOT EXISTS(SELECT 1 FROM solo_payload_sources x WHERE x.payload_id=p.payload_id)
 AND NOT EXISTS(SELECT 1 FROM solo_payload_redactions d WHERE d.payload_id=p.payload_id)
 AND EXISTS(SELECT 1 FROM solo_payload_seals z WHERE z.payload_id=p.payload_id AND z.source_count=0 AND z.sources_digest=?)`,
		id, g.core, g.owner.principal, g.owner.selector.CurrentProject, epoch, soloDigest([]byte("[]"))).Scan(&valid)
	if err != nil {
		return nil, 0, "", err
	}
	if !valid {
		return nil, 0, "", soloIntegrityHistoryUnproved()
	}
	var body []byte
	var digest string
	var at int64
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT content,content_digest,admitted_at FROM solo_payloads WHERE payload_id=?`, id).Scan(&body, &digest, &at); err != nil {
		return nil, 0, "", err
	}
	var envelope struct {
		Version string              `json:"version"`
		Value   json.RawMessage     `json:"value"`
		Sources []soloPayloadSource `json:"sources"`
	}
	if soloDigest(body) != digest || json.Unmarshal(body, &envelope) != nil || envelope.Version != "solo-payload/v1" || len(envelope.Value) == 0 || envelope.Sources == nil || len(envelope.Sources) != 0 {
		return nil, 0, "", soloIntegrityHistoryUnproved()
	}
	return envelope.Value, at, digest, nil
}

// exact requires the stored body to be the canonical encoding of the typed
// value, so unknown or duplicate fields cannot pass through an opaque body.
func (c *soloIntegrityHistoryCursor) exact(epoch, at int64, digest string, value any) error {
	g := c.guard
	expected, err := newSoloPayload(g.core, g.owner.principal, g.owner.selector.CurrentProject, epoch, at, value)
	if err != nil {
		return err
	}
	if expected.Digest != digest {
		return soloIntegrityHistoryUnproved()
	}
	return nil
}

// command proves the single complete initial step of one history command
// and returns its request identity, request digest, epoch and admission time.
// Integrity commands alias result and postcondition; restore previews do not.
func (c *soloIntegrityHistoryCursor) command(ctx context.Context, id, operation, result, postcondition string) (request, digest string, epoch, at int64, err error) {
	g := c.guard
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT request_payload_id,request_digest,policy_epoch,admitted_at FROM solo_commands WHERE command_id=? AND operation=?`, id, operation).Scan(&request, &digest, &epoch, &at); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = soloIntegrityHistoryUnproved()
		}
		return
	}
	var valid bool
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM solo_command_steps WHERE command_id=?1)=1
 AND (SELECT count(*) FROM solo_command_initial_steps WHERE command_id=?1)=1
 AND EXISTS(SELECT 1 FROM solo_command_initial_steps WHERE command_id=?1 AND step=1)
 AND EXISTS(SELECT 1 FROM solo_command_steps WHERE command_id=?1 AND step=1 AND previous_digest IS NULL AND state='complete' AND next_effect_ordinal=1
  AND policy_epoch=?2 AND occurred_at=?3 AND result_payload_id=?4 AND postcondition_payload_id=?5 AND typeof(step_digest)='text' AND length(CAST(step_digest AS BLOB))=64)`,
		id, epoch, at, result, postcondition).Scan(&valid); err != nil {
		return
	}
	if !valid || domain.ValidateSoloID(request) != nil || !soloIntegrityHex(digest) || request == result || request == postcondition {
		err = soloIntegrityHistoryUnproved()
		return
	}
	var stepDigest string
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT step_digest FROM solo_command_steps WHERE command_id=? AND step=1`, id).Scan(&stepDigest); err != nil {
		return
	}
	step := soloIntegrityCommandStep(id, result, epoch, at)
	step["postcondition_payload_id"] = postcondition
	raw, _ := json.Marshal(step)
	if soloDigest(raw) != stepDigest {
		err = soloIntegrityHistoryUnproved()
	}
	return
}

// header proves the next job's row, its start command and its witness.
func (c *soloIntegrityHistoryCursor) header(ctx context.Context) error {
	g := c.guard
	var job, command, artifact, sha, witnessID string
	var size, created int64
	err := g.lease.tx.QueryRowContext(ctx, `SELECT job_id,command_id,artifact_id,artifact_digest,artifact_bytes,witness_payload_id,created_at FROM solo_integrity_jobs WHERE job_id>? ORDER BY job_id LIMIT 1`, c.lastJob).Scan(&job, &command, &artifact, &sha, &size, &witnessID, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return soloIntegrityHistoryUnproved()
	}
	if err != nil {
		return err
	}
	if domain.ValidateSoloID(job) != nil || domain.ValidateSoloID(command) != nil || domain.ValidateSoloID(witnessID) != nil || !soloIntegrityArtifactIDValid(artifact) || !soloIntegrityHex(sha) {
		return soloIntegrityHistoryUnproved()
	}
	request, requestDigest, epoch, at, err := c.command(ctx, command, "integrity.start", witnessID, witnessID)
	if err != nil {
		return err
	}
	var pages, first, last int64
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(min(step),0),coalesce(max(step),0) FROM solo_integrity_steps WHERE job_id=?`, job).Scan(&pages, &first, &last); err != nil {
		return err
	}
	if created < at || pages < 1 || first != 1 || last != pages {
		return soloIntegrityHistoryUnproved()
	}
	// The result is minted before its command; the request carries the
	// command's admission time. Both bodies are the same witness value.
	value, witnessAt, witnessDigest, err := c.payload(ctx, witnessID, epoch)
	if err != nil {
		return err
	}
	var w soloIntegrityJobWitness
	if witnessAt > at || json.Unmarshal(value, &w) != nil {
		return soloIntegrityHistoryUnproved()
	}
	if err = c.exact(epoch, witnessAt, witnessDigest, w); err != nil {
		return err
	}
	value, requestAt, digest, err := c.payload(ctx, request, epoch)
	if err != nil {
		return err
	}
	var r soloIntegrityJobWitness
	if requestAt != at || digest != requestDigest || json.Unmarshal(value, &r) != nil || !reflect.DeepEqual(r, w) {
		return soloIntegrityHistoryUnproved()
	}
	if err = c.exact(epoch, requestAt, digest, r); err != nil {
		return err
	}
	if w.Version != "solo-integrity-witness/v2" || w.Resume == nil {
		return soloIntegrityHistoryUnsupported()
	}
	owner := soloPendingOwner{core: g.core, principal: g.owner.principal, project: g.owner.selector.CurrentProject, binding: g.owner.binding, kind: "local", operation: "integrity.start", command: command, epoch: epoch, at: at}
	path := w.Snapshot.Artifact
	if !soloPendingWitnessValid(w, owner) || w.ArtifactID != artifact || w.Snapshot.SHA256 != sha || w.Snapshot.Bytes != size || w.Snapshot.CoreID != g.core ||
		w.Snapshot.SchemaVersion < 61 || w.Snapshot.SchemaVersion > SchemaVersion || w.Snapshot.Cursor != (SoloIntegrityScanCursor{Phase: "sqlite"}) ||
		len(path) > 4096 || !utf8.ValidString(path) || strings.IndexByte(path, 0) >= 0 || !filepath.IsAbs(path) ||
		filepath.Base(path) != artifact+".db" || !soloIntegrityHistorySelector(w.Resume.Selector, g.owner.selector.CurrentProject) {
		return soloIntegrityHistoryUnproved()
	}
	if err = g.encode([]any{"job", job, command, artifact, sha, size, witnessID, witnessDigest, request, requestDigest, epoch, at, created, w.WitnessDigest, pages}); err != nil {
		return err
	}
	c.job, c.jobPages, c.page = job, pages, 0
	c.epoch, c.created = epoch, created
	c.witness, c.cursor, c.latest = w, w.Snapshot.Cursor, soloIntegrityJobPage{}
	c.previous, c.previousAt = "", created
	c.lastJob = job
	return nil
}

// soloIntegrityHistorySelector checks only the grammar the resolver required
// when the historical resume seal was minted, with the project bound to the
// current owner. The copied selector is metadata: it is never resolved,
// compared with the current owner's other selector fields, or used as a
// current capability. Current authority comes solely from the live fence
// (same principal, binding and project, current GET and HISTORY), and a
// retired job's seal can no longer resume. Registry membership and related
// scopes may legitimately have changed since, so they are not required equal.
func soloIntegrityHistorySelector(s scopepolicy.Selector, project string) bool {
	if s.CurrentProject != project || !scopepolicy.Text(s.Consumer) || (s.TaskID != "" && !scopepolicy.Text(s.TaskID)) ||
		(s.SessionID != "" && !scopepolicy.Text(s.SessionID)) || len(s.RelatedScopes) > scopepolicy.MaxEntries {
		return false
	}
	seen := map[string]bool{project: true}
	for _, scope := range s.RelatedScopes {
		if !scopepolicy.ScopeID(scope) || strings.HasPrefix(scope, "user:") || seen[scope] {
			return false
		}
		seen[scope] = true
	}
	return true
}

// nextPage proves one retained page, its step command and its three payloads.
func (c *soloIntegrityHistoryCursor) nextPage(ctx context.Context) error {
	g := c.guard
	step := c.page + 1
	var command, hash, subsystem, rangeID, findingsID, state string
	var prior sql.NullString
	var count int
	var at int64
	err := g.lease.tx.QueryRowContext(ctx, `SELECT command_id,previous_digest,step_digest,subsystem,range_payload_id,scanned_count,findings_payload_id,state,occurred_at FROM solo_integrity_steps WHERE job_id=? AND step=?`, c.job, step).Scan(&command, &prior, &hash, &subsystem, &rangeID, &count, &findingsID, &state, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return soloIntegrityHistoryUnproved()
	}
	if err != nil {
		return err
	}
	if domain.ValidateSoloID(command) != nil || domain.ValidateSoloID(rangeID) != nil || domain.ValidateSoloID(findingsID) != nil || rangeID == findingsID ||
		prior.Valid != (step > 1) || prior.String != c.previous || at < c.previousAt {
		return soloIntegrityHistoryUnproved()
	}
	raw, _ := json.Marshal(soloIntegrityPageRow(c.job, step, command, prior, subsystem, rangeID, count, findingsID, state, at))
	if soloDigest(raw) != hash {
		return soloIntegrityHistoryUnproved()
	}
	request, requestDigest, epoch, commandAt, err := c.command(ctx, command, "integrity.step", rangeID, rangeID)
	if err != nil {
		return err
	}
	if epoch != c.epoch || commandAt < c.created || at < commandAt || request == findingsID {
		return soloIntegrityHistoryUnproved()
	}
	value, rangeAt, rangeDigest, err := c.payload(ctx, rangeID, epoch)
	if err != nil {
		return err
	}
	var p soloIntegrityJobPage
	if rangeAt < c.created || rangeAt > commandAt || json.Unmarshal(value, &p) != nil {
		return soloIntegrityHistoryUnproved()
	}
	if err = c.exact(epoch, rangeAt, rangeDigest, p); err != nil {
		return err
	}
	value, findingsAt, findingsDigest, err := c.payload(ctx, findingsID, epoch)
	if err != nil {
		return err
	}
	var findings []SoloIntegrityFinding
	if findingsAt < rangeAt || findingsAt > commandAt || json.Unmarshal(value, &findings) != nil {
		return soloIntegrityHistoryUnproved()
	}
	if err = c.exact(epoch, findingsAt, findingsDigest, findings); err != nil {
		return err
	}
	if len(findings) != 0 || len(p.Findings) != 0 {
		return soloIntegrityHistoryUnsupported()
	}
	value, requestAt, digest, err := c.payload(ctx, request, epoch)
	if err != nil {
		return err
	}
	expected := map[string]any{"job_id": c.job, "before": c.cursor, "witness_digest": c.witness.WitnessDigest}
	if requestAt != commandAt || digest != requestDigest || len(value) > 4096 {
		return soloIntegrityHistoryUnproved()
	}
	if err = c.exact(epoch, requestAt, digest, expected); err != nil {
		return err
	}
	if p.JobID != c.job || p.CommandID != command || p.Step != step || p.WitnessDigest != c.witness.WitnessDigest || p.Before != c.cursor || p.CheckedRows != count || p.State != state ||
		soloIntegritySubsystem(c.cursor.Phase) != subsystem || soloIntegrityValidateRetainedPage(c.cursor, p) != nil {
		return soloIntegrityHistoryUnproved()
	}
	if step > 1 && (c.latest.State != "incomplete" || c.latest.Next == nil) {
		return soloIntegrityHistoryUnproved()
	}
	if soloIntegrityCoverageTransitionMode(c.latest, p, true) != nil {
		return soloIntegrityHistoryUnproved()
	}
	if step == c.jobPages && p.Next != nil {
		return soloIntegrityHistoryUnsupported()
	}
	if err = g.encode([]any{"page", c.job, step, command, hash, rangeID, rangeDigest, findingsID, findingsDigest, request, requestDigest, commandAt, at}); err != nil {
		return err
	}
	c.page, c.previous, c.previousAt, c.latest = step, hash, at, p
	if p.Next != nil {
		c.cursor = *p.Next
	}
	c.provenPages++
	if step < c.jobPages {
		return nil
	}
	c.provenJobs++
	c.job = ""
	if c.provenJobs < c.jobs {
		return nil
	}
	var more bool
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_integrity_jobs WHERE job_id>?)`, c.lastJob).Scan(&more); err != nil {
		return err
	}
	if more || c.provenPages != c.pages {
		return soloIntegrityHistoryUnproved()
	}
	// Restore previews are proven only after every job they may name.
	c.previewPhase = c.previews > 0
	c.done = !c.previewPhase
	return nil
}

// soloIntegrityRestorePreviewRequest is the canonical restore.preview request
// body, including the historical request selector.
type soloIntegrityRestorePreviewRequest struct {
	Version   string                             `json:"version"`
	Operation string                             `json:"operation"`
	Selector  scopepolicy.Selector               `json:"selector"`
	Arguments domain.SoloRestorePreviewArguments `json:"arguments"`
	CommandID string                             `json:"command_id"`
}

// soloIntegrityRestorePreviewRecord holds one decoded restore preview graph.
// Job binding and cutoff retention are checked against the pinned store.
type soloIntegrityRestorePreviewRecord struct {
	Preview, Command, Project, Core   string
	At, Issued, Expires               int64
	Request                           soloIntegrityRestorePreviewRequest
	Arguments                         domain.SoloRestorePreviewArguments
	Witness, Coverage                 soloRestorePreviewWitness
	Receipt                           domain.SoloRestorePreviewReceipt
	Frontier, WitnessDigest, Recorded string // seal frontier, preview witness_digest, witness content digest
}

// soloIntegrityRestorePreviewValid is the pure producer-shape check. It never
// consults the clock: expiry is unsealed bounded metadata, and a historical
// preview's liveness grants nothing. ReceiptCutoff is only a bounded value here.
func soloIntegrityRestorePreviewValid(r soloIntegrityRestorePreviewRecord) bool {
	w, q := r.Witness, r.Request
	raw, err := json.Marshal(w)
	receipt := domain.SoloRestorePreviewReceipt{Version: "solo-restore-preview/v1", CommandID: r.Command, PreviewID: r.Preview, ArtifactID: r.Arguments.ArtifactID, CoreID: w.CoreID, SchemaVersion: w.SchemaVersion, ReceiptCutoff: w.ReceiptCutoff, Uncertainty: soloRestorePreviewUncertainty()}
	return err == nil && r.At > 0 && r.Issued == r.At && r.Expires > r.Issued && r.Expires-r.Issued <= int64(300*time.Second/time.Microsecond) &&
		q.Version == "solo-request/v1" && q.Operation == "restore.preview" && q.CommandID == r.Command && q.Arguments == r.Arguments &&
		soloIntegrityHistorySelector(q.Selector, r.Project) && domain.ValidateSoloID(r.Arguments.ArtifactID) == nil &&
		w.Version == "solo-restore-identity/v1" && w.ArtifactID == r.Arguments.ArtifactID && w.CoreID == r.Core &&
		w.Bytes > 0 && w.Bytes <= soloIntegritySnapshotLimit && soloIntegrityHex(w.SHA256) && soloIntegrityHex(w.WitnessDigest) &&
		w.SchemaVersion >= 61 && w.SchemaVersion <= SchemaVersion && w.ReceiptCutoff >= 0 && reflect.DeepEqual(w.Uncertainty, soloRestorePreviewUncertainty()) &&
		reflect.DeepEqual(r.Coverage, w) && soloDigest(raw) == r.Frontier && soloIntegrityHex(r.Recorded) && r.WitnessDigest == r.Recorded &&
		reflect.DeepEqual(r.Receipt, receipt)
}

// preview proves one restore.preview graph after every job is proven: six
// distinct canonical source-free payloads admitted with the command, its single
// initial step, the empty seal, and a witness bound to the unique job of its
// artifact, re-read in this pinned transaction. No artifact is opened.
func (c *soloIntegrityHistoryCursor) preview(ctx context.Context) error {
	g := c.guard
	r := soloIntegrityRestorePreviewRecord{Project: g.owner.selector.CurrentProject, Core: g.core}
	var argsID, witnessID, coverageID, kind string
	var manifest int64
	err := g.lease.tx.QueryRowContext(ctx, `SELECT p.preview_id,p.command_id,p.kind,p.selector_payload_id,p.witness_payload_id,p.witness_digest,p.issued_at,p.expires_at,x.manifest_count,x.dependency_frontier_digest,x.coverage_payload_id
 FROM solo_previews p JOIN solo_preview_seals x USING(preview_id) WHERE p.preview_id>? ORDER BY p.preview_id LIMIT 1`, c.lastPreview).Scan(&r.Preview, &r.Command, &kind, &argsID, &witnessID, &r.WitnessDigest, &r.Issued, &r.Expires, &manifest, &r.Frontier, &coverageID)
	if errors.Is(err, sql.ErrNoRows) {
		return soloIntegrityHistoryUnproved()
	}
	if err != nil {
		return err
	}
	if kind != "restore" || manifest != 0 || domain.ValidateSoloID(r.Preview) != nil || domain.ValidateSoloID(r.Command) != nil {
		return soloIntegrityHistoryUnproved()
	}
	var result, post string
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT result_payload_id,postcondition_payload_id FROM solo_command_steps WHERE command_id=? AND step=1`, r.Command).Scan(&result, &post); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return soloIntegrityHistoryUnproved()
		}
		return err
	}
	request, requestDigest, epoch, at, err := c.command(ctx, r.Command, "restore.preview", result, post)
	if err != nil {
		return err
	}
	r.At = at
	distinct := map[string]bool{}
	for _, id := range []string{request, argsID, witnessID, coverageID, result, post} {
		if domain.ValidateSoloID(id) != nil || distinct[id] {
			return soloIntegrityHistoryUnproved()
		}
		distinct[id] = true
	}
	// Each body is admitted with its command and re-encoded exactly from its
	// typed value, so no unknown field or opaque byte passes.
	digests := map[string]string{}
	for _, role := range []struct {
		id    string
		value any
	}{{request, &r.Request}, {argsID, &r.Arguments}, {witnessID, &r.Witness}, {coverageID, &r.Coverage}, {result, &r.Receipt}} {
		value, payloadAt, digest, e := c.payload(ctx, role.id, epoch)
		if e != nil {
			return e
		}
		if payloadAt != at || json.Unmarshal(value, role.value) != nil {
			return soloIntegrityHistoryUnproved()
		}
		digests[role.id] = digest
	}
	r.Recorded = digests[witnessID]
	if digests[request] != requestDigest || !soloIntegrityRestorePreviewValid(r) {
		return soloIntegrityHistoryUnproved()
	}
	for id, value := range map[string]any{
		request:    map[string]any{"version": "solo-request/v1", "operation": "restore.preview", "selector": r.Request.Selector, "arguments": r.Request.Arguments, "command_id": r.Command},
		argsID:     r.Arguments,
		witnessID:  r.Witness,
		coverageID: r.Coverage,
		result:     r.Receipt,
	} {
		if err = c.exact(epoch, at, digests[id], value); err != nil {
			return err
		}
	}
	value, postAt, postDigest, err := c.payload(ctx, post, epoch)
	if err != nil {
		return err
	}
	if postAt != at || len(value) > 4096 {
		return soloIntegrityHistoryUnproved()
	}
	if err = c.exact(epoch, at, postDigest, map[string]any{"version": "solo-restore-identity-only/v1", "preview_id": r.Preview, "apply_supported": false}); err != nil {
		return err
	}
	// The witness names the unique proven job of its artifact (UNIQUE
	// artifact_id): its digest, size, witness digest and that snapshot's schema.
	var job, sha, jobWitness string
	var size, created, jobEpoch int64
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT j.job_id,j.artifact_digest,j.artifact_bytes,j.witness_payload_id,j.created_at,c.policy_epoch FROM solo_integrity_jobs j JOIN solo_commands c ON c.command_id=j.command_id AND c.operation='integrity.start' WHERE j.artifact_id=?`, r.Witness.ArtifactID).Scan(&job, &sha, &size, &jobWitness, &created, &jobEpoch); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return soloIntegrityHistoryUnproved()
		}
		return err
	}
	value, _, _, err = c.payload(ctx, jobWitness, jobEpoch)
	if err != nil {
		return err
	}
	var w soloIntegrityJobWitness
	if json.Unmarshal(value, &w) != nil || w.ArtifactID != r.Witness.ArtifactID || w.WitnessDigest != r.Witness.WitnessDigest || sha != r.Witness.SHA256 || w.Snapshot.SHA256 != sha ||
		size != r.Witness.Bytes || w.Snapshot.Bytes != size || w.Snapshot.SchemaVersion != r.Witness.SchemaVersion || at < created || jobEpoch > epoch {
		return soloIntegrityHistoryUnproved()
	}
	// ReceiptCutoff stays unverified: it is 0 or a retained, never-deleted
	// receipt or restore-history sequence no later than the current maximum.
	var retained bool
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT ?1=0 OR ((EXISTS(SELECT 1 FROM erasure_receipts WHERE sequence=?1) OR EXISTS(SELECT 1 FROM erasure_restore_history WHERE sequence=?1))
 AND ?1<=MAX((SELECT COALESCE(MAX(sequence),0) FROM erasure_receipts),(SELECT COALESCE(MAX(sequence),0) FROM erasure_restore_history)))`, r.Witness.ReceiptCutoff).Scan(&retained); err != nil {
		return err
	}
	if !retained {
		return soloIntegrityHistoryUnproved()
	}
	if err = g.encode([]any{"preview", r.Preview, r.Command, job, request, requestDigest, argsID, witnessID, r.Recorded, coverageID, digests[coverageID], result, digests[result], post, postDigest, epoch, at, r.Expires, r.Frontier, r.Witness.ReceiptCutoff}); err != nil {
		return err
	}
	c.provenPreviews++
	c.lastPreview = r.Preview
	if c.provenPreviews < c.previews {
		return nil
	}
	var more bool
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_previews WHERE preview_id>?)`, c.lastPreview).Scan(&more); err != nil {
		return err
	}
	if more {
		return soloIntegrityHistoryUnproved()
	}
	c.previewPhase, c.done = false, true
	return nil
}

func (c *soloIntegrityHistoryCursor) Finalize(ctx context.Context) (soloIntegrityContentHistory, error) {
	var zero soloIntegrityContentHistory
	if c == nil || c.guard == nil || !c.done {
		return zero, sanitationUnavailable()
	}
	work := ctx
	if err := c.fence(work); err != nil {
		return zero, c.guard.reject(err)
	}
	g := c.guard
	return soloIntegrityContentHistory{g.core, c.sources.Schema, c.sources.Digest, hex.EncodeToString(g.digest.Sum(nil)), g.owner.epoch, c.jobs, c.pages, c.previews, 2*c.jobs + 3*c.pages + 6*c.previews}, nil
}
