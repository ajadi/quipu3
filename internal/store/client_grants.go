package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/clientgrant"
	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/intake"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type clientGrant struct {
	ID, ClientID, Owner, Project, Actions, Hash, DeviceKind string
	PolicyRevision, PolicyEpoch, Revision                   int64
	Issued, Expires                                         int64
	Revoked                                                 sql.NullInt64
}

var clientIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
var clientTokenPattern = regexp.MustCompile(`^q[cd]g1\.([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.([A-Za-z0-9_-]{43})$`)

func clientActions(actions []string) ([]string, error) {
	if len(actions) == 0 || len(actions) > 5 {
		return nil, domain.Invalid("client actions must be a bounded nonempty set")
	}
	copy := slices.Clone(actions)
	slices.Sort(copy)
	for i, action := range copy {
		if action != "intake" && action != "result" && action != "state" && action != "read" && action != "operations" || i > 0 && action == copy[i-1] {
			return nil, domain.Invalid("invalid or repeated client action")
		}
	}
	return copy, nil
}

func clientOperation(action string) string {
	if action == "read" {
		return "get"
	}
	return "write"
}

func (s *Store) clientScope(ctx context.Context, tx *sql.Tx, owner, project, action string, now time.Time) (scopepolicy.Decision, int64, error) {
	var zero scopepolicy.Decision
	snapshot, revision, err := s.authorizationSnapshot(ctx, tx)
	if err != nil {
		return zero, 0, err
	}
	// No object is needed for issue/admission. Read publication gets a separate
	// ordinary object decision, which still enforces source and endpoint guards.
	base := snapshot
	base.Objects = map[string]scopepolicy.Object{}
	decision, err := soloResolve(ctx, base, soloVariantRoot, owner, &scopepolicy.Selector{CurrentProject: project, Consumer: "client"}, clientOperation(action), now, false)
	if err != nil {
		return zero, 0, err
	}
	if _, ok := decision.Grants[project]; !ok {
		return zero, 0, domain.Fail("policy_rejected", "client project operation grant is unavailable")
	}
	if action != "read" {
		if err = decision.InitialMemberships([]string{project}); err != nil {
			return zero, 0, err
		}
	}
	if action == "operations" {
		// Solo operations disclose retained receipts and values as well as write.
		// Require both project capabilities without upgrading older action sets.
		read, e := soloResolve(ctx, base, soloVariantRoot, owner, &scopepolicy.Selector{CurrentProject: project, Consumer: "client"}, "get", now, false)
		if e != nil {
			return zero, 0, e
		}
		if _, ok := read.Grants[project]; !ok {
			return zero, 0, domain.Fail("policy_rejected", "client project read grant is unavailable")
		}
		if read.ExpiresAt.Before(decision.ExpiresAt) {
			decision.ExpiresAt = read.ExpiresAt
		}
	}
	return decision, revision, nil
}

func loadClientGrant(ctx context.Context, q epochQuerier, id string) (clientGrant, error) {
	var g clientGrant
	err := q.QueryRowContext(ctx, `SELECT grant_id,client_id,owner_principal,project_scope,actions,secret_hash,policy_revision,policy_epoch,revision,issued_at,valid_until,revoked_at,device_kind FROM client_grants WHERE grant_id=?`, id).
		Scan(&g.ID, &g.ClientID, &g.Owner, &g.Project, &g.Actions, &g.Hash, &g.PolicyRevision, &g.PolicyEpoch, &g.Revision, &g.Issued, &g.Expires, &g.Revoked, &g.DeviceKind)
	if errors.Is(err, sql.ErrNoRows) {
		return g, domain.Fail("policy_rejected", "client credential is invalid")
	}
	return g, err
}

func parseClientToken(token string) (string, [32]byte, error) {
	var secret [32]byte
	match := clientTokenPattern.FindStringSubmatch(token)
	if match == nil {
		return "", secret, domain.Fail("policy_rejected", "client credential is invalid")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(match[2])
	if err != nil || len(decoded) != len(secret) {
		return "", secret, domain.Fail("policy_rejected", "client credential is invalid")
	}
	copy(secret[:], decoded)
	return match[1], secret, nil
}

func (g clientGrant) matchesTokenKind(token string) bool {
	return (g.DeviceKind != "") == strings.HasPrefix(token, clientgrant.DeviceTokenPrefix)
}

func (s *Store) validClientGrant(ctx context.Context, tx *sql.Tx, token, project, action string, now time.Time) (clientGrant, error) {
	var zero clientGrant
	id, secret, err := parseClientToken(token)
	if err != nil {
		return zero, err
	}
	g, err := loadClientGrant(ctx, tx, id)
	if err != nil {
		return zero, err
	}
	hash := sha256.Sum256(secret[:])
	stored, err := hex.DecodeString(g.Hash)
	if !g.matchesTokenKind(token) || err != nil || len(stored) != len(hash) || subtle.ConstantTimeCompare(hash[:], stored) != 1 || g.Revoked.Valid || g.Project != project ||
		now.UnixMicro() < g.Issued || now.UnixMicro() >= g.Expires {
		return zero, domain.Fail("policy_rejected", "client credential is invalid or expired")
	}
	var actions []string
	if json.Unmarshal([]byte(g.Actions), &actions) != nil || !slices.Contains(actions, action) {
		return zero, domain.Fail("policy_rejected", "client action is not granted")
	}
	decision, revision, err := s.clientScope(ctx, tx, g.Owner, project, action, now)
	if err != nil {
		return zero, err
	}
	if !now.Before(decision.ExpiresAt) {
		return zero, domain.Fail("policy_rejected", "client grant or project policy changed")
	}
	if g.DeviceKind == "" {
		// Short-lived action grants stay pinned to the exact issuance policy.
		if revision != g.PolicyRevision || decision.Epoch != g.PolicyEpoch {
			return zero, domain.Fail("policy_rejected", "client grant or project policy changed")
		}
		return g, nil
	}
	// Long-lived device enrollments must survive ordinary bookkeeping (project
	// registration, owner bootstrap, membership updates) that advances the
	// revision and epoch without removing authority. clientScope above has just
	// re-resolved the owner's current project grant for this action, and the
	// revocation and validity checks above still apply, so they remain the
	// authority. A store older than the enrollment still fails closed.
	if revision < g.PolicyRevision || decision.Epoch < g.PolicyEpoch {
		return zero, domain.Fail("policy_rejected", "client grant or project policy changed")
	}
	return g, nil
}

// IssueClientGrant is called only by the owner-authenticated API. The raw
// credential is returned once; SQL and policy candidates contain only its hash.
func (s *Store) IssueClientGrant(ctx context.Context, owner string, spec clientgrant.Spec, now time.Time, admission scopepolicy.Admission) (string, error) {
	return s.issueClientGrant(ctx, owner, spec, now, admission, nil)
}

// IssueClientGrantWithReceipt is trusted local-owner composition. The callback
// receives only the generated ID, after admission and before commit. Failure
// rolls back; no token/verifier or client-chosen ID crosses this seam.
func (s *Store) IssueClientGrantWithReceipt(ctx context.Context, owner string, spec clientgrant.Spec, now time.Time, admission scopepolicy.Admission, prepare func(string) error) (string, error) {
	if prepare == nil {
		return "", domain.Invalid("a durable grant receipt callback is required")
	}
	if err := s.VerifyLocalOwner(owner); err != nil {
		return "", err
	}
	return s.issueClientGrant(ctx, owner, spec, now, admission, prepare)
}

func (s *Store) issueClientGrant(ctx context.Context, owner string, spec clientgrant.Spec, now time.Time, admission scopepolicy.Admission, prepare func(string) error) (string, error) {
	s.authority.Lock()
	defer s.authority.Unlock()
	actions, err := clientActions(spec.Actions)
	if err != nil {
		return "", err
	}
	if !scopepolicy.Text(owner) || !clientIDPattern.MatchString(spec.ClientID) || !strings.HasPrefix(spec.Project, "project:") || !scopepolicy.ScopeID(spec.Project) {
		return "", domain.Invalid("invalid owner, client, project or client-grant expiry")
	}
	// The immutable device_kind selects the effective lifetime in SQLite.
	// Keep the legacy expiry column and its <=24h database constraint intact.
	boundedExpiry := spec.Expires
	switch spec.Kind {
	case "":
		if spec.DeviceKind != "" || !spec.Expires.After(now) || spec.Expires.Sub(now) > 24*time.Hour {
			return "", domain.Invalid("invalid action grant lifetime")
		}
	case clientgrant.Device:
		if (spec.DeviceKind != "codex" && spec.DeviceKind != "claude") || !spec.Expires.Equal(clientgrant.DeviceExpiry()) || !slices.Equal(actions, []string{"intake", "read"}) {
			return "", domain.Invalid("device enrollment requires a named client and reported-note actions")
		}
		boundedExpiry = now.Add(time.Microsecond)
	default:
		return "", domain.Invalid("unknown client grant kind")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var epoch, revision int64
	for _, action := range actions {
		decision, rev, e := s.clientScope(ctx, tx, owner, spec.Project, action, now)
		if e != nil {
			return "", e
		}
		epoch, revision = decision.Epoch, rev
	}
	var active int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM client_grants WHERE owner_principal=? AND client_id=? AND revoked_at IS NULL", owner, spec.ClientID).Scan(&active); err != nil {
		return "", err
	}
	if active != 0 {
		return "", domain.Fail("conflict", "revoke the existing client grant before reissue")
	}
	id, err := newIntakeID()
	if err != nil {
		return "", err
	}
	var secret [32]byte
	if _, err = rand.Read(secret[:]); err != nil {
		return "", err
	}
	hash := sha256.Sum256(secret[:])
	actionJSON, _ := json.Marshal(actions)
	g := clientGrant{ID: id, ClientID: spec.ClientID, Owner: owner, Project: spec.Project, Actions: string(actionJSON), Hash: hex.EncodeToString(hash[:]), PolicyRevision: revision, PolicyEpoch: epoch, Revision: 1, Issued: now.UTC().UnixMicro(), Expires: spec.Expires.UTC().UnixMicro()}
	if err = admitAuthorization(ctx, admission, struct {
		Kind           string `json:"kind"`
		DeviceKind     string `json:"device_kind,omitempty"`
		GrantID        string `json:"grant_id"`
		ClientID       string `json:"client_id"`
		Owner          string `json:"owner_principal"`
		Project        string `json:"project_scope"`
		Actions        string `json:"actions"`
		Hash           string `json:"secret_hash"`
		PolicyRevision int64  `json:"policy_revision"`
		PolicyEpoch    int64  `json:"policy_epoch"`
		Revision       int64  `json:"revision"`
		Issued         int64  `json:"issued_at"`
		Expires        int64  `json:"expires_at"`
		Actor          string `json:"actor"`
	}{"issued", spec.DeviceKind, g.ID, g.ClientID, g.Owner, g.Project, g.Actions, g.Hash, g.PolicyRevision, g.PolicyEpoch, g.Revision, g.Issued, g.Expires, owner}); err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO client_grants(grant_id,client_id,owner_principal,project_scope,actions,secret_hash,policy_revision,policy_epoch,revision,issued_at,expires_at,device_kind) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		g.ID, g.ClientID, g.Owner, g.Project, g.Actions, g.Hash, g.PolicyRevision, g.PolicyEpoch, g.Revision, g.Issued, boundedExpiry.UnixMicro(), spec.DeviceKind); err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO client_grant_events(grant_id,revision,kind,actor,occurred_at) VALUES(?,?,?,?,?)", id, 1, "issued", owner, g.Issued); err != nil {
		return "", err
	}
	if prepare != nil {
		if err = prepare(id); err != nil {
			return "", err
		}
	}
	fresh := time.Now().UTC()
	if !fresh.Before(spec.Expires) {
		return "", domain.Fail("policy_rejected", "client grant expired before issuance")
	}
	for _, action := range actions {
		decision, currentRevision, e := s.clientScope(ctx, tx, owner, spec.Project, action, fresh)
		if e != nil {
			return "", e
		}
		if currentRevision != revision || decision.Epoch != epoch || !fresh.Before(decision.ExpiresAt) {
			return "", domain.Fail("policy_rejected", "client project grant expired before issuance")
		}
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	prefix := clientgrant.ActionTokenPrefix
	if spec.Kind == clientgrant.Device {
		prefix = clientgrant.DeviceTokenPrefix
	}
	return prefix + id + "." + base64.RawURLEncoding.EncodeToString(secret[:]), nil
}

func clientIntakeCandidate(g clientGrant, action string, p intake.Parsed) any {
	return struct {
		GrantID        string `json:"grant_id"`
		GrantRevision  int64  `json:"grant_revision"`
		ClientID       string `json:"client_id"`
		Owner          string `json:"owner_principal"`
		Project        string `json:"project_scope"`
		Action         string `json:"action"`
		PolicyRevision int64  `json:"policy_revision"`
		PolicyEpoch    int64  `json:"policy_epoch"`
		Source         string `json:"source_namespace"`
		Fingerprint    string `json:"fingerprint"`
		Envelope       string `json:"envelope"`
	}{g.ID, g.Revision, g.ClientID, g.Owner, g.Project, action, g.PolicyRevision, g.PolicyEpoch, "client:" + g.ID, p.Fingerprint, string(p.Canonical)}
}

// AdmitClientIntake derives the source and action from the authenticated grant
// and registered event type. Neither actor nor client ID in the payload matters.
func (s *Store) AdmitClientIntake(ctx context.Context, token string, p intake.Parsed, now time.Time, admission scopepolicy.Admission) (intake.Receipt, error) {
	return s.admitClientIntake(ctx, token, p, now, admission, false)
}

func (s *Store) admitClientIntake(ctx context.Context, token string, p intake.Parsed, now time.Time, admission scopepolicy.Admission, reported bool) (intake.Receipt, error) {
	var zero intake.Receipt
	if p.ProjectScope() == "" || p.Envelope.Reference != nil {
		return zero, domain.Invalid("client intake requires an exact project and inline envelope")
	}
	action := "intake"
	switch p.Envelope.EventType {
	case "worker.result/1":
		action = "result"
	case "state.change/1":
		action = "state"
		change, err := intake.StatePayload(p)
		if err != nil {
			return zero, err
		}
		if change.Kind == "project" && change.EntityID != p.Envelope.ContextHints.Project {
			return zero, domain.Invalid("project state key must equal the project hint")
		}
	}
	id, _, err := parseClientToken(token)
	if err != nil {
		return zero, err
	}
	if err := s.lockClientReadAuthority(ctx); err != nil {
		return zero, err
	}
	defer s.authority.RUnlock()
	return s.admitRoutedIntake(ctx, "client:"+id, p, "", token, action, now, admission, nil, nil, reported && p.Envelope.EventType == "client.note/2")
}

func (s *Store) RevokeClientGrant(ctx context.Context, owner, id string, now time.Time, admission scopepolicy.Admission) error {
	s.authority.Lock()
	defer s.authority.Unlock()
	if !scopepolicy.Text(owner) || !clientTokenPattern.MatchString("qcg1."+id+"."+strings.Repeat("A", 43)) {
		return domain.Invalid("authenticated owner and grant ID are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = revokeClientGrantUsing(ctx, tx, owner, id, now, admission); err != nil {
		return err
	}
	return tx.Commit()
}

// revokeClientGrantUsing executes the existing admitted revoke in the caller-owned
// transaction. The public entrypoint retains owner validation and authority lock.
func revokeClientGrantUsing(ctx context.Context, tx *sql.Tx, owner, id string, now time.Time, admission scopepolicy.Admission) error {
	g, err := loadClientGrant(ctx, tx, id)
	if err != nil {
		return err
	}
	if g.Owner != owner || g.Revoked.Valid {
		return domain.Fail("policy_rejected", "client grant is not active for this owner")
	}
	if err = admitAuthorization(ctx, admission, struct {
		Kind       string `json:"kind"`
		GrantID    string `json:"grant_id"`
		Revision   int64  `json:"revision"`
		Actor      string `json:"actor"`
		OccurredAt int64  `json:"occurred_at"`
	}{"revoked", id, g.Revision + 1, owner, now.UTC().UnixMicro()}); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE client_grants SET revision=revision+1,revoked_at=? WHERE grant_id=? AND revision=?", now.UTC().UnixMicro(), id, g.Revision); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO client_grant_events(grant_id,revision,kind,actor,occurred_at) VALUES(?,?,?,?,?)", id, g.Revision+1, "revoked", owner, now.UTC().UnixMicro()); err != nil {
		return err
	}
	return nil
}
