package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/clientgrant"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

var errErasureBasisAuthority = errors.New("erasure basis authority binding unavailable")

// This is a native, transaction-local capture adapter, not an admission or
// enrollment capability. Historical configuration rows are read by their own
// revision; a later live policy never replaces them. Reasons and credential
// verifier bytes are deliberately absent from the resulting metadata.
type erasureBasisAuthorityMetadata struct {
	Version           int                          `json:"version"`
	Singleton         int64                        `json:"singleton,omitempty"`
	Epoch             int64                        `json:"epoch,omitempty"`
	Revision          int64                        `json:"revision,omitempty"`
	Actor             string                       `json:"actor,omitempty"`
	ChangedAt         int64                        `json:"changed_at,omitempty"`
	Policy            *erasureBasisAuthorityPolicy `json:"policy,omitempty"`
	Scope             string                       `json:"scope,omitempty"`
	ScopeFamily       string                       `json:"scope_family,omitempty"`
	LocalID           string                       `json:"local_id,omitempty"`
	Mode              string                       `json:"mode,omitempty"`
	Project           string                       `json:"project,omitempty"`
	Physical          string                       `json:"physical,omitempty"`
	GrantID           string                       `json:"grant_id,omitempty"`
	ClientID          string                       `json:"client_id,omitempty"`
	Owner             string                       `json:"owner,omitempty"`
	Actions           []string                     `json:"actions,omitempty"`
	PolicyRevision    int64                        `json:"policy_revision,omitempty"`
	PolicyEpoch       int64                        `json:"policy_epoch,omitempty"`
	Issued            int64                        `json:"issued_at,omitempty"`
	Expires           int64                        `json:"expires_at,omitempty"`
	Revoked           *int64                       `json:"revoked_at,omitempty"`
	Kind              string                       `json:"kind,omitempty"`
	Occurred          int64                        `json:"occurred_at,omitempty"`
	DeviceKind        string                       `json:"device_kind,omitempty"`
	CredentialBinding string                       `json:"credential_binding,omitempty"`
}

type erasureBasisAuthorityPolicy struct {
	Version    string                           `json:"version"`
	Bindings   []scopepolicy.Binding            `json:"bindings"`
	Grants     []scopepolicy.Grant              `json:"grants"`
	Denies     []scopepolicy.Deny               `json:"denies"`
	Promotions []erasureBasisAuthorityPromotion `json:"promotions"`
}

// Resolve consumes the validity of reason evidence, not its free-form bytes.
// Keep the validation result alongside every other typed promotion input.
type erasureBasisAuthorityPromotion struct {
	scopepolicy.Grant
	ObjectID            string                 `json:"object_id"`
	Actor               string                 `json:"actor"`
	ReasonEvidenceValid bool                   `json:"reason_evidence_valid"`
	SourceFingerprint   string                 `json:"source_fingerprint"`
	EligibleSources     []string               `json:"eligible_sources"`
	Destinations        []string               `json:"destinations"`
	SourceGrants        []scopepolicy.GrantRef `json:"source_grants"`
	ReleaseSurface      string                 `json:"release_surface"`
}

type erasureBasisAuthorityCapture struct {
	ctx  context.Context
	tx   erasureBasisReader
	fact erasureBasisSourceFact
	m    erasureBasisAuthorityMetadata
}

func captureErasureBasisAuthorityUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if tx == nil {
		return zero, errErasureBasisAuthority
	}
	parts, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	c := erasureBasisAuthorityCapture{ctx: ctx, tx: tx, fact: erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}, m: erasureBasisAuthorityMetadata{Version: 1}}
	switch family {
	case "authorization_config":
		if parts[0] != int64(1) {
			return zero, errErasureBasisAuthority
		}
		err = c.configuration(0)
	case "authorization_events":
		if parts[0].(int64) < 1 {
			return zero, errErasureBasisAuthority
		}
		err = c.configuration(parts[0].(int64))
	case "policy_state":
		if parts[0] != int64(1) {
			return zero, errErasureBasisAuthority
		}
		c.m.Singleton = 1
		err = tx.QueryRowContext(ctx, "SELECT epoch FROM policy_state WHERE singleton=1").Scan(&c.m.Epoch)
		if err == nil && c.m.Epoch <= 0 {
			err = errErasureBasisAuthority
		}
	case "scope_registry":
		err = c.registry(parts[0].(string))
	case "scopes":
		err = c.physical(parts[0].(string), false)
	case "legacy_scope_bindings":
		err = c.physical(parts[0].(string), true)
	case "project_registry":
		id := parts[0].(string)
		if !scopepolicy.ScopeID("project:" + id) {
			return zero, errErasureBasisAuthority
		}
		var actual string
		err = tx.QueryRowContext(ctx, "SELECT project_id FROM project_registry WHERE project_id=?", id).Scan(&actual)
		if err == nil {
			err = c.scope("project:" + actual)
		}
		c.m.Project = actual
		if err == nil {
			err = c.relation("project_scope", "scope_registry", 0, "project:"+actual)
		}
	case "client_grants":
		err = c.client(parts[0].(string), 0)
	case "client_grant_events":
		if parts[1].(int64) < 1 {
			return zero, errErasureBasisAuthority
		}
		err = c.client(parts[0].(string), parts[1].(int64))
	default:
		err = errErasureBasisAuthority
	}
	if err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	c.fact.Metadata, err = json.Marshal(c.m)
	if err != nil {
		return zero, err
	}
	// The metadata hash commits exactly the canonical typed JSON, not SQL bytes
	// or policy authority. Publisher still owns the independently sealed chain.
	c.fact.MetadataHash = knowledgeHash(c.fact.Metadata)
	slices.SortFunc(c.fact.Relations, func(a, b erasureBasisSourceRelation) int {
		if n := strings.Compare(a.Predicate, b.Predicate); n != 0 {
			return n
		}
		if n := strings.Compare(a.TargetFamily, b.TargetFamily); n != 0 {
			return n
		}
		if n := strings.Compare(a.TargetNativeKey, b.TargetNativeKey); n != 0 {
			return n
		}
		if a.TargetRevision < b.TargetRevision {
			return -1
		}
		if a.TargetRevision > b.TargetRevision {
			return 1
		}
		return 0
	})
	return c.fact, nil
}

func (c *erasureBasisAuthorityCapture) relation(predicate, family string, revision int64, parts ...any) error {
	key, err := encodeErasureBasisNativeKey(c.ctx, family, parts)
	if err != nil {
		return err
	}
	c.fact.Relations = append(c.fact.Relations, erasureBasisSourceRelation{Predicate: predicate, TargetFamily: family, TargetNativeKey: key, TargetRevision: revision})
	return nil
}

// Every variable-size native value is scalar-bounded before hydration. These
// are the producer's configuration/text limits, not lifetime catalog limits.
func (c *erasureBasisAuthorityCapture) bounds(query string, args ...any) error {
	var valid int
	if err := c.tx.QueryRowContext(c.ctx, query, args...).Scan(&valid); err != nil {
		return err
	}
	if valid != 1 {
		return errErasureBasisAuthority
	}
	return nil
}

func (c *erasureBasisAuthorityCapture) scope(id string) error {
	if !scopepolicy.ScopeID(id) {
		return errErasureBasisAuthority
	}
	var exists int
	err := c.tx.QueryRowContext(c.ctx, `SELECT EXISTS(SELECT 1 FROM scope_registry WHERE scope_id=? AND scope_id=family||':'||local_id AND family IN ('user','project','domain'))`, id).Scan(&exists)
	if err != nil {
		return err
	}
	if exists != 1 {
		return errErasureBasisAuthority
	}
	return nil
}

func (c *erasureBasisAuthorityCapture) registry(id string) error {
	if err := c.scope(id); err != nil {
		return err
	}
	if err := c.bounds(`SELECT length(CAST(scope_id AS BLOB))<=520 AND length(CAST(family AS BLOB))<=7 AND length(CAST(local_id AS BLOB))<=512 FROM scope_registry WHERE scope_id=?`, id); err != nil {
		return err
	}
	if err := c.tx.QueryRowContext(c.ctx, "SELECT scope_id,family,local_id FROM scope_registry WHERE scope_id=?", id).Scan(&c.m.Scope, &c.m.ScopeFamily, &c.m.LocalID); err != nil {
		return err
	}
	if !scopepolicy.Text(c.m.LocalID) || strings.Contains(c.m.LocalID, ":") {
		return errErasureBasisAuthority
	}
	return nil
}

func (c *erasureBasisAuthorityCapture) physical(id string, binding bool) error {
	if id != "global" && !scopepolicy.ScopeID(id) {
		return errErasureBasisAuthority
	}
	if err := c.bounds(`SELECT length(CAST(scope_key AS BLOB))<=520 AND length(CAST(mode AS BLOB))<=7 AND length(CAST(project_id AS BLOB))<=512 FROM scopes WHERE scope_key=?`, id); err != nil {
		return err
	}
	if err := c.tx.QueryRowContext(c.ctx, "SELECT scope_key,mode,project_id FROM scopes WHERE scope_key=?", id).Scan(&c.m.Physical, &c.m.Mode, &c.m.Project); err != nil {
		return err
	}
	expected := id
	if c.m.Mode == "global" && id == "global" && c.m.Project == "" {
		var core string
		if err := c.bounds("SELECT length(CAST(core_id AS BLOB))<=512 FROM core_metadata WHERE singleton=1"); err != nil {
			return err
		}
		if err := c.tx.QueryRowContext(c.ctx, "SELECT core_id FROM core_metadata WHERE singleton=1").Scan(&core); err != nil {
			return err
		}
		expected = "user:" + core
		if err := c.relation("core_owner", "core_metadata", 0, int64(1)); err != nil {
			return err
		}
	} else if c.m.Mode != "project" || id != "project:"+c.m.Project || !scopepolicy.ScopeID(id) {
		return errErasureBasisAuthority
	}
	if err := c.scope(expected); err != nil {
		return err
	}
	if err := c.bounds(`SELECT length(CAST(scope_id AS BLOB))<=520 AND scope_id=? FROM legacy_scope_bindings WHERE physical_scope=?`, expected, id); err != nil {
		return err
	}
	c.m.Scope = expected
	if err := c.relation("canonical_scope", "scope_registry", 0, expected); err != nil {
		return err
	}
	if binding {
		return c.relation("physical_scope", "scopes", 0, id)
	}
	return c.relation("legacy_binding", "legacy_scope_bindings", 0, id)
}

func (c *erasureBasisAuthorityCapture) readPolicy(revision int64) (scopepolicy.Configuration, string, int64, error) {
	var policy scopepolicy.Configuration
	if revision <= 0 {
		return policy, "", 0, errErasureBasisAuthority
	}
	if err := c.bounds(`SELECT length(CAST(configuration AS BLOB))<=65536 AND length(CAST(actor AS BLOB))<=512 AND length(CAST(reason AS BLOB))<=512 FROM authorization_events WHERE revision=?`, revision); err != nil {
		return policy, "", 0, err
	}
	var raw, actor, reason string
	var at int64
	if err := c.tx.QueryRowContext(c.ctx, "SELECT configuration,actor,reason,changed_at FROM authorization_events WHERE revision=?", revision).Scan(&raw, &actor, &reason, &at); err != nil {
		return policy, "", 0, err
	}
	if !scopepolicy.Text(actor) || !scopepolicy.Text(reason) || json.Unmarshal([]byte(raw), &policy) != nil {
		return policy, "", 0, errErasureBasisAuthority
	}
	// Validate only referenced immutable scopes; this remains bounded by one
	// 64KiB policy, independent of the registry's lifetime size.
	scopes := map[string]bool{}
	add := func(id string) {
		if id != "" {
			scopes[id] = true
		}
	}
	for _, b := range policy.Bindings {
		add(b.UserScope)
	}
	for _, g := range policy.Grants {
		add(g.Scope)
	}
	for _, d := range policy.Denies {
		if d.Kind == "identity" || d.Kind == "membership" {
			add(d.Subject)
		}
	}
	for _, p := range policy.Promotions {
		add(p.Scope)
		for _, id := range p.EligibleSources {
			add(id)
		}
		for _, id := range p.Destinations {
			add(id)
		}
	}
	for id := range scopes {
		if err := c.scope(id); err != nil {
			return policy, "", 0, err
		}
	}
	if err := policy.Validate(scopes); err != nil {
		return policy, "", 0, errErasureBasisAuthority
	}
	return policy, actor, at, nil
}

func (c *erasureBasisAuthorityCapture) configuration(revision int64) error {
	config := revision == 0
	if config {
		if err := c.bounds(`SELECT length(CAST(configuration AS BLOB))<=65536 AND length(CAST(actor AS BLOB))<=512 AND length(CAST(reason AS BLOB))<=512 FROM authorization_config WHERE singleton=1`); err != nil {
			return err
		}
		if err := c.tx.QueryRowContext(c.ctx, "SELECT revision FROM authorization_config WHERE singleton=1").Scan(&revision); err != nil {
			return err
		}
		if err := c.bounds(`SELECT EXISTS(SELECT 1 FROM authorization_events e JOIN authorization_config c ON e.revision=c.revision WHERE c.singleton=1 AND e.configuration=c.configuration AND e.actor=c.actor AND e.reason=c.reason AND e.changed_at=c.changed_at) AND (SELECT max(revision) FROM authorization_events)=?`, revision); err != nil {
			return err
		}
		c.m.Singleton = 1
		if err := c.relation("audit_revision", "authorization_events", revision, revision); err != nil {
			return err
		}
	}
	policy, actor, at, err := c.readPolicy(revision)
	if err != nil {
		return err
	}
	if revision == 1 {
		if len(policyEntries(policy)) != 0 || actor != "migration:008" || at != 0 {
			return errErasureBasisAuthority
		}
	} else {
		prior, _, before, err := c.readPolicy(revision - 1)
		if err != nil {
			return err
		}
		if at < before {
			return errErasureBasisAuthority
		}
		old, next := policyEntries(prior), policyEntries(policy)
		for key, entry := range old {
			n, exists := next[key]
			if !exists || !reflect.DeepEqual(entry.Value, n.Value) && n.Revision != entry.Revision+1 {
				return errErasureBasisAuthority
			}
		}
		for key, entry := range next {
			if _, exists := old[key]; !exists && entry.Revision != 1 {
				return errErasureBasisAuthority
			}
		}
		if err := c.relation("previous_revision", "authorization_events", revision-1, revision-1); err != nil {
			return err
		}
	}
	c.fact.NativeRevision = revision
	c.m.Revision = revision
	c.m.Actor = actor
	c.m.ChangedAt = at
	projected := erasureBasisAuthorityPolicy{Version: policy.Version, Bindings: policy.Bindings, Grants: policy.Grants, Denies: policy.Denies, Promotions: []erasureBasisAuthorityPromotion{}}
	for _, p := range policy.Promotions {
		projected.Promotions = append(projected.Promotions, erasureBasisAuthorityPromotion{p.Grant, p.ObjectID, p.Actor, true, p.SourceFingerprint, p.EligibleSources, p.Destinations, p.SourceGrants, p.ReleaseSurface})
	}
	c.m.Policy = &projected
	for i, b := range policy.Bindings {
		if b.UserScope != "" {
			if err := c.relation(fmt.Sprintf("bindings/%d/user_scope", i), "scope_registry", 0, b.UserScope); err != nil {
				return err
			}
		}
	}
	for i, g := range policy.Grants {
		if err := c.relation(fmt.Sprintf("grants/%d/scope", i), "scope_registry", 0, g.Scope); err != nil {
			return err
		}
	}
	for i, d := range policy.Denies {
		family := ""
		if d.Kind == "identity" || d.Kind == "membership" {
			family = "scope_registry"
		}
		if d.Kind == "object" {
			family = "atoms"
		}
		if family != "" {
			if err := c.relation(fmt.Sprintf("denies/%d/subject", i), family, 0, d.Subject); err != nil {
				return err
			}
		}
	}
	for i, p := range policy.Promotions {
		if err := c.relation(fmt.Sprintf("promotions/%d/object", i), "atoms", 0, p.ObjectID); err != nil {
			return err
		}
		if err := c.relation(fmt.Sprintf("promotions/%d/scope", i), "scope_registry", 0, p.Scope); err != nil {
			return err
		}
		for j, id := range p.EligibleSources {
			if err := c.relation(fmt.Sprintf("promotions/%d/eligible_sources/%d", i, j), "scope_registry", 0, id); err != nil {
				return err
			}
		}
		for j, id := range p.Destinations {
			if err := c.relation(fmt.Sprintf("promotions/%d/destinations/%d", i, j), "scope_registry", 0, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *erasureBasisAuthorityCapture) client(id string, eventRevision int64) error {
	if !clientTokenPattern.MatchString("qcg1." + id + "." + strings.Repeat("A", 43)) {
		return errErasureBasisAuthority
	}
	if err := c.bounds(`SELECT length(CAST(client_id AS BLOB))<=32 AND length(CAST(owner_principal AS BLOB))<=512 AND length(CAST(project_scope AS BLOB))<=520 AND length(CAST(actions AS BLOB))<=64 AND length(secret_hash)=64 AND secret_hash NOT GLOB '*[^0-9a-f]*' FROM client_grants WHERE grant_id=?`, id); err != nil {
		return err
	}
	var g clientGrant
	// Only a domain-separated commitment is published, never the credential
	// verifier itself. This retains immutable issuance identity across revocation.
	if err := c.tx.QueryRowContext(c.ctx, `SELECT grant_id,client_id,owner_principal,project_scope,actions,policy_revision,policy_epoch,revision,issued_at,valid_until,revoked_at FROM client_grants WHERE grant_id=?`, id).Scan(&g.ID, &g.ClientID, &g.Owner, &g.Project, &g.Actions, &g.PolicyRevision, &g.PolicyEpoch, &g.Revision, &g.Issued, &g.Expires, &g.Revoked); err != nil {
		return err
	}
	var actions []string
	if !clientIDPattern.MatchString(g.ClientID) || !scopepolicy.Text(g.Owner) || !strings.HasPrefix(g.Project, "project:") || json.Unmarshal([]byte(g.Actions), &actions) != nil || g.PolicyRevision <= 0 || g.PolicyEpoch <= 0 || g.Expires <= g.Issued {
		return errErasureBasisAuthority
	}
	var verifier, deviceKind string
	if err := c.tx.QueryRowContext(c.ctx, "SELECT secret_hash,device_kind FROM client_grants WHERE grant_id=?", id).Scan(&verifier, &deviceKind); err != nil {
		return err
	}
	c.m.CredentialBinding = knowledgeHash([]byte("erasure-basis-client-credential-v1\x00" + id + "\x00" + verifier))
	switch deviceKind {
	case "":
		if uint64(g.Expires)-uint64(g.Issued) > 86400000000 {
			return errErasureBasisAuthority
		}
	case "codex", "claude":
		if g.Expires != clientgrant.DeviceExpiry().UnixMicro() || !slices.Equal(actions, []string{"intake", "read"}) {
			return errErasureBasisAuthority
		}
	default:
		return errErasureBasisAuthority
	}
	canonical, err := clientActions(actions)
	if err != nil || !slices.Equal(canonical, actions) {
		return errErasureBasisAuthority
	}
	if err := c.scope(g.Project); err != nil {
		return err
	}
	if g.Revoked.Valid && (g.Revision != 2 || g.Revoked.Int64 < g.Issued) || !g.Revoked.Valid && g.Revision != 1 {
		return errErasureBasisAuthority
	}
	if _, _, _, err := c.readPolicy(g.PolicyRevision); err != nil {
		return err
	}
	if err := c.bounds(`SELECT (SELECT epoch FROM policy_state WHERE singleton=1)>=?`, g.PolicyEpoch); err != nil {
		return err
	}
	for revision := int64(1); revision <= g.Revision; revision++ {
		if err := c.bounds(`SELECT length(CAST(actor AS BLOB))<=512 AND length(CAST(kind AS BLOB))<=7 FROM client_grant_events WHERE grant_id=? AND revision=?`, id, revision); err != nil {
			return err
		}
		var kind, actor string
		var at int64
		if err := c.tx.QueryRowContext(c.ctx, "SELECT kind,actor,occurred_at FROM client_grant_events WHERE grant_id=? AND revision=?", id, revision).Scan(&kind, &actor, &at); err != nil {
			return err
		}
		expectedKind, expectedAt := "issued", g.Issued
		if revision == 2 {
			expectedKind, expectedAt = "revoked", g.Revoked.Int64
		}
		if actor != g.Owner || kind != expectedKind || at != expectedAt {
			return errErasureBasisAuthority
		}
		if eventRevision == revision {
			c.m.Kind, c.m.Actor, c.m.Occurred = kind, actor, at
		}
	}
	if err := c.bounds(`SELECT count(*)=? FROM client_grant_events WHERE grant_id=?`, g.Revision, id); err != nil {
		return err
	}
	if eventRevision != 0 && (eventRevision < 1 || eventRevision > g.Revision) {
		return errErasureBasisAuthority
	}
	if eventRevision == 0 {
		c.fact.NativeRevision = g.Revision
		c.m.DeviceKind = deviceKind
		c.m.GrantID, c.m.ClientID, c.m.Owner, c.m.Scope, c.m.Actions = id, g.ClientID, g.Owner, g.Project, actions
		c.m.PolicyRevision, c.m.PolicyEpoch, c.m.Revision, c.m.Issued, c.m.Expires = g.PolicyRevision, g.PolicyEpoch, g.Revision, g.Issued, g.Expires
		if g.Revoked.Valid {
			value := g.Revoked.Int64
			c.m.Revoked = &value
		}
		if err := c.relation("project_scope", "scope_registry", 0, g.Project); err != nil {
			return err
		}
		if err := c.relation("policy_revision", "authorization_events", g.PolicyRevision, g.PolicyRevision); err != nil {
			return err
		}
		for revision := int64(1); revision <= g.Revision; revision++ {
			if err := c.relation(fmt.Sprintf("audit/%d", revision), "client_grant_events", revision, id, revision); err != nil {
				return err
			}
		}
	} else {
		c.fact.NativeRevision = eventRevision
		c.m.GrantID, c.m.Revision = id, eventRevision
		// Grant identity uses no current revision: the immutable issuance fields
		// remain its producer basis even after the one permitted revocation.
		if err := c.relation("grant", "client_grants", 0, id); err != nil {
			return err
		}
	}
	return nil
}

func captureErasureBasisAuthority(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisAuthorityUsing(ctx, reader, family, nativeKey)
}
