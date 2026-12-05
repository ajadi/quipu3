package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
)

// This descriptor covers the exhaustive local session.begin corpus: every
// session.begin graph, and nothing else. Other command graphs and the global
// row ownership of the shared Solo tables are proven by their own families
// and the catalog command ledger. It supplies no deleted-content authority.
type soloIntegrityContentBegin struct {
	Core, Schema, AtomSources, Session, SessionProof, Digest string
	Epoch, Rows                                              int64
}

type soloIntegrityBeginCursor struct {
	guard, parent                      *soloIntegrityAtomSourceCursor
	session                            *soloIntegritySessionCursor
	proof                              soloIntegrityContentSession
	stage                              int
	command, requestDigest, stepDigest string
	ids                                [4]string // label, request, result, postcondition
	epoch, at                          int64
	args                               domain.SoloSessionBeginArguments
	graphSession, lastCommand          string
	commands                           []string
	commandIndex                       int
	graphs                             int64
	preflight                          bool
}

func (s *Store) beginSoloIntegrityContentBegin(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, session *soloIntegritySessionCursor) (*soloIntegrityBeginCursor, error) {
	if s == nil || atoms == nil || atoms.store != s || session == nil || session.parent != atoms || !soloIntegrityCatalogSameSource(atoms, session.guard) {
		return nil, sanitationUnavailable()
	}
	work := ctx
	if err := soloBeginAuthorizationBounds(work, atoms.lease.tx); err != nil {
		return nil, atoms.reject(soloIntegrityWorkError(ctx, err))
	}
	proof, err := session.Finalize(work)
	if err != nil {
		return nil, err
	}
	guard := *atoms
	guard.digest = sha256.New()
	c := &soloIntegrityBeginCursor{guard: &guard, parent: atoms, session: session, proof: proof}
	if err = c.fence(work); err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	// Only the historical serialized header has this static-zero field.
	// The session proof and live lease retain their separate current shapes.
	type historicalSession struct {
		soloIntegrityContentSession
		ExpiresAt time.Time
	}
	if err = guard.encode(struct {
		Version string
		Session historicalSession
	}{"solo-integrity-begin/v3", historicalSession{proof, time.Time{}}}); err != nil {
		return nil, guard.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

// Begin's project-only decision still loads the complete authorization snapshot
// before discarding Objects. Bound guards and active memberships as well as the
// configuration/registry, before any parent fence or snapshot can hydrate them.
// Reuse the owner-control scalar budget so both consumers have the same fixed
// two MiB resident allowance, including JSON expansion and object/map overhead.
func soloBeginAuthorizationBounds(ctx context.Context, tx *sql.Tx) error {
	return soloOwnerControlBounds(ctx, tx)
}

func (c *soloIntegrityBeginCursor) fence(ctx context.Context) error {
	return c.fenceWith(ctx, nil)
}

func (c *soloIntegrityBeginCursor) fenceWith(ctx context.Context, w *soloReadOwnerWitness) error {
	if c == nil || c.guard == nil || c.session == nil || c.session.parent != c.parent || !soloIntegrityCatalogSameSource(c.parent, c.session.guard) {
		return sanitationUnavailable()
	}
	if err := soloBeginAuthorizationBounds(ctx, c.guard.lease.tx); err != nil {
		return err
	}
	if err := c.guard.fenceWith(ctx, w); err != nil {
		return err
	}
	current, err := c.session.finalizeWith(ctx, w)
	if err != nil {
		return err
	}
	if current != c.proof {
		return sanitationUnavailable()
	}
	if err = soloSessionControlBounds(ctx, c.guard.lease.tx); err != nil {
		return err
	}
	snapshot, err := c.guard.store.authorizationRootSnapshot(ctx, c.guard.lease.tx)
	if err != nil {
		return err
	}
	d, err := soloResolve(ctx, snapshot, soloVariantRoot, c.guard.owner.principal, &c.guard.owner.selector, "get", soloAuthorityNow(ctx), false)
	if err != nil {
		return err
	}
	if _, ok := d.Grants[c.guard.owner.selector.CurrentProject]; !ok {
		return sanitationUnavailable()
	}
	return c.guard.lease.narrowExpiry(d.ExpiresAt)
}

func (c *soloIntegrityBeginCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil || c.guard == nil {
		return false, sanitationUnavailable()
	}
	work := ctx
	defer func() {
		if err != nil {
			err = c.guard.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	if err = c.fence(work); err != nil {
		return false, err
	}
	if c.stage == 5 {
		return true, nil
	}
	if c.stage == 0 {
		err = c.metadata(work)
	} else {
		err = c.payload(work, c.stage-1)
	}
	if err != nil {
		return false, err
	}
	c.stage++
	if c.stage == 5 {
		c.graphs++
		if c.graphs != c.proof.Sessions {
			c.stage = 0
			c.args = domain.SoloSessionBeginArguments{}
		}
	}
	if err = c.fence(work); err != nil {
		return false, err
	}
	return c.stage == 5, nil
}

func (c *soloIntegrityBeginCursor) metadata(ctx context.Context) error {
	g := c.guard
	if !c.preflight {
		if err := c.corpusBounds(ctx); err != nil {
			return err
		}
		c.preflight = true
	}
	if c.commandIndex == len(c.commands) {
		rows, err := g.lease.tx.QueryContext(ctx, `SELECT command_id FROM solo_commands WHERE operation='session.begin' AND command_id>? ORDER BY command_id LIMIT 64`, c.lastCommand)
		if err != nil {
			return err
		}
		c.commands = nil
		c.commandIndex = 0
		for rows.Next() {
			var id string
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			c.commands = append(c.commands, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if len(c.commands) == 0 {
			return sanitationUnavailable()
		}
	}
	c.command = c.commands[c.commandIndex]
	c.commandIndex++
	c.lastCommand = c.command
	var valid bool
	err := g.lease.tx.QueryRowContext(ctx, `SELECT command_id,request_payload_id,request_digest,policy_epoch,admitted_at FROM solo_commands WHERE command_id=? AND operation='session.begin'`, c.command).Scan(&c.command, &c.ids[1], &c.requestDigest, &c.epoch, &c.at)
	if err != nil {
		return err
	}
	if domain.ValidateSoloID(c.command) != nil || domain.ValidateSoloID(c.ids[1]) != nil {
		return sanitationUnavailable()
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT session_id FROM solo_session_phases WHERE command_id=?`, c.command).Scan(&c.graphSession); err != nil {
		return err
	}
	if domain.ValidateSoloID(c.graphSession) != nil {
		return sanitationUnavailable()
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM solo_sessions WHERE session_id=? AND created_at=? AND length(CAST(label_payload_id AS BLOB))=36`, c.graphSession, c.at).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return sanitationUnavailable()
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT label_payload_id FROM solo_sessions WHERE session_id=?`, c.graphSession).Scan(&c.ids[0]); err != nil {
		return err
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM solo_session_phases WHERE session_id=? AND command_id=? AND revision=1 AND phase='active' AND admission_cutoff IS NULL AND effect_count IS NULL AND effects_digest IS NULL AND occurred_at=?`, c.graphSession, c.command, c.at).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return sanitationUnavailable()
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM solo_command_initial_steps WHERE command_id=? AND step=1`, c.command).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return sanitationUnavailable()
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM solo_command_steps WHERE command_id=? AND step=1 AND previous_digest IS NULL AND state='complete' AND next_effect_ordinal=1 AND policy_epoch=? AND occurred_at=? AND length(CAST(step_digest AS BLOB))=64 AND length(CAST(postcondition_payload_id AS BLOB))=36 AND length(CAST(result_payload_id AS BLOB))=36`, c.command, c.epoch, c.at).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return sanitationUnavailable()
	}
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT step_digest,result_payload_id,postcondition_payload_id FROM solo_command_steps WHERE command_id=? AND step=1`, c.command).Scan(&c.stepDigest, &c.ids[2], &c.ids[3]); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, id := range c.ids {
		if domain.ValidateSoloID(id) != nil || seen[id] {
			return sanitationUnavailable()
		}
		seen[id] = true
	}
	b, _ := json.Marshal(map[string]any{"command_id": c.command, "step": 1, "previous_digest": nil, "state": "complete", "next_effect_ordinal": 1, "policy_epoch": c.epoch, "postcondition_payload_id": c.ids[3], "result_payload_id": c.ids[2], "occurred_at": c.at})
	if soloDigest(b) != c.stepDigest {
		return sanitationUnavailable()
	}
	return g.encode(struct {
		Command, Session string
		IDs              [4]string
		Request, Step    string
		Epoch, At        int64
	}{c.command, c.graphSession, c.ids, c.requestDigest, c.stepDigest, c.epoch, c.at})
}

func (c *soloIntegrityBeginCursor) corpusBounds(ctx context.Context) error {
	g := c.guard
	n := c.proof.Sessions
	if n < 1 || n > 4096 {
		return domain.Fail("backpressure", "session.begin corpus exceeds bounded proof budget")
	}
	// Independent physical counts and distinct reference closure precede bodies;
	// per-graph checks below then prove every command/session pairing and seal.
	// Sessions and phases belong only to begin graphs; shared command and
	// payload tables are counted here per begin graph, globally by the ledger.
	for query, want := range map[string]int64{
		"SELECT count(*) FROM solo_session_phases":                           n,
		"SELECT count(*) FROM solo_sessions":                                 n,
		"SELECT count(*) FROM solo_commands WHERE operation='session.begin'": n,
		"SELECT count(*) FROM solo_command_initial_steps i JOIN solo_commands c ON c.command_id=i.command_id AND c.operation='session.begin'": n,
		"SELECT count(*) FROM solo_command_steps z JOIN solo_commands c ON c.command_id=z.command_id AND c.operation='session.begin'":         n,
		"SELECT count(*) FROM solo_payload_sources":    0,
		"SELECT count(*) FROM solo_payload_redactions": 0,
	} {
		var got int64
		if err := g.lease.tx.QueryRowContext(ctx, query).Scan(&got); err != nil {
			return err
		}
		if got != want {
			return domain.Fail("not_available", "session.begin graph contains unsupported rows")
		}
	}
	var valid bool
	err := g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=? FROM solo_commands WHERE core_id=? AND principal=? AND binding_kind='local' AND binding_id=? AND project_scope=? AND operation='session.begin' AND preview_id IS NULL AND grant_id IS NULL AND grant_revision IS NULL AND length(CAST(command_id AS BLOB))=36 AND length(CAST(request_payload_id AS BLOB))=36 AND length(CAST(request_digest AS BLOB))=64 AND policy_epoch>0 AND admitted_at>0`, n, g.core, g.owner.principal, g.owner.binding, g.owner.selector.CurrentProject).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return sanitationUnavailable()
	}
	// Every phase must name its own session exactly once. The physical session
	// and command counts alone do not exclude disconnected or shared graphs.
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=? AND count(DISTINCT session_id)=? AND count(DISTINCT command_id)=? FROM solo_session_phases WHERE revision=1 AND EXISTS(SELECT 1 FROM solo_sessions s WHERE s.session_id=solo_session_phases.session_id) AND EXISTS(SELECT 1 FROM solo_commands c WHERE c.command_id=solo_session_phases.command_id AND c.operation='session.begin')`, n, n, n).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return sanitationUnavailable()
	}
	if err = g.lease.tx.QueryRowContext(ctx, `WITH begins(id) AS (SELECT command_id FROM solo_commands WHERE operation='session.begin'), refs(id) AS (
 SELECT label_payload_id FROM solo_sessions UNION ALL
 SELECT request_payload_id FROM solo_commands WHERE command_id IN begins UNION ALL
 SELECT result_payload_id FROM solo_command_steps WHERE command_id IN begins UNION ALL
 SELECT postcondition_payload_id FROM solo_command_steps WHERE command_id IN begins)
 SELECT count(*)=? AND count(DISTINCT id)=? AND count(*)=sum(CASE WHEN EXISTS(SELECT 1 FROM solo_payloads p WHERE p.payload_id=refs.id) AND length(CAST(id AS BLOB))=36 THEN 1 ELSE 0 END) FROM refs`, 4*n, 4*n).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return sanitationUnavailable()
	}
	return nil
}

func (c *soloIntegrityBeginCursor) payload(ctx context.Context, role int) error {
	g := c.guard
	id := c.ids[role]
	var valid bool
	// Do not select content, digest or untrusted strings before scalar bounds and
	// exact logical-erasure/source-free seal validation have succeeded.
	err := g.lease.tx.QueryRowContext(ctx, `SELECT count(*)=1 FROM solo_payloads p WHERE payload_id=? AND core_id=? AND principal=? AND project_scope=? AND policy_epoch=? AND admitted_at=? AND payload_state='present' AND typeof(content)='text' AND length(CAST(content AS BLOB)) BETWEEN 1 AND 65536 AND length(CAST(content_digest AS BLOB))=64 AND NOT EXISTS(SELECT 1 FROM erasure_objects e WHERE e.object_kind='solo_payload' AND e.object_id=p.payload_id) AND EXISTS(SELECT 1 FROM solo_payload_seals z WHERE z.payload_id=p.payload_id AND source_count=0 AND sources_digest=?)`, id, g.core, g.owner.principal, g.owner.selector.CurrentProject, c.epoch, c.at, soloDigest([]byte("[]"))).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return sanitationUnavailable()
	}
	var body []byte
	var digest string
	if err = g.lease.tx.QueryRowContext(ctx, `SELECT content,content_digest FROM solo_payloads WHERE payload_id=?`, id).Scan(&body, &digest); err != nil {
		return err
	}
	if soloDigest(body) != digest || role == 1 && digest != c.requestDigest {
		return sanitationUnavailable()
	}
	var envelope struct {
		Version string              `json:"version"`
		Value   json.RawMessage     `json:"value"`
		Sources []soloPayloadSource `json:"sources"`
	}
	if json.Unmarshal(body, &envelope) != nil || envelope.Version != "solo-payload/v1" || envelope.Sources == nil || len(envelope.Sources) != 0 {
		return sanitationUnavailable()
	}
	var value any
	switch role {
	case 0:
		if json.Unmarshal(envelope.Value, &c.args) != nil || len(c.args.Label) > 128 || !utf8.ValidString(c.args.Label) || bytes.IndexByte([]byte(c.args.Label), 0) >= 0 {
			return sanitationUnavailable()
		}
		value = c.args
	case 1:
		var req soloBeginRequest
		if json.Unmarshal(envelope.Value, &req) != nil {
			return sanitationUnavailable()
		}
		selector := g.owner.selector
		selector.RelatedScopes = append([]string(nil), selector.RelatedScopes...)
		slices.Sort(selector.RelatedScopes)
		expected := soloBeginRequest{domain.SoloOperationsVersion, "session.begin", selector, c.args, c.command}
		a, _ := json.Marshal(req)
		b, _ := json.Marshal(expected)
		if !bytes.Equal(a, b) {
			return sanitationUnavailable()
		}
		value = expected
	case 2:
		value = SoloSessionReceipt{CommandID: c.command, SessionID: c.graphSession, Phase: "active", Revision: 1}
	case 3:
		value = map[string]any{"session_id": c.graphSession, "phase": "active", "revision": 1, "command_id": c.command}
	}
	expected, err := newSoloPayload(g.core, g.owner.principal, g.owner.selector.CurrentProject, c.epoch, c.at, value)
	if err != nil {
		return err
	}
	if !bytes.Equal(expected.Content, body) {
		return sanitationUnavailable()
	}
	return g.encode(struct {
		ID, Digest string
		Role       int
	}{id, digest, role})
}

func (c *soloIntegrityBeginCursor) Finalize(ctx context.Context) (soloIntegrityContentBegin, error) {
	return c.finalizeWith(ctx, nil)
}

func (c *soloIntegrityBeginCursor) finalizeWith(ctx context.Context, w *soloReadOwnerWitness) (soloIntegrityContentBegin, error) {
	var zero soloIntegrityContentBegin
	if c == nil || c.guard == nil || c.stage != 5 {
		return zero, sanitationUnavailable()
	}
	work := ctx
	if err := c.fenceWith(work, w); err != nil {
		return zero, c.guard.reject(soloIntegrityWorkError(ctx, err))
	}
	return soloIntegrityContentBegin{c.guard.core, c.proof.Schema, c.proof.AtomSources, c.proof.Session, c.proof.Digest, hex.EncodeToString(c.guard.digest.Sum(nil)), c.guard.owner.epoch, 12 * c.proof.Sessions}, nil
}
