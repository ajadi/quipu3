package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
)

var errErasureBasisContextProcedure = errors.New("invalid native context/procedure basis")

// This is an inert forward capture, not an authorization decision. In particular
// a scrubbed WC command has no recoverable original command SHA in schema 055.
// A publisher must retain the pre-GC fact before GC to replay that commitment.
// Evidence and State effect dependencies do not persist the assertion version
// selected by WC replay's QueryRow. Repeated interpretation/acceptance versions
// legitimately share evidence. Their original selected assertion authority is
// unavailable here; a publisher must require a separate admitted forward proof.
// Relations are a complete replacement set. The slice API has no invented
// lifetime ceiling; a future publisher must stream these bounded native rows.
type erasureBasisCPConfig struct {
	prefix, id, kind, copy                                string
	revisions, dependencies, membershipBytes, recipeBytes int64
}

func erasureBasisCPFamily(family string) (erasureBasisCPConfig, string, bool) {
	for _, c := range []erasureBasisCPConfig{
		{"working_context", "context_id", "working_context", "recipe", 1024, 512, 16384, 16384},
		{"procedure", "candidate_id", "procedure", "recipe", 32, 2048, 32768, 32768},
	} {
		for _, suffix := range []string{"records", "versions", "commands", "dependencies"} {
			if family == c.prefix+"_"+suffix {
				return c, suffix, true
			}
		}
		if family == "erasure_"+c.prefix+"_redactions" {
			return c, "redactions", true
		}
		if c.prefix == "working_context" && family == "erasure_working_context_roots" {
			return c, "roots", true
		}
	}
	return erasureBasisCPConfig{}, "", false
}

type erasureBasisCPRecord struct {
	ID                       string   `json:"id"`
	Memberships              []string `json:"memberships"`
	Head                     int64    `json:"head_revision"`
	History                  string   `json:"history_sha256"`
	Created                  int64    `json:"created_at"`
	OriginalHistoryAvailable bool     `json:"original_history_available"`
	HistoryBindingAvailable  bool     `json:"history_binding_available"`
}
type erasureBasisCPVersion struct {
	ID                  string                       `json:"id"`
	Revision            int64                        `json:"revision"`
	PayloadHash         string                       `json:"payload_sha256"`
	Recorded            int64                        `json:"recorded_at"`
	Principal           string                       `json:"principal"`
	CommandID           string                       `json:"command_id"`
	Fingerprint         string                       `json:"command_fingerprint"`
	OriginalCommandHash string                       `json:"original_command_sha256,omitempty"`
	OriginalAvailable   bool                         `json:"original_command_available"`
	RecipeAvailable     bool                         `json:"original_recipe_available"`
	RecipeHash          string                       `json:"recipe_commitment_sha256,omitempty"`
	BodyHash            string                       `json:"body_commitment_sha256,omitempty"`
	State               string                       `json:"state,omitempty"`
	Verification        string                       `json:"verification,omitempty"`
	Sources             []domain.ProcedureSource     `json:"sources,omitempty"`
	Environment         *domain.ProcedureEnvironment `json:"environment,omitempty"`
}
type erasureBasisCPDependency struct {
	ID                 string `json:"id"`
	Revision           int64  `json:"revision"`
	Kind               string `json:"dependency_kind"`
	DependencyID       string `json:"dependency_id"`
	DependencyRevision int64  `json:"dependency_revision"`
}
type erasureBasisCPSeal struct {
	Receipt      string `json:"receipt_id"`
	ID           string `json:"object_id"`
	Revision     int64  `json:"object_revision"`
	CopyKind     string `json:"copy_kind"`
	CopyRevision int64  `json:"copy_revision"`
	Bytes        int64  `json:"original_payload_bytes"`
	At           int64  `json:"redacted_at"`
}

func captureErasureBasisContextProcedureUsing(ctx context.Context, tx erasureBasisReader, family, nativeKey string) (erasureBasisSourceFact, error) {
	var zero erasureBasisSourceFact
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	c, suffix, ok := erasureBasisCPFamily(family)
	if !ok || tx == nil {
		return zero, errErasureBasisContextProcedure
	}
	p, err := decodeErasureBasisNativeKey(ctx, family, nativeKey)
	if err != nil {
		return zero, err
	}
	f := erasureBasisSourceFact{Family: family, NativeKey: nativeKey, Relations: []erasureBasisSourceRelation{}}
	var metadata any
	switch suffix {
	case "records":
		id := p[0].(string)
		m, edges, e := erasureBasisCPReadRecord(ctx, tx, c, id)
		metadata, f.NativeRevision, f.Relations, err = m, m.Head, edges, e
	case "versions":
		m, edges, _, e := erasureBasisCPReadVersion(ctx, tx, c, p[0].(string), p[1].(int64))
		metadata, f.NativeRevision, f.Relations, err = m, m.Revision, edges, e
	case "commands":
		principal, command := p[0].(string), p[1].(string)
		if domain.ValidateID(command) != nil || len(principal) < 1 || utf8.RuneCountInString(principal) > 256 {
			return zero, errErasureBasisContextProcedure
		}
		if err = erasureBasisBoundedRow(ctx, tx, "SELECT count(*),coalesce(max(length(CAST("+c.id+" AS BLOB))),0) FROM "+family+" WHERE principal=? AND command_id=?", 36, principal, command); err != nil {
			return zero, err
		}
		var id string
		var rev int64
		if err = tx.QueryRowContext(ctx, "SELECT "+c.id+",revision FROM "+family+" WHERE principal=? AND command_id=?", principal, command).Scan(&id, &rev); err != nil {
			return zero, err
		}
		m, edges, _, e := erasureBasisCPReadVersion(ctx, tx, c, id, rev)
		if e == nil && (m.Principal != principal || m.CommandID != command) {
			e = errErasureBasisContextProcedure
		}
		metadata, f.NativeRevision, err = m, rev, e
		// The command points to its version and complete retained dependency basis;
		// omit the version's back-reference to this same command.
		for _, edge := range edges {
			if edge.TargetFamily != family {
				f.Relations = append(f.Relations, edge)
			}
		}
		if err == nil {
			err = erasureBasisCPAdd(ctx, &f.Relations, "revision", c.prefix+"_versions", rev, id, rev)
		}
	case "dependencies":
		m := erasureBasisCPDependency{p[0].(string), p[1].(int64), p[2].(string), p[3].(string), p[4].(int64)}
		if err = erasureBasisBoundedRow(ctx, tx, "SELECT count(*),0 FROM "+family+" WHERE "+c.id+"=? AND revision=? AND dependency_kind=? AND dependency_id=? AND dependency_revision=?", 0, m.ID, m.Revision, m.Kind, m.DependencyID, m.DependencyRevision); err != nil {
			return zero, err
		}
		if err = erasureBasisCPVersionExists(ctx, tx, c, m.ID, m.Revision); err == nil {
			err = erasureBasisCPAdd(ctx, &f.Relations, "revision", c.prefix+"_versions", m.Revision, m.ID, m.Revision)
		}
		if err == nil {
			err = erasureBasisCPDependencyEdges(ctx, tx, c, erasureObjectKey{m.Kind, m.DependencyID, m.DependencyRevision}, &f.Relations)
		}
		metadata, f.NativeRevision = m, m.Revision
	case "redactions":
		m, edges, e := erasureBasisCPReadSeal(ctx, tx, c, p[0].(string), p[1].(string), p[2].(int64))
		metadata, f.Relations, err = m, edges, e
	case "roots":
		receipt, id := p[0].(string), p[1].(string)
		if domain.ValidateID(receipt) != nil || domain.ValidateID(id) != nil {
			return zero, errErasureBasisContextProcedure
		}
		if err = erasureBasisBoundedRow(ctx, tx, "SELECT count(*),0 FROM erasure_working_context_roots WHERE receipt_id=? AND context_id=?", 0, receipt, id); err != nil {
			return zero, err
		}
		var rev int64
		if err = tx.QueryRowContext(ctx, "SELECT expected_revision FROM erasure_working_context_roots WHERE receipt_id=? AND context_id=?", receipt, id).Scan(&rev); err != nil {
			return zero, err
		}
		var valid bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_objects WHERE receipt_id=? AND object_kind='working_context' AND object_id=? AND object_revision=?)`, receipt, id, rev).Scan(&valid)
		if err == nil && (!valid || rev < 1 || rev > c.revisions) {
			err = errErasureBasisContextProcedure
		}
		var sequence int64
		if err == nil {
			err = tx.QueryRowContext(ctx, "SELECT sequence FROM erasure_receipts WHERE receipt_id=?", receipt).Scan(&sequence)
			if err == nil && sequence < 1 {
				err = errErasureBasisContextProcedure
			}
		}
		if err == nil {
			err = erasureBasisCPVersionExists(ctx, tx, c, id, rev)
		}
		if err == nil {
			err = erasureBasisCPAdd(ctx, &f.Relations, "receipt_id", "erasure_receipts", 0, sequence)
		}
		if err == nil {
			err = erasureBasisCPAdd(ctx, &f.Relations, "root", "working_context_versions", rev, id, rev)
		}
		metadata = struct {
			Receipt, ID string
			Revision    int64
		}{receipt, id, rev}
		if err == nil {
			err = erasureBasisCPAdd(ctx, &f.Relations, "object", "erasure_objects", 0, receipt, c.kind, id, rev)
		}
	}
	if err != nil {
		return zero, err
	}
	f.Metadata, err = json.Marshal(metadata)
	if err != nil {
		return zero, err
	}
	f.MetadataHash = knowledgeHash(f.Metadata)
	return f, nil
}

func erasureBasisCPAdd(ctx context.Context, edges *[]erasureBasisSourceRelation, predicate, family string, revision int64, parts ...any) error {
	edge, err := erasureBasisRelation(ctx, predicate, family, revision, parts...)
	if err == nil && !slices.Contains(*edges, edge) {
		*edges = append(*edges, edge)
	}
	return err
}

func erasureBasisCPVersionExists(ctx context.Context, tx erasureBasisReader, c erasureBasisCPConfig, id string, rev int64) error {
	if domain.ValidateID(id) != nil || rev < 1 || rev > c.revisions {
		return errErasureBasisContextProcedure
	}
	var valid bool
	err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM "+c.prefix+"_versions v JOIN "+c.prefix+"_records r ON r."+c.id+"=v."+c.id+" WHERE v."+c.id+"=? AND v.revision=? AND r.head_revision>=v.revision)", id, rev).Scan(&valid)
	if err == nil && !valid {
		err = errErasureBasisContextProcedure
	}
	return err
}

func erasureBasisCPReadDependencies(ctx context.Context, tx erasureBasisReader, c erasureBasisCPConfig, id string, rev int64) ([]erasureObjectKey, error) {
	var count, bytes int64
	err := tx.QueryRowContext(ctx, "SELECT count(*),coalesce(max(max(length(CAST(dependency_kind AS BLOB)),length(CAST(dependency_id AS BLOB)))),0) FROM "+c.prefix+"_dependencies WHERE "+c.id+"=? AND revision=?", id, rev).Scan(&count, &bytes)
	if err != nil {
		return nil, err
	}
	if count < 0 || count > c.dependencies || bytes > 256 {
		return nil, errErasureBasisContextProcedure
	}
	rows, err := tx.QueryContext(ctx, "SELECT dependency_kind,dependency_id,dependency_revision FROM "+c.prefix+"_dependencies WHERE "+c.id+"=? AND revision=? ORDER BY dependency_kind,dependency_id,dependency_revision", id, rev)
	if err != nil {
		return nil, err
	}
	deps := []erasureObjectKey{}
	for rows.Next() {
		var d erasureObjectKey
		if err = rows.Scan(&d.Kind, &d.ID, &d.Revision); err != nil {
			break
		}
		deps = append(deps, d)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return nil, err
	}
	if c.prefix == "procedure" {
		normalized, _, e := procedureDependencyBinding(deps)
		if e != nil || !slices.Equal(normalized, deps) {
			return nil, errErasureBasisContextProcedure
		}
	}
	return deps, nil
}

func erasureBasisCPReadVersion(ctx context.Context, tx erasureBasisReader, c erasureBasisCPConfig, id string, rev int64) (erasureBasisCPVersion, []erasureBasisSourceRelation, []erasureObjectKey, error) {
	m := erasureBasisCPVersion{ID: id, Revision: rev}
	edges := []erasureBasisSourceRelation{}
	fail := func(err error) (erasureBasisCPVersion, []erasureBasisSourceRelation, []erasureObjectKey, error) {
		return m, nil, nil, err
	}
	if err := erasureBasisCPVersionExists(ctx, tx, c, id, rev); err != nil {
		return fail(err)
	}
	for _, suffix := range []string{"versions", "commands"} {
		limit := c.recipeBytes
		if suffix == "commands" {
			limit = 32768
		}
		err := erasureBasisBoundedRow(ctx, tx, "SELECT count(*),coalesce(max(length(CAST(payload AS BLOB))),0) FROM "+c.prefix+"_"+suffix+" WHERE "+c.id+"=? AND revision=?", int(limit), id, rev)
		if err != nil {
			return fail(err)
		}
	}
	// Identity columns are bounded separately; a short body cannot hide an
	// oversized command principal introduced by a damaged artifact.
	if err := erasureBasisBoundedRow(ctx, tx, "SELECT count(*),coalesce(max(max(length(CAST(principal AS BLOB)),length(CAST(command_id AS BLOB)),length(CAST(command_fingerprint AS BLOB)))),0) FROM "+c.prefix+"_commands WHERE "+c.id+"=? AND revision=?", 1024, id, rev); err != nil {
		return fail(err)
	}
	if err := erasureBasisBoundedRow(ctx, tx, "SELECT count(*),coalesce(max(length(CAST(payload_sha256 AS BLOB))),0) FROM "+c.prefix+"_versions WHERE "+c.id+"=? AND revision=?", 64, id, rev); err != nil {
		return fail(err)
	}
	var raw, commandRaw string
	var commandAt int64
	err := tx.QueryRowContext(ctx, "SELECT v.payload,v.payload_sha256,v.recorded_at,q.principal,q.command_id,q.command_fingerprint,q.payload,q.recorded_at FROM "+c.prefix+"_versions v JOIN "+c.prefix+"_commands q ON q."+c.id+"=v."+c.id+" AND q.revision=v.revision WHERE v."+c.id+"=? AND v.revision=?", id, rev).Scan(&raw, &m.PayloadHash, &m.Recorded, &m.Principal, &m.CommandID, &m.Fingerprint, &commandRaw, &commandAt)
	if err != nil {
		return fail(err)
	}
	if len(m.Principal) < 1 || utf8.RuneCountInString(m.Principal) > 256 || !validSHA256(m.PayloadHash) || !validSHA256(m.Fingerprint) || domain.ValidateID(m.CommandID) != nil || m.Recorded <= 0 || commandAt != m.Recorded {
		return fail(errErasureBasisContextProcedure)
	}
	deps, err := erasureBasisCPReadDependencies(ctx, tx, c, id, rev)
	if err != nil {
		return fail(err)
	}
	for _, d := range deps {
		if err = erasureBasisCPAdd(ctx, &edges, "dependency", c.prefix+"_dependencies", rev, id, rev, d.Kind, d.ID, d.Revision); err != nil {
			return fail(err)
		}
		if err = erasureBasisCPDependencyEdges(ctx, tx, c, d, &edges); err != nil {
			return fail(err)
		}
	}
	if err = erasureBasisCPAdd(ctx, &edges, "command", c.prefix+"_commands", rev, m.Principal, m.CommandID); err != nil {
		return fail(err)
	}
	m.OriginalAvailable = true
	m.RecipeAvailable = true
	for _, body := range []struct{ kind, raw string }{{c.copy, raw}, {"command", commandRaw}} {
		var sealed bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM erasure_"+c.prefix+"_redactions WHERE copy_kind=? AND copy_id=? AND copy_revision=?)", body.kind, id, rev).Scan(&sealed); err != nil {
			return fail(err)
		}
		if sealed {
			_, _, e := erasureBasisCPReadSeal(ctx, tx, c, body.kind, id, rev)
			if e != nil {
				return fail(e)
			}
			if err = erasureBasisCPAdd(ctx, &edges, "redaction", "erasure_"+c.prefix+"_redactions", 0, body.kind, id, rev); err != nil {
				return fail(err)
			}
			if body.kind == "command" {
				m.OriginalAvailable = false
			} else {
				m.RecipeAvailable = false
			}
		} else if body.kind == c.copy && knowledgeHash([]byte(body.raw)) != m.PayloadHash {
			return fail(errErasureBasisContextProcedure)
		}
	}
	if !m.OriginalAvailable {
		if c.prefix == "procedure" {
			enabled, e := erasureBasisProjectionEnabled(ctx, tx)
			if e != nil {
				return fail(e)
			}
			if enabled {
				// An intact recipe still has its original immutable version SHA.
				// A projection FK alone cannot authenticate two lost bodies.
				if !m.RecipeAvailable {
					return fail(errErasureBasisContextProcedure)
				}
				var payload procedureCandidatePayload
				if selectionEventDecode(raw, &payload) != nil {
					return fail(errErasureBasisContextProcedure)
				}
				if e = erasureBasisCheckProcedureProjection(ctx, tx, id, rev, payload.Body.Environment); e != nil {
					return fail(e)
				}
				m.Environment = &payload.Body.Environment
				if e = erasureBasisProjectionEnvironmentEdge(ctx, tx, &edges, payload.Body.Environment); e != nil {
					return fail(e)
				}
			}
		}
		return m, edges, deps, nil
	}
	m.OriginalCommandHash = knowledgeHash([]byte(commandRaw)) // new protected forward commitment, not reconstructed authority
	if c.prefix == "working_context" {
		var stored workingContextStoredCommand
		if selectionEventDecode(commandRaw, &stored) != nil {
			return fail(errErasureBasisContextProcedure)
		}
		canonical, e := json.Marshal(stored)
		intent, e2 := json.Marshal(stored.Intent)
		recipeBytes, e3 := json.Marshal(stored.Intent.Recipe)
		recipe, e4 := workingContextDecodeRecipe(string(recipeBytes))
		if e != nil || e2 != nil || e3 != nil || e4 != nil || string(canonical) != commandRaw || (m.RecipeAvailable && string(recipeBytes) != raw) || knowledgeHash(recipeBytes) != m.PayloadHash || knowledgeHash(intent) != m.Fingerprint || stored.Intent.Principal != m.Principal || stored.Intent.CommandID != m.CommandID || stored.Intent.ContextID != id || stored.Intent.ExpectedRevision != rev-1 || stored.Receipt.ContextID != id || stored.Receipt.Revision != rev || stored.Receipt.RecordedAt.UnixMicro() != m.Recorded || stored.Receipt.Validate(recipe.Profile.TaskID) != nil {
			return fail(errErasureBasisContextProcedure)
		}
		m.RecipeHash = knowledgeHash(recipeBytes)
	} else {
		if (m.RecipeAvailable && raw != commandRaw) || knowledgeHash([]byte(commandRaw)) != m.PayloadHash {
			return fail(errErasureBasisContextProcedure)
		}
		raw = commandRaw
		var payload procedureCandidatePayload
		if selectionEventDecode(raw, &payload) != nil || payload.Version != domain.ProcedureVersion || !slices.Contains([]string{"candidate", "approved", "review", "withdrawn"}, payload.State) || !slices.Contains([]string{"passed", "failed", "inconclusive"}, payload.Verification) {
			return fail(errErasureBasisContextProcedure)
		}
		canonical, e := json.Marshal(payload)
		if e != nil || string(canonical) != raw {
			return fail(errErasureBasisContextProcedure)
		}
		body, e := json.Marshal(payload.Body)
		if e != nil {
			return fail(e)
		}
		m.BodyHash, m.State, m.Verification, m.Sources = knowledgeHash(body), payload.State, payload.Verification, payload.Body.Sources
		m.Environment = &payload.Body.Environment
		if err = erasureBasisCheckProcedureProjection(ctx, tx, id, rev, payload.Body.Environment); err != nil {
			return fail(err)
		}
		// Normalize through the public body grammar without inventing an intent SHA.
		if err = erasureBasisBoundedRow(ctx, tx, "SELECT count(*),coalesce(max(length(CAST(memberships AS BLOB))),0) FROM procedure_records WHERE candidate_id=?", int(c.membershipBytes), id); err != nil {
			return fail(err)
		}
		var membershipsRaw string
		if err = tx.QueryRowContext(ctx, "SELECT memberships FROM procedure_records WHERE candidate_id=?", id).Scan(&membershipsRaw); err != nil {
			return fail(err)
		}
		var memberships []string
		if json.Unmarshal([]byte(membershipsRaw), &memberships) != nil {
			return fail(errErasureBasisContextProcedure)
		}
		normalized, e := domain.NormalizeProcedureProposal(domain.ProcedureProposal{Version: 1, CandidateID: id, CommandID: m.CommandID, ExpectedRevision: int(rev - 1), Memberships: memberships, Body: payload.Body})
		if e != nil {
			return fail(e)
		}
		normalizedBody, e := json.Marshal(normalized.Body)
		if e != nil || string(normalizedBody) != string(body) {
			return fail(errErasureBasisContextProcedure)
		}
		if err = erasureBasisProjectionEnvironmentEdge(ctx, tx, &edges, payload.Body.Environment); err != nil {
			return fail(err)
		}
		for _, source := range payload.Body.Sources {
			if !slices.Contains(deps, erasureObjectKey{"episode", source.EpisodeID, int64(source.EpisodeRevision)}) || !slices.Contains(deps, erasureObjectKey{"evidence", source.VerificationEvidenceID, 1}) {
				return fail(errErasureBasisContextProcedure)
			}
		}
	}
	return m, edges, deps, nil
}

func erasureBasisCPReadRecord(ctx context.Context, tx erasureBasisReader, c erasureBasisCPConfig, id string) (erasureBasisCPRecord, []erasureBasisSourceRelation, error) {
	m := erasureBasisCPRecord{ID: id}
	edges := []erasureBasisSourceRelation{}
	if domain.ValidateID(id) != nil {
		return m, nil, errErasureBasisContextProcedure
	}
	if err := erasureBasisBoundedRow(ctx, tx, "SELECT count(*),coalesce(max(max(length(CAST(memberships AS BLOB)),length(CAST(history_sha256 AS BLOB)))),0) FROM "+c.prefix+"_records WHERE "+c.id+"=?", int(c.membershipBytes), id); err != nil {
		return m, nil, err
	}
	var members string
	err := tx.QueryRowContext(ctx, "SELECT memberships,head_revision,history_sha256,created_at FROM "+c.prefix+"_records WHERE "+c.id+"=?", id).Scan(&members, &m.Head, &m.History, &m.Created)
	if err != nil {
		return m, nil, err
	}
	if json.Unmarshal([]byte(members), &m.Memberships) != nil || len(m.Memberships) < 1 || len(m.Memberships) > 16 || m.Head < 1 || m.Head > c.revisions || m.Created < 1 || !validSHA256(m.History) {
		return m, nil, errErasureBasisContextProcedure
	}
	// Memberships use the canonical authorization registry, not the legacy
	// physical origin scopes. A lawful project/user/domain membership need not
	// have a physical scopes row.
	for _, scope := range m.Memberships {
		if err = erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM scope_registry WHERE scope_id=? AND scope_id=family||':'||local_id AND family IN ('user','project','domain')`, 0, scope); err != nil {
			return m, nil, err
		}
		if err = erasureBasisCPAdd(ctx, &edges, "membership", "scope_registry", 0, scope); err != nil {
			return m, nil, err
		}
	}
	if !slices.IsSorted(m.Memberships) || len(slices.Compact(slices.Clone(m.Memberships))) != len(m.Memberships) {
		return m, nil, errErasureBasisContextProcedure
	}
	for _, suffix := range []string{"versions", "commands"} {
		var count, first, last int64
		err = tx.QueryRowContext(ctx, "SELECT count(*),coalesce(min(revision),0),coalesce(max(revision),0) FROM "+c.prefix+"_"+suffix+" WHERE "+c.id+"=?", id).Scan(&count, &first, &last)
		if err != nil {
			return m, nil, err
		}
		if count != m.Head || first != 1 || last != m.Head {
			return m, nil, errErasureBasisContextProcedure
		}
	}
	computed := strings.Repeat("0", 64)
	m.OriginalHistoryAvailable = true
	m.HistoryBindingAvailable = true
	for rev := int64(1); rev <= m.Head; rev++ {
		v, _, deps, e := erasureBasisCPReadVersion(ctx, tx, c, id, rev)
		if e != nil {
			return m, nil, e
		}
		if rev == 1 && v.Recorded != m.Created {
			return m, nil, errErasureBasisContextProcedure
		}
		// Preserve the existing Procedure erasure discovery boundary. This is
		// not a schema guarantee of monotonic wall-clock timestamps.
		if c.prefix == "procedure" && v.Recorded < m.Created {
			return m, nil, errErasureBasisContextProcedure
		}
		if !v.OriginalAvailable || !v.RecipeAvailable {
			m.OriginalHistoryAvailable = false
		}
		if err = erasureBasisCPAdd(ctx, &edges, "history", ""+c.prefix+"_versions", rev, id, rev); err != nil {
			return m, nil, err
		}
		if c.prefix == "procedure" {
			_, digest, e := procedureDependencyBinding(deps)
			if e != nil {
				return m, nil, e
			}
			computed = knowledgeHash([]byte(computed + v.PayloadHash + v.Fingerprint + digest))
		} else if v.OriginalAvailable {
			raw, e := json.Marshal(struct {
				Previous     string             `json:"previous"`
				ContextID    string             `json:"context_id"`
				Revision     int64              `json:"revision"`
				PayloadHash  string             `json:"payload_sha256"`
				CommandHash  string             `json:"command_sha256"`
				Dependencies []erasureObjectKey `json:"dependencies"`
			}{computed, id, rev, v.PayloadHash, v.OriginalCommandHash, deps})
			if e != nil {
				return m, nil, e
			}
			computed = knowledgeHash(raw)
		} else {
			m.HistoryBindingAvailable = false
		}
	}
	// WC scrubbed commands do not retain their original hash. The admitted
	// predecessor fact is required; this metadata explicitly records that gap.
	if m.HistoryBindingAvailable && computed != m.History {
		return m, nil, errErasureBasisContextProcedure
	}
	return m, edges, nil
}

// The admitted producer vocabulary is narrower than WC's schema enum. Those
// dormant schema alternatives are unsupported, never guessed from caller JSON.
func erasureBasisCPDependencyEdges(ctx context.Context, tx erasureBasisReader, c erasureBasisCPConfig, d erasureObjectKey, edges *[]erasureBasisSourceRelation) error {
	if domain.ValidateID(d.ID) != nil || d.Revision < 1 {
		return errErasureBasisContextProcedure
	}
	family := ""
	parts := []any{}
	revision := d.Revision
	query := ""
	args := []any{d.ID, d.Revision}
	switch d.Kind {
	case "knowledge":
		if d.Revision > int64(domain.MaxKnowledgeRevisions) {
			return errErasureBasisContextProcedure
		}
		family = "knowledge_versions"
		parts = []any{d.ID, d.Revision}
		query = `SELECT count(*),0 FROM knowledge_versions WHERE knowledge_id=? AND revision=?`
	case "assertion":
		family = "assertion_versions"
		parts = []any{d.ID, d.Revision}
		query = `SELECT count(*),0 FROM assertion_versions WHERE assertion_id=? AND version=?`
	case "evidence":
		family = "evidence_records"
		parts = []any{d.ID}
		revision = 1
		query = `SELECT count(*),0 FROM evidence_records WHERE evidence_id=?`
		args = []any{d.ID}
		if d.Revision != 1 {
			return errErasureBasisContextProcedure
		}
	case "atom":
		if c.prefix != "working_context" {
			return errErasureBasisContextProcedure
		}
		family = "events"
		query = `SELECT count(*),coalesce(max(length(CAST(id AS BLOB))),0) FROM events WHERE atom_id=? AND atom_revision=?`
		if err := erasureBasisBoundedRow(ctx, tx, query, 36, args...); err != nil {
			return err
		}
		var event string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM events WHERE atom_id=? AND atom_revision=?`, args...).Scan(&event); err != nil {
			return err
		}
		if domain.ValidateID(event) != nil {
			return errErasureBasisContextProcedure
		}
		return erasureBasisCPAdd(ctx, edges, "dependency", family, revision, event)
	case "state_effect":
		if c.prefix != "working_context" {
			return errErasureBasisContextProcedure
		}
		var sequence, nativeRevision int64
		if err := tx.QueryRowContext(ctx, `SELECT e.sequence,i.revision FROM state_effects e JOIN state_intake_identities i ON i.receipt_id=e.receipt_id WHERE i.receipt_id=? AND i.sequence=? AND e.sequence=i.sequence AND e.revision=i.revision`, d.ID, d.Revision).Scan(&sequence, &nativeRevision); err != nil {
			return err
		}
		if nativeRevision < 1 {
			return errErasureBasisContextProcedure
		}
		if err := erasureBasisCPAdd(ctx, edges, "intake", "state_intake_identities", nativeRevision, d.ID); err != nil {
			return err
		}
		return erasureBasisCPAdd(ctx, edges, "dependency", "state_effects", nativeRevision, sequence)
	case "selection", "selection_event", "usage_outcome":
		if c.prefix != "procedure" || d.Revision != 1 {
			return errErasureBasisContextProcedure
		}
		revision = 1
		switch d.Kind {
		case "selection":
			family = "knowledge_selections"
			query = `SELECT count(*),0 FROM knowledge_selections WHERE output_id=?`
		case "selection_event":
			family = "selection_events"
			query = `SELECT count(*),0 FROM selection_events WHERE evidence_id=?`
		case "usage_outcome":
			family = "usage_outcomes"
			query = `SELECT count(*),0 FROM usage_outcomes WHERE observation_id=?`
		}
		parts = []any{d.ID}
		args = []any{d.ID}
	case "episode":
		if c.prefix != "procedure" || d.Revision > 257 {
			return errErasureBasisContextProcedure
		}
		if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),coalesce(max(max(length(CAST(principal AS BLOB)),length(CAST(command_id AS BLOB)))),0) FROM episode_commands WHERE episode_id=? AND sequence=?`, 1024, d.ID, d.Revision-1); err != nil {
			return err
		}
		var principal, command string
		if err := tx.QueryRowContext(ctx, `SELECT principal,command_id FROM episode_commands WHERE episode_id=? AND sequence=?`, d.ID, d.Revision-1).Scan(&principal, &command); err != nil {
			return err
		}
		if len(principal) < 1 || utf8.RuneCountInString(principal) > 256 || domain.ValidateID(command) != nil {
			return errErasureBasisContextProcedure
		}
		if err := erasureBasisCPAdd(ctx, edges, "episode_revision", "episode_commands", d.Revision, principal, command); err != nil {
			return err
		}
		if d.Revision > 1 {
			if err := erasureBasisBoundedRow(ctx, tx, `SELECT count(*),0 FROM episode_entries WHERE episode_id=? AND sequence=?`, 0, d.ID, d.Revision-1); err != nil {
				return err
			}
			if err := erasureBasisCPAdd(ctx, edges, "episode_entry", "episode_entries", d.Revision, d.ID, d.Revision-1); err != nil {
				return err
			}
		}
		family = "episodes"
		parts = []any{d.ID}
		revision = 1
		query = `SELECT count(*),0 FROM episodes WHERE episode_id=?`
		args = []any{d.ID}
	default:
		return errErasureBasisContextProcedure
	}
	if err := erasureBasisBoundedRow(ctx, tx, query, 0, args...); err != nil {
		return err
	}
	return erasureBasisCPAdd(ctx, edges, "dependency", family, revision, parts...)
}

func erasureBasisCPReadSeal(ctx context.Context, tx erasureBasisReader, c erasureBasisCPConfig, kind, id string, rev int64) (erasureBasisCPSeal, []erasureBasisSourceRelation, error) {
	m := erasureBasisCPSeal{ID: id, CopyKind: kind, CopyRevision: rev}
	edges := []erasureBasisSourceRelation{}
	if !slices.Contains([]string{"recipe", "command"}, kind) || domain.ValidateID(id) != nil || rev < 1 || rev > c.revisions {
		return m, nil, errErasureBasisContextProcedure
	}
	table := "erasure_" + c.prefix + "_redactions"
	if err := erasureBasisBoundedRow(ctx, tx, "SELECT count(*),coalesce(max(max(length(CAST(receipt_id AS BLOB)),length(CAST(object_kind AS BLOB)),length(CAST(object_id AS BLOB)),length(CAST(marker AS BLOB)))),0) FROM "+table+" WHERE copy_kind=? AND copy_id=? AND copy_revision=?", 256, kind, id, rev); err != nil {
		return m, nil, err
	}
	var objectKind, objectID, marker string
	err := tx.QueryRowContext(ctx, "SELECT receipt_id,object_kind,object_id,object_revision,payload_bytes,redacted_at,marker FROM "+table+" WHERE copy_kind=? AND copy_id=? AND copy_revision=?", kind, id, rev).Scan(&m.Receipt, &objectKind, &objectID, &m.Revision, &m.Bytes, &m.At, &marker)
	if err != nil {
		return m, nil, err
	}
	limit := c.recipeBytes
	if kind == "command" {
		limit = 32768
	}
	expected, _ := json.Marshal(struct {
		Type    string `json:"type"`
		Receipt string `json:"receipt_id"`
	}{"quipu.erasure-redaction/1", m.Receipt})
	if domain.ValidateID(m.Receipt) != nil || objectKind != c.kind || objectID != id || m.Revision < rev || m.Revision > c.revisions || m.Bytes < 1 || m.Bytes > limit || m.At < 1 || marker != string(expected) {
		return m, nil, errErasureBasisContextProcedure
	}
	suffix := "versions"
	if kind == "command" {
		suffix = "commands"
	}
	var valid bool
	var sequence, recorded int64
	err = tx.QueryRowContext(ctx, `SELECT sequence,recorded_at FROM erasure_receipts WHERE receipt_id=?`, m.Receipt).Scan(&sequence, &recorded)
	if err != nil {
		return m, nil, err
	}
	if sequence < 1 || recorded < 1 || m.At < recorded {
		return m, nil, errErasureBasisContextProcedure
	}
	err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM erasure_"+c.prefix+"_copies x JOIN "+c.prefix+"_records r ON r."+c.id+"=x.copy_id JOIN "+c.prefix+"_"+suffix+" n ON n."+c.id+"=x.copy_id AND n.revision=x.copy_revision WHERE x.receipt_id=? AND x.object_kind=? AND x.object_id=? AND x.object_revision=? AND x.copy_kind=? AND x.copy_id=? AND x.copy_revision=? AND r.head_revision=x.object_revision AND n.payload=?)", m.Receipt, c.kind, id, m.Revision, kind, id, rev, marker).Scan(&valid)
	if err != nil {
		return m, nil, err
	}
	if !valid {
		return m, nil, errErasureBasisContextProcedure
	}
	for _, e := range []struct {
		predicate, family string
		revision          int64
		parts             []any
	}{{"receipt_id", "erasure_receipts", 0, []any{sequence}}, {"object", "erasure_objects", 0, []any{m.Receipt, c.kind, id, m.Revision}}, {"native_payload", c.prefix + "_" + suffix, rev, []any{id, rev}}} {
		// Command PK differs from its unique (id,revision) lookup.
		if suffix == "commands" && e.predicate == "native_payload" {
			var principal, command string
			if err = erasureBasisBoundedRow(ctx, tx, "SELECT count(*),coalesce(max(max(length(CAST(principal AS BLOB)),length(CAST(command_id AS BLOB)))),0) FROM "+c.prefix+"_commands WHERE "+c.id+"=? AND revision=?", 1024, id, rev); err != nil {
				return m, nil, err
			}
			if err = tx.QueryRowContext(ctx, "SELECT principal,command_id FROM "+c.prefix+"_commands WHERE "+c.id+"=? AND revision=?", id, rev).Scan(&principal, &command); err != nil {
				return m, nil, err
			}
			if len(principal) < 1 || utf8.RuneCountInString(principal) > 256 || domain.ValidateID(command) != nil {
				return m, nil, errErasureBasisContextProcedure
			}
			e.parts = []any{principal, command}
		}
		if err = erasureBasisCPAdd(ctx, &edges, e.predicate, e.family, e.revision, e.parts...); err != nil {
			return m, nil, err
		}
	}
	return m, edges, nil
}

func captureErasureBasisContextProcedure(ctx context.Context, tx *sql.Tx, family, nativeKey string) (erasureBasisSourceFact, error) {
	var reader erasureBasisReader
	if tx != nil {
		reader = erasureBasisSQLTx{tx: tx}
	}
	return captureErasureBasisContextProcedureUsing(ctx, reader, family, nativeKey)
}
