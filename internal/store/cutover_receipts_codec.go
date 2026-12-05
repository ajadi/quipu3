package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const (
	cutoverMaxEvidenceHeader = 256 << 10
	cutoverMaxHistoryRuns    = 32
)

var cutoverEvidenceColumns = map[string]string{
	"cutover_runs":      "run_id,format,target_core_id,plan_digest,decision_digest,expected_manifest_digest,actor,reason,created_at",
	"cutover_origins":   "origin_id,inventory_format,schema_version,core_id,fingerprint,history_run_id",
	"cutover_inputs":    "run_id,source_id,origin_id,alias_source_id,file_manifest",
	"cutover_receipts":  "origin_id,table_name,local_key,encoding_version,payload_digest,payload",
	"cutover_decisions": "run_id,source_id,kind,local_key,source_revision,target_key,target_revision,encoding_version,payload_digest,payload",
	"cutover_commits":   "run_id,sequence,kind,manifest_digest,committed_at",
}

var cutoverLeafColumns = map[string]string{
	"scopes":                  "scope_key,mode,project_id",
	"atoms":                   "id,scope_key,session_id,memory_class,kind,content,created_at,updated_at,valid_from,valid_until,confidence,importance,provenance,access_count,last_accessed,status,revision",
	"atom_value_profiles":     "atom_id,profile",
	"atom_tags":               "atom_id,tag",
	"events":                  "id,command_id,scope_key,atom_id,atom_revision,kind,occurred_at,payload_version,payload",
	"embedding_generations":   "id,model_id,model_revision,dimensions,adapter_version,preparation,status,created_at",
	"atom_embeddings":         "atom_id,generation_id,vector,created_at",
	"atom_vec_rows":           "vec_rowid,generation_id,atom_id",
	"embedding_reindex_items": "generation_id,atom_id,source_revision,completed_at",
	"core_metadata":           "singleton,core_id",
	"project_registry":        "project_id",
	"policy_state":            "singleton,epoch",
	"scope_registry":          "scope_id,family,local_id",
	"legacy_scope_bindings":   "physical_scope,scope_id",
	"atom_memberships":        "atom_id,scope_id,active,revision,actor,reason,policy_version,changed_at",
	"membership_events":       "event_id,atom_id,scope_id,revision,action,active,actor,reason,policy_version,occurred_at",
	"authorization_config":    "singleton,revision,configuration,actor,reason,changed_at",
	"authorization_events":    "revision,configuration,actor,reason,changed_at",
	"object_guards":           "atom_id,revision,guard",
}

func isCutoverEvidenceTable(table string) bool { _, ok := cutoverEvidenceColumns[table]; return ok }

func cutoverDigest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func cutoverHashValid(value string) bool {
	return len(value) == 64 && strings.Trim(value, "0123456789abcdef") == ""
}

func cutoverExactColumns(row cutoverRow, columns string) bool {
	if columns == "" {
		return false
	}
	names := strings.Split(columns, ",")
	if len(row.Values) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := row.Values[name]; !ok {
			return false
		}
	}
	return true
}

// Strict JSON rejects duplicate fields and lossy Unicode before typed decoding.
func decodeCutoverStrict(data []byte, target any) error {
	if len(data) == 0 || len(data) > domain.MaxContentBytes || !utf8.Valid(data) || !json.Valid(data) || !cutoverJSONSurrogatesValid(string(data)) {
		return cutoverReadError()
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if _, err := cutoverJSON(d, 0); err != nil {
		return cutoverReadError()
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return cutoverReadError()
	}
	return nil
}

func decodeCutoverLeaf(data []byte) (cutoverRow, error) {
	var encoded struct {
		Table  string `json:"table"`
		Values map[string]struct {
			Kind  string          `json:"kind"`
			Value json.RawMessage `json:"value"`
		} `json:"values"`
	}
	row := cutoverRow{}
	if err := decodeCutoverStrict(data, &encoded); err != nil {
		return row, err
	}
	if cutoverLeafColumns[encoded.Table] == "" {
		return row, cutoverReadError()
	}
	row = cutoverRow{Table: encoded.Table, Values: map[string]any{}}
	for name, scalar := range encoded.Values {
		var value any
		if scalar.Kind == "null" {
			if string(scalar.Value) != "null" {
				return row, cutoverReadError()
			}
		} else {
			var s string
			if json.Unmarshal(scalar.Value, &s) != nil || string(scalar.Value) == "null" {
				return row, cutoverReadError()
			}
			switch scalar.Kind {
			case "text":
				value = s
			case "blob":
				if row.Table != "atom_embeddings" || name != "vector" {
					return row, cutoverReadError()
				}
				v, err := base64.StdEncoding.Strict().DecodeString(s)
				if err != nil {
					return row, cutoverReadError()
				}
				value = v
			case "integer":
				v, err := strconv.ParseInt(s, 10, 64)
				if err != nil {
					return row, cutoverReadError()
				}
				value = v
			case "real":
				v, err := strconv.ParseUint(s, 16, 64)
				if err != nil || len(s) != 16 {
					return row, cutoverReadError()
				}
				f := math.Float64frombits(v)
				if math.IsNaN(f) || math.IsInf(f, 0) {
					return row, cutoverReadError()
				}
				value = f
			default:
				return row, cutoverReadError()
			}
		}
		row.Values[name] = value
	}
	canonical, err := encodeCutoverLeafRow(row)
	if err != nil || !bytes.Equal(canonical, data) {
		return row, cutoverReadError()
	}
	return row, nil
}

func validateCutoverLeaf(row cutoverRow, version int) error {
	columns := cutoverLeafColumns[row.Table]
	if row.Table == "atoms" && version >= 8 {
		columns += ",authorization_model"
	}
	if !cutoverExactColumns(row, columns) {
		return cutoverReadError()
	}
	for _, table := range cutoverTables {
		if table.name == row.Table && table.version > version {
			return cutoverReadError()
		}
	}
	_, err := cutoverPlanLocalKey(row)
	return err
}

// Decision receipts record declarations; this codec neither validates complete
// adoption nor grants authority. The executable boundary must do both separately.
type cutoverDecisionPayload struct {
	Version             int                         `json:"version"`
	Reason              string                      `json:"reason"`
	Basis               string                      `json:"basis,omitempty"`
	Disposition         string                      `json:"disposition,omitempty"`
	SourceDenyDigest    string                      `json:"source_deny_digest,omitempty"`
	TargetStatus        string                      `json:"target_status,omitempty"`
	SourceModel         string                      `json:"source_model,omitempty"`
	SourceGuardRevision int64                       `json:"source_guard_revision,omitempty"`
	TargetGuardRevision int64                       `json:"target_guard_revision,omitempty"`
	Memberships         *[]cutoverReceiptMembership `json:"memberships,omitempty"`
	Guard               *scopepolicy.Guard          `json:"guard,omitempty"`
}

type cutoverReceiptMembership struct {
	Scope          string `json:"scope"`
	Active         bool   `json:"active"`
	SourceRevision int64  `json:"source_revision"`
	TargetRevision int64  `json:"target_revision"`
}

// Bound caller-owned slices and text before JSON can expand or copy them.
func boundCutoverDecisionPayload(p cutoverDecisionPayload) error {
	bytes := len(p.Reason) + len(p.Basis) + len(p.Disposition) + len(p.SourceDenyDigest) + len(p.TargetStatus) + len(p.SourceModel)
	if p.Memberships != nil {
		if len(*p.Memberships) > cutoverMaxRows {
			return cutoverReadError()
		}
		for _, m := range *p.Memberships {
			bytes += len(m.Scope) + 64
			if bytes > domain.MaxContentBytes {
				return cutoverReadError()
			}
		}
	}
	if p.Guard != nil {
		g := p.Guard
		if len(g.Sources) > 256 || len(g.Endpoints) > 2 || len(g.Restrictions) > scopepolicy.MaxEntries {
			return cutoverReadError()
		}
		bytes += len(g.RelationType) + len(g.EvidenceState)
		for _, s := range g.Sources {
			bytes += len(s.ID) + len(s.Role) + 32
			if bytes > domain.MaxContentBytes {
				return cutoverReadError()
			}
		}
		for _, s := range g.Endpoints {
			bytes += len(s) + 3
			if bytes > domain.MaxContentBytes {
				return cutoverReadError()
			}
		}
		for _, s := range g.Restrictions {
			bytes += len(s) + 3
			if bytes > domain.MaxContentBytes {
				return cutoverReadError()
			}
		}
	}
	if bytes > domain.MaxContentBytes {
		return cutoverReadError()
	}
	return nil
}

func validateCutoverDecision(row cutoverRow) error {
	payload, ok := row.Values["payload"].([]byte)
	if !ok {
		return cutoverReadError()
	}
	var p cutoverDecisionPayload
	if decodeCutoverStrict(payload, &p) != nil || p.Version != 1 || !scopepolicy.Text(p.Reason) || len(p.Reason) > 8192 {
		return cutoverReadError()
	}
	if err := boundCutoverDecisionPayload(p); err != nil {
		return err
	}
	kind, _ := row.Values["kind"].(string)
	for _, name := range []string{"source_revision", "target_revision"} {
		v := row.Values[name]
		if kind == "adoption" {
			if n, ok := v.(int64); !ok || n < 1 {
				return cutoverReadError()
			}
		} else if kind == "object" || kind == "event" {
			if v != nil {
				if n, ok := v.(int64); !ok || n < 1 {
					return cutoverReadError()
				}
			}
		} else if v != nil {
			return cutoverReadError()
		}
	}
	if kind != "adoption" && (p.Basis != "" || p.SourceModel != "" || p.SourceGuardRevision != 0 || p.TargetGuardRevision != 0 || p.Memberships != nil || p.Guard != nil) {
		return cutoverReadError()
	}
	if kind != "generation" && p.TargetStatus != "" {
		return cutoverReadError()
	}
	if kind != "deny_disposition" && (p.Disposition != "" || p.SourceDenyDigest != "") {
		return cutoverReadError()
	}
	switch kind {
	case "scope", "object", "event":
	case "generation":
		if p.TargetStatus != "active" && p.TargetStatus != "building" && p.TargetStatus != "retired" {
			return cutoverReadError()
		}
	case "deny_disposition":
		if (p.Disposition != "carry" && p.Disposition != "quarantine") || !cutoverHashValid(p.SourceDenyDigest) {
			return cutoverReadError()
		}
	case "adoption":
		if len(p.Basis) > 8192 || (p.SourceModel != "legacy" && p.SourceModel != scopepolicy.Version) || p.SourceGuardRevision < 0 || p.TargetGuardRevision < 1 || p.Guard == nil || p.Memberships == nil || len(*p.Memberships) > cutoverMaxRows {
			return cutoverReadError()
		}
		if (p.SourceModel == "legacy" && !scopepolicy.Text(p.Basis)) || (p.SourceModel == scopepolicy.Version && (p.Basis != "" || p.SourceGuardRevision < 1)) {
			return cutoverReadError()
		}
		seen := map[string]bool{}
		for _, m := range *p.Memberships {
			if !scopepolicy.Text(m.Scope) || seen[m.Scope] || m.SourceRevision < 0 || m.TargetRevision < 1 {
				return cutoverReadError()
			}
			seen[m.Scope] = true
		}
	default:
		return cutoverReadError()
	}
	return nil
}

func cutoverAdmissionValues(row cutoverRow) (map[string]any, error) {
	values := make(map[string]any, len(row.Values))
	for name, value := range row.Values {
		if name == "payload" || name == "provenance" || name == "configuration" || name == "guard" || name == "profile" {
			s, ok := value.(string)
			if !ok || !utf8.ValidString(s) || !json.Valid([]byte(s)) || !cutoverJSONSurrogatesValid(s) {
				return nil, cutoverReadError()
			}
			d := json.NewDecoder(strings.NewReader(s))
			d.UseNumber()
			var err error
			value, err = cutoverJSON(d, 0)
			if err != nil {
				return nil, cutoverReadError()
			}
		}
		values[name] = value
	}
	return values, nil
}

func admitCutoverEvidenceRow(ctx context.Context, row cutoverRow, admission scopepolicy.Admission) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if admission == nil {
		return domain.Fail("policy_rejected", "complete cutover evidence admission is required")
	}
	var values map[string]any
	if !isCutoverEvidenceTable(row.Table) {
		var err error
		values, err = cutoverAdmissionValues(row)
		if err != nil {
			return err
		}
	} else {
		values = make(map[string]any, len(row.Values))
		for name, value := range row.Values {
			if name != "payload" {
				values[name] = value
			}
		}
		if row.Table == "cutover_receipts" {
			payload, ok := row.Values["payload"].([]byte)
			if !ok {
				return cutoverReadError()
			}
			leaf, err := decodeCutoverLeaf(payload)
			if err != nil {
				return err
			}
			key, err := cutoverPlanLocalKey(leaf)
			if err != nil || key != row.Values["local_key"] || leaf.Table != row.Values["table_name"] || cutoverDigest(payload) != row.Values["payload_digest"] {
				return cutoverReadError()
			}
			if err = admitCutoverEvidenceRow(ctx, leaf, admission); err != nil {
				return err
			}
			// Exact key is already admitted in the decoded leaf. Do not double its
			// escaped representation and reject a previously accepted 64KiB leaf.
			delete(values, "local_key")
		} else if row.Table == "cutover_decisions" {
			if err := validateCutoverDecision(row); err != nil {
				return err
			}
			var p cutoverDecisionPayload
			if err := decodeCutoverStrict(row.Values["payload"].([]byte), &p); err != nil {
				return err
			}
			encoded, err := json.Marshal(p)
			if err != nil || len(encoded) > domain.MaxContentBytes {
				return cutoverReadError()
			}
			if err = admission(ctx, encoded); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return domain.Fail("policy_rejected", "cutover evidence admission rejected")
			}
		}
		for _, name := range []string{"file_manifest", "local_key"} {
			if s, ok := values[name].(string); ok && json.Valid([]byte(s)) {
				var v any
				if err := decodeCutoverStrict([]byte(s), &v); err != nil {
					return err
				}
				values[name] = v
			}
		}
	}
	encoded, err := json.Marshal(cutoverRow{Table: row.Table, Values: values})
	if err != nil || len(encoded) > domain.MaxContentBytes {
		return cutoverReadError()
	}
	if err = admission(ctx, encoded); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return domain.Fail("policy_rejected", "cutover evidence admission rejected")
	}
	return ctx.Err()
}
