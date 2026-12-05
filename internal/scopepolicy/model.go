// Package scopepolicy evaluates authoritative metadata before content is read.
// It does not authenticate a caller or accept request-supplied policy as authority.
package scopepolicy

import (
	"bytes"
	"encoding/json"
	"io"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

const Version = "scope-policy-v1"
const MaxLease = time.Minute
const MaxEntries = 65536

// Selector never confers authority. The user's own scope comes from Binding.
type Selector struct {
	CurrentProject string   `json:"current_project"`
	RelatedScopes  []string `json:"related_scopes,omitempty"`
	Consumer       string   `json:"consumer"`
	TaskID         string   `json:"task_id,omitempty"`
	SessionID      string   `json:"session_id,omitempty"`
}

// UnmarshalJSON distinguishes an absent optional list from an explicit null.
func (s *Selector) UnmarshalJSON(data []byte) error {
	type plain Selector
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return domain.Invalid("selector must be an object")
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return domain.Invalid("invalid selector field")
		}
		switch key {
		case "current_project", "related_scopes", "consumer", "task_id", "session_id":
		default:
			return domain.Invalid("unknown selector field")
		}
		if _, exists := fields[key]; exists {
			return domain.Invalid("duplicate selector field")
		}
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return domain.Invalid("invalid selector field")
		}
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return domain.Invalid("selector fields cannot be null")
		}
		fields[key] = raw
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return domain.Invalid("invalid selector")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return domain.Invalid("invalid selector trailer")
	}
	var decoded plain
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&decoded); err != nil {
		return domain.Invalid("invalid selector")
	}
	*s = Selector(decoded)
	return nil
}

type Binding struct {
	Principal  string `json:"principal"`
	UserScope  string `json:"user_scope,omitempty"`
	Resolution string `json:"resolution"` // bound or explicitly ambiguous
	Revision   int64  `json:"revision"`
}

type Grant struct {
	ID            string    `json:"id"`
	Principal     string    `json:"principal"`
	Scope         string    `json:"scope"`
	Operation     string    `json:"operation"`
	PolicyVersion string    `json:"policy_version"`
	Revision      int64     `json:"revision"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	Active        bool      `json:"active"`
}

// Deny.Subject is an identity scope, principal, object ID, operation or membership
// scope, according to Kind. Empty Principal means an explicitly global deny.
type Deny struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Subject   string `json:"subject"`
	Principal string `json:"principal,omitempty"`
	Operation string `json:"operation,omitempty"`
	Revision  int64  `json:"revision"`
	Active    bool   `json:"active"`
}

type GrantRef struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
}

// Promotion is owner-issued; the issuer resolves source references and fingerprint
// from authoritative metadata. It is not a permission token supplied by a client.
type Promotion struct {
	Grant
	ObjectID          string     `json:"object_id"`
	Actor             string     `json:"actor"`
	Evidence          string     `json:"reason_evidence"`
	SourceFingerprint string     `json:"source_version_fingerprint"`
	EligibleSources   []string   `json:"eligible_source_memberships"`
	Destinations      []string   `json:"destination_restrictions"`
	SourceGrants      []GrantRef `json:"source_grants"`
	ReleaseSurface    string     `json:"release_surface"`
}

type Configuration struct {
	Version    string      `json:"version"`
	Bindings   []Binding   `json:"bindings"`
	Grants     []Grant     `json:"grants"`
	Denies     []Deny      `json:"denies"`
	Promotions []Promotion `json:"promotions"`
}

type Membership struct {
	Scope    string `json:"scope"`
	Revision int64  `json:"revision"`
}

type Source struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
	Role     string `json:"role,omitempty"`
}

// Guard is durable disclosure metadata, never a request-side claim. Restrictions
// includes all inherited source restrictions. Erased source evidence never releases.
type Guard struct {
	RelationType  string   `json:"relation_type,omitempty"`
	Endpoints     []string `json:"endpoints,omitempty"`
	Sources       []Source `json:"sources,omitempty"`
	Restrictions  []string `json:"restrictions,omitempty"`
	EvidenceState string   `json:"evidence_state"` // available, receipt, unavailable, erased
}

type Object struct {
	ID          string
	Revision    int64
	Memberships []Membership
	Guard       Guard
}

type Snapshot struct {
	CoreID  string
	Epoch   int64
	Scopes  map[string]bool
	Policy  Configuration
	Objects map[string]Object
}

type Witness struct {
	Scope              string
	MembershipRevision int64
	GrantID            string
	GrantRevision      int64
}

type Permission struct {
	Witnesses       []Witness
	ProvenanceState string
}

// Decision is pure evaluation output. Only the store's private access handle can
// turn it into a protected read; constructing this value is not authority.
type Decision struct {
	CoreID, Principal, UserScope, Fingerprint, Operation, Consumer string
	Epoch                                                          int64
	IssuedAt, ExpiresAt                                            time.Time
	Selected                                                       map[string]bool
	Grants                                                         map[string]Grant
	Permissions                                                    map[string]Permission
}
