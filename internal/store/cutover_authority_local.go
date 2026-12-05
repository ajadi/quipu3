package store

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"
)

const cutoverAuthorityMaxBytes = 64 << 10

// This location is trusted process configuration, never a request parameter.
// Administrators provision both existing files before invoking cutover. Policy
// replacement/revocation holds an exclusive flock on the persistent lock inode;
// readers hold a shared flock through the action. Privileged out-of-band namespace
// mutation is excluded by the same trusted-admin boundary as source fencing.
const cutoverAuthorityRoot = "/etc/quipu/cutover"

type cutoverLocalAuthoritySource struct{ root string }

func localCutoverAuthoritySource() cutoverAuthoritySource {
	return cutoverLocalAuthoritySource{root: cutoverLocalAuthorityRoot()}
}

func decodeCutoverAuthorityPolicy(raw []byte) (cutoverAuthorityPolicy, error) {
	var zero cutoverAuthorityPolicy
	if len(raw) > cutoverAuthorityMaxBytes || !utf8.Valid(raw) || !json.Valid(raw) || !cutoverJSONSurrogatesValid(string(raw)) {
		return zero, errCutoverAuthority
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := cutoverJSON(decoder, 0)
	object, ok := value.(map[string]any)
	if err != nil || !ok || !cutoverAuthorityJSONKeys(object, "format", "revision", "grants") {
		return zero, errCutoverAuthority
	}
	grants, ok := object["grants"].([]any)
	if !ok || len(grants) > cutoverAuthorityMaxGrants {
		return zero, errCutoverAuthority
	}
	for _, grant := range grants {
		fields, ok := grant.(map[string]any)
		if !ok || !cutoverAuthorityJSONKeys(fields, "id", "principal", "operation", "binding_digest", "material", "issued_at", "expires_at", "active") {
			return zero, errCutoverAuthority
		}
	}
	// Strict key spelling above also rejects encoding/json's case-insensitive
	// aliases. Duplicate keys and invalid Unicode were rejected before decoding.
	var wire struct {
		Format   int   `json:"format"`
		Revision int64 `json:"revision"`
		Grants   []struct {
			ID            string `json:"id"`
			Principal     string `json:"principal"`
			Operation     string `json:"operation"`
			BindingDigest string `json:"binding_digest"`
			Material      string `json:"material"`
			IssuedAt      int64  `json:"issued_at"`
			ExpiresAt     int64  `json:"expires_at"`
			Active        bool   `json:"active"`
		} `json:"grants"`
	}
	if json.Unmarshal(raw, &wire) != nil {
		return zero, errCutoverAuthority
	}
	policy := cutoverAuthorityPolicy{Format: wire.Format, Revision: wire.Revision}
	for _, grant := range wire.Grants {
		policy.Grants = append(policy.Grants, cutoverAuthorityGrant{grant.ID, grant.Principal, grant.Operation, grant.BindingDigest, grant.Material, grant.IssuedAt, grant.ExpiresAt, grant.Active})
	}
	return policy, nil
}

func cutoverAuthorityJSONKeys(object map[string]any, keys ...string) bool {
	if len(object) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := object[key]; !ok || object[key] == nil {
			return false
		}
	}
	return true
}
