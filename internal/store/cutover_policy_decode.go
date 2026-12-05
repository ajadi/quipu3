package store

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A source configuration is untrusted evidence. In particular, Go's ordinary
// decoder accepts case-insensitive keys and treats an absent active as false;
// neither behavior may silently remove a source deny during cutover.
func decodeCutoverPolicy(raw string, scopes map[string]bool) (scopepolicy.Configuration, error) {
	var result scopepolicy.Configuration
	bad := func() (scopepolicy.Configuration, error) {
		return scopepolicy.Configuration{}, domain.Invalid("invalid cutover source policy")
	}
	if len(raw) > domain.MaxContentBytes || !utf8.ValidString(raw) || !json.Valid([]byte(raw)) || !cutoverJSONSurrogatesValid(raw) {
		return bad()
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	value, err := cutoverJSON(decoder, 0)
	if err != nil || !cutoverPolicyShape(value, "version bindings grants denies promotions", "") {
		return bad()
	}
	root := value.(map[string]any)
	grantFields := "id principal scope operation policy_version revision issued_at expires_at active"
	for _, field := range []string{"bindings", "grants", "denies", "promotions"} {
		items, ok := root[field].([]any)
		if !ok || len(items) > scopepolicy.MaxEntries {
			return bad()
		}
		for _, item := range items {
			required, optional := "", ""
			switch field {
			case "bindings":
				required, optional = "principal resolution revision", "user_scope"
			case "grants":
				required = grantFields
			case "denies":
				required, optional = "id kind subject revision active", "principal operation"
			case "promotions":
				required = grantFields + " object_id actor reason_evidence source_version_fingerprint eligible_source_memberships destination_restrictions source_grants release_surface"
			}
			if !cutoverPolicyShape(item, required, optional) {
				return bad()
			}
			if field == "promotions" {
				refs, ok := item.(map[string]any)["source_grants"].([]any)
				if !ok {
					return bad()
				}
				for _, ref := range refs {
					if !cutoverPolicyShape(ref, "id revision", "") {
						return bad()
					}
				}
			}
		}
	}
	decoder = json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || result.Validate(scopes) != nil {
		return bad()
	}
	return result, nil
}

func cutoverPolicyShape(value any, required, optional string) bool {
	object, ok := value.(map[string]any)
	if !ok {
		return false
	}
	allowed := map[string]bool{}
	for _, key := range strings.Fields(required) {
		if object[key] == nil {
			return false
		}
		allowed[key] = true
	}
	for _, key := range strings.Fields(optional) {
		allowed[key] = true
	}
	for key, value := range object {
		if !allowed[key] || value == nil {
			return false
		}
	}
	return true
}
