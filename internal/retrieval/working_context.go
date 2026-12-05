package retrieval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/contextpolicy"
	"github.com/ajadi/quipu3/internal/domain"
)

const (
	WorkingContextVersion              = "working-context/v1"
	WorkingContextPacketVersion        = "context-packet/v3"
	WorkingContextInsufficiencyVersion = "context-insufficient/v2"
	workingContextTokenPrefix          = "working-context/v1:"
)

// WorkingContextRevision is continuation metadata, never an authorization grant
// or proof that the declared profile's categories are semantically complete.
type WorkingContextRevision struct {
	Version  string `json:"version"`
	TaskID   string `json:"task_id"`
	Revision int64  `json:"revision"`
	Token    string `json:"revision_token"`
}

// BindWorkingContextRevision is a pure encoding boundary. The future Store
// caller must obtain these inputs inside its authorized publication fence.
// dependenciesSHA256 must cover current source heads, invalidation, retention,
// lifecycle and graph dependency proofs; an arbitrary digest authenticates none
// of them. This helper neither persists context nor makes resume available.
func BindWorkingContextRevision(entry contextpolicy.Entry, profile ContextProfile, revision, policyEpoch, checkpoint int64, dependenciesSHA256 string) (WorkingContextRevision, error) {
	profile, err := NormalizeContextProfile(entry, profile)
	if err != nil {
		return WorkingContextRevision{}, err
	}
	if revision < 1 || policyEpoch < 0 || checkpoint < 0 || !workingContextDigest(dependenciesSHA256) {
		return WorkingContextRevision{}, domain.Invalid("invalid working context revision binding")
	}
	scopes := slices.Clone(entry.Selector.RelatedScopes)
	slices.Sort(scopes)
	scopes = slices.Compact(scopes)
	if scopes == nil {
		scopes = []string{}
	}
	binding := struct {
		Version       string         `json:"version"`
		Project       string         `json:"project"`
		RelatedScopes []string       `json:"related_scopes"`
		Profile       ContextProfile `json:"profile"`
		Purpose       string         `json:"purpose"`
		Revision      int64          `json:"revision"`
		PolicyEpoch   int64          `json:"policy_epoch"`
		Checkpoint    int64          `json:"checkpoint"`
		Dependencies  string         `json:"dependencies_sha256"`
	}{WorkingContextVersion, entry.Selector.CurrentProject, scopes, profile, entry.ResolvedPurpose(), revision, policyEpoch, checkpoint, dependenciesSHA256}
	raw, err := json.Marshal(binding)
	if err != nil {
		return WorkingContextRevision{}, err
	}
	digest := sha256.Sum256(raw)
	return WorkingContextRevision{WorkingContextVersion, profile.TaskID, revision, workingContextTokenPrefix + hex.EncodeToString(digest[:])}, nil
}

// RequireWorkingContextRevision compares a previously delivered token with an
// independently rebuilt current binding. Authorization and durable CAS are
// separate Store responsibilities; a matching token cannot bypass either.
func RequireWorkingContextRevision(current WorkingContextRevision, expectedToken string) error {
	if err := current.Validate(current.TaskID); err != nil {
		return err
	}
	if !workingContextToken(expectedToken) {
		return domain.Invalid("invalid working context revision token")
	}
	if current.Token != expectedToken {
		return domain.Fail("refresh_required", "working context revision changed; explicit refresh is required")
	}
	return nil
}

func (r WorkingContextRevision) Validate(taskID string) error {
	if r.Version != WorkingContextVersion || r.TaskID == "" || r.TaskID != taskID || r.Revision < 1 || !workingContextToken(r.Token) {
		return domain.Invalid("invalid working context continuation metadata")
	}
	return nil
}

func workingContextToken(token string) bool {
	return strings.HasPrefix(token, workingContextTokenPrefix) && workingContextDigest(strings.TrimPrefix(token, workingContextTokenPrefix))
}

func workingContextDigest(value string) bool {
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
