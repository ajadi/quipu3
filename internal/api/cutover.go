package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// CutoverAdmission adapts the current trusted WritePolicy without granting
// source access or ownership. Store validates each candidate's strict schema;
// this adapter checks its bounded JSON envelope and decoded keys/string values.
// Callers must also submit semantic documents carried inside JSON strings (for
// example original project configurations); base64 and hashes are not content.
func CutoverAdmission(policy WritePolicy) scopepolicy.Admission {
	if policy == nil {
		policy = CredentialPolicy{}
	}
	return func(ctx context.Context, candidate json.RawMessage) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(candidate) == 0 || len(candidate) > domain.MaxContentBytes || !utf8.Valid(candidate) || !json.Valid(candidate) {
			return domain.Invalid("invalid bounded cutover policy candidate")
		}
		// Copy before invoking policy: callbacks cannot rewrite the caller's bytes.
		raw := bytes.Clone(candidate)
		if err := checkCutoverPolicyText(ctx, policy, string(raw)); err != nil {
			return err
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		depth := 0
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			token, err := decoder.Token()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return domain.Invalid("invalid bounded cutover policy candidate")
			}
			switch value := token.(type) {
			case json.Delim:
				if value == '{' || value == '[' {
					depth++
				} else {
					depth--
				}
				if depth > 64 {
					return domain.Invalid("cutover policy candidate nesting exceeds limit")
				}
			case string:
				if err = checkCutoverPolicyText(ctx, policy, value); err != nil {
					return err
				}
			}
		}
	}
}

func checkCutoverPolicyText(ctx context.Context, policy WritePolicy, content string) error {
	if strings.TrimSpace(content) == "" {
		return ctx.Err() // The whole JSON envelope still includes empty values.
	}
	request, err := domain.NormalizeWrite(domain.WriteRequest{Scope: domain.Scope{Mode: "global"}, Content: content})
	if err != nil {
		return domain.Invalid("invalid cutover policy text")
	}
	// Scan decoded text directly as well: JSON escaping tabs/newlines or Unicode
	// must not conceal the built-in credential patterns from the default policy.
	switch policy.(type) {
	case CredentialPolicy, *CredentialPolicy:
		for _, pattern := range credentialPatterns {
			if pattern.MatchString(content) {
				return domain.Fail("policy_rejected", "cutover candidate contains a credential pattern")
			}
		}
	}
	// Snapshot before Check, including pointer values: a policy mutating the
	// Importance pointer must not also mutate our comparison baseline.
	before, err := json.Marshal(request)
	if err != nil {
		return domain.Invalid("invalid cutover policy candidate")
	}
	checked, checkErr := policy.Check(ctx, request)
	if err = ctx.Err(); err != nil {
		return err
	}
	after, marshalErr := json.Marshal(checked)
	if checkErr != nil || marshalErr != nil || !bytes.Equal(before, after) {
		// A custom policy error may contain the rejected content or credentials.
		return domain.Fail("policy_rejected", "cutover write policy rejected the candidate or changed its fields")
	}
	return nil
}
