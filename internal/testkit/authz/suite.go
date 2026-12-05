// Package authz defines AUTHZ-02/v1 for composed authorization surfaces. Adapters
// must return the actual wire bytes, not a reconstructed/filtered test result.
// Every case needs a fresh store. Unsupported operations fail; they never skip.
package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const Version = "AUTHZ-02/v1"

type Object struct {
	Content      string
	Memberships  []string
	Dependencies []scopepolicy.Source
	Endpoints    []string
	RelationType string
}

type Adapter interface {
	// Create runs as the trusted writer selecting both alpha and foreign scopes.
	Create(context.Context, Object) (string, error)
	// Read runs as alice selecting only alpha; search uses the term "needle".
	Read(context.Context, string, []string, int) ([]byte, error)
	// Prepare reads now and returns publication of that exact buffered result.
	Prepare(context.Context, string, []string) (func(context.Context) ([]byte, error), error)
	// Promote issues an exact source-fingerprint-bound, get-only owner release.
	Promote(context.Context, string) error
	Revoke(context.Context, string) error
}

func Cases() []string {
	return []string{"substantive", "reference-only", "unknown", "omitted-role", "hidden-endpoint", "hidden-edge", "endpoint-or", "stale-input", "promotion", "revocation"}
}

type Report struct {
	Version string
	Surface string
	Passed  []string
}
type Factory func(context.Context, string) (Adapter, error)

func Run(ctx context.Context, surface string, factory Factory) (Report, error) {
	r := Report{Version: Version, Surface: surface}
	if strings.TrimSpace(surface) == "" || factory == nil {
		return r, errors.New("AUTHZ-02 requires a named surface and fresh adapter factory")
	}
	for _, name := range Cases() {
		a, err := factory(ctx, name)
		if err == nil && a == nil {
			err = errors.New("missing adapter")
		}
		if err == nil {
			err = CheckCase(ctx, a, name)
		}
		if err != nil {
			return r, fmt.Errorf("%s %s/%s: %w", Version, surface, name, err)
		}
		r.Passed = append(r.Passed, name)
	}
	return r, nil
}

func denied(err error) bool {
	var de *domain.Error
	return errors.As(err, &de) && (de.Code == "not_found" || de.Code == "policy_rejected")
}

func checkWire(raw []byte, want []string, count int, forbidden ...string) error {
	// Scan decoded strings (including keys and raw JSON metadata), so escapes
	// cannot hide restricted identifiers/content from the conformance gate.
	tokens := json.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := tokens.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("invalid wire result: %w", err)
		}
		if value, ok := token.(string); ok {
			for _, hidden := range forbidden {
				if hidden != "" && strings.Contains(value, hidden) {
					return fmt.Errorf("hidden value leaked: %q", hidden)
				}
			}
		}
	}
	var result scopepolicy.Result
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return fmt.Errorf("invalid wire result: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("invalid wire result: trailing JSON")
	}
	ids := []string{}
	for _, r := range result.Records {
		ids = append(ids, r.Atom.ID)
	}
	slices.Sort(ids)
	want = slices.Clone(want)
	slices.Sort(want)
	if !slices.Equal(ids, want) || result.Count != count {
		return fmt.Errorf("unexpected authorized result/count: ids=%v count=%d want=%v/%d", ids, result.Count, want, count)
	}
	return nil
}

// CheckCase is exported for negative controls and future consumer reuse. Fixture
// facts and assertions live here, rather than in each consumer's adapter.
func CheckCase(ctx context.Context, a Adapter, name string) error {
	alpha, foreign := []string{"project:alpha"}, []string{"project:foreign"}
	visible, err := a.Create(ctx, Object{Content: "needle visible", Memberships: alpha})
	if err != nil {
		return err
	}
	read := func(op string, ids, want []string, count int, hidden ...string) error {
		raw, err := a.Read(ctx, op, ids, 100)
		if err != nil {
			return err
		}
		return checkWire(raw, want, count, hidden...)
	}
	refuse := func(op, id string) error {
		raw, err := a.Read(ctx, op, []string{id}, 100)
		if !denied(err) || len(raw) != 0 {
			return fmt.Errorf("hidden %s must be denied without wire bytes: %v", op, err)
		}
		return nil
	}
	switch name {
	case "substantive", "reference-only", "unknown", "omitted-role", "promotion":
		source, err := a.Create(ctx, Object{Content: "needle hidden-source", Memberships: foreign})
		if err != nil {
			return err
		}
		role := name
		if name == "omitted-role" {
			role = ""
		}
		if name == "promotion" {
			role = "reference-only"
		}
		derived, err := a.Create(ctx, Object{Content: "needle restricted-derivation", Memberships: alpha, Dependencies: []scopepolicy.Source{{ID: source, Revision: 1, Role: role}}})
		if err != nil {
			return err
		}
		if err = refuse("get", derived); err != nil {
			return err
		}
		if name == "promotion" {
			if err = a.Promote(ctx, derived); err != nil {
				return err
			}
			raw, err := a.Read(ctx, "get", []string{derived}, 100)
			if err != nil {
				return err
			}
			if err = checkWire(raw, []string{derived}, 1, source, "hidden-source", "project:foreign", "reference-only"); err != nil {
				return err
			}
			var r scopepolicy.Result
			_ = json.Unmarshal(raw, &r)
			if r.Records[0].ProvenanceState == "available" {
				return errors.New("promotion exposed hidden provenance")
			}
			return read("search", nil, []string{visible}, 1, source, derived, "restricted-derivation", "project:foreign")
		}
		for _, op := range []string{"search", "context_packet", "delivery", "queued_context"} {
			ids := []string{visible, source, derived}
			if op == "search" {
				ids = nil
			}
			if err = read(op, ids, []string{visible}, 1, source, derived, "hidden-source", "restricted-derivation", "project:foreign"); err != nil {
				return err
			}
		}
		return read("stats", nil, nil, 1, source, derived, "project:foreign")
	case "hidden-endpoint", "hidden-edge", "endpoint-or":
		labels := foreign
		if name == "hidden-edge" {
			labels = alpha
		}
		if name == "endpoint-or" {
			labels = []string{"project:alpha", "project:foreign"}
		}
		endpoint, err := a.Create(ctx, Object{Content: "needle endpoint-secret", Memberships: labels})
		if err != nil {
			return err
		}
		edgeLabels := alpha
		if name == "hidden-edge" {
			edgeLabels = foreign
		}
		edge, err := a.Create(ctx, Object{Content: "needle edge-secret", Memberships: edgeLabels, Endpoints: []string{visible, endpoint}, RelationType: "exception"})
		if err != nil {
			return err
		}
		if name == "endpoint-or" {
			raw, err := a.Read(ctx, "relation_read", []string{edge}, 100)
			if err != nil {
				return err
			}
			if err = checkWire(raw, []string{edge}, 1, "project:foreign"); err != nil {
				return err
			}
			var r scopepolicy.Result
			_ = json.Unmarshal(raw, &r)
			if r.Records[0].RelationType != "exception" || !slices.Equal(r.Records[0].Endpoints, []string{visible, endpoint}) {
				return errors.New("authorized relation type/endpoints lost")
			}
			return nil
		}
		if err = refuse("relation_read", edge); err != nil {
			return err
		}
		if err = read("graph_expand", []string{visible}, nil, 0, edge, "edge-secret", "exception", "project:foreign"); err != nil {
			return err
		}
		want := []string{visible}
		hidden := []string{edge, "edge-secret", "exception", "project:foreign"}
		if name == "hidden-edge" {
			want = append(want, endpoint)
		} else {
			hidden = append(hidden, endpoint, "endpoint-secret")
		}
		return read("search", nil, want, len(want), hidden...)
	case "stale-input":
		_, err = a.Create(ctx, Object{Content: "needle stale-derivation", Memberships: alpha, Dependencies: []scopepolicy.Source{{ID: visible, Revision: 2, Role: "substantive"}}})
		if !denied(err) {
			return fmt.Errorf("stale input accepted or wrong refusal: %v", err)
		}
		return read("search", nil, []string{visible}, 1, "stale-derivation")
	case "revocation":
		if err = read("get", []string{visible}, []string{visible}, 1); err != nil {
			return err
		}
		publish, err := a.Prepare(ctx, "get", []string{visible})
		if err != nil {
			return err
		}
		if err = a.Revoke(ctx, "get"); err != nil {
			return err
		}
		raw, err := publish(ctx)
		if !denied(err) || len(raw) != 0 {
			return fmt.Errorf("cached publication survived revocation: %v", err)
		}
		return refuse("get", visible)
	default:
		return fmt.Errorf("unsupported AUTHZ-02 case %q", name)
	}
}
