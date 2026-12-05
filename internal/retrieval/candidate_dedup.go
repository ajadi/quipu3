package retrieval

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sort"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// CandidateDedupReadAccess is a prepared read-only capability. Its provider owns
// authorization before content/comparison, lease consistency and publication.
// Returned records are internal buffers; external sinks must run under Publish.
type CandidateDedupReadAccess interface {
	Read(context.Context, domain.CandidateDedupQuery) (CandidateDedupResult, error)
	Publish(context.Context, func(context.Context) error) error
}

type CandidateDedupResult struct {
	Version       int                  `json:"version"`
	SemanticState string               `json:"semantic_state"`
	Records       []scopepolicy.Record `json:"records"`
	Count         int                  `json:"count"`
}

// DeduplicateCandidateRecords consumes already-authorized, redacted snapshots
// from trusted providers. It grants no authority, performs no cross-ID semantic
// comparison, and never treats another occurrence or membership as evidence.
// The provider must retain the same decision through final external publication.
func DeduplicateCandidateRecords(ctx context.Context, records []scopepolicy.Record) (CandidateDedupResult, error) {
	zero := CandidateDedupResult{}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if len(records) > domain.CandidateDedupMaxOccurrences {
		return zero, domain.Fail("not_available", "candidate dedup resource budget reached")
	}
	type retained struct {
		canonical []byte
		record    scopepolicy.Record
		labels    map[string]bool
	}
	byID := map[string]*retained{}
	bytesUsed := 0 // Distinct canonical snapshots only; repeated occurrences add no evidence.
	for _, record := range records {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		if domain.ValidateID(record.Atom.ID) != nil || record.Atom.Revision < 1 || record.Atom.Scope != (domain.Scope{}) || len(record.Memberships) == 0 {
			return zero, domain.Invalid("candidate snapshot or witness is invalid")
		}
		if len(record.Memberships) > domain.CandidateDedupMaxMemberships {
			return zero, domain.Fail("not_available", "candidate dedup resource budget reached")
		}
		for _, label := range record.Memberships {
			if !scopepolicy.ScopeID(label) {
				return zero, domain.Invalid("candidate witness is invalid")
			}
		}
		if !candidateDedupUTF8(record) {
			return zero, domain.Invalid("candidate snapshot text is invalid")
		}
		// All record metadata must agree except for authorized witness subsets.
		comparison := record
		comparison.Memberships = nil
		canonical, err := json.Marshal(comparison)
		if err != nil {
			return zero, domain.Invalid("candidate snapshot cannot be encoded")
		}
		if len(canonical) > domain.CandidateDedupMaxBytes {
			return zero, domain.Fail("not_available", "candidate dedup resource budget reached")
		}
		item, ok := byID[record.Atom.ID]
		if !ok {
			if len(byID) >= domain.CandidateDedupMaxRecords {
				return zero, domain.Fail("not_available", "candidate dedup resource budget reached")
			}
			bytesUsed += len(canonical)
			if bytesUsed > domain.CandidateDedupMaxBytes {
				return zero, domain.Fail("not_available", "candidate dedup resource budget reached")
			}
			item = &retained{canonical: canonical, labels: map[string]bool{}}
			// Detach all nested slices and pointers, not just the outer records.
			if err := json.Unmarshal(canonical, &item.record); err != nil {
				return zero, err
			}
			byID[record.Atom.ID] = item
		} else if !bytes.Equal(item.canonical, canonical) {
			return zero, domain.Fail("not_available", "candidate snapshots differ")
		}
		for _, label := range record.Memberships {
			item.labels[label] = true
		}
		if len(item.labels) > domain.CandidateDedupMaxMemberships {
			return zero, domain.Fail("not_available", "candidate dedup resource budget reached")
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := CandidateDedupResult{Version: domain.CandidateDedupVersion, SemanticState: "unavailable", Records: make([]scopepolicy.Record, 0, len(ids)), Count: len(ids)}
	for _, id := range ids {
		item := byID[id]
		item.record.Memberships = make([]string, 0, len(item.labels))
		for label := range item.labels {
			item.record.Memberships = append(item.record.Memberships, label)
		}
		slices.Sort(item.record.Memberships)
		result.Records = append(result.Records, item.record)
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return zero, err
	}
	if len(payload) > domain.CandidateDedupMaxBytes {
		return zero, domain.Fail("not_available", "candidate dedup resource budget reached")
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return result, nil
}

// encoding/json replaces invalid UTF-8. Refuse it before canonical comparison
// and cloning so distinct malformed snapshots cannot become the same payload.
func candidateDedupUTF8(r scopepolicy.Record) bool {
	a := r.Atom
	values := []string{a.ID, a.Content, a.MemoryClass, a.Kind, a.SessionID, a.Status,
		a.Provenance.Author, a.Provenance.SourceAct, a.Provenance.Reference,
		a.Value.ImportanceOrigin, a.Value.Authority, a.Value.Actor, a.Value.Evidence,
		r.BasisState, r.RelationType, r.ProvenanceState}
	if a.Value.Durability != nil {
		values = append(values, *a.Value.Durability)
	}
	values = append(values, a.Tags...)
	values = append(values, r.Endpoints...)
	for _, contribution := range r.Contributions {
		values = append(values, contribution.Stage, contribution.Signal)
	}
	for _, value := range values {
		if !utf8.ValidString(value) {
			return false
		}
	}
	return true
}
