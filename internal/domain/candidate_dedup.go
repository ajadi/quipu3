package domain

import "slices"

const (
	CandidateDedupVersion        = 1
	CandidateDedupMaxOccurrences = 1024
	CandidateDedupMaxRecords     = 256
	CandidateDedupMaxMemberships = 128
	CandidateDedupMaxBytes       = 8 << 20
)

// CandidateDedupQuery names existing candidates, never client-supplied payloads
// or authority. Occurrences may repeat; an empty list does not enumerate.
type CandidateDedupQuery struct {
	Version int      `json:"version"`
	Mode    string   `json:"mode,omitempty"`
	IDs     []string `json:"ids"`
}

func NormalizeCandidateDedup(q CandidateDedupQuery) (CandidateDedupQuery, error) {
	if q.Version != CandidateDedupVersion || len(q.IDs) > CandidateDedupMaxOccurrences {
		return CandidateDedupQuery{}, Invalid("candidate dedup version or input bound is invalid")
	}
	if q.Mode == "" {
		q.Mode = "stable_id"
	}
	if q.Mode == "semantic" {
		return CandidateDedupQuery{}, Fail("not_available", "semantic duplicate selection is unavailable")
	}
	if q.Mode != "stable_id" {
		return CandidateDedupQuery{}, Invalid("candidate dedup mode is invalid")
	}
	for _, id := range q.IDs {
		if ValidateID(id) != nil {
			return CandidateDedupQuery{}, Invalid("candidate identity is invalid")
		}
	}
	q.IDs = slices.Clone(q.IDs)
	return q, nil
}
