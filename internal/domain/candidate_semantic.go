package domain

// NormalizeSemanticCandidates is a distinct prospective v2 query. V1 defaults
// and its explicit semantic refusal remain unchanged. Configuration and providers
// are trusted composition inputs and cannot be supplied in this wire query.
func NormalizeSemanticCandidates(q CandidateDedupQuery) (CandidateDedupQuery, error) {
	if q.Version != 2 || q.Mode != "semantic" {
		return CandidateDedupQuery{}, Invalid("semantic candidate version or mode is invalid")
	}
	q.Version, q.Mode = CandidateDedupVersion, "stable_id"
	normalized, err := NormalizeCandidateDedup(q)
	if err != nil {
		return CandidateDedupQuery{}, err
	}
	normalized.Version, normalized.Mode = 2, "semantic"
	return normalized, nil
}
