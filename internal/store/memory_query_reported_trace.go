package store

import "encoding/json"

// reportedSearchTrace is an in-process evaluation witness. The package's
// synthetic fixtures opt in for one query and inspect it after delivery.
// The live transports do not request or serialize this witness.
type reportedSearchTrace struct {
	Lexical, DenseScored, DenseRanked, Merged, Delivered reportedTraceStage
	ScannedHeads, ChargedInputBytes, ReturnedBytes       int
	ContextBlockedID                                     string
	LexicalContextTruncated                              bool
}

type reportedTraceStage struct {
	Count int
	IDs   []string
}

func (stage *reportedTraceStage) add(id string) {
	const sampleLimit = 128
	stage.Count++
	if len(stage.IDs) < sampleLimit {
		stage.IDs = append(stage.IDs, id)
	}
}

func (s *reportedSearch) encode() ([]byte, error) {
	raw, err := s.response.Encode()
	if err != nil || s.trace == nil {
		return raw, err
	}
	var delivered reportedResponse
	if err := json.Unmarshal(raw, &delivered); err != nil {
		return nil, err
	}
	s.trace.ScannedHeads = s.scanned
	s.trace.ChargedInputBytes = reportLexicalBytes - s.remainingBytes
	s.trace.ReturnedBytes = len(raw)
	s.trace.LexicalContextTruncated = len(delivered.Items) < len(s.response.Items)
	for _, item := range delivered.Items {
		s.trace.Delivered.add(item.Source.ID)
	}
	return raw, nil
}
