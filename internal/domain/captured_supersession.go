package domain

import (
	"context"
	"time"
)

const CapturedSupersessionVersion = 1
const CapturedSupersessionMaxBytes = 1 << 20

type CapturedSupersessionQuery struct {
	Version    int    `json:"version"`
	RelationID string `json:"relation_id"`
}

func NormalizeCapturedSupersession(q CapturedSupersessionQuery) (CapturedSupersessionQuery, error) {
	if q.Version != CapturedSupersessionVersion || ValidateID(q.RelationID) != nil {
		return CapturedSupersessionQuery{}, Invalid("captured supersession requires version 1 and a relation UUID")
	}
	return q, nil
}

type CapturedSupersessionParticipant struct {
	Before Atom `json:"before"`
	Result Atom `json:"result"`
}

type CapturedSupersessionResult struct {
	Version      int                             `json:"version"`
	Supersession SupersessionReceipt             `json:"supersession"`
	RecordedAt   time.Time                       `json:"recorded_at"`
	Old          CapturedSupersessionParticipant `json:"old"`
	New          CapturedSupersessionParticipant `json:"new"`
	Relation     Atom                            `json:"relation"`
}

// Results stay internal until Publish revalidates authority through the sink.
// This command-bound handle exposes neither a Decision nor a mutation capability.
type CapturedSupersessionReadAccess interface {
	Read(context.Context) (CapturedSupersessionResult, error)
	Publish(context.Context, func(context.Context) error) error
}
