package domain

import "time"

// GraphWindow selects current versions only. Policy is always evaluated now;
// these cutoffs neither grant access nor reconstruct earlier versions.
type GraphWindow struct {
	ValidAt    time.Time `json:"valid_at"`
	RecordedAt time.Time `json:"recorded_at"`
}

type GraphQuery struct {
	ObjectID string      `json:"object_id"`
	Limit    int         `json:"limit,omitempty"`
	Window   GraphWindow `json:"window"`
}

func NormalizeGraphWindow(w GraphWindow) (GraphWindow, error) {
	if w.ValidAt.IsZero() || w.RecordedAt.IsZero() {
		return w, Invalid("graph valid and recorded cutoffs are required")
	}
	valid, err := normalizeTemporalTime(&w.ValidAt)
	if err != nil {
		return w, err
	}
	recorded, err := normalizeTemporalTime(&w.RecordedAt)
	if err != nil {
		return w, err
	}
	w.ValidAt, w.RecordedAt = *valid, *recorded
	return w, nil
}

func NormalizeGraphQuery(q GraphQuery) (GraphQuery, error) {
	if ValidateID(q.ObjectID) != nil || q.Limit < 0 || q.Limit > 100 {
		return q, Invalid("graph object ID and bounded limit are required")
	}
	if q.Limit == 0 {
		q.Limit = 20
	}
	var err error
	q.Window, err = NormalizeGraphWindow(q.Window)
	return q, err
}
