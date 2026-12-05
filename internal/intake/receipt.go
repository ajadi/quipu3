package intake

import (
	"encoding/json"
	"time"
)

// Receipt acknowledges durable admission. Status is "admitted" for the first
// admission and "duplicate" for an unchanged retry of the same event, which
// returns the original receipt. ObservedAt is the server admission time.
type Receipt struct {
	ReceiptID       string    `json:"receipt_id"`
	SourceNamespace string    `json:"source"`
	EventID         string    `json:"event_id"`
	EventType       string    `json:"event_type"`
	Fingerprint     string    `json:"fingerprint"`
	Scopes          []string  `json:"scopes"`
	ObservedAt      time.Time `json:"observed_at"`
	Mode            string    `json:"mode"`
	Status          string    `json:"status"`
}

// Delivery is one leased outbox entry for a consumer. Consumers process it
// idempotently keyed by ReceiptID and acknowledge it after processing.
type Delivery struct {
	ReceiptID       string          `json:"receipt_id"`
	SourceNamespace string          `json:"source"`
	EventID         string          `json:"event_id"`
	EventType       string          `json:"event_type"`
	Envelope        json.RawMessage `json:"envelope"`
	Scopes          []string        `json:"scopes"`
	ObservedAt      time.Time       `json:"observed_at"`
	Attempts        int             `json:"attempts"`
}

// Stats is the content-free intake health summary: the admitted count and the
// undelivered backlog of each consumer against the admission bound.
type Stats struct {
	Admitted   int64            `json:"admitted"`
	Pending    map[string]int64 `json:"pending"`
	MaxPending int              `json:"max_pending"`
}
