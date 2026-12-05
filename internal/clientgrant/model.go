// Package clientgrant defines the bounded grant contract shared by API and store.
package clientgrant

import (
	"context"
	"time"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const Device = "device"
const DeviceTokenPrefix = "qdg1."
const ActionTokenPrefix = "qcg1."

// DeviceExpiry represents until-revoked enrollment on the existing access wire.
// The server still resolves current project policy on every use.
func DeviceExpiry() time.Time { return time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC) }

type DeviceInfo struct {
	ID       string `json:"grant_id"`
	ClientID string `json:"client_id"`
	Kind     string `json:"kind"`
}

type Spec struct {
	Kind       string    `json:"kind,omitempty"`
	DeviceKind string    `json:"device_kind,omitempty"`
	ClientID   string    `json:"client_id"`
	Project    string    `json:"project"`
	Actions    []string  `json:"actions"`
	Expires    time.Time `json:"expires"`
}

// ReadAccess exposes only a read and a deadline-aware publication boundary.
// The sink must make its publication atomic before the supplied deadline.
type ReadAccess interface {
	Read(context.Context, scopepolicy.Query) (scopepolicy.Result, error)
	PublishBefore(context.Context, func(time.Time) error) error
}

// DeviceAccess is the optional view of a ReadAccess that reports the client
// kind of its grant: "codex" or "claude" for a device enrollment (immutable,
// read with the grant when it was authenticated), "" for a short-lived action
// grant, which names no kind. It describes the grant and authorizes nothing.
type DeviceAccess interface {
	ReadAccess
	DeviceKind() string
}
