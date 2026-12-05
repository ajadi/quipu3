package lifecycle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
)

const (
	Format                 = "quipu.lifecycle.fixture/v1"
	MaxFixtureBytes        = 64 << 10
	MaxFixtureEvents       = 1_024
	MaxFixtureCheckpoints  = 1_024
	MaxFixtureCandidates   = 128
	MaxFixtureCPUWorkers   = 16
	MaxIterationsPerWorker = 10_000
)

var (
	ErrPending      = errors.New("lifecycle target fixture is pending")
	ErrStaleRead    = errors.New("lifecycle fixture returned a stale revision")
	ErrUnauthorized = errors.New("lifecycle fixture returned data outside the requested scope")
	ErrFuture       = errors.New("lifecycle fixture returned future information")
	ErrUnexpected   = errors.New("lifecycle fixture result differs from expected visibility")
	ErrBudget       = errors.New("lifecycle fixture exceeded its declared budget")
	ErrVariantInput = errors.New("lifecycle variants do not share fixture inputs")
)

type Budget struct {
	Events     int `json:"events"`
	Candidates int `json:"candidates"`
}

// CPUProfile fixes the workload's concurrency scale. The event and candidate
// budgets, fixture seed, and this profile together identify a comparable run.
type CPUProfile struct {
	ID      string `json:"id"`
	Workers int    `json:"workers"`
}

type Event struct {
	ID         string    `json:"id"`
	RecordID   string    `json:"record_id"`
	Revision   int64     `json:"revision"`
	Sequence   int       `json:"sequence"`
	ObservedAt time.Time `json:"observed_at"`
	ValidAt    time.Time `json:"valid_at"`
	Scope      string    `json:"scope"`
	Payload    string    `json:"payload_label"`
}

type Checkpoint struct {
	ID               string    `json:"id"`
	Sequence         int       `json:"sequence"`
	ObservedAt       time.Time `json:"observed_at"`
	Scope            string    `json:"scope"`
	ExpectedEventIDs []string  `json:"expected_event_ids"`
	ReportedEventIDs []string  `json:"reported_event_ids,omitempty"`
}

type Fixture struct {
	Format              string       `json:"format"`
	ID                  string       `json:"id"`
	Status              string       `json:"status"`
	Seed                string       `json:"seed"`
	ClockAnchor         time.Time    `json:"clock_anchor"`
	SourceSchemaVersion int          `json:"source_schema_version"`
	Budget              Budget       `json:"budget"`
	CPUProfile          CPUProfile   `json:"cpu_profile"`
	Events              []Event      `json:"events"`
	Checkpoints         []Checkpoint `json:"checkpoints"`
	OwnerTask           string       `json:"owner_task,omitempty"`
	PendingReason       string       `json:"pending_reason,omitempty"`
}

func Load(path string) (Fixture, error) {
	file, err := os.Open(path)
	if err != nil {
		return Fixture{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxFixtureBytes+1))
	if err != nil {
		return Fixture{}, err
	}
	if len(data) > MaxFixtureBytes {
		return Fixture{}, errors.New("lifecycle fixture exceeds the size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var fixture Fixture
	if err := decoder.Decode(&fixture); err != nil {
		return Fixture{}, errors.New("decode lifecycle fixture")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Fixture{}, errors.New("decode lifecycle fixture")
	}
	if err := fixture.Validate(); err != nil {
		return Fixture{}, err
	}
	return fixture, nil
}

func (f Fixture) Validate() error {
	if f.Format != Format {
		return errors.New("fixture uses an unsupported format")
	}
	if strings.TrimSpace(f.ID) == "" || strings.TrimSpace(f.Seed) == "" || f.ClockAnchor.IsZero() || f.SourceSchemaVersion < 1 {
		return errors.New("fixture requires id, seed, UTC clock anchor, and positive source schema version")
	}
	if strings.TrimSpace(f.CPUProfile.ID) == "" || f.CPUProfile.Workers < 1 || f.CPUProfile.Workers > MaxFixtureCPUWorkers {
		return errors.New("fixture requires a named CPU profile with at least one worker")
	}
	if f.Status == "pending" {
		if strings.TrimSpace(f.OwnerTask) == "" || strings.TrimSpace(f.PendingReason) == "" {
			return errors.New("pending fixture requires owner_task and pending_reason")
		}
		return nil
	}
	if f.Status != "active" {
		return errors.New("fixture status must be active or pending")
	}
	if f.Budget.Events < 1 || f.Budget.Events > MaxFixtureEvents || f.Budget.Candidates < 1 || f.Budget.Candidates > MaxFixtureCandidates || len(f.Events) > f.Budget.Events || len(f.Events) > MaxFixtureEvents || len(f.Checkpoints) > MaxFixtureCheckpoints {
		return errors.New("fixture exceeds its declared or supported event, candidate, or checkpoint limits")
	}
	if len(f.Events) == 0 || len(f.Checkpoints) == 0 {
		return errors.New("active fixture requires events and checkpoints")
	}
	seenEvents, seenSequences := map[string]bool{}, map[int]bool{}
	for _, event := range f.Events {
		if strings.TrimSpace(event.ID) == "" || strings.TrimSpace(event.RecordID) == "" || strings.TrimSpace(event.Payload) == "" || event.Revision < 1 || event.Sequence < 1 || event.ObservedAt.IsZero() || event.ValidAt.IsZero() {
			return errors.New("event has an incomplete identity, revision, time, sequence, or payload label")
		}
		if seenEvents[event.ID] || seenSequences[event.Sequence] {
			return errors.New("fixture repeats an event id or sequence")
		}
		if err := validateScope(event.Scope); err != nil {
			return fmt.Errorf("event has an invalid scope: %w", err)
		}
		seenEvents[event.ID], seenSequences[event.Sequence] = true, true
	}
	previous := map[string]int64{}
	for _, event := range sortedEvents(f.Events) {
		if event.Revision != previous[event.RecordID]+1 {
			return errors.New("event revisions are not contiguous")
		}
		previous[event.RecordID] = event.Revision
	}
	seenCheckpoints, seenCheckpointSequences := map[string]bool{}, map[int]bool{}
	for _, checkpoint := range f.Checkpoints {
		if strings.TrimSpace(checkpoint.ID) == "" || checkpoint.Sequence < 1 || checkpoint.ObservedAt.IsZero() || seenCheckpoints[checkpoint.ID] || seenCheckpointSequences[checkpoint.Sequence] {
			return errors.New("checkpoint has an incomplete or duplicate identity")
		}
		if err := validateScope(checkpoint.Scope); err != nil {
			return fmt.Errorf("checkpoint has an invalid scope: %w", err)
		}
		if len(checkpoint.ExpectedEventIDs) > f.Budget.Candidates || len(checkpoint.ReportedEventIDs) > f.Budget.Candidates {
			return errors.New("checkpoint exceeds the candidate budget")
		}
		if hasDuplicate(checkpoint.ExpectedEventIDs) || hasDuplicate(checkpoint.ReportedEventIDs) {
			return errors.New("checkpoint repeats an event id")
		}
		for _, id := range append(slices.Clone(checkpoint.ExpectedEventIDs), checkpoint.ReportedEventIDs...) {
			if !seenEvents[id] {
				return errors.New("checkpoint names an unknown event")
			}
		}
		seenCheckpoints[checkpoint.ID], seenCheckpointSequences[checkpoint.Sequence] = true, true
	}
	return nil
}

func validateScope(key string) error {
	if key == "global" {
		return (domain.Scope{Mode: "global"}).Validate()
	}
	projectID, ok := strings.CutPrefix(key, "project:")
	if !ok {
		return errors.New("scope must be global or project-scoped")
	}
	if err := (domain.Scope{Mode: "project", ProjectID: projectID}).Validate(); err != nil {
		return errors.New("scope project identity is invalid")
	}
	return nil
}

func sortedEvents(events []Event) []Event {
	out := slices.Clone(events)
	sort.Slice(out, func(i, j int) bool {
		if out[i].ObservedAt.Equal(out[j].ObservedAt) {
			return out[i].Sequence < out[j].Sequence
		}
		return out[i].ObservedAt.Before(out[j].ObservedAt)
	})
	return out
}

func sortedCheckpoints(checkpoints []Checkpoint) []Checkpoint {
	out := slices.Clone(checkpoints)
	sort.Slice(out, func(i, j int) bool {
		if out[i].ObservedAt.Equal(out[j].ObservedAt) {
			return out[i].Sequence < out[j].Sequence
		}
		return out[i].ObservedAt.Before(out[j].ObservedAt)
	})
	return out
}

func hasDuplicate(values []string) bool {
	seen := map[string]bool{}
	for _, value := range values {
		if seen[value] {
			return true
		}
		seen[value] = true
	}
	return false
}

func FixtureDigest(f Fixture) string {
	data, err := json.Marshal(f)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func EventDigest(f Fixture) string {
	data, err := json.Marshal(struct {
		Events []Event `json:"events"`
	}{Events: sortedEvents(f.Events)})
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
