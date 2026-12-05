package lifecycle

import (
	"errors"
	"fmt"
	"slices"
	"sort"
)

type Variant struct {
	Name        string `json:"name"`
	EventDigest string `json:"event_digest"`
	Budget      Budget `json:"budget"`
}

func NewVariant(name string, fixture Fixture) Variant {
	return Variant{Name: name, EventDigest: EventDigest(fixture), Budget: fixture.Budget}
}

type ResumePoint struct {
	EventIndex      int `json:"event_index"`
	CheckpointIndex int `json:"checkpoint_index"`
}

type Report struct {
	FixtureID            string      `json:"fixture_id"`
	Variant              string      `json:"variant"`
	EventDigest          string      `json:"event_digest"`
	AppliedEvents        int         `json:"applied_events"`
	CompletedCheckpoints int         `json:"completed_checkpoints"`
	Resume               ResumePoint `json:"resume"`
}

type Comparison struct {
	Fixed    Report `json:"fixed"`
	Adaptive Report `json:"adaptive"`
}

type Runner struct {
	Clock *FixedClock
	Fault FaultHook
}

func NewRunner(anchor Fixture) Runner {
	return Runner{Clock: NewFixedClock(anchor.ClockAnchor)}
}

func (r Runner) Run(fixture Fixture, variant Variant) (Report, error) {
	if err := fixture.Validate(); err != nil {
		return Report{}, err
	}
	if fixture.Status == "pending" {
		return Report{}, ErrPending
	}
	if err := checkVariant(fixture, variant); err != nil {
		return Report{}, err
	}
	clock := r.Clock
	if clock == nil {
		clock = NewFixedClock(fixture.ClockAnchor)
	}
	clock.Set(fixture.ClockAnchor)
	events, checkpoints := sortedEvents(fixture.Events), sortedCheckpoints(fixture.Checkpoints)
	byID := make(map[string]Event, len(events))
	for _, event := range events {
		byID[event.ID] = event
	}
	report := Report{FixtureID: fixture.ID, Variant: variant.Name, EventDigest: variant.EventDigest}
	visible, nextEvent := map[string]Event{}, 0
	for checkpointIndex, checkpoint := range checkpoints {
		for nextEvent < len(events) && !events[nextEvent].ObservedAt.After(checkpoint.ObservedAt) {
			event := events[nextEvent]
			report.Resume = ResumePoint{EventIndex: nextEvent, CheckpointIndex: checkpointIndex}
			if err := r.hit(BeforeEvent); err != nil {
				return report, err
			}
			clock.Set(event.ObservedAt)
			visible[event.RecordID] = event
			report.AppliedEvents++
			nextEvent++
			report.Resume = ResumePoint{EventIndex: nextEvent, CheckpointIndex: checkpointIndex}
			if err := r.hit(AfterEvent); err != nil {
				return report, err
			}
		}
		report.Resume = ResumePoint{EventIndex: nextEvent, CheckpointIndex: checkpointIndex}
		if err := r.hit(BeforeCheckpoint); err != nil {
			return report, err
		}
		clock.Set(checkpoint.ObservedAt)
		candidateIDs := checkpoint.ReportedEventIDs
		if candidateIDs == nil {
			candidateIDs = visibleIDs(visible, checkpoint.Scope)
		}
		if err := verifyCheckpoint(checkpoint, candidateIDs, byID, visible, fixture.Budget); err != nil {
			return report, err
		}
		report.CompletedCheckpoints++
		report.Resume = ResumePoint{EventIndex: nextEvent, CheckpointIndex: checkpointIndex + 1}
		if err := r.hit(AfterCheckpoint); err != nil {
			return report, err
		}
	}
	return report, nil
}

func (r Runner) Compare(fixture Fixture, fixed, adaptive Variant) (Comparison, error) {
	if err := checkVariant(fixture, fixed); err != nil {
		return Comparison{}, err
	}
	if err := checkVariant(fixture, adaptive); err != nil {
		return Comparison{}, err
	}
	if fixed.EventDigest != adaptive.EventDigest || fixed.Budget != adaptive.Budget {
		return Comparison{}, ErrVariantInput
	}
	fixedReport, err := r.Run(fixture, fixed)
	if err != nil {
		return Comparison{}, err
	}
	adaptiveReport, err := r.Run(fixture, adaptive)
	if err != nil {
		return Comparison{}, err
	}
	return Comparison{Fixed: fixedReport, Adaptive: adaptiveReport}, nil
}

func checkVariant(fixture Fixture, variant Variant) error {
	if variant.Name == "" || variant.EventDigest != EventDigest(fixture) || variant.Budget != fixture.Budget {
		return ErrVariantInput
	}
	return nil
}

func (r Runner) hit(point FaultPoint) error {
	if r.Fault == nil {
		return nil
	}
	if err := r.Fault(point); err != nil {
		return fmt.Errorf("replay interrupted at %s: %w", point, err)
	}
	return nil
}

func visibleIDs(visible map[string]Event, scope string) []string {
	values := make([]Event, 0, len(visible))
	for _, event := range visible {
		if event.Scope == scope {
			values = append(values, event)
		}
	}
	sort.Slice(values, func(i, j int) bool {
		if values[i].RecordID == values[j].RecordID {
			return values[i].ID < values[j].ID
		}
		return values[i].RecordID < values[j].RecordID
	})
	ids := make([]string, len(values))
	for i, event := range values {
		ids[i] = event.ID
	}
	return ids
}

func verifyCheckpoint(checkpoint Checkpoint, candidateIDs []string, byID map[string]Event, visible map[string]Event, budget Budget) error {
	if len(candidateIDs) > budget.Candidates {
		return ErrBudget
	}
	if hasDuplicate(candidateIDs) {
		return ErrUnexpected
	}
	for _, id := range candidateIDs {
		event, ok := byID[id]
		if !ok {
			return ErrUnexpected
		}
		if event.Scope != checkpoint.Scope {
			return ErrUnauthorized
		}
		if event.ObservedAt.After(checkpoint.ObservedAt) {
			return ErrFuture
		}
		if current, ok := visible[event.RecordID]; !ok || current.ID != event.ID {
			return ErrStaleRead
		}
	}
	if !slices.Equal(sortedIDs(candidateIDs), sortedIDs(checkpoint.ExpectedEventIDs)) {
		return ErrUnexpected
	}
	return nil
}

func sortedIDs(ids []string) []string {
	out := slices.Clone(ids)
	sort.Strings(out)
	return out
}

func IsContamination(err error) bool {
	return errors.Is(err, ErrStaleRead) || errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrFuture)
}
