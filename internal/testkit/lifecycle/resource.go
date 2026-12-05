package lifecycle

import (
	"fmt"
	"runtime"
	"runtime/metrics"
	"sync"
	"time"
)

type ResourceReport struct {
	FixtureID      string        `json:"fixture_id"`
	FixtureDigest  string        `json:"fixture_digest"`
	EventDigest    string        `json:"event_digest"`
	Seed           string        `json:"seed"`
	GoVersion      string        `json:"go_version"`
	GOOS           string        `json:"goos"`
	GOARCH         string        `json:"goarch"`
	GOMAXPROCS     int           `json:"gomaxprocs"`
	CPUProfile     string        `json:"cpu_profile"`
	Workers        int           `json:"workers"`
	Iterations     int           `json:"iterations_per_worker"`
	Runs           int           `json:"runs"`
	WallElapsed    time.Duration `json:"wall_elapsed"`
	UserCPUSeconds float64       `json:"estimated_user_cpu_seconds"`
	AllocBytes     uint64        `json:"alloc_bytes"`
	Allocations    uint64        `json:"allocations"`
	HeapDelta      int64         `json:"heap_delta"`
}

// Measure records bounded, comparable Go-process signals at the fixture's fixed
// concurrency. The CPU metric is an estimated Go runtime counter; it is useful
// for same-profile comparisons, not a process-CPU-time or capacity claim.
func Measure(f Fixture, iterations int, work func() error) (ResourceReport, error) {
	if err := f.Validate(); err != nil {
		return ResourceReport{}, err
	}
	if f.Status == "pending" {
		return ResourceReport{}, ErrPending
	}
	if iterations < 1 || iterations > MaxIterationsPerWorker || work == nil {
		return ResourceReport{}, fmt.Errorf("iterations must be between one and %d and work must be set", MaxIterationsPerWorker)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	userCPUBefore := userCPUSeconds()
	started := time.Now()
	errs := make(chan error, f.CPUProfile.Workers)
	var workers sync.WaitGroup
	for range f.CPUProfile.Workers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range iterations {
				if err := work(); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	workers.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			return ResourceReport{}, err
		}
	}
	elapsed := time.Since(started)
	runtime.ReadMemStats(&after)
	userCPU := userCPUSeconds() - userCPUBefore
	if userCPU < 0 {
		userCPU = 0
	}
	return ResourceReport{
		FixtureID:      f.ID,
		FixtureDigest:  FixtureDigest(f),
		EventDigest:    EventDigest(f),
		Seed:           f.Seed,
		GoVersion:      runtime.Version(),
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		GOMAXPROCS:     runtime.GOMAXPROCS(0),
		CPUProfile:     f.CPUProfile.ID,
		Workers:        f.CPUProfile.Workers,
		Iterations:     iterations,
		Runs:           f.CPUProfile.Workers * iterations,
		WallElapsed:    elapsed,
		UserCPUSeconds: userCPU,
		AllocBytes:     after.TotalAlloc - before.TotalAlloc,
		Allocations:    after.Mallocs - before.Mallocs,
		HeapDelta:      int64(after.HeapAlloc) - int64(before.HeapAlloc),
	}, nil
}

func userCPUSeconds() float64 {
	samples := []metrics.Sample{{Name: "/cpu/classes/user:cpu-seconds"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() != metrics.KindFloat64 {
		return 0
	}
	return samples[0].Value.Float64()
}
