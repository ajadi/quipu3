//go:build linux

package soloworker

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"golang.org/x/sys/unix"
)

func runConfined(ctx context.Context, cmd *exec.Cmd, gate io.Writer, parent string) (peak uint64, err error) {
	unavailable := func() error { return domain.Fail("not_available", "delegated integrity memory controller unavailable") }
	if !filepath.IsAbs(parent) {
		return 0, unavailable()
	}
	resolved, e := filepath.EvalSymlinks(parent)
	if e != nil || filepath.Clean(resolved) != filepath.Clean(parent) {
		return 0, unavailable()
	}
	var fs unix.Statfs_t
	if e = unix.Statfs(parent, &fs); e != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return 0, unavailable()
	}
	controllers, e := os.ReadFile(filepath.Join(parent, "cgroup.subtree_control"))
	if e != nil || !containsField(string(controllers), "memory") {
		return 0, unavailable()
	}
	ancestors, e := inspectMemoryAncestors(parent)
	if e != nil {
		return 0, unavailable()
	}
	group, e := os.MkdirTemp(parent, "quipu-integrity-")
	if e != nil {
		return 0, unavailable()
	}
	defer func() {
		defer func() {
			if err != nil {
				peak = 0
			}
		}()
		// cgroup.kill includes descendants; never remove/reuse a populated group.
		killErr := os.WriteFile(filepath.Join(group, "cgroup.kill"), []byte("1"), 0600)
		deadline := time.Now().Add(5 * time.Second)
		for {
			events, readErr := os.ReadFile(filepath.Join(group, "cgroup.events"))
			if readErr != nil {
				err = errors.Join(err, readErr)
				return
			}
			if strings.Contains(string(events), "populated 0") {
				break
			}
			if time.Now().After(deadline) {
				err = errors.Join(err, killErr, errors.New("integrity cgroup remains populated"))
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		// Read counters after all descendants exit, before removing their group.
		if exhausted, readErr := memoryLimitEvents(group); readErr != nil || exhausted != "0/0/0" {
			err = errors.Join(err, readErr, domain.Fail("backpressure", "integrity worker memory budget not proven"))
		}
		for path, before := range ancestors {
			after, readErr := memoryLimitEvents(path)
			if readErr != nil || after != before {
				err = errors.Join(err, readErr, domain.Fail("backpressure", "integrity ancestor memory budget not proven"))
			}
		}
		// memory.peak belongs to the entire group, including descendants that
		// can outlive cmd.Wait. Capture it only after the group is empty.
		finalPeak, readErr := readMemoryPeak(group)
		peak = finalPeak
		err = errors.Join(err, readErr)
		err = errors.Join(err, os.Remove(group), ctx.Err())
	}()
	for name, value := range map[string]string{"memory.max": "536870912", "memory.swap.max": "0", "memory.oom.group": "1"} {
		path := filepath.Join(group, name)
		if e = os.WriteFile(path, []byte(value), 0600); e != nil {
			return 0, unavailable()
		}
		actual, readErr := os.ReadFile(path)
		if readErr != nil || strings.TrimSpace(string(actual)) != value {
			return 0, unavailable()
		}
	}
	if e = cmd.Start(); e != nil {
		return 0, e
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	reaped := false
	defer func() {
		if !reaped {
			_ = cmd.Process.Kill()
			<-done
		}
	}()
	pid := strconv.Itoa(cmd.Process.Pid)
	if e = os.WriteFile(filepath.Join(group, "cgroup.procs"), []byte(pid), 0600); e != nil {
		return 0, unavailable()
	}
	procs, e := os.ReadFile(filepath.Join(group, "cgroup.procs"))
	if e != nil || !containsField(string(procs), pid) {
		return 0, unavailable()
	}
	if e = ctx.Err(); e != nil {
		return 0, e
	}
	if _, e = gate.Write([]byte{1}); e != nil {
		return 0, e
	}
	select {
	case e = <-done:
		reaped = true
		if e != nil {
			return 0, e
		}
	case <-ctx.Done():
		_ = os.WriteFile(filepath.Join(group, "cgroup.kill"), []byte("1"), 0600)
		_ = cmd.Process.Kill()
		<-done
		reaped = true
		return 0, ctx.Err()
	}
	events, e := os.ReadFile(filepath.Join(group, "memory.events"))
	if e != nil {
		return 0, e
	}
	// A child may catch allocation failure and exit successfully. Any hard-limit
	// hit still invalidates the result instead of becoming completed coverage.
	fields := strings.Fields(string(events))
	for i := 0; i+1 < len(fields); i += 2 {
		if (fields[i] == "max" || fields[i] == "oom" || fields[i] == "oom_kill") && fields[i+1] != "0" {
			return 0, domain.Fail("backpressure", "integrity worker exceeded memory budget")
		}
	}
	return 0, nil // Final group-wide peak is captured by cleanup above.
}

func readMemoryPeak(group string) (uint64, error) {
	value, err := os.ReadFile(filepath.Join(group, "memory.peak"))
	if err != nil {
		return 0, err
	}
	peak, err := strconv.ParseUint(strings.TrimSpace(string(value)), 10, 64)
	if err != nil || peak == 0 || peak > MemoryLimit {
		return 0, errors.Join(err, domain.Fail("backpressure", "integrity worker peak memory not proven"))
	}
	return peak, nil
}

// Ancestor limits can refuse allocation without incrementing the child's
// counters. Require the complete visible hierarchy to offer the declared cap,
// and retain its hard-limit counters until the entire worker group is empty.
func inspectMemoryAncestors(parent string) (map[string]string, error) {
	baseline := make(map[string]string)
	for path, depth := parent, 0; ; path, depth = filepath.Dir(path), depth+1 {
		if depth >= 64 {
			return nil, errors.New("integrity cgroup ancestry exceeds bound")
		}
		var fs unix.Statfs_t
		if err := unix.Statfs(path, &fs); err != nil {
			return nil, err
		}
		if fs.Type != unix.CGROUP2_SUPER_MAGIC {
			return baseline, nil
		}
		value, err := os.ReadFile(filepath.Join(path, "memory.max"))
		if os.IsNotExist(err) {
			// Only the actual cgroup filesystem root has no memory controller
			// limit files. A missing file inside the hierarchy is unavailable.
			var above unix.Statfs_t
			if e := unix.Statfs(filepath.Dir(path), &above); e == nil && above.Type != unix.CGROUP2_SUPER_MAGIC {
				return baseline, nil
			}
		}
		if err != nil {
			return nil, err
		}
		limit := strings.TrimSpace(string(value))
		if limit != "max" {
			n, parseErr := strconv.ParseUint(limit, 10, 64)
			if parseErr != nil || n < MemoryLimit {
				return nil, errors.New("integrity effective ancestor memory limit unavailable")
			}
		}
		baseline[path], err = memoryLimitEvents(path)
		if err != nil {
			return nil, err
		}
		if filepath.Dir(path) == path {
			return nil, errors.New("integrity cgroup root not proven")
		}
	}
}

func memoryLimitEvents(path string) (string, error) {
	value, err := os.ReadFile(filepath.Join(path, "memory.events"))
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(value))
	counts := make(map[string]string, 3)
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == "max" || fields[i] == "oom" || fields[i] == "oom_kill" {
			if _, err := strconv.ParseUint(fields[i+1], 10, 64); err != nil {
				return "", err
			}
			counts[fields[i]] = fields[i+1]
		}
	}
	if len(counts) != 3 || len(fields)%2 != 0 {
		return "", errors.New("integrity memory counters incomplete")
	}
	return counts["max"] + "/" + counts["oom"] + "/" + counts["oom_kill"], nil
}

func containsField(text, want string) bool {
	for _, field := range strings.Fields(text) {
		if field == want {
			return true
		}
	}
	return false
}
