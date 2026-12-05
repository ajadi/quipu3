//go:build linux

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"reflect"

	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// reinspectCutoverFencedSources is called only while fresh manifest authority is
// held by the coordinator. The durable fence receipt pins each opened inode;
// path-based reads would reopen the pre-fence inventory TOCTOU window.
func reinspectCutoverFencedSources(ctx context.Context, receipt cutoverFenceReceipt, sources []CutoverPrepareSource, admit scopepolicy.Admission) ([]*cutoverInventory, error) {
	if len(sources) != len(receipt.Sources) || admit == nil {
		return nil, errCutoverFenceUnsafe
	}
	s, err := openCutoverFenceReceipt(ctx, receipt)
	if err != nil {
		return nil, err
	}
	defer s.close()
	if err := s.check(ctx, true); err != nil {
		return nil, err
	}
	result := make([]*cutoverInventory, 0, len(sources))
	for index, source := range sources {
		if source.Path != receipt.Sources[index].Files[0].Path {
			return nil, errCutoverFenceUnsafe
		}
		copyFiles := func(c context.Context, path, destination string) ([3]cutoverFile, error) {
			var copied [3]cutoverFile
			if path != source.Path {
				return copied, errCutoverFenceUnsafe
			}
			if err := s.check(c, true); err != nil {
				return copied, err
			}
			for object, suffix := range []string{"", "-wal", "-shm"} {
				expected := receipt.Sources[index].Files[object].File
				if !expected.Present {
					continue
				}
				var file *os.File
				for _, h := range s.handles {
					if h.source == index && h.object == object+1 {
						file = h.file
						break
					}
				}
				if file == nil || expected.Bytes < 0 || expected.Bytes > cutoverMaxSourceBytes {
					return copied, errCutoverFenceUnsafe
				}
				data, readErr := io.ReadAll(io.NewSectionReader(file, 0, expected.Bytes+1))
				if readErr != nil || int64(len(data)) != expected.Bytes {
					return copied, errCutoverFenceUnsafe
				}
				copied[object] = cutoverFile{Present: true, Bytes: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
				if copied[object] != expected || os.WriteFile(destination+suffix, data, 0600) != nil || secureSnapshotFile(destination+suffix) != nil {
					return copied, errCutoverFenceUnsafe
				}
			}
			return copied, s.check(c, true)
		}
		inventory, err := inspectCutoverSourceFiles(ctx, source.Path, source.SourceID, admit, copyFiles)
		if err != nil {
			return nil, err
		}
		result = append(result, inventory)
	}
	if err := s.check(ctx, true); err != nil {
		return nil, err
	}
	return result, nil
}

// rederiveCutoverFencedReplay never trusts serialized decisions as executable
// plans. A caller must hold a fresh manifest action grant while this reads the
// exact fenced files and admits every reconstructed candidate.
func rederiveCutoverFencedReplay(ctx context.Context, receipt cutoverFenceReceipt, proposed *CutoverReplayBundle, admit scopepolicy.Admission) (cutoverReplayPlans, error) {
	d, raw, err := freezeCutoverReplayBundle(ctx, proposed)
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	if !receipt.Complete || receipt.RollbackStarted || admit == nil {
		return cutoverReplayPlans{}, errCutoverJournalState
	}
	inputs, err := reinspectCutoverFencedSources(ctx, receipt, d.Request.Sources, cutoverPrepareAdmission(admit))
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	plan, err := buildCutoverPlan(ctx, inputs)
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	report, err := cutoverPrepareReport(ctx, d.Request, inputs, plan)
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	if report.SourcePlanDigest != d.Digests.SourcePlan || !reflect.DeepEqual(report.Inputs, d.Inputs) {
		return cutoverReplayPlans{}, errCutoverJournalState
	}
	if err := admitCutoverPrepareReport(ctx, report, cutoverPrepareAdmission(admit)); err != nil {
		return cutoverReplayPlans{}, err
	}
	plans, err := buildCutoverReplayPlans(ctx, d.Request, d.Actor, d.InventoryBindingDigest, inputs, report, cutoverPrepareAdmission(admit))
	if err != nil {
		return cutoverReplayPlans{}, err
	}
	derived, err := plans.bundle.MarshalJSON()
	if err != nil || !bytes.Equal(derived, raw) {
		return cutoverReplayPlans{}, errCutoverJournalState
	}
	return plans, ctx.Err()
}
