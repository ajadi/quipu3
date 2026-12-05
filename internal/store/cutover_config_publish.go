package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"

	"github.com/ajadi/quipu3/internal/coreconfig"
)

var errCutoverConfigPublish = errors.New("cutover configuration publication refused")

type cutoverConfigFileIdentity struct {
	Device, Inode uint64
	Bytes         int64
	SHA256        string
	Mode, GID     uint32
}

type cutoverConfigPublishEvent struct {
	Kind, PlanDigest, Path, StageName string
	Index                             int
	ParentDevice, ParentInode         uint64
	Before, After                     cutoverConfigFileIdentity
}

type cutoverConfigPublishState struct {
	Intent    cutoverConfigPublishEvent
	Published bool
}

type cutoverConfigPublisher interface {
	check(context.Context) error
	publish(context.Context, int, cutoverConfigEntry, *cutoverConfigPublishState, func(context.Context, json.RawMessage) error, func(context.Context, cutoverConfigPublishEvent) error) (bool, error)
	close()
}

// Publication is private and requires the journal's fixed-root composition and
// privileged namespace trust boundary. UID-0 / CAP_DAC_OVERRIDE content writers
// must also be trusted or quiescent throughout publication: read leases can be
// forcibly broken while a process is suspended. This is not a pathname/hash
// compare-and-swap API. All current files are leased before any stage is created; exact
// inode identities are durable before replacement. Unrecorded stage files are
// never adopted or deleted: bounded leftovers require explicit maintenance.
func (j *cutoverJournal) PublishConfigs(ctx context.Context, plan cutoverConfigPlan, authorize cutoverJournalAuthorization) error {
	return j.publishConfigs(ctx, plan, authorize, nil)
}

func (j *cutoverJournal) publishConfigs(ctx context.Context, plan cutoverConfigPlan, authorize cutoverJournalAuthorization, verify func(context.Context) error) error {
	ctx, done, err := j.enter(ctx)
	if err != nil {
		return err
	}
	defer done()
	if !j.state.Active || j.state.Direction == "rollback_selected" || j.state.Fence == nil || !j.state.Fence.Complete {
		return errCutoverJournalState
	}
	plan, err = validateCutoverPublishPlan(plan, j.state)
	if err != nil {
		return err
	}
	if err = j.authorize(ctx, cutoverJournalConfig, authorize); err != nil {
		return err
	}
	if err = verifyCutoverFence(ctx, *j.state.Fence); err != nil {
		return err
	}
	publisher, err := openCutoverConfigPublisher(ctx, plan, j.spec, j.state, j.configAfterIO)
	if err != nil {
		return err
	}
	defer publisher.close()
	check := func(ctx context.Context) error {
		if err := publisher.check(ctx); err != nil {
			return err
		}
		if verify != nil {
			return verify(ctx)
		}
		return ctx.Err()
	}
	if err = check(ctx); err != nil {
		return err
	}
	if j.state.Direction == "" {
		if err = j.appendChecked(ctx, cutoverJournalRecord{Kind: "target_admission_started", RunID: j.state.Manifest.RunID}, check); err != nil {
			return err
		}
	}
	for index, entry := range plan.Entries {
		var previous *cutoverConfigPublishState
		if index < len(j.state.Configs) {
			p := j.state.Configs[index]
			previous = &p
		}
		changed, publishErr := publisher.publish(ctx, index, entry, previous,
			func(ctx context.Context, raw json.RawMessage) error {
				if err := j.admit(ctx, append(json.RawMessage(nil), raw...)); err != nil {
					return err
				}
				return check(ctx)
			},
			func(ctx context.Context, event cutoverConfigPublishEvent) error {
				return j.appendChecked(ctx, cutoverJournalRecord{Kind: "config", RunID: j.state.Manifest.RunID, Config: &event}, check)
			})
		if publishErr != nil {
			if changed {
				j.poisoned = true
			}
			return publishErr
		}
	}
	return ctx.Err()
}

func validateCutoverPublishPlan(plan cutoverConfigPlan, state cutoverJournalView) (cutoverConfigPlan, error) {
	bad := func() (cutoverConfigPlan, error) { return cutoverConfigPlan{}, errCutoverConfigPublish }
	if state.Manifest == nil || state.Fence == nil || len(plan.Entries) < 1 || len(plan.Entries) > 16 || len(plan.Entries) != len(state.Manifest.ConfigPaths) {
		return bad()
	}
	manifest := state.Manifest
	if plan.Digest != manifest.ConfigPlanDigest || plan.MappingDigest != manifest.MappingDigest || plan.TargetCoreID != manifest.TargetCoreID || plan.TargetPath != manifest.TargetPath {
		return bad()
	}
	paths := append([]string(nil), manifest.ConfigPaths...)
	sort.Strings(paths)
	for index, entry := range plan.Entries {
		if entry.ConfigPath != paths[index] || len(entry.Original) < 1 || len(entry.Original) > cutoverConfigMaxBytes || len(entry.Published) < 1 || len(entry.Published) > cutoverConfigMaxBytes ||
			!cutoverJournalID(entry.SourceID) || !cutoverJournalPath(entry.SourcePath) || !cutoverJournalDigest(entry.SourceFingerprint) ||
			cutoverDigest(entry.Original) != entry.BeforeDigest || cutoverDigest(entry.Published) != entry.AfterDigest {
			return bad()
		}
		found := false
		for sourceIndex, source := range manifest.Sources {
			if source.SourceID != entry.SourceID {
				continue
			}
			if source.Source.Path != entry.SourcePath || source.Fingerprint != entry.SourceFingerprint || sourceIndex >= len(state.Fence.Sources) {
				return bad()
			}
			fence := state.Fence.Sources[sourceIndex]
			if fence.Files[0].Path != entry.SourcePath {
				return bad()
			}
			for k := range source.Source.Files {
				if fence.Files[k].File != source.Source.Files[k] {
					return bad()
				}
			}
			found = true
		}
		before, err := decodeCutoverProjectConfig(entry.Original)
		if !found || err != nil || before != entry.Before {
			return bad()
		}
		after, err := decodeCutoverProjectConfig(entry.Published)
		if err != nil || after != entry.After || after.Version != coreconfig.Version || after.Connection.CoreID != manifest.TargetCoreID || after.Connection.Database != manifest.TargetPath {
			return bad()
		}
		if index < len(state.Configs) {
			intent := state.Configs[index].Intent
			if intent.Path != entry.ConfigPath || intent.Before.SHA256 != entry.BeforeDigest || intent.Before.Bytes != int64(len(entry.Original)) || intent.After.SHA256 != entry.AfterDigest || intent.After.Bytes != int64(len(entry.Published)) {
				return bad()
			}
		}
	}
	plan.Entries = append([]cutoverConfigEntry(nil), plan.Entries...)
	for i := range plan.Entries {
		plan.Entries[i].Original = bytes.Clone(plan.Entries[i].Original)
		plan.Entries[i].Published = bytes.Clone(plan.Entries[i].Published)
	}
	expected := plan.Digest
	plan.Digest = ""
	digest, err := cutoverPlanHash(&plan)
	plan.Digest = expected
	if err != nil || digest != expected {
		return bad()
	}
	return plan, nil
}

func cutoverConfigStageName(name string) bool {
	return len(name) == len(".quipu-cutover-")+32 && strings.HasPrefix(name, ".quipu-cutover-") && strings.Trim(name[len(".quipu-cutover-"):], "0123456789abcdef") == ""
}

func validCutoverConfigIdentity(id cutoverConfigFileIdentity) bool {
	return id.Device != 0 && id.Inode != 0 && id.Bytes > 0 && id.Bytes <= cutoverConfigMaxBytes && cutoverJournalDigest(id.SHA256) && id.Mode&^uint32(0777) == 0 && id.Mode&0022 == 0
}

func (j *cutoverJournal) advanceConfig(event cutoverConfigPublishEvent) error {
	if j.state.Direction != "target_admission_started" || j.state.Fence == nil || !j.state.Fence.Complete || j.state.Manifest == nil ||
		event.PlanDigest != j.state.Manifest.ConfigPlanDigest || event.Index < 0 || event.Index >= len(j.state.Manifest.ConfigPaths) || event.ParentDevice == 0 || event.ParentInode == 0 ||
		!validCutoverConfigIdentity(event.Before) || !validCutoverConfigIdentity(event.After) || event.Before.Device != event.ParentDevice || event.After.Device != event.ParentDevice ||
		event.Before.Inode == event.After.Inode || event.Before.Mode != event.After.Mode || event.Before.GID != event.After.GID || !cutoverConfigStageName(event.StageName) {
		return errCutoverJournalState
	}
	paths := append([]string(nil), j.state.Manifest.ConfigPaths...)
	sort.Strings(paths)
	if event.Path != paths[event.Index] {
		return errCutoverJournalState
	}
	switch event.Kind {
	case "replace_intent":
		if event.Index != len(j.state.Configs) || event.Index > 0 && !j.state.Configs[event.Index-1].Published {
			return errCutoverJournalState
		}
		j.state.Configs = append(j.state.Configs, cutoverConfigPublishState{Intent: event})
	case "published":
		if event.Index >= len(j.state.Configs) || j.state.Configs[event.Index].Published {
			return errCutoverJournalState
		}
		expected := j.state.Configs[event.Index].Intent
		expected.Kind = "published"
		if !reflect.DeepEqual(expected, event) {
			return errCutoverJournalState
		}
		j.state.Configs[event.Index].Published = true
	default:
		return errCutoverJournalState
	}
	return nil
}

func cutoverConfigsComplete(state cutoverJournalView) bool {
	if state.Manifest == nil || len(state.Configs) != len(state.Manifest.ConfigPaths) {
		return false
	}
	for _, entry := range state.Configs {
		if !entry.Published {
			return false
		}
	}
	return true
}
