package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
)

// This private evidence plan is deliberately not an executable import plan.
// Every mapping still requires explicit adoption/reference/lifecycle decisions.
type cutoverPlan struct {
	Format, TargetSchema int
	Inputs               []cutoverPlanInput
	Generations          []cutoverPlanGeneration
	Rows                 []cutoverPlanRow
	Scopes               []cutoverPlanScope
	Adoptions            []cutoverPlanAdoption
	Memberships          []cutoverPlanMembership
	References           []cutoverPlanReference
	Quarantines          []cutoverPlanQuarantine
}

type cutoverPlanInput struct {
	SourceID, CoreID, Fingerprint, DuplicateOf string
	Schema, ExpectedRows                       int
	Files                                      [3]cutoverFile
}

type cutoverPlanGeneration struct {
	SourceID, IdentityKey, SourceStatus, State string
	LocalID, CreatedAt                         int64
	Identity                                   domain.EmbeddingIdentity
}

type cutoverPlanRow struct {
	SourceID, Table, LocalKey, Digest, State string
}

type cutoverPlanQuarantine struct {
	Reason, Key string
	Sources     []string
}

// Key -> distinct evidence digest -> every source carrying that evidence.
// Grouping all inputs before reporting prevents choosing an order-based winner.
type cutoverCollisionIndex map[string]map[string][]string

func (index cutoverCollisionIndex) add(key, evidence, source string) {
	if index[key] == nil {
		index[key] = map[string][]string{}
	}
	index[key][evidence] = append(index[key][evidence], source)
}

func (index cutoverCollisionIndex) conflicts(reason string) []cutoverPlanQuarantine {
	var result []cutoverPlanQuarantine
	for key, evidence := range index {
		if len(evidence) < 2 {
			continue
		}
		q := cutoverPlanQuarantine{Reason: reason, Key: key}
		for _, sources := range evidence {
			q.Sources = append(q.Sources, sources...)
		}
		slices.Sort(q.Sources)
		q.Sources = slices.Compact(q.Sources)
		result = append(result, q)
	}
	return result
}

func buildCutoverPlan(ctx context.Context, inventories []*cutoverInventory) (*cutoverPlan, error) {
	if len(inventories) < 1 || len(inventories) > 16 {
		return nil, domain.Invalid("cutover requires between one and sixteen sources")
	}
	inputs := slices.Clone(inventories)
	for _, input := range inputs {
		if input == nil || domain.ValidateID(input.SourceID) != nil || input.Format != cutoverInventoryFormat || input.Version < 4 || input.Version > cutoverMaxSourceSchema {
			return nil, cutoverReadError()
		}
	}
	slices.SortFunc(inputs, func(a, b *cutoverInventory) int { return strings.Compare(a.SourceID, b.SourceID) })
	plan := &cutoverPlan{Format: 3, TargetSchema: SchemaVersion}
	aliases := map[string]string{}
	cores, projects, objects, events, lifecycles := cutoverCollisionIndex{}, cutoverCollisionIndex{}, cutoverCollisionIndex{}, cutoverCollisionIndex{}, cutoverCollisionIndex{}
	var totalBytes, totalRows int
	for i, input := range inputs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if i > 0 && input.SourceID == inputs[i-1].SourceID {
			return nil, domain.Invalid("cutover source IDs must be unique")
		}
		digest := sha256.New()
		fmt.Fprintf(digest, "quipu-cutover-inventory:%d\nschema:%d\n", input.Format, input.Version)
		for _, row := range input.Rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			encoded, err := encodeCutoverRow(row)
			totalRows++
			totalBytes += len(encoded)
			if err != nil || len(encoded) > cutoverRowByteLimit(row) || totalBytes > cutoverMaxExportBytes || totalRows > cutoverMaxRows {
				return nil, domain.Invalid("combined sources exceed cutover plan limits")
			}
			digest.Write(encoded)
			digest.Write([]byte{'\n'})
		}
		if fmt.Sprintf("%x", digest.Sum(nil)) != input.Fingerprint {
			return nil, domain.Fail("not_available", "source inventory changed before planning")
		}
		if err := validateCutoverCoreIdentity(input); err != nil {
			return nil, err
		}
		if _, err := validateCutoverEvidence(ctx, input.Rows, input.CoreID); err != nil {
			return nil, err
		}
		plan.Inputs = append(plan.Inputs, cutoverPlanInput{SourceID: input.SourceID, CoreID: input.CoreID, Fingerprint: input.Fingerprint, DuplicateOf: aliases[input.Fingerprint], Schema: input.Version, ExpectedRows: len(input.Rows), Files: input.Files})
		if aliases[input.Fingerprint] == "" {
			aliases[input.Fingerprint] = input.SourceID
		}
		if input.CoreID != "" {
			cores.add(input.CoreID, input.Fingerprint, input.SourceID)
		}
		generations := map[int64]string{}
		for _, row := range input.Rows {
			if row.Table != "embedding_generations" {
				continue
			}
			g, err := cutoverPlanGenerationFor(input.SourceID, row.Values)
			if err != nil || generations[g.LocalID] != "" {
				return nil, cutoverReadError()
			}
			generations[g.LocalID] = g.IdentityKey
			plan.Generations = append(plan.Generations, g)
			// Equal identity does not resolve lifecycle state across source stores.
			lifecycles.add("identity:"+g.IdentityKey, g.SourceStatus, input.SourceID)
			if g.SourceStatus == "active" || g.SourceStatus == "building" {
				lifecycles.add("status:"+g.SourceStatus, g.IdentityKey, input.SourceID)
			}
		}
		bundles := map[string][]string{}
		for _, row := range input.Rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			key, err := cutoverPlanLocalKey(row)
			if err != nil {
				return nil, err
			}
			rowDigest, err := cutoverPlanHash(row)
			if err != nil {
				return nil, err
			}
			plan.Rows = append(plan.Rows, cutoverPlanRow{SourceID: input.SourceID, Table: row.Table, LocalKey: key, Digest: rowDigest, State: "requires_decision"})
			if project, ok := row.Values["project_id"].(string); ok && project != "" {
				projects.add(project, input.Fingerprint, input.SourceID)
			}
			if row.Table == "scope_registry" && row.Values["family"] == "project" {
				project, ok := row.Values["local_id"].(string)
				if !ok || project == "" {
					return nil, cutoverReadError()
				}
				projects.add(project, input.Fingerprint, input.SourceID)
			}
			if row.Table == "events" {
				id, ok := row.Values["id"].(string)
				if !ok || domain.ValidateID(id) != nil {
					return nil, cutoverReadError()
				}
				events.add(id, rowDigest, input.SourceID)
			}
			atomID, _ := row.Values["atom_id"].(string)
			if row.Table == "atoms" {
				atomID, _ = row.Values["id"].(string)
			}
			if atomID == "" || row.Table == "atom_vec_rows" {
				continue // Original vector mapping remains in the row receipt above.
			}
			if domain.ValidateID(atomID) != nil {
				return nil, cutoverReadError()
			}
			normalized := cutoverRow{Table: row.Table, Values: make(map[string]any, len(row.Values))}
			for name, value := range row.Values {
				if row.Table == "membership_events" && name == "event_id" {
					continue // Source-local audit ID remains in its original receipt.
				}
				if name == "generation_id" {
					id, ok := value.(int64)
					if !ok || generations[id] == "" {
						return nil, cutoverReadError()
					}
					value = generations[id]
				}
				normalized.Values[name] = value
			}
			bundleRow, err := cutoverPlanHash(normalized)
			if err != nil {
				return nil, err
			}
			bundles[atomID] = append(bundles[atomID], bundleRow)
		}
		if err := appendCutoverPolicyEvidence(ctx, plan, input); err != nil {
			return nil, err
		}
		// Orphaned historical membership rows also retain their own group; they
		// never disappear merely because no current atoms row owns their ID.
		for id, bundle := range bundles {
			slices.Sort(bundle)
			hash, err := cutoverPlanHash(bundle)
			if err != nil {
				return nil, err
			}
			objects.add(id, hash, input.SourceID)
		}
	}
	for _, group := range []struct {
		index  cutoverCollisionIndex
		reason string
	}{{cores, "divergent_core_identity"}, {projects, "project_mapping_required"}, {objects, "divergent_object_history"}, {events, "divergent_event_uuid"}, {lifecycles, "generation_lifecycle_required"}} {
		plan.Quarantines = append(plan.Quarantines, group.index.conflicts(group.reason)...)
	}
	slices.SortFunc(plan.Quarantines, func(a, b cutoverPlanQuarantine) int {
		if byReason := strings.Compare(a.Reason, b.Reason); byReason != 0 {
			return byReason
		}
		return strings.Compare(a.Key, b.Key)
	})
	var merged []cutoverPlanQuarantine
	for _, q := range plan.Quarantines {
		if len(merged) > 0 && merged[len(merged)-1].Reason == q.Reason && merged[len(merged)-1].Key == q.Key {
			last := &merged[len(merged)-1]
			last.Sources = append(last.Sources, q.Sources...)
			slices.Sort(last.Sources)
			last.Sources = slices.Compact(last.Sources)
		} else {
			merged = append(merged, q)
		}
	}
	plan.Quarantines = merged
	// Until explicit target adoption is implemented, conservatively quarantine
	// all mappings from an affected input, including its exact-copy aliases.
	quarantined := map[string]bool{}
	for _, q := range plan.Quarantines {
		for _, source := range q.Sources {
			quarantined[source] = true
		}
	}
	for i := range plan.Rows {
		if quarantined[plan.Rows[i].SourceID] {
			plan.Rows[i].State = "quarantined"
		}
	}
	for i := range plan.Generations {
		if quarantined[plan.Generations[i].SourceID] {
			plan.Generations[i].State = "quarantined"
		}
	}
	for i := range plan.Scopes {
		if quarantined[plan.Scopes[i].SourceID] {
			plan.Scopes[i].State = "quarantined"
		}
	}
	for i := range plan.Adoptions {
		if quarantined[plan.Adoptions[i].SourceID] {
			plan.Adoptions[i].State = "quarantined"
		}
	}
	for i := range plan.Memberships {
		if quarantined[plan.Memberships[i].SourceID] {
			plan.Memberships[i].State = "quarantined"
		}
	}
	for i := range plan.References {
		if quarantined[plan.References[i].SourceID] {
			plan.References[i].State = "quarantined"
		}
	}
	if err := validateCutoverSharedEvidence(inputs); err != nil {
		return nil, err
	}
	return plan, ctx.Err()
}

func cutoverPlanHash(value any) (string, error) {
	var encoded []byte
	var err error
	if row, ok := value.(cutoverRow); ok {
		encoded, err = encodeCutoverRow(row)
	} else {
		encoded, err = json.Marshal(value)
	}
	if err != nil {
		return "", cutoverReadError()
	}
	return fmt.Sprintf("%x", sha256.Sum256(encoded)), nil
}

func validateCutoverCoreIdentity(input *cutoverInventory) error {
	var coreID string
	count := 0
	for _, row := range input.Rows {
		if row.Table != "core_metadata" {
			continue
		}
		count++
		var ok bool
		coreID, ok = row.Values["core_id"].(string)
		if !ok || domain.ValidateID(coreID) != nil || row.Values["singleton"] != int64(1) {
			return cutoverReadError()
		}
	}
	if input.Version < 6 {
		if count != 0 || input.CoreID != "" {
			return cutoverReadError()
		}
	} else if count != 1 || input.CoreID != coreID {
		return cutoverReadError()
	}
	return nil
}

func cutoverPlanLocalKey(row cutoverRow) (string, error) {
	for _, table := range cutoverTables {
		if table.name != row.Table {
			continue
		}
		var key []any
		for _, name := range strings.Split(table.order, ",") {
			value, exists := row.Values[name]
			if !exists || value == nil {
				return "", cutoverReadError()
			}
			key = append(key, value)
		}
		encoded, err := json.Marshal(key)
		if err != nil {
			return "", cutoverReadError()
		}
		return string(encoded), nil
	}
	return "", cutoverReadError()
}

func cutoverPlanGenerationFor(source string, values map[string]any) (cutoverPlanGeneration, error) {
	g := cutoverPlanGeneration{SourceID: source, State: "requires_decision"}
	var ok bool
	if g.LocalID, ok = values["id"].(int64); !ok || g.LocalID < 1 {
		return g, cutoverReadError()
	}
	if g.CreatedAt, ok = values["created_at"].(int64); !ok {
		return g, cutoverReadError()
	}
	if g.SourceStatus, ok = values["status"].(string); !ok || !slices.Contains([]string{"active", "building", "retired"}, g.SourceStatus) {
		return g, cutoverReadError()
	}
	fields := []struct {
		name   string
		target *string
	}{{"model_id", &g.Identity.ModelID}, {"model_revision", &g.Identity.ModelRevision}, {"adapter_version", &g.Identity.AdapterVersion}, {"preparation", &g.Identity.Preparation}}
	for _, field := range fields {
		if *field.target, ok = values[field.name].(string); !ok {
			return g, cutoverReadError()
		}
	}
	dimensions, ok := values["dimensions"].(int64)
	if !ok || dimensions < 1 || dimensions > 8192 {
		return g, cutoverReadError()
	}
	g.Identity.Dimensions = int(dimensions)
	if g.Identity.Validate() != nil {
		return g, cutoverReadError()
	}
	var err error
	g.IdentityKey, err = cutoverPlanHash(g.Identity)
	return g, err
}
