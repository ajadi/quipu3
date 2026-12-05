package store

import (
	"context"
	"database/sql"
	"sort"
	"strings"
)

// Owner-wide admission (solo-operations-v1, "Owner-wide admission"; TASK-146,
// decision 2026-11-14). On a store that was never erased and has one local
// owner, command history outside the proven families no longer refuses
// integrity.start. The exhaustive graph proofs of that history are not run;
// every table they would have enrolled is admitted without a content proof
// and named in the snapshot receipt. Every other proof runs as before. The
// ledger tables of the owner-only correct kinds (soloIntegrityOwnerLedgerTables)
// enter the same admission without any command history, under the same
// qualification.

// soloIntegrityWideBarred reports a table whose rows end the admission: an
// erasure or redaction ledger (a wholesale copy could carry bytes the owner
// asked to remove) or a client grant (a second principal). sqlite_sequence is
// written only by the erasure ledger.
func soloIntegrityWideBarred(name string) bool {
	switch name {
	case "solo_payload_redactions", "client_grants", "client_grant_events", "client_attribution", "knowledge_audit_deliveries", "knowledge_audit_actions", "knowledge_audit_retention", "sqlite_sequence":
		return true
	}
	if !strings.HasPrefix(name, "erasure_") {
		return false
	}
	_, family := soloIntegrityCatalogEmptyTables[name]
	return family
}

var soloIntegrityWideBarredTables = func() []string {
	names := []string{"sqlite_sequence"}
	for name := range soloIntegrityCatalogEmptyTables {
		if soloIntegrityWideBarred(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}()

// soloIntegrityOwnerLedgerPrefixes name the table families the owner-only
// `correct` kinds write into their own ledgers instead of a Solo command:
// knowledge, knowledge_accept and selection (knowledge_*), contradiction,
// evidence_assessment, temporal and source_lifecycle. No proof enrolls them.
var soloIntegrityOwnerLedgerPrefixes = []string{"contradiction_", "evidence_assessment", "knowledge_", "source_lifecycle_", "source_retention_", "temporal_"}

// soloIntegrityOwnerLedgerTables are the canonical unproven-family tables of
// those prefixes, sorted. A change to this list is a change to the owner-wide
// entry rule in solo-operations-v1 and must be made there first.
var soloIntegrityOwnerLedgerTables = func() []string {
	var names []string
	for name := range soloIntegrityCatalogEmptyTables {
		for _, prefix := range soloIntegrityOwnerLedgerPrefixes {
			if strings.HasPrefix(name, prefix) && !soloIntegrityWideBarred(name) {
				names = append(names, name)
				break
			}
		}
	}
	sort.Strings(names)
	return names
}()

// soloIntegrityFirstPopulated returns the first populated table of names, or
// "". Table names are fixed schema names, never request fields; the result
// discloses no content.
func soloIntegrityFirstPopulated(ctx context.Context, tx *sql.Tx, names []string) (string, error) {
	for _, name := range names {
		var present, populated bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)`, name).Scan(&present); err != nil {
			return "", err
		}
		if !present {
			continue
		}
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM "`+name+`" LIMIT 1)`).Scan(&populated); err != nil {
			return "", err
		}
		if populated {
			return name, nil
		}
	}
	return "", nil
}

// soloIntegrityOwnerWideBlocker names what keeps the store from the owner-wide
// admission for principal, the admitted local owner: the first populated
// erasure, redaction or client-grant table, or "command history" when a
// command belongs to another principal, binding or Core (or principal is
// unknown). It is empty when the store qualifies. It returns names only and
// reads no content; the last query reads every command row once, as the gate's
// own operation query does.
func soloIntegrityOwnerWideBlocker(ctx context.Context, tx *sql.Tx, principal string) (string, error) {
	if principal == "" {
		return "command history", nil
	}
	if name, err := soloIntegrityFirstPopulated(ctx, tx, soloIntegrityWideBarredTables); err != nil || name != "" {
		return name, err
	}
	// The admitted local owner of this Core wrote every command.
	var foreign bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM solo_commands c WHERE c.binding_kind IS NOT 'local'
 OR c.core_id IS NOT (SELECT core_id FROM core_metadata WHERE singleton=1)
 OR c.principal IS NOT ?)`, principal).Scan(&foreign); err != nil {
		return "", err
	}
	if foreign {
		return "command history", nil
	}
	return "", nil
}

// soloIntegrityOwnerWide reports whether the store qualifies for principal,
// the admitted local owner (soloIntegrityOwnerWideBlocker found nothing).
func soloIntegrityOwnerWide(ctx context.Context, tx *sql.Tx, principal string) (bool, error) {
	blocker, err := soloIntegrityOwnerWideBlocker(ctx, tx, principal)
	return blocker == "" && err == nil, err
}

// soloIntegrityUnprovenFamilies is the receipt form of a catalog's admitted
// tables: sorted names joined by commas, so the receipt stays comparable.
func soloIntegrityUnprovenFamilies(names []string, seals int64) string {
	names = append([]string(nil), names...)
	if seals > 0 {
		names = append(names, "solo_historical_authority")
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func soloIntegrityUnprovenList(families string) []string {
	if families == "" {
		return nil
	}
	return strings.Split(families, ",")
}
