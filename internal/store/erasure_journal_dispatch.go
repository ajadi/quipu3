package store

import (
	"context"
	"database/sql"
	"errors"
)

// Recognition and byte integrity never grant original historical authority.
var errErasureOriginalAuthorityUnavailable = errors.New("retained original issuer authority is unavailable")

func erasureOriginalAuthorityUnavailable() error {
	return errors.Join(erasureRestoreUnavailable(), errErasureOriginalAuthorityUnavailable)
}

// History has no journal version column. Its closed union grammar preserves the
// original canonical bytes; nil issuance remains legacy Pending.
func erasureRestoreDecodeEnvelope(raw string) (erasureRetainedEnvelope, error) {
	e, err := decodeErasureOriginalJournalEnvelope(raw)
	if err != nil {
		return erasureRetainedEnvelope{}, err
	}
	if e.Issuance != nil {
		return erasureRetainedEnvelope{}, erasureOriginalAuthorityUnavailable()
	}
	return erasureRetainedEnvelope{Principal: e.Principal, CommandFingerprint: e.CommandFingerprint, Receipt: e.Receipt}, nil
}

// Recovery readers pin dispatch, schema and chain inspection to one snapshot.
// The version selects an exact closed schema validator; it is not itself proof.
// Writing journals continues to use the separate existing write-owner path.
func erasureJournalReadRecoveryHead(ctx context.Context, q erasureJournalQuerier, identity string) (erasureJournalHead, error) {
	if ctx == nil {
		return erasureJournalHead{}, erasureRestoreUnavailable()
	}
	switch source := q.(type) {
	case *sql.DB:
		if source == nil {
			return erasureJournalHead{}, erasureRestoreUnavailable()
		}
		tx, err := source.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return erasureJournalHead{}, err
		}
		defer tx.Rollback()
		return erasureJournalReadRecoveryHead(ctx, tx, identity)
	case *sql.Tx:
		if source == nil {
			return erasureJournalHead{}, erasureRestoreUnavailable()
		}
		var version int
		if err := source.QueryRowContext(ctx, `SELECT version FROM erasure_journal_identity WHERE singleton=1`).Scan(&version); err != nil {
			return erasureJournalHead{}, erasureRestoreUnavailable()
		}
		switch version {
		case 1:
			return erasureJournalReadHead(ctx, source, identity)
		case 2:
			head, err := erasureOriginalJournalReadHead(ctx, source, identity)
			if err != nil {
				return erasureJournalHead{}, err
			}
			if head.Sequence > erasureRestoreMaxReceipts {
				return erasureJournalHead{}, erasureBound()
			}
			rows, err := source.QueryContext(ctx, `SELECT envelope FROM erasure_journal_receipts ORDER BY sequence LIMIT ?`, erasureRestoreMaxReceipts+1)
			if err != nil {
				return erasureJournalHead{}, err
			}
			defer rows.Close()
			for rows.Next() {
				var raw string
				if err = rows.Scan(&raw); err != nil {
					return erasureJournalHead{}, err
				}
				e, decodeErr := decodeErasureOriginalJournalEnvelope(raw)
				if decodeErr != nil {
					return erasureJournalHead{}, decodeErr
				}
				if e.Issuance != nil {
					if err = errors.Join(rows.Err(), rows.Close()); err != nil {
						return erasureJournalHead{}, err
					}
					if _, err = readErasureOriginalJournalIssuance(ctx, source, e); err != nil {
						return erasureJournalHead{}, err
					}
					// Full original bytes are present, but no trusted issuer/basis
					// verifier exists. Do not acknowledge or replay this anchor.
					return erasureJournalHead{}, erasureOriginalAuthorityUnavailable()
				}
			}
			if err = errors.Join(rows.Err(), rows.Close(), authorizationContextError(ctx)); err != nil {
				return erasureJournalHead{}, err
			}
			return head, nil
		}
	}
	return erasureJournalHead{}, erasureRestoreUnavailable()
}
