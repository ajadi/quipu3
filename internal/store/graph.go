package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

type graphMetadata struct {
	Revision      int64
	GuardRevision int64
	Created       int64
	Updated       int64
	From          sql.NullInt64
	Until         sql.NullInt64
}

// graphProjection reads metadata only, under the caller's original read lease.
// The cache is request-local and bounded across all inspected relation closures.
type graphProjection struct {
	window domain.GraphWindow
	cache  map[string]graphMetadata
}

func graphTimeValid(value int64) bool {
	year := time.UnixMicro(value).UTC().Year()
	return year >= 1 && year <= 9999
}

func (a *authorizedAccess) preflightGraph(ctx context.Context, tx *sql.Tx, id string, projection *graphProjection) (*scopepolicy.GraphView, bool, error) {
	withdrawn, err := a.soloAtomSupportWithdrawn(ctx, tx, id)
	if err != nil || withdrawn {
		return nil, false, err
	}
	objects, err := a.snapshot.GraphBasis(id)
	if err != nil {
		return nil, false, err
	}
	view, eligible, err := a.preflightGraphObjects(ctx, tx, objects, projection)
	if err == nil && eligible {
		a.retainSoloAtomSupport(id)
	}
	return view, eligible, err
}

func (a *authorizedAccess) preflightGraphObjects(ctx context.Context, tx *sql.Tx, objects []scopepolicy.Object, projection *graphProjection) (*scopepolicy.GraphView, bool, error) {
	var err error
	view := &scopepolicy.GraphView{Schema: "graph-v2", CoreID: a.snapshot.CoreID, PolicyEpoch: a.snapshot.Epoch, Window: projection.window, Versions: []scopepolicy.GraphVersion{}}
	type participant struct {
		Object   scopepolicy.Object
		Metadata graphMetadata
	}
	participants := make([]participant, 0, len(objects))
	eligible := true
	for _, object := range objects {
		metadata, cached := projection.cache[object.ID]
		if !cached {
			if len(projection.cache) >= scopepolicy.MaxGraphObjects {
				return nil, false, domain.Fail("policy_unavailable", "graph metadata exceeds bounded read")
			}
			if err = a.currentUsing(ctx, tx); err != nil {
				return nil, false, err
			}
			err = tx.QueryRowContext(ctx, "SELECT a.revision,g.revision,a.created_at,a.updated_at,a.valid_from,a.valid_until FROM atoms a JOIN object_guards g ON g.atom_id=a.id WHERE a.id=? AND a.authorization_model='scope-policy-v1'", object.ID).Scan(&metadata.Revision, &metadata.GuardRevision, &metadata.Created, &metadata.Updated, &metadata.From, &metadata.Until)
			if err != nil {
				if err == sql.ErrNoRows {
					return nil, false, domain.Fail("policy_unavailable", "graph evidence is unavailable")
				}
				return nil, false, err
			}
			projection.cache[object.ID] = metadata
		}
		if metadata.Revision != object.Revision || metadata.GuardRevision < 1 ||
			!graphTimeValid(metadata.Created) || !graphTimeValid(metadata.Updated) || metadata.Updated < metadata.Created ||
			metadata.From.Valid && !graphTimeValid(metadata.From.Int64) || metadata.Until.Valid && !graphTimeValid(metadata.Until.Int64) ||
			metadata.From.Valid && metadata.Until.Valid && metadata.From.Int64 >= metadata.Until.Int64 {
			return nil, false, domain.Fail("policy_unavailable", "graph version metadata is unavailable")
		}
		if metadata.Created > projection.window.RecordedAt.UnixMicro() || metadata.Updated > projection.window.RecordedAt.UnixMicro() ||
			metadata.From.Valid && projection.window.ValidAt.UnixMicro() < metadata.From.Int64 ||
			metadata.Until.Valid && projection.window.ValidAt.UnixMicro() >= metadata.Until.Int64 {
			eligible = false
		}
		participants = append(participants, participant{object, metadata})
		if _, visible := a.decision.Permissions[object.ID]; visible {
			view.Versions = append(view.Versions, scopepolicy.GraphVersion{ObjectID: object.ID, Revision: metadata.Revision, GuardRevision: metadata.GuardRevision})
		}
	}
	if !eligible {
		return nil, false, nil
	}
	// One digest seals even promoted hidden sources. It reveals no hidden source
	// ID, label, body, individual digest or closure count on the public wire.
	payload, err := json.Marshal(struct {
		View         *scopepolicy.GraphView
		Selection    string
		Participants []participant
	}{view, a.decision.Fingerprint, participants})
	if err != nil {
		return nil, false, err
	}
	fingerprint := sha256.Sum256(payload)
	view.Fingerprint = hex.EncodeToString(fingerprint[:])
	return view, true, nil
}
