package store

import (
	"context"
	"database/sql"
	"reflect"
	"slices"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// These private origins are minted by actual requested authorization and SQL
// discovery. Neither public Decisions nor arbitrary identity structs grant reads.
type compositionRequestedOrigin struct {
	owner                  *compositionPreparation
	store                  *Store
	tx                     *sql.Tx
	parent                 *compositionCallerContext
	budget                 context.Context
	coreID                 string
	fingerprint, ssFP, tFP string
	issued                 []compositionIssued
}

func newCompositionRequestedOrigin(p *compositionPreparation, fp, ssFP, tFP string) *compositionRequestedOrigin {
	parent, _ := p.parent.(*compositionCallerContext)
	o := &compositionRequestedOrigin{owner: p, store: p.store, tx: p.tx,
		parent: parent, budget: p.budget, coreID: p.store.identity,
		fingerprint: fp, ssFP: ssFP, tFP: tFP, issued: slices.Clone(p.issued)}
	p.requestedOrigins = append(p.requestedOrigins, o)
	return o
}

type compositionProbeOrigin struct {
	requested *compositionRequestedOrigin
	metadata  compositionRetryProbe
}

// Discovery contains identities only; its segment bounds are necessarily nil.
// Clone every mutable identity slice before either returning or retaining it.
func cloneCompositionProbe(v compositionRetryProbe) compositionRetryProbe {
	v.origin = nil
	v.parents = slices.Clone(v.parents)
	for i := range v.parents {
		v.parents[i].roles = slices.Clone(v.parents[i].roles)
	}
	cloneFrames := func(frames []compositionFrameIdentity) []compositionFrameIdentity {
		frames = slices.Clone(frames)
		for i := range frames {
			frames[i].sources = slices.Clone(frames[i].sources)
		}
		return frames
	}
	v.supersessions = slices.Clone(v.supersessions)
	v.frames = cloneFrames(v.frames)
	v.beforeFrames = cloneFrames(v.beforeFrames)
	return v
}

func compositionRequestedOriginMatches(p *compositionPreparation, a compositionRequestedAuthority, fp, ssFP, tFP string) bool {
	if p == nil || p.store == nil || p.tx == nil {
		return false
	}
	o := a.origin
	parent, ok := p.parent.(*compositionCallerContext)
	if o == nil || !slices.Contains(p.requestedOrigins, o) || !ok || parent == nil || o.parent != parent || o.budget != p.budget ||
		o.owner != p || o.store != p.store || o.tx != p.tx || o.coreID != p.store.identity ||
		a.owner != p || a.tx != p.tx || o.fingerprint != fp || o.ssFP != ssFP || o.tFP != tFP ||
		a.fingerprint != fp || a.supersessionFingerprint != ssFP || a.temporalFingerprint != tFP ||
		len(p.issued) < len(o.issued) {
		return false
	}
	return slices.Equal(o.issued, p.issued[:len(o.issued)])
}

type compositionStoredTemporalAuthority struct {
	timeline, root string
	sources        []domain.TemporalSegment
	write, read    scopepolicy.Decision
}

// Construction completes actual current authority, separately in each namespace.
// This is not canonical integrity, a historical body grant, admission or an ACK.
type compositionStoredAuthority struct {
	preparation            *compositionPreparation
	guard                  *leaseTransaction
	store                  *Store
	conn                   *sql.Conn
	tx                     *sql.Tx
	parent                 *compositionCallerContext
	budget                 context.Context
	preparedCtx            context.Context
	coreID                 string
	requested              *compositionRequestedOrigin
	fingerprint, ssFP, tFP string
	origin                 *compositionProbeOrigin
	probe                  compositionRetryProbe
	issued                 []compositionIssued
	atoms                  [2]scopepolicy.Decision
	temporal               []compositionStoredTemporalAuthority
}

func (s *Store) authorizeCompositionStored(p *compositionPreparation, g *leaseTransaction, principal string, selector *scopepolicy.Selector, request domain.SupersessionTemporalCommand, requested compositionRequestedAuthority, probe compositionRetryProbe) (result *compositionStoredAuthority, retErr error) {
	if p == nil {
		return nil, compositionUnavailable()
	}
	defer func() {
		if err := p.checkUnarmed(); err != nil {
			retErr = err
		}
		if retErr != nil {
			result, retErr = nil, p.refuse(retErr)
		} else {
			// Mint only after every actual stored Resolve and the final live fence.
			// Requested/probe origins alone cannot reconstruct this read owner.
			p.storedAuthorities = append(p.storedAuthorities, result)
		}
	}()
	if p.failure != nil {
		return nil, p.failure
	}
	if err := p.clocks(); err != nil {
		return nil, p.refuse(err)
	}
	if s == nil || p.store != s || g == nil || g.store != s || g.conn == nil || g.tx != p.tx ||
		g.parent != p.budget || g.closed || g.ctx != nil || g.slot != nil || g.cancel != nil || p.armed || p.closed {
		return nil, p.refuse(compositionUnavailable())
	}
	fp, ssFP, tFP, err := compositionRequestFingerprints(principal, selector, request)
	if err != nil || !compositionRequestedOriginMatches(p, requested, fp, ssFP, tFP) ||
		probe.origin == nil || !slices.Contains(p.probeOrigins, probe.origin) || probe.origin.requested != requested.origin ||
		!reflect.DeepEqual(cloneCompositionProbe(probe), probe.origin.metadata) {
		return nil, p.refuse(compositionUnavailable())
	}
	if err := p.checkUnarmed(); err != nil {
		return nil, err
	}
	metadata := cloneCompositionProbe(probe.origin.metadata)
	var atomIDs []string
	for _, child := range metadata.supersessions {
		atomIDs = append(atomIDs, child.oldID, child.newID, child.relationID)
	}
	for _, parent := range metadata.parents {
		for _, role := range parent.roles {
			atomIDs = append(atomIDs, role.AtomID)
		}
	}
	slices.Sort(atomIDs)
	atomIDs = slices.Compact(atomIDs)
	for _, id := range atomIDs {
		if domain.ValidateID(id) != nil {
			return nil, compositionUnavailable()
		}
	}
	var atomDecisions [2]scopepolicy.Decision
	if len(atomIDs) != 0 {
		// Reload actual metadata, never a caller's policy map or captured grant.
		snapshot, _, err := s.authorizationSnapshotPrepared(p.ctx, p.tx, p)
		if err != nil {
			return nil, err
		}
		for i, op := range []string{"relation_write", "get"} {
			atomDecisions[i], err = s.compositionResolveAtoms(p, snapshot, principal, selector, op, atomIDs...)
			if err != nil {
				return nil, err
			}
		}
	}
	var timelines []compositionStoredTemporalAuthority
	addTimeline := func(id, root string, sources []domain.TemporalSegment) error {
		if domain.ValidateID(id) != nil || root != "" && domain.ValidateID(root) != nil {
			return compositionUnavailable()
		}
		index := slices.IndexFunc(timelines, func(v compositionStoredTemporalAuthority) bool { return v.timeline == id })
		if index < 0 {
			timelines = append(timelines, compositionStoredTemporalAuthority{timeline: id, root: root,
				sources: []domain.TemporalSegment{{Source: domain.TemporalReference{AssertionID: id, Version: 1}}}})
			index = len(timelines) - 1
		}
		v := &timelines[index]
		if v.root == "" {
			v.root = root
		} else if root != "" && v.root != root {
			return compositionUnavailable()
		}
		for _, source := range sources {
			ref := source.Source
			if domain.ValidateID(ref.AssertionID) != nil || ref.Version < 1 || ref.Version > 1024 {
				return compositionUnavailable()
			}
			if !slices.ContainsFunc(v.sources, func(x domain.TemporalSegment) bool { return x.Source == ref }) {
				v.sources = append(v.sources, domain.TemporalSegment{Source: ref})
			}
		}
		return nil
	}
	for _, frames := range [][]compositionFrameIdentity{metadata.beforeFrames, metadata.frames} {
		for _, frame := range frames {
			if err := addTimeline(frame.timeline, frame.root, frame.sources); err != nil {
				return nil, err
			}
		}
	}
	for _, parent := range metadata.parents {
		var sources []domain.TemporalSegment
		for _, role := range parent.roles {
			if domain.ValidateID(role.EvidenceID) != nil {
				return nil, compositionUnavailable()
			}
			sources = append(sources, domain.TemporalSegment{Source: domain.TemporalReference{AssertionID: role.AssertionID, Version: role.AssertionVersion}})
		}
		if err := addTimeline(parent.timeline, "", sources); err != nil {
			return nil, err
		}
	}
	var temporalDecisions []compositionStoredTemporalAuthority
	for _, timeline := range timelines {
		if timeline.root == "" {
			if err := compositionQueryRow(p.ctx, p.tx, p, "SELECT root_evidence_id FROM temporal_assertions WHERE timeline_id=?", timeline.timeline).Scan(&timeline.root); err != nil {
				return nil, compositionUnavailable()
			}
		}
		for _, op := range []string{"write", "get"} {
			d, _, _, err := s.temporalAuthorityPrepared(p.ctx, p.tx, p, principal, selector, timeline.timeline, timeline.root, timeline.sources, op)
			if err != nil {
				return nil, err
			}
			if op == "write" {
				timeline.write = d
			} else {
				timeline.read = d
			}
		}
		temporalDecisions = append(temporalDecisions, timeline)
	}
	// A malformed claimed role Evidence is still protected metadata. Authorize it
	// independently before a later verifier can reveal its canonical mismatch.
	for _, parent := range metadata.parents {
		for _, role := range parent.roles {
			ref := domain.TemporalReference{AssertionID: role.AssertionID, Version: role.AssertionVersion}
			info, err := temporalLoadSourcePrepared(p.ctx, p.tx, p, ref)
			if err != nil {
				return nil, err
			}
			if info.EvidenceID == role.EvidenceID {
				continue
			}
			v := compositionStoredTemporalAuthority{timeline: parent.timeline, root: role.EvidenceID,
				sources: []domain.TemporalSegment{{Source: ref}, {Source: domain.TemporalReference{AssertionID: parent.timeline, Version: 1}}}}
			for _, op := range []string{"write", "get"} {
				d, _, _, err := s.temporalAuthorityPrepared(p.ctx, p.tx, p, principal, selector, v.timeline, v.root, v.sources, op)
				if err != nil {
					return nil, err
				}
				if op == "write" {
					v.write = d
				} else {
					v.read = d
				}
			}
			temporalDecisions = append(temporalDecisions, v)
		}
	}
	if err := p.checkUnarmed(); err != nil {
		return nil, err
	}
	return &compositionStoredAuthority{preparation: p, guard: g, store: s, conn: g.conn, tx: p.tx,
		parent: requested.origin.parent, budget: p.budget, preparedCtx: p.ctx, coreID: s.identity,
		requested: requested.origin, origin: probe.origin, probe: metadata,
		fingerprint: fp, ssFP: ssFP, tFP: tFP,
		issued: slices.Clone(p.issued), atoms: atomDecisions, temporal: temporalDecisions}, nil
}

// This gate retains original clocks; it issues no further policy decisions.
func (a *compositionStoredAuthority) check() error {
	if a == nil || a.preparation == nil {
		return compositionUnavailable()
	}
	p := a.preparation
	if p.failure != nil {
		return p.failure
	}
	if a.parent == nil || a.budget == nil || a.preparedCtx == nil || a.store == nil || a.tx == nil || a.conn == nil {
		return p.refuse(compositionUnavailable())
	}
	if err := authorizationContextError(a.parent); err != nil {
		return p.refuse(err)
	}
	now := time.Now().UTC()
	for _, d := range a.issued {
		if now.Before(d.issuedAt) || !now.Before(d.expiresAt) {
			return p.refuse(domain.Fail("policy_rejected", "authorization lease expired"))
		}
	}
	for _, ctx := range []context.Context{a.budget, a.preparedCtx} {
		if err := authorizationContextError(ctx); err != nil {
			return p.refuse(err)
		}
	}
	parent, ok := p.parent.(*compositionCallerContext)
	if !slices.Contains(p.storedAuthorities, a) || !ok || parent != a.parent || p.store != a.store || p.tx != a.tx || p.budget != a.budget || p.ctx != a.preparedCtx ||
		a.guard == nil || a.guard.store != a.store || a.guard.conn != a.conn || a.guard.tx != a.tx ||
		a.guard.parent != a.budget || a.guard.closed || a.guard.ctx != nil || a.guard.slot != nil || a.guard.cancel != nil ||
		a.origin == nil || a.requested == nil || a.origin.requested != a.requested ||
		!slices.Contains(p.requestedOrigins, a.requested) || !slices.Contains(p.probeOrigins, a.origin) ||
		!reflect.DeepEqual(a.probe, a.origin.metadata) || !slices.Equal(a.issued, p.issued) {
		return p.refuse(compositionUnavailable())
	}
	if a.coreID != a.store.identity {
		return p.refuse(domain.Fail("policy_rejected", "composition Core identity changed"))
	}
	if a.requested.owner != p || a.requested.store != a.store || a.requested.tx != a.tx ||
		a.requested.parent != a.parent || a.requested.budget != a.budget || a.requested.coreID != a.coreID ||
		a.requested.fingerprint != a.fingerprint || a.requested.ssFP != a.ssFP || a.requested.tFP != a.tFP ||
		len(a.issued) < len(a.requested.issued) || !slices.Equal(a.requested.issued, a.issued[:len(a.requested.issued)]) {
		return p.refuse(compositionUnavailable())
	}
	return p.checkUnarmed()
}

// Full frame content is loaded only through the actual stored authority owner.
// It must still match every identity retained by the body-free SQL probe.
func (a *compositionStoredAuthority) frame(timeline string, revision int) (result compositionNotificationFrame, retErr error) {
	if err := a.check(); err != nil {
		return compositionNotificationFrame{}, err
	}
	p := a.preparation
	defer func() {
		if err := a.check(); err != nil {
			retErr = err
		}
		if retErr != nil {
			result, retErr = compositionNotificationFrame{}, p.refuse(retErr)
		}
	}()
	var identity *compositionFrameIdentity
	for _, frames := range [][]compositionFrameIdentity{a.probe.beforeFrames, a.probe.frames} {
		for i := range frames {
			if frames[i].timeline == timeline && frames[i].revision == revision {
				identity = &frames[i]
			}
		}
	}
	if identity == nil {
		return compositionNotificationFrame{}, p.refuse(compositionUnavailable())
	}
	frame, err := compositionLoadFramePrepared(p.ctx, p.tx, p, timeline, revision)
	if err != nil {
		return compositionNotificationFrame{}, err
	}
	if frame.CommandID != identity.command || frame.Principal != identity.principal || len(frame.Segments) != len(identity.sources) {
		return compositionNotificationFrame{}, compositionUnavailable()
	}
	for i, source := range frame.Segments {
		if source.ID != identity.sources[i].ID || source.Source != identity.sources[i].Source {
			return compositionNotificationFrame{}, compositionUnavailable()
		}
	}
	return frame, nil
}
