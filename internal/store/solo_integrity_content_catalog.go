package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"hash"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/ajadi/quipu3/internal/domain"
)

// This descriptor covers only the explicitly classified logical catalog. It
// does not account for deleted pages, derived-index remnants or sanitation and
// must never be used as a physical-byte capability.
type soloIntegrityContentCatalog struct {
	Core, Schema, Digest            string
	Epoch, Objects, HistoricalSeals int64
	// Unproven is empty unless the catalog was completed owner-wide.
	Unproven string
}

type soloIntegrityContentCatalogCursor struct {
	atoms                  *soloIntegrityAtomSourceCursor
	copies                 *soloIntegrityAtomCopyCursor
	control                *soloIntegrityControlProof
	evidence               *soloIntegrityEvidenceCursor
	membership             *soloIntegrityMembershipCursor
	assertions             *soloIntegrityAssertionCursor
	assertionProof         soloIntegrityContentAssertion
	sessions               *soloIntegritySessionCursor
	sessionProof           soloIntegrityContentSession
	fts                    *soloIntegrityFTSCursor
	ftsProof               soloIntegrityContentFTS
	vectors                *soloIntegrityVectorCursor
	vectorProof            soloIntegrityContentVector
	nativeVectors          *soloIntegrityNativeVectorCursor
	nativeVectorProof      soloIntegrityContentNativeVector
	nativeObjects          map[string]cutoverSchemaObject
	begin                  *soloIntegrityBeginCursor
	beginProof             soloIntegrityContentBegin
	history                *soloIntegrityHistoryCursor
	historyProof           soloIntegrityContentHistory
	ledgerDone             bool
	ledgerDigest           string
	ledgerPhase            int
	ledgerLast             int64
	ledgerStarted          bool
	ledgerCounts           [17]int64
	ownerControl           *soloIntegrityOwnerControlCursor
	ownerControlProof      soloIntegrityContentOwnerControl
	guardHash              hash.Hash
	guardAfter             string
	guardOwners            int64
	guardDone              bool
	policyScopeHash        hash.Hash
	policyScopeAfter       int64
	policyScopeOwners      int64
	policyScopeDone        bool
	cpScopeHash            hash.Hash
	cpScopeFamily          int
	cpScopeAfter           string
	cpScopeOwners          int64
	cpScopeStarted         bool
	cpScopeDone            bool
	authorityObjectsDone   bool
	authorityObjectsDigest string
	authorityObjectsLast   int64
	authorityObjectsFirst  bool
	authorityObjectsStart  bool
	authorityComplete      int64
	erasure                *soloIntegrityErasureCursor
	erasureProof           soloIntegrityContentErasure
	pending                *soloIntegrityPendingCursor
	pendingProof           soloIntegrityContentPending
	canonicalDeclarations  map[string]cutoverSchemaObject
	contents               *soloIntegrityComposeCursor
	names                  []string
	objects                map[string]cutoverSchemaObject
	next                   int
	sealLast               int64
	sealFirst, sealsDone   bool
	seals                  int64
	failed                 bool
	// wide is the owner-wide admission. unproven lists, in catalog order, the
	// populated tables it admitted without a content proof; unprovenSeals
	// counts the seals of command payload images, which no family proves here.
	wide          bool
	unproven      []string
	unprovenSeals int64
}

func (s *Store) beginSoloIntegrityContentCatalog(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor, control *soloIntegrityControlProof, evidence ...*soloIntegrityEvidenceCursor) (c *soloIntegrityContentCatalogCursor, err error) {
	return s.beginSoloIntegrityCatalog(ctx, atoms, copies, control, nil, nil, evidence...)
}

func (s *Store) beginSoloIntegrityComposedCatalog(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor, control *soloIntegrityControlProof, evidence *soloIntegrityEvidenceCursor, contents *soloIntegrityComposeCursor) (*soloIntegrityContentCatalogCursor, error) {
	if contents == nil || evidence == nil {
		return nil, domain.Fail("not_available", "composed catalog requires completed content and evidence proofs")
	}
	return s.beginSoloIntegrityCatalog(ctx, atoms, copies, control, contents, nil, evidence)
}

func (s *Store) beginSoloIntegrityMembershipCatalog(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor, control *soloIntegrityControlProof, evidence *soloIntegrityEvidenceCursor, contents *soloIntegrityComposeCursor, membership *soloIntegrityMembershipCursor) (*soloIntegrityContentCatalogCursor, error) {
	if membership == nil {
		return nil, domain.Fail("not_available", "membership catalog requires a completed membership proof")
	}
	if evidence == nil {
		return s.beginSoloIntegrityCatalog(ctx, atoms, copies, control, contents, membership)
	}
	return s.beginSoloIntegrityCatalog(ctx, atoms, copies, control, contents, membership, evidence)
}

func (s *Store) beginSoloIntegrityCatalog(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor, control *soloIntegrityControlProof, contents *soloIntegrityComposeCursor, membership *soloIntegrityMembershipCursor, evidence ...*soloIntegrityEvidenceCursor) (c *soloIntegrityContentCatalogCursor, err error) {
	if atoms == nil || copies == nil || copies.guard == nil || control == nil || control.guard != atoms || atoms.store != s || copies.guard.store != s {
		return nil, domain.Fail("not_available", "catalog requires complete bound source cursors")
	}
	c = &soloIntegrityContentCatalogCursor{atoms: atoms, copies: copies, control: control, contents: contents, membership: membership, sealFirst: true}
	admitted := c
	defer func() {
		if err != nil {
			err = admitted.reject(soloIntegrityWorkError(ctx, err))
			c = nil
		}
	}()
	if len(evidence) > 1 || len(evidence) == 1 && evidence[0] == nil {
		return nil, domain.Fail("not_available", "catalog evidence proof is ambiguous or missing")
	}
	if len(evidence) == 1 {
		c.evidence = evidence[0]
	}
	if err = c.fence(ctx); err != nil {
		return nil, err
	}
	c.objects, err = readCutoverSchema(ctx, atoms.lease.tx)
	if err != nil {
		return nil, err
	}
	if len(c.objects) != atoms.schema.Objects {
		return nil, domain.Fail("not_available", "catalog object count changed")
	}
	// These declarations inherit exact immutable migration DDL from the parent
	// schema proof. Keep a separate admission copy for subsequent classification.
	c.canonicalDeclarations = make(map[string]cutoverSchemaObject)
	for name, object := range c.objects {
		if soloIntegrityCatalogView(name) || soloIntegrityCatalogFTS(name) {
			c.canonicalDeclarations[name] = object
		}
	}
	for name := range c.objects {
		c.names = append(c.names, name)
	}
	sort.Strings(c.names)
	if err = c.fence(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// Assertion enrollment is optional, but a supplied proof must be the actual
// completed cursor sharing this catalog's immutable source and composition.
func (s *Store) beginSoloIntegrityAssertionCatalog(ctx context.Context, atoms *soloIntegrityAtomSourceCursor, copies *soloIntegrityAtomCopyCursor, control *soloIntegrityControlProof, evidence *soloIntegrityEvidenceCursor, contents *soloIntegrityComposeCursor, membership *soloIntegrityMembershipCursor, assertions *soloIntegrityAssertionCursor) (*soloIntegrityContentCatalogCursor, error) {
	if assertions == nil {
		return nil, domain.Fail("not_available", "assertion catalog requires a completed assertion proof")
	}
	var proofs []*soloIntegrityEvidenceCursor
	if evidence != nil {
		proofs = append(proofs, evidence)
	}
	c, err := s.beginSoloIntegrityCatalog(ctx, atoms, copies, control, contents, membership, proofs...)
	if err != nil {
		return nil, err
	}
	c.assertions = assertions
	if err = c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

func (c *soloIntegrityContentCatalogCursor) reject(err error) error {
	if soloIntegrityLapsed(err) {
		return err
	}
	if c != nil {
		c.failed = true
		if c.atoms != nil && c.atoms.lease != nil && c.atoms.lease.operation != nil {
			c.atoms.lease.operation.noteFailed(&c.failed)
		}
		if c.atoms != nil {
			_ = c.atoms.reject(err)
		}
		if c.copies != nil && c.copies.guard != nil {
			_ = c.copies.guard.reject(err)
		}
		if c.evidence != nil && soloIntegrityCatalogSameSource(c.atoms, c.evidence.guard) {
			_ = c.evidence.guard.reject(err)
		}
		if c.membership != nil && soloIntegrityCatalogSameSource(c.atoms, c.membership.guard) {
			_ = c.membership.guard.reject(err)
		}
		if c.assertions != nil && soloIntegrityCatalogSameSource(c.atoms, c.assertions.guard) {
			_ = c.assertions.guard.reject(err)
		}
		if c.sessions != nil && soloIntegrityCatalogSameSource(c.atoms, c.sessions.guard) {
			_ = c.sessions.guard.reject(err)
		}
		if c.fts != nil && soloIntegrityCatalogSameSource(c.atoms, c.fts.guard) {
			_ = c.fts.guard.reject(err)
		}
		if c.vectors != nil && soloIntegrityCatalogSameSource(c.atoms, c.vectors.guard) {
			_ = c.vectors.guard.reject(err)
		}
		if c.nativeVectors != nil && soloIntegrityCatalogSameSource(c.atoms, c.nativeVectors.guard) {
			_ = c.nativeVectors.Close()
		}
		if c.begin != nil && soloIntegrityCatalogSameSource(c.atoms, c.begin.guard) {
			_ = c.begin.guard.reject(err)
		}
		if c.ownerControl != nil && soloIntegrityCatalogSameSource(c.atoms, c.ownerControl.guard) {
			_ = c.ownerControl.guard.reject(err)
		}
		if c.erasure != nil && soloIntegrityCatalogSameSource(c.atoms, c.erasure.guard) {
			_ = c.erasure.guard.reject(err)
		}
		if c.pending != nil && soloIntegrityCatalogSameSource(c.atoms, c.pending.guard) {
			_ = c.pending.guard.reject(err)
		}
	}
	return err
}

// FTS enrollment changes only the coverage of the actual completed physical
// shadow proof; it does not authorize a different source or a rebuilt index.
func (s *Store) beginSoloIntegrityFTSCatalog(ctx context.Context, c *soloIntegrityContentCatalogCursor, fts *soloIntegrityFTSCursor) (*soloIntegrityContentCatalogCursor, error) {
	if c == nil || c.atoms == nil || c.atoms.store != s {
		return nil, domain.Fail("not_available", "FTS catalog requires its own source")
	}
	if fts == nil || c.fts != nil || c.next != 0 || c.seals != 0 || c.sealsDone {
		return nil, c.reject(soloIntegrityWorkError(ctx, domain.Fail("not_available", "FTS catalog proof is missing or enumeration has started")))
	}
	c.fts = fts
	if err := c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

// Canonical vector enrollment covers durable rows only, never native vec0 pages.
func (s *Store) beginSoloIntegrityVectorCatalog(ctx context.Context, c *soloIntegrityContentCatalogCursor, vectors *soloIntegrityVectorCursor) (*soloIntegrityContentCatalogCursor, error) {
	if c == nil || c.atoms == nil || c.atoms.store != s {
		return nil, domain.Fail("not_available", "vector catalog requires its own source")
	}
	if vectors == nil || c.vectors != nil || c.next != 0 || c.seals != 0 || c.sealsDone {
		return nil, c.reject(soloIntegrityWorkError(ctx, domain.Fail("not_available", "vector catalog proof is missing or enumeration has started")))
	}
	c.vectors = vectors
	if err := c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

// Native enrollment covers only the exact physically proven empty vec0 objects.
func (s *Store) beginSoloIntegrityNativeVectorCatalog(ctx context.Context, c *soloIntegrityContentCatalogCursor, native *soloIntegrityNativeVectorCursor) (*soloIntegrityContentCatalogCursor, error) {
	if c == nil || c.atoms == nil || c.atoms.store != s {
		return nil, domain.Fail("not_available", "native vector catalog requires its own source")
	}
	if native == nil || c.nativeVectors != nil || c.next != 0 || c.seals != 0 || c.sealsDone {
		return nil, c.reject(soloIntegrityWorkError(ctx, domain.Fail("not_available", "native vector catalog proof is missing or enumeration has started")))
	}
	c.nativeVectors = native
	c.nativeObjects = make(map[string]cutoverSchemaObject)
	if err := c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

// Reconstruction accepts seven exact names, not an arbitrary native prefix.
func (c *soloIntegrityContentCatalogCursor) admitNativeObject(ctx context.Context, name string, object cutoverSchemaObject) error {
	if c.nativeVectorProof.Digest == "" {
		return nil
	}
	candidate := strings.TrimPrefix(name, "sqlite_autoindex_")
	if !strings.HasPrefix(candidate, "atom_vec_") {
		return nil
	}
	digits := strings.Split(strings.TrimPrefix(candidate, "atom_vec_"), "_")[0]
	id, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != digits {
		return nil
	}
	base := vecTable(id)
	exact := false
	for _, allowed := range []string{base, base + "_info", base + "_chunks", base + "_rowids", base + "_vector_chunks00", "sqlite_autoindex_" + base + "_info_1", "sqlite_autoindex_" + base + "_vector_chunks00_1"} {
		if name == allowed {
			exact = true
			break
		}
	}
	if !exact {
		return nil
	}
	var registered bool
	if err = c.atoms.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM embedding_generations WHERE id=?)`, id).Scan(&registered); err != nil {
		return err
	}
	if registered {
		c.nativeObjects[name] = object
	}
	return nil
}

// Enroll before enumeration so the catalog digest and classifications have one
// immutable set of actual proofs. This preserves other optional enrollments.
func (s *Store) beginSoloIntegritySessionCatalog(ctx context.Context, c *soloIntegrityContentCatalogCursor, sessions *soloIntegritySessionCursor) (*soloIntegrityContentCatalogCursor, error) {
	if c == nil || c.atoms == nil || c.atoms.store != s {
		return nil, domain.Fail("not_available", "session catalog requires its own source")
	}
	if sessions == nil || c.sessions != nil || c.next != 0 || c.seals != 0 || c.sealsDone {
		return nil, c.reject(soloIntegrityWorkError(ctx, domain.Fail("not_available", "session catalog proof is missing or admission has started")))
	}
	c.sessions = sessions
	if err := c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

// Begin enrollment covers only the exhaustive graph of the authenticated local
// session.begin producer, using the exact already enrolled session proof.
func (s *Store) beginSoloIntegrityBeginCatalog(ctx context.Context, c *soloIntegrityContentCatalogCursor, begin *soloIntegrityBeginCursor) (*soloIntegrityContentCatalogCursor, error) {
	if c == nil || c.atoms == nil || c.atoms.store != s {
		return nil, domain.Fail("not_available", "begin catalog requires its own source")
	}
	if begin == nil || c.begin != nil || c.next != 0 || c.seals != 0 || c.sealsDone {
		return nil, c.reject(soloIntegrityWorkError(ctx, domain.Fail("not_available", "begin catalog proof is missing or enumeration has started")))
	}
	c.begin = begin
	if err := c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

// History enrollment covers only terminal integrity job graphs of the same
// source. It requires Begin: the command ledger then assigns every shared
// Solo command and payload row to exactly one of the two families.
func (s *Store) beginSoloIntegrityHistoryCatalog(ctx context.Context, c *soloIntegrityContentCatalogCursor, history *soloIntegrityHistoryCursor) (*soloIntegrityContentCatalogCursor, error) {
	if c == nil || c.atoms == nil || c.atoms.store != s {
		return nil, domain.Fail("not_available", "history catalog requires its own source")
	}
	if history == nil || c.begin == nil || c.history != nil || c.next != 0 || c.seals != 0 || c.sealsDone {
		return nil, c.reject(soloIntegrityWorkError(ctx, domain.Fail("not_available", "history catalog proof is missing or enumeration has started")))
	}
	c.history = history
	if err := c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

// Owner-control covers only the five exhaustively enumerated owner metadata
// families and must share the actual enrolled Session cursor.
func (s *Store) beginSoloIntegrityOwnerControlCatalog(ctx context.Context, c *soloIntegrityContentCatalogCursor, ownerControl *soloIntegrityOwnerControlCursor) (*soloIntegrityContentCatalogCursor, error) {
	if c == nil || c.atoms == nil || c.atoms.store != s {
		return nil, domain.Fail("not_available", "owner-control catalog requires its own source")
	}
	if ownerControl == nil || c.ownerControl != nil || c.next != 0 || c.seals != 0 || c.sealsDone {
		return nil, c.reject(soloIntegrityWorkError(ctx, domain.Fail("not_available", "owner-control catalog proof is missing or enumeration has started")))
	}
	c.ownerControl = ownerControl
	if err := c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

// Enroll only the actual completed ledger cursor on this same source. Erasure
// metadata never substitutes for source-content or physical sanitation proof.
func (s *Store) beginSoloIntegrityErasureCatalog(ctx context.Context, c *soloIntegrityContentCatalogCursor, erasure *soloIntegrityErasureCursor) (*soloIntegrityContentCatalogCursor, error) {
	if c == nil || c.atoms == nil || c.atoms.store != s {
		return nil, domain.Fail("not_available", "erasure catalog requires its own source")
	}
	if erasure == nil || c.erasure != nil || c.next != 0 || c.seals != 0 || c.sealsDone {
		return nil, c.reject(soloIntegrityWorkError(ctx, domain.Fail("not_available", "erasure catalog proof is missing or enumeration has started")))
	}
	c.erasure = erasure
	if err := c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

func (s *Store) beginSoloIntegrityPendingCatalog(ctx context.Context, c *soloIntegrityContentCatalogCursor, pending *soloIntegrityPendingCursor) (*soloIntegrityContentCatalogCursor, error) {
	if c == nil || c.atoms == nil || c.atoms.store != s {
		return nil, domain.Fail("not_available", "pending catalog requires its own source")
	}
	if pending == nil || c.pending != nil || c.next != 0 || c.seals != 0 || c.sealsDone {
		return nil, c.reject(soloIntegrityWorkError(ctx, domain.Fail("not_available", "pending catalog proof is missing or enumeration has started")))
	}
	c.pending = pending
	if err := c.fence(ctx); err != nil {
		return nil, c.reject(soloIntegrityWorkError(ctx, err))
	}
	return c, nil
}

func (c *soloIntegrityContentCatalogCursor) fence(ctx context.Context) error {
	if c == nil || c.failed || c.atoms == nil || c.copies == nil || c.copies.guard == nil || c.control == nil || c.control.guard != c.atoms {
		return domain.Fail("not_available", "catalog cursor is unavailable")
	}
	a, b := c.atoms, c.copies.guard
	// Expiry may legitimately narrow independently, but all identity fields and
	// the original mutation/schema witness must be exactly the same.
	if !soloIntegrityCatalogSameSource(a, b) {
		return domain.Fail("not_available", "catalog source bindings differ")
	}
	// Every Finalize below is metadata only: counts, digests and bounded policy
	// metadata, never protected content, writes or publication. Inside this one
	// synchronous block they share the first full owner callback; the witness is
	// closed on every return and a complete fence follows before any caller read.
	var w soloReadOwnerWitness
	defer w.close()
	ar, err := a.finalizeWith(ctx, &w)
	if err != nil {
		return err
	}
	br, err := c.copies.finalizeWith(ctx, &w)
	if err != nil {
		return err
	}
	cr, err := c.control.finalizeWith(ctx, &w)
	if err != nil {
		return err
	}
	if cr.Core != ar.Core || cr.Schema != ar.Schema || cr.AtomSources != ar.Digest || cr.Epoch != ar.Epoch {
		return domain.Fail("conflict", "catalog control binding differs")
	}
	if c.evidence != nil {
		if c.evidence.parent != a || !soloIntegrityCatalogSameSource(a, c.evidence.guard) {
			return domain.Fail("not_available", "catalog evidence source bindings differ")
		}
		if c.evidence.compose != nil && c.evidence.compose != c.contents {
			return domain.Fail("not_available", "catalog retained evidence requires its exact composition")
		}
		er, e := c.evidence.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if er.Core != ar.Core || er.Schema != ar.Schema || er.AtomSources != ar.Digest || er.Epoch != ar.Epoch {
			return domain.Fail("conflict", "catalog evidence binding differs")
		}
	}
	if c.contents != nil {
		if c.contents.parent != a {
			return domain.Fail("conflict", "catalog composed source binding differs")
		}
		r, e := c.contents.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.AtomSources != ar.Digest || r.Epoch != ar.Epoch {
			return domain.Fail("conflict", "catalog composed content binding differs")
		}
	}
	if c.membership != nil {
		m := c.membership
		if m.atoms != a || m.copies != c.copies || !soloIntegrityCatalogSameSource(a, m.guard) {
			return domain.Fail("not_available", "catalog membership source bindings differ")
		}
		r, e := m.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.Epoch != ar.Epoch || r.AtomSources != ar.Digest || r.AtomCopies != br.Digest {
			return domain.Fail("conflict", "catalog membership binding differs")
		}
	}
	if c.assertions != nil {
		p := c.assertions
		if p.atoms != a || p.copies != c.copies || !soloIntegrityCatalogSameSource(a, p.guard) || p.composed != nil && p.composed != c.contents {
			return domain.Fail("not_available", "catalog assertion source bindings differ")
		}
		r, e := p.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.Epoch != ar.Epoch || r.AtomSources != ar.Digest || r.AtomCopies != br.Digest {
			return domain.Fail("conflict", "catalog assertion binding differs")
		}
		if p.composed != nil {
			composition, e := c.contents.finalizeWith(ctx, &w)
			if e != nil {
				return e
			}
			if r.Compose != composition.Digest {
				return domain.Fail("conflict", "catalog assertion composition differs")
			}
		}
		if c.assertionProof.Digest == "" {
			c.assertionProof = r
		} else {
			if r != c.assertionProof {
				return domain.Fail("conflict", "catalog assertion proof changed")
			}
		}
	}
	if c.sessions != nil {
		p := c.sessions
		if p.parent != a || !soloIntegrityCatalogSameSource(a, p.guard) || a.lease.sanitationCutoff == nil || p.cap != a.lease.sanitationCutoff.cap {
			return domain.Fail("not_available", "catalog session source bindings differ")
		}
		r, e := p.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.AtomSources != ar.Digest || r.Epoch != ar.Epoch || r.Session != a.owner.id {
			return domain.Fail("conflict", "catalog session binding differs")
		}
		if c.sessionProof.Digest == "" {
			c.sessionProof = r
		} else {
			if r != c.sessionProof {
				return domain.Fail("conflict", "catalog session proof changed")
			}
		}
	}
	if c.fts != nil {
		p := c.fts
		if p.atoms != a || p.copies != c.copies || !soloIntegrityCatalogSameSource(a, p.guard) || a.lease.sanitationCutoff == nil || p.cap != a.lease.sanitationCutoff.cap {
			return domain.Fail("not_available", "catalog FTS source bindings differ")
		}
		r, e := p.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.Epoch != ar.Epoch || r.AtomSources != ar.Digest || r.AtomCopies != br.Digest {
			return domain.Fail("conflict", "catalog FTS binding differs")
		}
		if c.ftsProof.Digest == "" {
			c.ftsProof = r
		} else {
			if r != c.ftsProof {
				return domain.Fail("conflict", "catalog FTS proof changed")
			}
		}
	}
	if c.vectors != nil {
		p := c.vectors
		if p.atoms != a || p.copies != c.copies || !soloIntegrityCatalogSameSource(a, p.guard) || a.lease.sanitationCutoff == nil {
			return domain.Fail("not_available", "catalog vector source bindings differ")
		}
		r, e := p.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.Epoch != ar.Epoch || r.AtomSources != ar.Digest || r.AtomCopies != br.Digest {
			return domain.Fail("conflict", "catalog vector binding differs")
		}
		if c.vectorProof.Digest == "" {
			c.vectorProof = r
		} else {
			if r != c.vectorProof {
				return domain.Fail("conflict", "catalog vector proof changed")
			}
		}
	}
	if c.nativeVectors != nil {
		p := c.nativeVectors
		if c.vectors == nil || p.vectors != c.vectors || !soloIntegrityCatalogSameSource(a, p.guard) || a.lease.sanitationCutoff == nil || p.cap != a.lease.sanitationCutoff.cap {
			return domain.Fail("not_available", "catalog native vector source bindings differ")
		}
		r, e := p.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.Epoch != ar.Epoch || r.CanonicalVectors != c.vectorProof.Digest || r.Generations != c.vectorProof.Generations || r.Objects != 7*r.Generations {
			return domain.Fail("conflict", "catalog native vector binding differs")
		}
		if c.nativeVectorProof.Digest == "" {
			c.nativeVectorProof = r
		} else {
			if r != c.nativeVectorProof {
				return domain.Fail("conflict", "catalog native vector proof changed")
			}
		}
	}

	if c.begin != nil {
		p := c.begin
		if c.sessions == nil || p.parent != a || p.session != c.sessions || !soloIntegrityCatalogSameSource(a, p.guard) {
			return domain.Fail("not_available", "catalog begin source bindings differ")
		}
		r, e := p.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.Epoch != ar.Epoch || r.AtomSources != ar.Digest || r.Session != a.owner.id || r.SessionProof != c.sessionProof.Digest || r.Rows != 12*c.sessionProof.Sessions {
			return domain.Fail("conflict", "catalog begin binding differs")
		}
		if c.beginProof.Digest == "" {
			c.beginProof = r
		} else {
			if r != c.beginProof {
				return domain.Fail("conflict", "catalog begin proof changed")
			}
		}
	}
	if c.history != nil {
		p := c.history
		if c.begin == nil || p.parent != a || !soloIntegrityCatalogSameSource(a, p.guard) {
			return domain.Fail("not_available", "catalog history source bindings differ")
		}
		r, e := p.Finalize(ctx)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.Epoch != ar.Epoch || r.AtomSources != ar.Digest {
			return domain.Fail("conflict", "catalog history binding differs")
		}
		if c.historyProof.Digest == "" {
			c.historyProof = r
		} else {
			if r != c.historyProof {
				return domain.Fail("conflict", "catalog history proof changed")
			}
		}
	}
	if c.erasure != nil {
		if !soloIntegrityCatalogSameSource(a, c.erasure.guard) {
			return domain.Fail("not_available", "catalog erasure source bindings differ")
		}
		r, e := c.erasure.Finalize(ctx)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.Epoch != ar.Epoch {
			return domain.Fail("conflict", "catalog erasure binding differs")
		}
		if c.erasureProof.Digest == "" {
			c.erasureProof = r
		} else {
			if r != c.erasureProof {
				return domain.Fail("conflict", "catalog erasure proof changed")
			}
		}
	}
	if c.ownerControl != nil {
		p := c.ownerControl
		if c.sessions == nil || p.parent != c.sessions || p.parent.parent != a || !soloIntegrityCatalogSameSource(a, p.guard) {
			return domain.Fail("not_available", "catalog owner-control source bindings differ")
		}
		r, e := p.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.Epoch != ar.Epoch || r.SessionControl != c.sessionProof.Digest {
			return domain.Fail("conflict", "catalog owner-control binding differs")
		}
		if c.ownerControlProof.Digest == "" {
			c.ownerControlProof = r
		} else {
			if r != c.ownerControlProof {
				return domain.Fail("conflict", "catalog owner-control proof changed")
			}
		}
	}
	if c.pending != nil {
		p := c.pending
		if p.parent != a || c.contents == nil || p.compose != c.contents || p.intake != c.contents.intake || !soloIntegrityCatalogSameSource(a, p.guard) {
			return domain.Fail("not_available", "catalog pending source bindings differ")
		}
		r, e := p.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		intake, e := c.contents.finalizeWith(ctx, &w)
		if e != nil {
			return e
		}
		if r.Core != ar.Core || r.Schema != ar.Schema || r.Epoch != ar.Epoch || r.AtomSources != ar.Digest || r.Intake != intake.Digest {
			return domain.Fail("conflict", "catalog pending binding differs")
		}
		if c.pendingProof.Digest == "" {
			c.pendingProof = r
		} else {
			if r != c.pendingProof {
				return domain.Fail("conflict", "catalog pending proof changed")
			}
		}
	}
	shared := w.live
	w.close()
	if !shared {
		return nil
	}
	// End the shared block with a complete live owner fence, so revocation
	// during it is refused before any caller reads protected content.
	return a.fence(ctx)
}

// proveCommandLedger advances one physical, rowid-keyed page. Family proofs
// authenticate their graphs; this independent inventory excludes every extra
// row, missing parent and unsupported operation before shared-table enrollment.
// All progress is scalar/fixed-size and is restored by catalog.unitCheckpoint.
func (c *soloIntegrityContentCatalogCursor) proveCommandLedger(ctx context.Context) error {
	if c.begin == nil || c.beginProof.Digest == "" || c.sessions == nil || c.beginProof.Rows != 12*c.sessionProof.Sessions || (c.history != nil && c.historyProof.Digest == "") {
		return domain.Fail("not_available", "Solo command ledger requires completed family proofs")
	}
	begins := c.sessionProof.Sessions
	var jobs, pages, previews int64
	if c.history != nil {
		jobs, pages, previews = c.historyProof.Jobs, c.historyProof.Pages, c.historyProof.Previews
		if jobs < 0 || pages < jobs || previews < 0 || (jobs == 0 && previews != 0) || c.historyProof.Payloads != 2*jobs+3*pages+6*previews {
			return domain.Fail("not_available", "Solo command ledger requires completed family proofs")
		}
	}
	commands := begins + jobs + pages + previews
	payloads := 4*begins + 2*jobs + 3*pages + 6*previews
	// Each query returns only a rowid, a validation bit and a fixed counter slot.
	// Payload existence uses its primary key. Reverse reference seeks below use
	// migration071's separate native indexes, capped BEFORE any alias filtering.
	checks := [...]struct{ table, valid, bucket string }{
		{"solo_commands r", soloIntegrityLedgerReference("request_payload_id"), "CASE r.operation WHEN 'session.begin' THEN 1 WHEN 'integrity.start' THEN 2 WHEN 'integrity.step' THEN 3 WHEN 'restore.preview' THEN 4 ELSE 0 END"},
		{"solo_command_initial_steps r", "1", "5"},
		{"solo_command_steps r", soloIntegrityLedgerReference("result_payload_id") + " AND " + soloIntegrityLedgerReference("postcondition_payload_id"), "CASE WHEN r.postcondition_payload_id=r.result_payload_id THEN 6 ELSE 7 END"},
		{"solo_previews r", "r.kind='restore' AND EXISTS(SELECT 1 FROM solo_commands p WHERE p.command_id=r.command_id AND p.operation='restore.preview') " + " AND " + soloIntegrityLedgerReference("selector_payload_id") + " AND " + soloIntegrityLedgerReference("witness_payload_id"), "8"},
		{"solo_preview_seals r", "EXISTS(SELECT 1 FROM solo_previews p WHERE p.preview_id=r.preview_id) " + " AND " + soloIntegrityLedgerReference("coverage_payload_id"), "9"},
		{"solo_preview_effects r", "0", "0"},
		{"solo_payloads r", soloIntegrityLedgerPayloadReferences, "10"},
		{"solo_payload_seals r", "EXISTS(SELECT 1 FROM solo_payloads p WHERE p.payload_id=r.payload_id)", "11"},
		{"solo_payload_sources r", "0", "0"},
		{"solo_payload_redactions r", "0", "0"},
		{"solo_integrity_jobs r", "EXISTS(SELECT 1 FROM solo_command_steps p WHERE p.command_id=r.command_id AND p.step=1 AND p.result_payload_id=r.witness_payload_id)", "12"},
		{"solo_integrity_steps r", "EXISTS(SELECT 1 FROM solo_command_steps p WHERE p.command_id=r.command_id AND p.step=1 AND p.result_payload_id=r.range_payload_id) " + " AND " + soloIntegrityLedgerReference("findings_payload_id"), "13"},
		{"solo_sessions r", soloIntegrityLedgerReference("label_payload_id"), "14"},
	}
	if c.ledgerPhase < len(checks) {
		q := checks[c.ledgerPhase]
		seek := ""
		var args []any
		if c.ledgerStarted {
			seek = " WHERE r.rowid>?"
			args = []any{c.ledgerLast}
		}
		rows, err := c.atoms.lease.tx.QueryContext(ctx, "SELECT r.rowid,coalesce(("+q.valid+"),0),"+q.bucket+" FROM "+q.table+seek+" ORDER BY r.rowid LIMIT 64", args...)
		if err != nil {
			return err
		}
		count := 0
		for rows.Next() {
			var row int64
			var valid bool
			var bucket int
			if err = rows.Scan(&row, &valid, &bucket); err != nil {
				break
			}
			if !valid || bucket <= 0 || bucket >= len(c.ledgerCounts) {
				err = domain.Fail("not_available", "Solo command history contains rows outside proven families")
				break
			}
			c.ledgerCounts[bucket]++
			c.ledgerLast, c.ledgerStarted = row, true
			count++
		}
		if err == nil {
			err = rows.Err()
		}
		closeErr := rows.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if count < 64 {
			c.ledgerPhase++
			c.ledgerLast = 0
			c.ledgerStarted = false
		}
		return nil
	}
	want := [17]int64{0, begins, jobs, pages, previews, commands, jobs + pages, begins + previews, previews, previews, payloads, payloads, jobs, pages, begins}
	if c.ledgerCounts != want {
		return domain.Fail("not_available", "Solo command history contains rows outside proven families")
	}
	raw, err := json.Marshal([]any{"solo-command-ledger/v2", begins, jobs, pages, previews, commands, payloads})
	if err != nil {
		return err
	}
	c.ledgerDigest = soloDigest(raw)
	c.ledgerDone = true
	return nil
}

// Columns are fixed internal role names, never caller-controlled SQL.
func soloIntegrityLedgerReference(column string) string {
	return "typeof(r." + column + ")='text' AND length(CAST(r." + column + " AS BLOB))=36 AND EXISTS(SELECT 1 FROM solo_payloads p WHERE p.payload_id=r." + column + ")"
}

// This is the exact old UNION ALL reference equation, evaluated from each
// physical payload. Every reference stream is also checked for payload existence
// during its physical inventory above. The payload PK therefore partitions ALL
// references, and exactly one accepted reference per payload proves both global
// DISTINCT equality and exhaustive payload coverage without a growing ID set.
//
// Two raw postcondition hits always imply a duplicate in the old union: either
// both are nonaliases, or an alias contributes its same row's result reference.
// Rejecting >=2 raw hits is thus exact, including when one/all are aliases. The
// LIMIT precedes post<>result, so arbitrary runs of aliases cannot hide a scan.
const soloIntegrityLedgerPayloadReferences = `typeof(r.payload_id)='text' AND length(CAST(r.payload_id AS BLOB))=36 AND
 (SELECT count(*) FROM (SELECT 1 FROM solo_command_steps INDEXED BY erasure_basis_step_postcondition WHERE postcondition_payload_id=r.payload_id LIMIT 2))<=1 AND
 (SELECT count(*) FROM (SELECT 1 FROM solo_sessions INDEXED BY erasure_basis_session_label WHERE label_payload_id=r.payload_id LIMIT 2))+
 (SELECT count(*) FROM (SELECT 1 FROM solo_commands INDEXED BY erasure_basis_command_request WHERE request_payload_id=r.payload_id LIMIT 2))+
 (SELECT count(*) FROM (SELECT 1 FROM solo_command_steps INDEXED BY erasure_basis_step_result WHERE result_payload_id=r.payload_id LIMIT 2))+
 (SELECT coalesce(sum(postcondition_payload_id<>result_payload_id),0) FROM (SELECT postcondition_payload_id,result_payload_id FROM solo_command_steps INDEXED BY erasure_basis_step_postcondition WHERE postcondition_payload_id=r.payload_id LIMIT 2))+
 (SELECT count(*) FROM (SELECT 1 FROM solo_integrity_steps INDEXED BY erasure_basis_integrity_findings WHERE findings_payload_id=r.payload_id LIMIT 2))+
 (SELECT count(*) FROM (SELECT 1 FROM solo_previews INDEXED BY erasure_basis_preview_selector WHERE selector_payload_id=r.payload_id LIMIT 2))+
 (SELECT count(*) FROM (SELECT 1 FROM solo_previews INDEXED BY erasure_basis_preview_witness WHERE witness_payload_id=r.payload_id LIMIT 2))+
 (SELECT count(*) FROM (SELECT 1 FROM solo_preview_seals INDEXED BY erasure_basis_preview_coverage WHERE coverage_payload_id=r.payload_id LIMIT 2))=1`

func soloIntegrityCatalogSameSource(a, b *soloIntegrityAtomSourceCursor) bool {
	// owner.expiresAt includes a fresh evaluator TTL, not immutable identity.
	// Original client grant expiry is bound by grant equality; family and shared
	// lease deadlines are independently narrowed to their minimum in fence.
	return a != nil && b != nil && a.store == b.store && a.lease == b.lease && a.core == b.core && a.schema == b.schema && a.changes == b.changes && a.cookie == b.cookie && a.owner.id == b.owner.id && a.owner.principal == b.owner.principal && a.owner.binding == b.owner.binding && a.owner.token == b.owner.token && a.owner.kind == b.owner.kind && a.owner.epoch == b.owner.epoch && reflect.DeepEqual(a.owner.selector, b.owner.selector) && reflect.DeepEqual(a.owner.grant, b.owner.grant)
}

func soloIntegrityGuardCatalogTable(name string) bool {
	switch name {
	case "erasure_basis_guard_projection", "erasure_basis_guard_references", "erasure_basis_guard_pending", "erasure_basis_guard_state":
		return true
	}
	return false
}

// These are authenticated derivatives of the completed native owner inventory,
// not an independent grant or a publication-enrollment capability. Inventory is
// independent of projection roots so orphan references/pending owners cannot hide.
// One owner is decoded per step. The existing decoder reserves its conservative
// JSON expansion BEFORE hydration; at most 16 MiB is resident for this owner and
// is released on return. No repair, checked-bit update or pending deletion occurs.
func (c *soloIntegrityContentCatalogCursor) stepGuardCatalog(ctx context.Context) (bool, error) {
	if err := c.fence(ctx); err != nil {
		return false, err
	}
	if c.ownerControl == nil || c.ownerControlProof.Digest == "" {
		return false, domain.Fail("not_available", "guard catalog requires authenticated owner-control content")
	}
	if c.guardHash == nil {
		var count, checked int64
		if err := c.atoms.lease.tx.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(CASE WHEN typeof(singleton)='integer' AND singleton=1 AND typeof(checked)='integer' AND checked IN (0,1) THEN 1 ELSE 0 END),0) FROM erasure_basis_guard_state`).Scan(&count, &checked); err != nil {
			return false, err
		}
		if count != 1 || checked != 1 {
			return false, sanitationUnavailable()
		}
		if err := c.atoms.lease.tx.QueryRowContext(ctx, `SELECT checked FROM erasure_basis_guard_state WHERE singleton=1`).Scan(&checked); err != nil {
			return false, err
		}
		c.guardHash = sha256.New()
		if err := json.NewEncoder(c.guardHash).Encode([]any{"solo-guard-catalog/v1", c.ownerControlProof.Digest, checked}); err != nil {
			return false, err
		}
	}
	const owners = `WITH owners(id) AS (
 SELECT atom_id FROM object_guards UNION SELECT owner_atom_id FROM erasure_basis_guard_projection
 UNION SELECT owner_atom_id FROM erasure_basis_guard_references UNION SELECT owner_atom_id FROM erasure_basis_guard_pending
 UNION SELECT id FROM atoms WHERE authorization_model<>'legacy') `
	var valid bool
	// First page includes empty, BLOB and malformed identities; no text sentinel
	// is permitted to conceal invalid physical owners before bounded hydration.
	err := c.atoms.lease.tx.QueryRowContext(ctx, owners+`SELECT typeof(id)='text' AND length(CAST(id AS BLOB))=36 FROM owners WHERE (? OR id>?) ORDER BY id LIMIT 1`, c.guardOwners == 0, c.guardAfter).Scan(&valid)
	if err == sql.ErrNoRows {
		if c.guardOwners != c.ownerControlProof.Guards {
			return false, sanitationUnavailable()
		}
		c.guardDone = true
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if !valid {
		return false, sanitationUnavailable()
	}
	var id string
	if err = c.atoms.lease.tx.QueryRowContext(ctx, owners+`SELECT id FROM owners WHERE (? OR id>?) ORDER BY id LIMIT 1`, c.guardOwners == 0, c.guardAfter).Scan(&id); err != nil {
		return false, err
	}
	exec, err := wrapErasureBasisSQLTx(c.atoms.lease.tx)
	if err != nil {
		return false, err
	}
	// The callback is a live read fence, not publication cost admission: only
	// native() and check() are used, both read-only, with their own scalar bounds.
	d := &guardProjectionSession{ctx: ctx, exec: exec, maxRows: 2*65794 + 1, maxBytes: 16 << 20,
		admit: func(ctx context.Context, _ erasureBasisExecutor, _ erasureBasisPublicationCost) error {
			return c.fence(ctx)
		}}
	native, err := d.native(id)
	if err != nil {
		return false, err
	}
	if !native.exists {
		return false, sanitationUnavailable()
	}
	if err = d.check(id, native); err != nil {
		return false, err
	}
	var pending bool
	if err = c.atoms.lease.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM erasure_basis_guard_pending WHERE owner_atom_id=?)`, id).Scan(&pending); err != nil {
		return false, err
	}
	if err = json.NewEncoder(c.guardHash).Encode([]any{id, native.revision, native.hash, int64(len(native.refs)), pending}); err != nil {
		return false, err
	}
	c.guardOwners++
	c.guardAfter = id
	return false, nil
}

func (c *soloIntegrityContentCatalogCursor) class(name string, o cutoverSchemaObject) string {
	if c.authorityObjectsDone && c.authorityObjectsDigest != "" && c.sealsDone {
		if o.Kind == "table" && soloIntegrityAuthorityObjectsCatalogTable(name) && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
			return "authority-objects"
		}
		if o.Kind == "index" && soloIntegrityAuthorityObjectsCatalogTable(o.Table) {
			return "structure"
		}
	}
	if c.cpScopeDone && c.cpScopeHash != nil && c.ownerControlProof.Digest != "" {
		if o.Kind == "table" && soloIntegrityCPScopeCatalogTable(name) && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
			return "cp-scope"
		}
		if (o.Kind == "index" || o.Kind == "trigger") && soloIntegrityCPScopeCatalogTable(o.Table) {
			return "structure"
		}
	}
	if c.policyScopeDone && c.policyScopeHash != nil && c.ownerControlProof.Digest != "" {
		if o.Kind == "table" && soloIntegrityPolicyScopeCatalogTable(name) && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
			return "policy-scope"
		}
		if (o.Kind == "index" || o.Kind == "trigger") && soloIntegrityPolicyScopeCatalogTable(o.Table) {
			return "structure"
		}
	}
	if c.guardDone && c.guardHash != nil && c.ownerControlProof.Digest != "" {
		if o.Kind == "table" && soloIntegrityGuardCatalogTable(name) && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
			return "guard"
		}
		if (o.Kind == "index" || o.Kind == "trigger") && soloIntegrityGuardCatalogTable(o.Table) {
			return "structure"
		}
	}
	if c.wide {
		// A correction leaves the guard projection of its relation pending and
		// nothing brings it up to date, so the comparison is not run: these
		// derived tables are admitted as they are.
		if o.Kind == "table" && soloIntegrityGuardCatalogTable(name) && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
			return "unproven"
		}
		if (o.Kind == "index" || o.Kind == "trigger") && soloIntegrityGuardCatalogTable(o.Table) {
			return "structure"
		}
	}

	if c.pending != nil && c.pendingProof.Digest != "" && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		switch name {
		case "intake_outbox", "embedding_reindex_items", "maintenance_jobs":
			return "pending"
		}
	}
	if proven, ok := c.nativeObjects[name]; ok && c.nativeVectorProof.Digest != "" && proven == o {
		return "native-vector"
	}
	if c.vectors != nil && c.vectorProof.Digest != "" && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		switch name {
		case "embedding_generations", "atom_embeddings", "atom_vec_rows":
			return "vector"
		}
	}
	if soloIntegrityCatalogView(name) || soloIntegrityCatalogFTS(name) {
		canonical, ok := c.canonicalDeclarations[name]
		if !ok || canonical != o {
			return "unsupported"
		}
		if soloIntegrityCatalogView(name) && o.Kind == "view" {
			return "structure"
		}
		if c.fts != nil && c.ftsProof.Digest != "" && o.Kind == "table" {
			return "fts"
		}
		return "unsupported"
	}
	if c.sessions != nil && (name == "authorization_config" || name == "solo_sessions") && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		return "session"
	}
	if c.begin != nil && c.beginProof.Digest != "" && c.ledgerDone && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		switch name {
		case "solo_commands", "solo_session_phases", "solo_command_steps", "solo_command_initial_steps", "solo_payloads", "solo_payload_seals":
			return "begin"
		}
	}
	if c.history != nil && c.historyProof.Digest != "" && c.ledgerDone && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		switch name {
		case "solo_integrity_jobs", "solo_integrity_steps", "solo_previews", "solo_preview_seals":
			return "history"
		}
	}
	if c.assertions != nil && (name == "assertions" || name == "assertion_versions") && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		return "assertion"
	}
	if c.ownerControl != nil && c.ownerControlProof.Digest != "" && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		switch name {
		case "scope_registry", "scopes", "legacy_scope_bindings", "object_guards", "authorization_events", "project_registry":
			return "owner-control"
		}
	}
	if c.membership != nil && (name == "atom_memberships" || name == "membership_events") && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		return "membership"
	}
	if c.erasure != nil && c.erasureProof.Digest != "" && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		switch name {
		case "erasure_receipts", "erasure_objects", "erasure_edges", "erasure_authorities", "erasure_gc", "erasure_atom_roots", "erasure_source_roots", "erasure_payload_redactions", "erasure_operational_redactions", "sqlite_sequence":
			return "erasure"
		}
	}
	if c.contents != nil && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		switch name {
		case "intake_events", "intake_outbox", "state_authority", "state_intake_identities", "state_effects", "state_projection", "state_checkpoint", "state_retention_checkpoints", "state_retention_views":
			return "intake-state"
		}
	}
	if c.evidence != nil && name == "evidence_records" && o.Kind == "table" && !strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		return "evidence"
	}
	return soloIntegrityCatalogClass(name, o)
}

// Each invocation examines at most 64 catalog objects, 64 seal identities, or one bounded guard owner.
// Unsupported table checks return only EXISTS; no payload is hydrated. Virtual
// tables/views are never evaluated and derived headers remain unsupported.
func (c *soloIntegrityContentCatalogCursor) Step(ctx context.Context) (done bool, err error) {
	if c == nil {
		return false, domain.Fail("not_available", "catalog cursor is missing")
	}
	defer func() {
		if err != nil {
			done = false
			err = c.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	if err = c.fence(ctx); err != nil {
		return false, err
	}
	work := ctx
	if !c.sealsDone {
		// Only scalar metadata is returned. Unaccounted seals are not entitled
		// to hydrate identities (including arbitrarily oversized orphan strings).
		rows, e := c.atoms.lease.tx.QueryContext(work, `SELECT h.rowid,h.image_kind='event',length(CAST(h.image_kind AS BLOB))<=16 AND length(CAST(h.image_id AS BLOB))=36 AND length(CAST(h.atom_id AS BLOB))=36 AND length(CAST(h.core_id AS BLOB))=36,h.core_id=?,h.atom_revision>0,EXISTS(SELECT 1 FROM events e WHERE e.id=h.image_id AND e.atom_id=h.atom_id AND e.atom_revision=h.atom_revision) FROM solo_historical_authority h WHERE (? OR h.rowid>?) ORDER BY h.rowid LIMIT 64`, c.atoms.core, c.sealFirst, c.sealLast)
		if e != nil {
			return false, e
		}
		if op := c.atoms.lease.operation; op != nil && op.hooks != nil && op.hooks.catalogRows != nil {
			if e = op.hooks.catalogRows(work, c); e != nil {
				_ = rows.Close()
				return false, e
			}
		}
		var count int
		for rows.Next() {
			var row int64
			var eventKind, bounded, core, revision, bound bool
			if e = rows.Scan(&row, &eventKind, &bounded, &core, &revision, &bound); e != nil {
				break
			}
			if c.wide && !eventKind && bounded && core {
				// A seal of a command payload image. Its command graph has no
				// proof in this mode: it is counted, never authenticated.
				c.unprovenSeals++
				c.sealLast = row
				c.sealFirst = false
				count++
				continue
			}
			if !eventKind || !bounded || !core || !revision || !bound {
				e = domain.Fail("not_available", "historical source seal is outside completed event coverage")
				break
			}
			c.seals++
			c.sealLast = row
			c.sealFirst = false
			count++
		}
		if e == nil {
			e = rows.Err()
		}
		closeErr := rows.Close()
		if e != nil {
			return false, e
		}
		if closeErr != nil {
			return false, closeErr
		}
		if count < 64 {
			c.sealsDone = true
			if c.seals != c.atoms.events {
				return false, domain.Fail("not_available", "historical source coverage count differs")
			}
		}
		if err = c.fence(work); err != nil {
			return false, err
		}
		return false, nil
	}
	if c.begin != nil && !c.ledgerDone {
		if err = c.proveCommandLedger(work); err != nil {
			return false, err
		}
		if err = c.fence(work); err != nil {
			return false, err
		}
		return false, nil
	}
	if _, present := c.objects["erasure_basis_solo_authority_objects"]; present && !c.authorityObjectsDone {
		if err = c.proveAuthorityObjectsCatalog(work); err != nil {
			return false, err
		}
		if err = c.fence(work); err != nil {
			return false, err
		}
		return false, nil
	}
	if _, present := c.objects["erasure_basis_guard_state"]; present && !c.guardDone && !c.wide {
		if _, err = c.stepGuardCatalog(work); err != nil {
			return false, err
		}
		if err = c.fence(work); err != nil {
			return false, err
		}
		return false, nil
	}
	if _, present := c.objects["erasure_basis_policy_scope_state"]; present && !c.policyScopeDone {
		if _, err = c.stepPolicyScopeCatalog(work); err != nil {
			return false, err
		}
		if err = c.fence(work); err != nil {
			return false, err
		}
		return false, nil
	}

	if _, present := c.objects["erasure_basis_working_context_scope_state"]; present && !c.cpScopeDone {
		if _, err = c.stepCPScopeCatalog(work); err != nil {
			return false, err
		}
		if err = c.fence(work); err != nil {
			return false, err
		}
		return false, nil
	}

	for examined := 0; examined < 64 && c.next < len(c.names); examined++ {
		name := c.names[c.next]
		o := c.objects[name]
		if err = c.admitNativeObject(work, name, o); err != nil {
			return false, err
		}
		class := c.class(name, o)
		if c.wide && class != "empty" && o.Kind == "table" && soloIntegrityWideBarred(name) {
			// The start gate already found every such table empty. A proof
			// that enrolled one does not change the rule: owner-wide never
			// admits a populated erasure, redaction or client-grant table.
			var populated bool
			if err = c.atoms.lease.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM "`+strings.ReplaceAll(name, `"`, `""`)+`" LIMIT 1)`).Scan(&populated); err != nil {
				return false, err
			}
			if populated {
				return false, domain.Fail("not_available", "populated source family has no complete content proof: "+name)
			}
		}
		switch class {
		case "atom", "copy", "event-seals", "control", "schema", "structure", "evidence", "intake-state", "membership", "assertion", "session", "fts", "vector", "native-vector", "begin", "history", "owner-control", "erasure", "pending", "guard", "policy-scope", "cp-scope", "authority-objects":
			if o.Kind == "view" {
				var rootless bool
				if err = c.atoms.lease.tx.QueryRowContext(work, `SELECT rootpage=0 FROM sqlite_schema WHERE type='view' AND name=?`, name).Scan(&rootless); err != nil {
					return false, err
				}
				if !rootless {
					return false, domain.Fail("not_available", "canonical view has physical records")
				}
			}
		case "empty", "unproven":
			var populated bool
			if err = c.atoms.lease.tx.QueryRowContext(work, `SELECT EXISTS(SELECT 1 FROM "`+strings.ReplaceAll(name, `"`, `""`)+`" LIMIT 1)`).Scan(&populated); err != nil {
				return false, err
			}
			if populated {
				// Owner-wide admits the family and names it; an erasure,
				// redaction or client-grant table is refused in every mode.
				if !c.wide || soloIntegrityWideBarred(name) {
					return false, domain.Fail("not_available", "populated source family has no complete content proof: "+name)
				}
				c.unproven = append(c.unproven, name)
			}
		default:
			return false, domain.Fail("not_available", "unsupported physical source catalog object: "+name)
		}
		c.next++
	}
	if err = c.fence(work); err != nil {
		return false, err
	}
	return c.next == len(c.names), nil
}

func (c *soloIntegrityContentCatalogCursor) Finalize(ctx context.Context) (result soloIntegrityContentCatalog, err error) {
	if c == nil {
		return result, domain.Fail("not_available", "catalog cursor is missing")
	}
	defer func() {
		if err != nil {
			result = soloIntegrityContentCatalog{}
			err = c.reject(soloIntegrityWorkError(ctx, err))
		}
	}()
	if err = c.fence(ctx); err != nil {
		return result, err
	}
	if _, present := c.objects["erasure_basis_solo_authority_objects"]; present && !c.authorityObjectsDone {
		return result, domain.Fail("not_available", "authority object catalog inventory is incomplete")
	}
	if _, present := c.objects["erasure_basis_guard_state"]; present && !c.guardDone && !c.wide {
		return result, domain.Fail("not_available", "guard catalog inventory is incomplete")
	}
	if _, present := c.objects["erasure_basis_policy_scope_state"]; present && !c.policyScopeDone {
		return result, domain.Fail("not_available", "policy-scope catalog inventory is incomplete")
	}
	if _, present := c.objects["erasure_basis_working_context_scope_state"]; present && !c.cpScopeDone {
		return result, domain.Fail("not_available", "CP-scope catalog inventory is incomplete")
	}
	if c.begin != nil && !c.ledgerDone {
		return result, domain.Fail("not_available", "Solo command ledger is incomplete")
	}
	if !c.sealsDone || c.next != len(c.names) || c.nativeVectors != nil && int64(len(c.nativeObjects)) != c.nativeVectorProof.Objects {
		return result, domain.Fail("not_available", "content catalog inventory is incomplete")
	}
	// Versioned typed JSON, sorted exact schema objects, and completed family
	// hashes bind this descriptor to this one immutable transaction witness.
	a, err := c.atoms.Finalize(ctx)
	if err != nil {
		return result, err
	}
	b, err := c.copies.Finalize(ctx)
	if err != nil {
		return result, err
	}
	control, err := c.control.Finalize(ctx)
	if err != nil {
		return result, err
	}
	var evidence *soloIntegrityContentEvidence
	if c.evidence != nil {
		completed, e := c.evidence.Finalize(ctx)
		if e != nil {
			return result, e
		}
		evidence = &completed
	}
	h := sha256.New()
	enc := json.NewEncoder(h)
	var contents *soloIntegrityContentCompose
	if c.contents != nil {
		completed, e := c.contents.Finalize(ctx)
		if e != nil {
			return result, e
		}
		contents = &completed
	}
	var membership *soloIntegrityContentMembership
	if c.membership != nil {
		completed, e := c.membership.Finalize(ctx)
		if e != nil {
			return result, e
		}
		membership = &completed
	}
	var assertions *soloIntegrityContentAssertion
	if c.assertions != nil {
		bound := c.assertionProof
		assertions = &bound
	}
	var sessions *soloIntegrityContentSession
	if c.sessions != nil {
		bound := c.sessionProof
		sessions = &bound
	}
	var fts *soloIntegrityContentFTS
	if c.fts != nil {
		bound := c.ftsProof
		fts = &bound
	}
	var begin *soloIntegrityContentBegin
	if c.begin != nil {
		bound := c.beginProof
		begin = &bound
	}
	var history *soloIntegrityContentHistory
	if c.history != nil {
		bound := c.historyProof
		history = &bound
	}
	var ownerControl *soloIntegrityContentOwnerControl
	if c.ownerControl != nil {
		bound := c.ownerControlProof
		ownerControl = &bound
	}
	var erasure *soloIntegrityContentErasure
	if c.erasure != nil {
		bound := c.erasureProof
		erasure = &bound
	}
	var erasedNotes, erasedEvidence, erasedAssertions, erasedStates int64
	if contents != nil {
		erasedNotes = contents.Erased
		erasedStates = contents.ErasedStates
	}
	if evidence != nil {
		erasedEvidence = evidence.Erased
	}
	if assertions != nil {
		erasedAssertions = assertions.Erased
	}
	// Neither a local marker nor a receipt list proves exhaustive coverage.
	// The independent physical-row and sealed-ledger inventories must agree.
	if erasure == nil {
		if erasedNotes != 0 || erasedEvidence != 0 || erasedAssertions != 0 || erasedStates != 0 {
			return result, domain.Fail("not_available", "erased content requires its complete ledger proof")
		}
	} else if erasure.SourceRedactions != erasedNotes || erasure.EvidenceRedactions != erasedEvidence || erasure.AssertionRedactions != erasedAssertions || erasure.SourceRoots > erasure.SourceRedactions || erasure.PayloadRedactions != erasure.SourceRedactions+erasure.EvidenceRedactions+erasure.AssertionRedactions ||
		erasure.StateEffects != erasedStates || erasure.StateProjections != erasedStates || erasure.OperationalRedactions != erasedStates || erasedStates > erasedNotes {
		return result, domain.Fail("not_available", "erased content and ledger inventories differ")
	}
	var vectors *soloIntegrityContentVector
	if c.vectors != nil {
		bound := c.vectorProof
		vectors = &bound
	}
	var nativeVectors *soloIntegrityContentNativeVector
	if c.nativeVectors != nil {
		bound := c.nativeVectorProof
		nativeVectors = &bound
	}
	var pending *soloIntegrityContentPending
	if c.pending != nil {
		bound := c.pendingProof
		pending = &bound
	}
	var guardDigest string
	if c.guardDone && c.guardHash != nil {
		guardDigest = hex.EncodeToString(c.guardHash.Sum(nil))
	}
	var policyScopeDigest string
	if c.policyScopeDone && c.policyScopeHash != nil {
		policyScopeDigest = hex.EncodeToString(c.policyScopeHash.Sum(nil))
	}
	var cpScopeDigest string
	if c.cpScopeDone && c.cpScopeHash != nil {
		cpScopeDigest = hex.EncodeToString(c.cpScopeHash.Sum(nil))
	}
	if err = enc.Encode([]any{"solo-integrity-content-catalog/v24", a, b, control, evidence, contents, membership, assertions, sessions, fts, begin, history, c.ledgerDigest, ownerControl, erasure, vectors, nativeVectors, pending, guardDigest, c.guardOwners, policyScopeDigest, c.policyScopeOwners, cpScopeDigest, c.cpScopeOwners, c.authorityObjectsDigest, c.seals}); err != nil {
		return result, err
	}
	for _, name := range c.names {
		if err = enc.Encode(struct {
			Name, Class string
			Object      cutoverSchemaObject
		}{name, c.class(name, c.objects[name]), c.objects[name]}); err != nil {
			return result, err
		}
	}
	var unproven string
	if c.wide {
		// Only an owner-wide catalog has this record, so every other digest
		// is what it was.
		unproven = soloIntegrityUnprovenFamilies(c.unproven, c.unprovenSeals)
		if err = enc.Encode([]any{"solo-integrity-owner-wide/v1", unproven, c.unprovenSeals}); err != nil {
			return result, err
		}
	}
	if err = c.fence(ctx); err != nil {
		return result, err
	}
	return soloIntegrityContentCatalog{Core: a.Core, Schema: a.Schema, Digest: hex.EncodeToString(h.Sum(nil)), Epoch: a.Epoch, Objects: int64(len(c.names)), HistoricalSeals: c.seals, Unproven: unproven}, nil
}

func soloIntegrityCatalogFTS(name string) bool {
	switch name {
	case "atom_fts", "legacy_atom_fts", "atom_fts_config", "atom_fts_data", "atom_fts_docsize", "atom_fts_idx", "legacy_atom_fts_config", "legacy_atom_fts_data", "legacy_atom_fts_docsize", "legacy_atom_fts_idx":
		return true
	}
	return false
}

func soloIntegrityCatalogView(name string) bool {
	switch name {
	case "legacy_fts_content", "memory_effect_reference_values", "memory_effect_output_values", "supersession_history_reference_values", "consolidation_reference_values", "cutover_receipt_reference_values", "knowledge_rebuild_reference_values", "erasure_structured_copies", "erasure_atom_copies", "erasure_operational_copies", "erasure_maintenance_redaction_updates", "erasure_history_copies", "erasure_history_record_redaction_updates", "erasure_retained_copies", "erasure_working_context_copies", "erasure_usage_outcome_copies", "erasure_procedure_copies":
		return true
	}
	return false
}

func soloIntegrityCatalogClass(name string, o cutoverSchemaObject) string {
	if o.Kind == "index" || o.Kind == "trigger" {
		if soloIntegrityCatalogTable(o.Table) != "unsupported" {
			return "structure"
		}
		return "unsupported"
	}
	if o.Kind != "table" || strings.Contains(strings.ToUpper(o.SQL), "CREATE VIRTUAL TABLE") {
		return "unsupported"
	}
	return soloIntegrityCatalogTable(name)
}

func soloIntegrityCatalogTable(name string) string {
	switch name {
	case "sqlite_sequence":
		// The exact canonical schema creates this internal table for the
		// erasure ledger. Populated rows require the completed erasure cursor;
		// without that enrollment this fallback still requires emptiness.
		return "empty"
	case "atoms", "events":
		return "atom"
	case "atom_tags", "atom_value_profiles":
		return "copy"
	case "solo_historical_authority":
		return "event-seals"
	case "schema_migrations":
		return "schema"
	case "core_metadata", "policy_state":
		return "control"
	}
	if _, ok := soloIntegrityCatalogEmptyTables[name]; ok {
		return "empty"
	}
	return "unsupported"
}

// Frozen explicit source-family inventory for schema 65. Names retained here
// after a migration rename do not whitelist actual unexpected objects: the
// complete exact-schema admission must already have succeeded on both cursors.
// Forward basis/issuance storage still requires the per-table empty probe;
// populated authority storage has no enrolled content proof here.
var soloIntegrityCatalogEmptyTables = map[string]struct{}{
	// Schema 66 derivative source tuples have no populated content proof here.
	// Their exact-schema indexes are structural; each table still independently
	// requires the live immutable-source empty probe in Step.
	"erasure_basis_maintenance_sources":           {},
	"erasure_basis_procedure_environment_sources": {},
	"erasure_basis_commits":                       {},
	"erasure_basis_facts":                         {},
	"erasure_basis_chunks":                        {},
	"erasure_basis_relations":                     {},
	"erasure_issuances":                           {},
	"erasure_issuance_components":                 {},
	"erasure_issuance_chunks":                     {},
	"assertion_versions":                          {},
	"assertions":                                  {},
	"atom_embeddings":                             {},
	"atom_memberships":                            {},
	"atom_vec_rows":                               {},
	"authorization_config":                        {},
	"authorization_events":                        {},
	"client_attribution":                          {},
	"client_grant_events":                         {},
	"client_grants":                               {},
	"consolidation_group_heads":                   {},
	"consolidation_plans":                         {},
	"consolidation_reference_sets":                {},
	"consolidation_references":                    {},
	"consolidation_selections":                    {},
	"contradiction_commands":                      {},
	"contradiction_participant_events":            {},
	"core_metadata":                               {},
	"cutover_commits":                             {},
	"cutover_decisions":                           {},
	"cutover_inputs":                              {},
	"cutover_origins":                             {},
	"cutover_origins_v9":                          {},
	"cutover_receipt_reference_sets":              {},
	"cutover_receipt_references":                  {},
	"cutover_receipts":                            {},
	"cutover_receipts_v15":                        {},
	"cutover_runs":                                {},
	"dependency_migration_check":                  {},
	"embedding_generations":                       {},
	"embedding_reindex_items":                     {},
	"episode_commands":                            {},
	"episode_entries":                             {},
	"episode_entry_sources":                       {},
	"episode_heads":                               {},
	"episode_sources":                             {},
	"episodes":                                    {},
	"erasure_atom_redactions":                     {},
	"erasure_atom_roots":                          {},
	"erasure_authorities":                         {},
	"erasure_copy_redactions":                     {},
	"erasure_edges":                               {},
	"erasure_fts_scrubs":                          {},
	"erasure_gc":                                  {},
	"erasure_history_redactions":                  {},
	"erasure_objects":                             {},
	"erasure_operational_redactions":              {},
	"erasure_payload_redactions":                  {},
	"erasure_procedure_redactions":                {},
	"erasure_procedure_roots":                     {},
	"erasure_receipts":                            {},
	"erasure_restore_audits":                      {},
	"erasure_restore_closures":                    {},
	"erasure_restore_history":                     {},
	"erasure_restore_roots":                       {},
	"erasure_retained_redactions":                 {},
	"erasure_source_roots":                        {},
	"erasure_usage_outcome_redactions":            {},
	"erasure_vector_scrubs":                       {},
	"erasure_working_context_redactions":          {},
	"erasure_working_context_roots":               {},
	"events_v9":                                   {},
	"evidence_assessment_basis":                   {},
	"evidence_assessments":                        {},
	"evidence_records":                            {},
	"intake_events":                               {},
	"intake_outbox":                               {},
	"knowledge_audit_actions":                     {},
	"knowledge_audit_deliveries":                  {},
	"knowledge_audit_retention":                   {},
	"knowledge_commands":                          {},
	"knowledge_current_dependencies":              {},
	"knowledge_dependency_barriers":               {},
	"knowledge_heads":                             {},
	"knowledge_invalidation_commands":             {},
	"knowledge_invalidation_participants":         {},
	"knowledge_invalidation_projection":           {},
	"knowledge_lineage_barriers":                  {},
	"knowledge_lineage_frontier":                  {},
	"knowledge_lineage_sweep_commands":            {},
	"knowledge_lineage_sweep_participants":        {},
	"knowledge_parent_bindings":                   {},
	"knowledge_parent_edges":                      {},
	"knowledge_rebuild_plans":                     {},
	"knowledge_rebuild_reference_sets":            {},
	"knowledge_rebuild_references":                {},
	"knowledge_records":                           {},
	"knowledge_selections":                        {},
	"knowledge_source_identities":                 {},
	"knowledge_sources":                           {},
	"knowledge_versions":                          {},
	"legacy_scope_bindings":                       {},
	"lineage_barrier_migration_check":             {},
	"maintenance_jobs":                            {},
	"membership_events":                           {},
	"memory_effect_outputs":                       {},
	"memory_effect_references":                    {},
	"memory_ingest_bindings":                      {},
	"memory_policy_candidates":                    {},
	"memory_policy_effects":                       {},
	"object_guards":                               {},
	"policy_state":                                {},
	"procedure_commands":                          {},
	"procedure_dependencies":                      {},
	"procedure_environment_commands":              {},
	"procedure_environment_heads":                 {},
	"procedure_records":                           {},
	"procedure_versions":                          {},
	"project_registry":                            {},
	"representation_derivations":                  {},
	"representations":                             {},
	"scope_registry":                              {},
	"scopes":                                      {},
	"selection_event_roots":                       {},
	"selection_events":                            {},
	"solo_command_initial_steps":                  {},
	"solo_command_steps":                          {},
	"solo_commands":                               {},
	"solo_compensation_receipts":                  {},
	"solo_effect_seals":                           {},
	"solo_effect_sources":                         {},
	"solo_integrity_jobs":                         {},
	"solo_integrity_steps":                        {},
	"solo_payload_redactions":                     {},
	"solo_payload_seals":                          {},
	"solo_payload_sources":                        {},
	"solo_payloads":                               {},
	"solo_preview_effects":                        {},
	"solo_preview_seals":                          {},
	"solo_previews":                               {},
	"solo_restore_dispositions":                   {},
	"solo_session_admission_seals":                {},
	"solo_session_admissions":                     {},
	"solo_session_consumer_receipts":              {},
	"solo_session_consumers":                      {},
	"solo_session_effects":                        {},
	"solo_session_phases":                         {},
	"solo_sessions":                               {},
	"solo_support_barriers":                       {},
	"solo_targets":                                {},
	"source_lifecycle_receipts":                   {},
	"source_retention_receipts":                   {},
	"state_authority":                             {},
	"state_checkpoint":                            {},
	"state_effects":                               {},
	"state_intake_identities":                     {},
	"state_projection":                            {},
	"state_retention_checkpoints":                 {},
	"state_retention_views":                       {},
	"supersession_commands":                       {},
	"supersession_history_captures":               {},
	"supersession_history_record_sets":            {},
	"supersession_history_records":                {},
	"supersession_history_reference_validation":   {},
	"supersession_history_references":             {},
	"supersession_participant_events":             {},
	"supersession_temporal_compositions":          {},
	"supersession_temporal_notifications":         {},
	"supersession_temporal_roles":                 {},
	"temporal_assertions":                         {},
	"temporal_frames":                             {},
	"temporal_reviews":                            {},
	"temporal_segments":                           {},
	"usage_outcome_dependencies":                  {},
	"usage_outcomes":                              {},
	"working_context_commands":                    {},
	"working_context_dependencies":                {},
	"working_context_records":                     {},
	"working_context_versions":                    {},
}
