package api

import (
	"context"
	"encoding/json"
	"strings"
	"sync"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// SoloOperationsConfiguration is trusted local composition, never request data.
// Binding must remain stable across reconnects of the same local client.
type SoloOperationsConfiguration struct {
	Binding string
	// RequireIntegritySession makes a packaged server require a delivered
	// session.begin in this process before integrity operations. Direct local
	// compositions can still explicitly select their own Store session.
	RequireIntegritySession bool
}

type soloOperationsComposition struct {
	binding                 string
	requireIntegritySession bool
	begun                   sync.Map // soloIntegritySessionKey -> delivered begin; process-local only
}

type soloIntegritySessionKey struct{ principal, project string }

type soloIntegritySessionSelector interface {
	ConfigureSoloIntegrityDeliverySession(principal, binding, project, session string) error
}

type soloSessionRepository interface {
	DeliverSoloSessionBegin(context.Context, string, string, scopepolicy.Selector, string, domain.SoloSessionBeginArguments, scopepolicy.Admission, func(context.Context, domain.SoloSessionReceipt) error) error
	DeliverSoloSessionSeal(context.Context, string, string, scopepolicy.Selector, string, domain.SoloSessionSealArguments, scopepolicy.Admission, func(context.Context, domain.SoloSealReceipt) error) error
	DeliverSoloCorrect(context.Context, string, string, scopepolicy.Selector, string, string, domain.SoloCorrectArguments, func(context.Context, string) error, scopepolicy.Admission, func(context.Context, domain.SoloCorrectReceipt) error) error
}

type soloClientSessionRepository interface {
	DeliverSoloClientSessionBegin(context.Context, string, scopepolicy.Selector, string, domain.SoloSessionBeginArguments, scopepolicy.Admission, func(context.Context, domain.SoloSessionReceipt) error) error
	DeliverSoloClientSessionSeal(context.Context, string, scopepolicy.Selector, string, domain.SoloSessionSealArguments, scopepolicy.Admission, func(context.Context, domain.SoloSealReceipt) error) error
	DeliverSoloClientCorrect(context.Context, string, scopepolicy.Selector, string, string, domain.SoloCorrectArguments, scopepolicy.Admission, func(context.Context, domain.SoloCorrectReceipt) error) error
}

// ConfigureSoloOperations enables the implemented Solo delivery surface.
// Unsupported recovery operations still fail closed.
func (s *AuthorizedService) ConfigureSoloOperations(config SoloOperationsConfiguration) error {
	if s == nil || !scopepolicy.Text(config.Binding) || len(config.Binding) > 128 {
		return domain.Invalid("a bounded trusted Solo binding is required")
	}
	if _, ok := s.repo.(soloSessionRepository); !ok {
		return domain.Fail("not_available", "Solo session repository is unavailable")
	}
	if s.solo != nil {
		if s.solo.binding != config.Binding || s.solo.requireIntegritySession != config.RequireIntegritySession {
			return domain.Fail("conflict", "Solo local binding is already configured")
		}
		return nil
	}
	s.solo = &soloOperationsComposition{binding: config.Binding, requireIntegritySession: config.RequireIntegritySession}
	return nil
}

func soloPublish(ctx context.Context, value any, current func(context.Context) error, sink func(context.Context, []byte) error) error {
	if err := erasureContext(ctx); err != nil {
		return err
	}
	if err := current(ctx); err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > domain.SoloOperationsMaxBytes {
		return domain.Invalid("Solo receipt exceeds bounded publication envelope")
	}
	if err = erasureContext(ctx); err != nil {
		return err
	}
	if err = current(ctx); err != nil {
		return err
	}
	return sink(ctx, raw)
}

// DeliverSoloOperation passes the actual publication sink to Store. The sink
// must publish atomically within its context deadline and cannot reenter Store.
// JSON identities never substitute for the authenticator or configured binding.
func (s *AuthorizedService) DeliverSoloOperation(ctx context.Context, raw []byte, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a Solo publication sink is required")
	}
	if s == nil || s.solo == nil {
		return domain.Fail("not_available", "Solo operations are not configured")
	}
	// No vector of search by meaning commits while a Solo operation runs:
	// integrity start, for one, refuses any commit of another connection
	// before its job exists.
	resume, err := s.meaning.pause(ctx)
	if err != nil {
		return err
	}
	defer resume()
	parsed, err := ParseSoloOperation(raw)
	if err != nil {
		return err
	}
	principal, err := s.principal(ctx)
	if err != nil {
		return err
	}
	if s.solo.requireIntegritySession && strings.HasPrefix(parsed.Request.Operation, "integrity.") {
		if _, ok := s.solo.begun.Load(soloIntegritySessionKey{principal, parsed.Request.Selector.CurrentProject}); !ok {
			return domain.Fail("not_available", "integrity requires session.begin in this server run")
		}
	}
	current := func(work context.Context) error {
		if e := erasureContext(ctx); e != nil {
			return e
		}
		p, e := s.principal(work)
		if e != nil {
			return e
		}
		if p != principal {
			return domain.Fail("policy_rejected", "Solo authenticated identity changed")
		}
		return erasureContext(work)
	}
	if handled, err := s.deliverSoloEvidenceAssessment(ctx, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloTemporal(ctx, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloKnowledge(ctx, principal, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloInspection(ctx, principal, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloIntegrity(ctx, principal, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloRestore(ctx, principal, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloSnapshot(ctx, principal, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloRebuild(ctx, principal, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloWithdrawal(ctx, principal, parsed, current, sink); handled {
		return err
	}
	repo, ok := s.repo.(soloSessionRepository)
	if !ok {
		return domain.Fail("not_available", "Solo session repository is unavailable")
	}
	r := parsed.Request
	switch args := parsed.Arguments.(type) {
	case domain.SoloSessionBeginArguments:
		var began string
		err := repo.DeliverSoloSessionBegin(ctx, principal, s.solo.binding, r.Selector, r.CommandID, args, s.admitFinal, func(work context.Context, receipt domain.SoloSessionReceipt) error {
			if e := soloPublish(work, receipt, current, sink); e != nil {
				return e
			}
			began = receipt.SessionID
			return nil
		})
		// The latest delivered begin, including a replay of an older one,
		// selects the session integrity delivery runs under. It is configured
		// after, never inside, the sink,
		// which must not reenter the Store. A failure leaves integrity fail closed.
		if h := soloSessionOf(ctx); err == nil && h != nil && began != "" {
			// The connection's own writes are enrolled in this session
			// (solo_write_session.go).
			h.begun(principal, r.Selector.CurrentProject, began)
		}
		if selector, ok := s.repo.(soloIntegritySessionSelector); err == nil && ok && began != "" {
			if err := selector.ConfigureSoloIntegrityDeliverySession(principal, s.solo.binding, r.Selector.CurrentProject, began); err == nil {
				s.solo.begun.Store(soloIntegritySessionKey{principal, r.Selector.CurrentProject}, began)
			} else {
				s.solo.begun.Delete(soloIntegritySessionKey{principal, r.Selector.CurrentProject})
			}
		}
		return err
	case domain.SoloSessionSealArguments:
		return repo.DeliverSoloSessionSeal(ctx, principal, s.solo.binding, r.Selector, r.CommandID, args, s.admitFinal, func(work context.Context, receipt domain.SoloSealReceipt) error {
			return soloPublish(work, receipt, current, sink)
		})
	case domain.SoloCorrectArguments:
		owner := func(work context.Context, expected string) error {
			if expected != principal {
				return domain.Fail("policy_rejected", "Solo owner identity changed")
			}
			if e := current(work); e != nil {
				return e
			}
			_, e := s.erasureOwner(work, ctx, principal)
			return e
		}
		return repo.DeliverSoloCorrect(ctx, principal, s.solo.binding, r.Selector, r.CommandID, r.SessionID, args, owner, s.admitFinal, func(work context.Context, receipt domain.SoloCorrectReceipt) error {
			return soloPublish(work, receipt, current, sink)
		})
	default:
		return domain.Fail("not_available", "Solo operation is not implemented")
	}
}

// Remote operations use only the trusted credential provider. A read/intake
// credential does not gain operations authority through this adapter.
func (s *ClientService) DeliverSoloOperation(ctx context.Context, raw []byte, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a Solo publication sink is required")
	}
	if err := erasureContext(ctx); err != nil {
		return err
	}
	parsed, err := ParseSoloOperation(raw)
	if err != nil {
		return err
	}
	token, err := s.token(ctx)
	if err != nil {
		return err
	}
	current := func(work context.Context) error {
		if e := erasureContext(ctx); e != nil {
			return e
		}
		t, e := s.token(work)
		if e != nil {
			return e
		}
		if t != token {
			return domain.Fail("policy_rejected", "Solo client credential changed")
		}
		return erasureContext(work)
	}
	if handled, err := s.deliverSoloEvidenceAssessment(parsed); handled {
		return err
	}
	if handled, err := s.deliverSoloTemporal(parsed); handled {
		return err
	}
	if handled, err := s.deliverSoloKnowledge(ctx, token, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloInspection(ctx, token, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloIntegrity(ctx, token, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloRestore(ctx, token, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloSnapshot(ctx, token, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloRebuild(ctx, token, parsed, current, sink); handled {
		return err
	}
	if handled, err := s.deliverSoloWithdrawal(ctx, token, parsed, current, sink); handled {
		return err
	}
	repo, ok := s.repo.(soloClientSessionRepository)
	if !ok {
		return domain.Fail("not_available", "Solo client session repository is unavailable")
	}
	admit := (&AuthorizedService{policy: s.policy}).admitFinal
	r := parsed.Request
	switch args := parsed.Arguments.(type) {
	case domain.SoloSessionBeginArguments:
		return repo.DeliverSoloClientSessionBegin(ctx, token, r.Selector, r.CommandID, args, admit, func(work context.Context, receipt domain.SoloSessionReceipt) error {
			return soloPublish(work, receipt, current, sink)
		})
	case domain.SoloSessionSealArguments:
		return repo.DeliverSoloClientSessionSeal(ctx, token, r.Selector, r.CommandID, args, admit, func(work context.Context, receipt domain.SoloSealReceipt) error {
			return soloPublish(work, receipt, current, sink)
		})
	case domain.SoloCorrectArguments:
		return repo.DeliverSoloClientCorrect(ctx, token, r.Selector, r.CommandID, r.SessionID, args, admit, func(work context.Context, receipt domain.SoloCorrectReceipt) error {
			return soloPublish(work, receipt, current, sink)
		})
	default:
		return domain.Fail("not_available", "Solo operation is not implemented")
	}
}
