package api

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// A repository must retain its authority/erasure reservation through the
// synchronous sink and acknowledgement. Returning a value for later transport
// publication does not implement this contract.
type procedureProposalDeliveryRepository interface {
	DeliverProcedureProposal(context.Context, string, *scopepolicy.Selector, domain.ProcedureProposal, scopepolicy.Admission, func(context.Context, string) error, func(context.Context, []byte) error) error
}

type procedureDecisionDeliveryRepository interface {
	DeliverProcedureDecision(context.Context, string, *scopepolicy.Selector, domain.ProcedureDecision, scopepolicy.Admission, func(context.Context, string) error, func(context.Context, []byte) error) error
}

type procedureEnvironmentDeliveryRepository interface {
	DeliverProcedureEnvironment(context.Context, string, *scopepolicy.Selector, domain.ProcedureEnvironmentAdvance, scopepolicy.Admission, func(context.Context, string) error, func(context.Context, []byte) error) error
}

type procedureDeliveryRepository interface {
	DeliverProcedure(context.Context, string, *scopepolicy.Selector, string, int, func(context.Context, string) error, func(context.Context, []byte) error) error
}

func (s *AuthorizedService) procedureAuthority(work, caller context.Context, expected string, owner bool) (string, error) {
	current := func() error {
		for _, ctx := range []context.Context{caller, work} {
			if err := ctx.Err(); err != nil {
				return err
			}
			if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
				return context.DeadlineExceeded
			}
		}
		return nil
	}
	if err := current(); err != nil {
		return "", err
	}
	actor, err := s.auth.Principal(work)
	if e := current(); e != nil {
		return "", e
	}
	if err != nil || !scopepolicy.Text(actor) || expected != "" && actor != expected {
		return "", domain.Fail("policy_rejected", "authenticated procedure identity is required")
	}
	if owner {
		allowed, err := s.auth.Owner(work)
		if e := current(); e != nil {
			return "", e
		}
		if err != nil || !allowed {
			return "", domain.Fail("policy_rejected", "authenticated procedure owner authority is required")
		}
	}
	return actor, nil
}

func (s *AuthorizedService) procedureCallbacks(ctx context.Context, actor string, owner bool) (scopepolicy.Admission, func(context.Context, string) error) {
	authorize := func(work context.Context, expected string) error {
		if expected != actor {
			return domain.Fail("policy_rejected", "procedure identity changed")
		}
		_, err := s.procedureAuthority(work, ctx, actor, owner)
		return err
	}
	admit := func(work context.Context, candidate json.RawMessage) error {
		if err := authorize(work, actor); err != nil {
			return err
		}
		if err := s.admitFinal(work, candidate); err != nil {
			return err
		}
		return authorize(work, actor)
	}
	return admit, authorize
}

func (s *AuthorizedService) procedureSink(actor string, authorize func(context.Context, string) error, sink func(context.Context, []byte) error) func(context.Context, []byte) error {
	return func(work context.Context, payload []byte) error {
		if err := authorize(work, actor); err != nil {
			return err
		}
		if len(payload) > domain.MaxKnowledgeOutput {
			return domain.Fail("not_available", "procedure publication exceeds its output budget")
		}
		if err := sink(work, payload); err != nil {
			return err
		}
		return authorize(work, actor)
	}
}

func (s *AuthorizedService) DeliverProcedureProposal(ctx context.Context, selector *scopepolicy.Selector, request domain.ProcedureProposal, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a procedure publication sink is required")
	}
	actor, err := s.procedureAuthority(ctx, ctx, "", false)
	if err != nil {
		return err
	}
	request, err = domain.NormalizeProcedureProposal(request)
	if err != nil {
		return err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector    `json:"selector"`
		Request  domain.ProcedureProposal `json:"request"`
	}{selector, request}); err != nil {
		return err
	}
	admit, authorize := s.procedureCallbacks(ctx, actor, false)
	if err = authorize(ctx, actor); err != nil {
		return err
	}
	repo, ok := s.repo.(procedureProposalDeliveryRepository)
	if !ok {
		return domain.Fail("not_available", "procedure proposal delivery is unavailable")
	}
	if err = repo.DeliverProcedureProposal(ctx, actor, selector, request, admit, authorize, s.procedureSink(actor, authorize, sink)); err != nil {
		return err
	}
	return authorize(ctx, actor)
}

func (s *AuthorizedService) DeliverProcedureDecision(ctx context.Context, selector *scopepolicy.Selector, request domain.ProcedureDecision, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a procedure publication sink is required")
	}
	actor, err := s.procedureAuthority(ctx, ctx, "", true)
	if err != nil {
		return err
	}
	request, err = domain.NormalizeProcedureDecision(request)
	if err != nil {
		return err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector    `json:"selector"`
		Request  domain.ProcedureDecision `json:"request"`
	}{selector, request}); err != nil {
		return err
	}
	admit, authorize := s.procedureCallbacks(ctx, actor, true)
	if err = authorize(ctx, actor); err != nil {
		return err
	}
	repo, ok := s.repo.(procedureDecisionDeliveryRepository)
	if !ok {
		return domain.Fail("not_available", "procedure decision delivery is unavailable")
	}
	if err = repo.DeliverProcedureDecision(ctx, actor, selector, request, admit, authorize, s.procedureSink(actor, authorize, sink)); err != nil {
		return err
	}
	return authorize(ctx, actor)
}

func (s *AuthorizedService) DeliverProcedure(ctx context.Context, selector *scopepolicy.Selector, id string, revision int, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a procedure publication sink is required")
	}
	actor, err := s.procedureAuthority(ctx, ctx, "", false)
	if err != nil {
		return err
	}
	if domain.ValidateID(id) != nil || revision < 1 || revision > 32 {
		return domain.Invalid("invalid exact procedure revision")
	}
	_, authorize := s.procedureCallbacks(ctx, actor, false)
	repo, ok := s.repo.(procedureDeliveryRepository)
	if !ok {
		return domain.Fail("not_available", "procedure delivery is unavailable")
	}
	if err = repo.DeliverProcedure(ctx, actor, selector, id, revision, authorize, s.procedureSink(actor, authorize, sink)); err != nil {
		return err
	}
	return authorize(ctx, actor)
}

func (s *AuthorizedService) DeliverProcedureEnvironment(ctx context.Context, selector *scopepolicy.Selector, request domain.ProcedureEnvironmentAdvance, sink func(context.Context, []byte) error) error {
	if sink == nil {
		return domain.Invalid("a procedure publication sink is required")
	}
	actor, err := s.procedureAuthority(ctx, ctx, "", true)
	if err != nil {
		return err
	}
	request, err = domain.NormalizeProcedureEnvironmentAdvance(request)
	if err != nil {
		return err
	}
	if err = s.admit(ctx, struct {
		Selector *scopepolicy.Selector              `json:"selector"`
		Request  domain.ProcedureEnvironmentAdvance `json:"request"`
	}{selector, request}); err != nil {
		return err
	}
	admit, authorize := s.procedureCallbacks(ctx, actor, true)
	if err = authorize(ctx, actor); err != nil {
		return err
	}
	repo, ok := s.repo.(procedureEnvironmentDeliveryRepository)
	if !ok {
		return domain.Fail("not_available", "procedure environment delivery is unavailable")
	}
	if err = repo.DeliverProcedureEnvironment(ctx, actor, selector, request, admit, authorize, s.procedureSink(actor, authorize, sink)); err != nil {
		return err
	}
	return authorize(ctx, actor)
}
