package store

import (
	"context"
	"encoding/json"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// DeliverProcedureEnvironment requires trusted owner admission and retains the
// authority reservation through synchronous publication and acknowledgement.
// Sinks honor their deadline, cannot reenter Store or retain payloads for later use.
func (s *Store) DeliverProcedureEnvironment(ctx context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureEnvironmentAdvance, admit scopepolicy.Admission, owner func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	if owner == nil || sink == nil {
		return domain.Invalid("trusted environment owner and publication sink are required")
	}
	_, err := s.advanceProcedureEnvironmentPublished(ctx, actor, selector, request, admit, owner, func(work context.Context, receipt procedureEnvironmentReceipt) error {
		return procedureEncode(work, struct {
			Receipt procedureEnvironmentReceipt `json:"receipt"`
		}{receipt}, sink)
	})
	return err
}

// DeliverProcedureProposal requires trusted admission and authority callbacks.
// Sinks are synchronous, honor their deadline, cannot reenter Store and must not
// retain content for later publication outside the authority reservation.
func (s *Store) DeliverProcedureProposal(ctx context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureProposal, admit scopepolicy.Admission, authorize func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	return s.deliverProcedureProposal(ctx, actor, selector, request, admit, authorize, sink)
}

// DeliverProcedureDecision requires trusted owner authority for every transition.
func (s *Store) DeliverProcedureDecision(ctx context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureDecision, admit scopepolicy.Admission, owner func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	return s.deliverProcedureDecision(ctx, actor, selector, request, admit, owner, sink)
}

// DeliverProcedure reads an exact revision under the synchronous publication fence.
// Approval and current source/environment applicability remain distinct.
func (s *Store) DeliverProcedure(ctx context.Context, actor string, selector *scopepolicy.Selector, id string, revision int, authorize func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	return s.deliverProcedure(ctx, actor, selector, id, revision, authorize, sink)
}

func procedureAuthority(parent context.Context, actor string, authority func(context.Context, string) error) func(context.Context) error {
	return func(work context.Context) error {
		if err := supersessionContextCurrent(parent); err != nil {
			return err
		}
		if err := supersessionContextCurrent(work); err != nil {
			return err
		}
		if authority != nil {
			if err := authority(work, actor); err != nil {
				return err
			}
		}
		if err := supersessionContextCurrent(parent); err != nil {
			return err
		}
		return supersessionContextCurrent(work)
	}
}

// The caller retains the erasure/authority reservation through this whole call.
func (s *Store) procedurePublish(a *selectionEventAccess, tx *leaseTransaction, authorize func(context.Context) error, operation string, publish func(context.Context) error) error {
	// Closing the SQL lease cancels its work context, not the issued authority.
	// Publication needs a fresh timer bounded by that same original expiry.
	work, cancel := context.WithDeadline(tx.parent, a.access.expires)
	defer cancel()
	a.ctx = work
	if err := knowledgeFault("procedure_" + operation + "_before_publication"); err != nil {
		return err
	}
	check := func() error {
		if err := authorize(a.ctx); err != nil {
			return err
		}
		return a.access.current(a.ctx, s.db, tx)
	}
	if err := check(); err != nil {
		return err
	}
	if err := publish(a.ctx); err != nil {
		return tx.contextError(err)
	}
	return check()
}

func procedureEncode(work context.Context, value any, sink func(context.Context, []byte) error) error {
	payload, err := json.Marshal(value)
	if err != nil || len(payload) > domain.MaxKnowledgeOutput {
		return knowledgeSaturated()
	}
	return sink(work, payload)
}

func (s *Store) deliverProcedureProposal(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureProposal, admit scopepolicy.Admission, authorize func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	if authorize == nil || sink == nil {
		return domain.Invalid("trusted procedure authority and publication sink are required")
	}
	_, err := s.saveProcedurePublished(parent, actor, selector, request, admit, authorize, func(work context.Context, receipt procedureReceipt) error {
		return procedureEncode(work, struct {
			Receipt procedureReceipt `json:"receipt"`
		}{receipt}, sink)
	})
	return err
}

func (s *Store) deliverProcedureDecision(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureDecision, admit scopepolicy.Admission, owner func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	if owner == nil || sink == nil {
		return domain.Invalid("trusted procedure owner and publication sink are required")
	}
	_, err := s.decideProcedurePublished(parent, actor, selector, request, admit, owner, func(work context.Context, receipt procedureReceipt) error {
		return procedureEncode(work, struct {
			Receipt procedureReceipt `json:"receipt"`
		}{receipt}, sink)
	})
	return err
}

func (s *Store) deliverProcedure(parent context.Context, actor string, selector *scopepolicy.Selector, id string, revision int, authorize func(context.Context, string) error, sink func(context.Context, []byte) error) error {
	if authorize == nil || sink == nil {
		return domain.Invalid("trusted procedure authority and publication sink are required")
	}
	_, err := s.getProcedurePublished(parent, actor, selector, id, revision, authorize, func(work context.Context, view procedureView) error {
		return procedureEncode(work, struct {
			Procedure procedureView `json:"procedure"`
		}{view}, sink)
	})
	return err
}
