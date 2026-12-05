package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const maxProcedureEnvironmentProjects = 1024
const maxProcedureEnvironmentCommands = 100000

type procedureEnvironmentReceipt struct {
	Version     int                         `json:"version"`
	CommandID   string                      `json:"command_id"`
	Environment domain.ProcedureEnvironment `json:"environment"`
	RecordedAt  time.Time                   `json:"recorded_at"`
}

func procedureEnvironmentUnavailable() error {
	return domain.Fail("not_found", "procedure environment is unavailable")
}

// This synthetic object is scoped solely by the registered project. It cannot
// override a stored object's distinct restrictions in the same identity space.
func (s *Store) procedureEnvironmentAuthority(ctx context.Context, tx *sql.Tx, actor string, selector *scopepolicy.Selector, project, operation string) (*authorizedAccess, error) {
	snapshot, err := s.provenanceBaseSnapshot(ctx, tx)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal([]string{"quipu.procedure-environment/1", project})
	h := knowledgeHash(raw)
	id := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	members, _ := json.Marshal([]string{project})
	object, err := provenanceObject(id, string(members))
	if err != nil {
		return nil, err
	}
	if prior, ok := snapshot.Objects[id]; ok && temporalFingerprint(prior) != temporalFingerprint(object) {
		return nil, procedureEnvironmentUnavailable()
	}
	snapshot.Objects[id] = object
	decision, err := snapshot.Resolve(actor, selector, operation, time.Now().UTC())
	if err != nil || !episodePermitted(snapshot, decision, object) {
		return nil, procedureEnvironmentUnavailable()
	}
	return &authorizedAccess{store: s, decision: decision}, nil
}

func loadProcedureEnvironment(ctx context.Context, q epochQuerier, project string) (int, error) {
	var revision, count, last int
	err := q.QueryRowContext(ctx, `SELECT h.revision,(SELECT count(*) FROM procedure_environment_commands c WHERE c.project=h.project),(SELECT max(revision) FROM procedure_environment_commands c WHERE c.project=h.project) FROM procedure_environment_heads h WHERE project=?`, project).Scan(&revision, &count, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if revision < 1 || revision > domain.MaxProcedureEnvironmentRevision || count != revision || last != revision {
		return 0, procedureEnvironmentUnavailable()
	}
	return revision, nil
}

// Callers hold the authority reservation, authorize get before use, and retain
// that access through publication. Exact applicability never follows a new head.
func recheckProcedureEnvironment(ctx context.Context, q epochQuerier, environment domain.ProcedureEnvironment) error {
	revision, err := loadProcedureEnvironment(ctx, q, environment.Project)
	if err != nil {
		return err
	}
	if revision == 0 || revision != environment.Revision {
		return domain.Fail("conflict", "procedure environment has changed")
	}
	return nil
}

// Callbacks are trusted, synchronous and must not reenter Store while reserved.
func (s *Store) advanceProcedureEnvironment(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureEnvironmentAdvance, admit scopepolicy.Admission, owner func(context.Context, string) error) (procedureEnvironmentReceipt, error) {
	return s.advanceProcedureEnvironmentPublished(parent, actor, selector, request, admit, owner, nil)
}

func (s *Store) advanceProcedureEnvironmentPublished(parent context.Context, actor string, selector *scopepolicy.Selector, request domain.ProcedureEnvironmentAdvance, admit scopepolicy.Admission, owner func(context.Context, string) error, publish func(context.Context, procedureEnvironmentReceipt) error) (_ procedureEnvironmentReceipt, retErr error) {
	var zero procedureEnvironmentReceipt
	if admit == nil || owner == nil {
		return zero, domain.Fail("policy_rejected", "environment admission and trusted owner are required")
	}
	request, err := domain.NormalizeProcedureEnvironmentAdvance(request)
	if err != nil {
		return zero, err
	}
	intent, fingerprint, err := knowledgeRequest(actor, selector, "advance_procedure_environment", request)
	if err != nil {
		return zero, err
	}
	ctx, cancel := knowledgeContext(parent)
	defer cancel()
	authorize := func(work context.Context) error {
		if e := supersessionContextCurrent(parent); e != nil {
			return e
		}
		if e := supersessionContextCurrent(work); e != nil {
			return e
		}
		e := owner(work, actor)
		if current := supersessionContextCurrent(parent); current != nil {
			return current
		}
		if current := supersessionContextCurrent(work); current != nil {
			return current
		}
		return e
	}
	if err = s.erasureLock(ctx); err != nil {
		return zero, err
	}
	defer s.authority.Unlock()
	defer func() { s.recordAuthorizationDenial(retErr) }()
	if err = authorize(ctx); err != nil {
		return zero, err
	}
	tx, err := s.beginLeaseTransaction(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.close()
	access, err := s.procedureEnvironmentAuthority(ctx, tx.tx, actor, selector, request.Project, "write")
	if err != nil {
		return zero, err
	}
	work, err := tx.arm(access.decision.ExpiresAt)
	if err != nil {
		return zero, err
	}
	current, err := loadProcedureEnvironment(work, tx.tx, request.Project)
	if err != nil {
		return zero, err
	}
	receipt := procedureEnvironmentReceipt{Version: 1, CommandID: request.CommandID, Environment: domain.ProcedureEnvironment{Project: request.Project}}
	var priorProject, priorFingerprint string
	var recorded int64
	err = tx.tx.QueryRowContext(work, `SELECT project,revision,fingerprint,recorded_at FROM procedure_environment_commands WHERE principal=? AND command_id=?`, actor, request.CommandID).Scan(&priorProject, &receipt.Environment.Revision, &priorFingerprint, &recorded)
	if err == nil {
		if priorProject != request.Project || priorFingerprint != fingerprint || receipt.Environment.Revision != request.ExpectedRevision+1 || receipt.Environment.Revision > current {
			return zero, domain.Fail("conflict", "environment command has different input")
		}
		receipt.RecordedAt = time.UnixMicro(recorded).UTC()
	} else if errors.Is(err, sql.ErrNoRows) {
		if current != request.ExpectedRevision {
			return zero, domain.Fail("conflict", "procedure environment has changed")
		}
		var projects, commands int
		if err = tx.tx.QueryRowContext(work, `SELECT (SELECT count(*) FROM (SELECT 1 FROM procedure_environment_heads LIMIT ?)),(SELECT count(*) FROM (SELECT 1 FROM procedure_environment_commands LIMIT ?))`, maxProcedureEnvironmentProjects, maxProcedureEnvironmentCommands).Scan(&projects, &commands); err != nil {
			return zero, err
		}
		if commands >= maxProcedureEnvironmentCommands || current == 0 && projects >= maxProcedureEnvironmentProjects {
			return zero, knowledgeSaturated()
		}
		receipt.Environment.Revision = current + 1
		receipt.RecordedAt = knowledgeNow()
		if receipt.RecordedAt.UnixMicro() <= 0 || receipt.RecordedAt.Year() > 9999 {
			return zero, knowledgeSaturated()
		}
		raw, e := json.Marshal(struct {
			Receipt     procedureEnvironmentReceipt `json:"receipt"`
			Principal   string                      `json:"principal"`
			Fingerprint string                      `json:"fingerprint"`
		}{receipt, actor, fingerprint})
		if e != nil {
			return zero, e
		}
		for _, candidate := range []json.RawMessage{intent, raw} {
			if err = authorize(work); err != nil {
				return zero, err
			}
			if err = admitAuthorization(work, admit, candidate); err != nil {
				return zero, tx.contextError(err)
			}
			if err = authorize(work); err != nil {
				return zero, err
			}
			if err = access.currentUsing(work, tx.tx); err != nil {
				return zero, err
			}
		}
		if _, err = tx.tx.ExecContext(work, `INSERT INTO procedure_environment_commands VALUES(?,?,?,?,?,?)`, actor, request.CommandID, request.Project, receipt.Environment.Revision, fingerprint, receipt.RecordedAt.UnixMicro()); err != nil {
			return zero, tx.contextError(err)
		}
		if current == 0 {
			_, err = tx.tx.ExecContext(work, `INSERT INTO procedure_environment_heads VALUES(?,?)`, request.Project, receipt.Environment.Revision)
		} else {
			_, err = tx.tx.ExecContext(work, `UPDATE procedure_environment_heads SET revision=? WHERE project=? AND revision=?`, receipt.Environment.Revision, request.Project, current)
		}
		if err != nil {
			return zero, tx.contextError(err)
		}
		access.decision.Epoch++
		if err = knowledgeFault("procedure_environment_before_commit"); err != nil {
			return zero, err
		}
		if err = authorize(work); err != nil {
			return zero, err
		}
		if err = access.currentUsing(work, tx.tx); err != nil {
			return zero, err
		}
		if err = tx.commit(); err != nil {
			return zero, err
		}
		if err = knowledgeFault("procedure_environment_after_commit"); err != nil {
			return zero, err
		}
	} else {
		return zero, err
	}
	if err = tx.close(); err != nil {
		return zero, err
	}
	if err = knowledgeFault("procedure_environment_after_close"); err != nil {
		return zero, err
	}
	if err = authorize(ctx); err != nil {
		return zero, err
	}
	if err = access.currentUsing(ctx, s.db); err != nil {
		return zero, err
	}
	if err = tx.check(); err != nil {
		return zero, err
	}
	if publish != nil {
		// SQL cleanup cancels the transaction context. Keep publication bounded
		// by the original issued authority while retaining the reservation.
		publication, stop := context.WithDeadline(ctx, access.decision.ExpiresAt)
		defer stop()
		check := func() error {
			if e := authorize(publication); e != nil {
				return e
			}
			if e := access.currentUsing(publication, s.db); e != nil {
				return e
			}
			return tx.check()
		}
		if err = knowledgeFault("procedure_environment_before_publication"); err != nil {
			return zero, err
		}
		if err = check(); err != nil {
			return zero, err
		}
		if err = publish(publication, receipt); err != nil {
			return zero, tx.contextError(err)
		}
		if err = check(); err != nil {
			return zero, err
		}
	}
	return receipt, nil
}
