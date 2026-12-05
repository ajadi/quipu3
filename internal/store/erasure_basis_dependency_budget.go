package store

// Dependency collectors execute synchronously inside one publication. Their
// retained frontiers and temporary reservations share a live byte ceiling,
// including while a child calls back into a still-live parent collector.
type erasureBasisDependencyBudget struct {
	limit, used int64
}

type erasureBasisDependencyScope struct {
	p      *erasureBasisPublication
	budget *erasureBasisDependencyBudget
	used   int64
	owner  bool
	closed bool
}

func (p *erasureBasisPublication) dependencyScope() *erasureBasisDependencyScope {
	s := &erasureBasisDependencyScope{p: p}
	if p == nil || p.observer == nil || p.observer.maxBytes < 1 {
		return s
	}
	if p.dependencyBudget == nil {
		p.dependencyBudget = &erasureBasisDependencyBudget{limit: int64(p.observer.maxBytes)}
		s.owner = true
	}
	s.budget = p.dependencyBudget
	return s
}

func (s *erasureBasisDependencyScope) remaining() int64 {
	if s == nil || s.closed || s.budget == nil {
		return 0
	}
	return s.budget.limit - s.budget.used
}

func (s *erasureBasisDependencyScope) charge(n int64) error {
	if s == nil || s.closed || s.p == nil || s.p.ctx == nil || s.budget == nil {
		return errErasureBasisPublication
	}
	if err := s.p.ctx.Err(); err != nil {
		return err
	}
	if n < 0 || n > s.remaining() {
		return errErasureBasisMutationBudget
	}
	s.budget.used += n
	s.used += n
	return nil
}

func (s *erasureBasisDependencyScope) release(n int64) {
	if s == nil || s.closed || n < 0 || n > s.used {
		panic("invalid erasure dependency budget release")
	}
	s.used -= n
	s.budget.used -= n
}

func (s *erasureBasisDependencyScope) close() {
	if s == nil || s.closed {
		return
	}
	if s.budget != nil {
		s.budget.used -= s.used
	}
	s.used = 0
	s.closed = true
	if s.owner {
		s.p.dependencyBudget = nil
	}
}

func (s *erasureBasisDependencyScope) reserveObservedFrontier() error {
	if err := s.charge(0); err != nil {
		return err
	}
	if s.p.observer == nil {
		return errErasureBasisPublication
	}
	if err := s.p.observer.Err(); err != nil {
		return err
	}
	for _, row := range s.p.observer.rows {
		// Up to two identities per mutation: copied mutation, identities map
		// and result, queue capacity, seen/forced maps and concatenated keys.
		if err := s.charge(1024 + 4*int64(len(row.Family)) + 4*int64(len(row.OldKey)) + 4*int64(len(row.NewKey))); err != nil {
			return err
		}
	}
	return nil
}

// inherit is for collectors using this shared ledger. Opaque/native query
// scratch must instead be reserved by its caller until the cursor closes.
func (s *erasureBasisDependencyScope) inherit(selector erasureBasisDependencySelector, root erasureBasisPublicationIdentity, emit func(erasureBasisPublicationIdentity) error) error {
	if selector == nil {
		return errErasureBasisDependencyUncovered
	}
	if err := s.charge(0); err != nil {
		return err
	}
	if s.remaining() < 1 {
		return errErasureBasisMutationBudget
	}
	publication, observer := *s.p, *s.p.observer
	publication.observer = &observer
	observer.maxBytes = int(s.remaining())
	return selector(&publication, root, emit)
}
