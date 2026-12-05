package intake

import "github.com/ajadi/quipu3/internal/domain"

// InformationDescriptor distinguishes an admitted activity event from a
// retained Memory. State-change activity is still an Event at admission;
// its authoritative current projection is a separate StateView.
func (p Parsed) InformationDescriptor() domain.InformationDescriptor {
	return domain.InformationDescriptor{Role: domain.RoleEvent}
}

func (v StateView) InformationDescriptor() domain.InformationDescriptor {
	return domain.InformationDescriptor{Role: domain.RoleState}
}
