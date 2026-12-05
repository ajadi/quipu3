package domain

// InformationRole identifies the lifecycle owner of a record. It is not a
// memory_class, a kind, or an authorization to create or promote a record.
type InformationRole string

const (
	RoleEvent     InformationRole = "event"
	RoleState     InformationRole = "state"
	RoleMemory    InformationRole = "memory"
	RoleKnowledge InformationRole = "knowledge"
)

// InformationDescriptor describes a record without changing its existing
// class/kind axes. Event and State have no memory taxonomy; retained Memory
// and derived Knowledge may each use any supported class/kind combination.
// Validation is structural only. Admission, derivation, and disclosure still
// require their separate policy and authority checks.
type InformationDescriptor struct {
	Role        InformationRole `json:"role"`
	MemoryClass string          `json:"memory_class,omitempty"`
	Kind        string          `json:"kind,omitempty"`
}

func (d InformationDescriptor) Validate() error {
	switch d.Role {
	case RoleEvent, RoleState:
		if d.MemoryClass != "" || d.Kind != "" {
			return Invalid("event and state records cannot carry memory taxonomy")
		}
	case RoleMemory, RoleKnowledge:
		if d.MemoryClass == "" || d.Kind == "" {
			return Invalid("memory and knowledge records require memory_class and kind")
		}
		if err := validateFilters(d.MemoryClass, d.Kind, ""); err != nil {
			return err
		}
	default:
		return Invalid("unknown information role")
	}
	return nil
}

// InformationDescriptor reports the role of an existing atom. The explicit
// write API creates Memory atoms, including those with semantic class; a
// Knowledge identity and durable derivation command belong to TASK-083.
func (a Atom) InformationDescriptor() InformationDescriptor {
	return InformationDescriptor{Role: RoleMemory, MemoryClass: a.MemoryClass, Kind: a.Kind}
}
