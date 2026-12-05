package scopepolicy

import (
	"sort"

	"github.com/ajadi/quipu3/internal/domain"
)

const MaxGraphObjects = 256
const MaxGraphRelations = 256

type GraphVersion struct {
	ObjectID      string `json:"object_id"`
	Revision      int64  `json:"revision"`
	GuardRevision int64  `json:"guard_revision"`
}

// GraphView binds a transient result to current authority and exact evidence.
// Hidden source versions enter only the opaque fingerprint, never this ID list.
type GraphView struct {
	Schema      string             `json:"schema"`
	CoreID      string             `json:"core_id"`
	PolicyEpoch int64              `json:"policy_epoch"`
	Window      domain.GraphWindow `json:"window"`
	Versions    []GraphVersion     `json:"versions"`
	Fingerprint string             `json:"fingerprint"`
}

// GraphBasis walks guard dependencies, not graph adjacency. A node cycle made
// from independent edges is valid; a cyclic/missing evidence dependency is not.
func (s Snapshot) GraphBasis(id string) ([]Object, error) {
	root, ok := s.Objects[id]
	if !ok || len(root.Guard.Endpoints) != 2 || !ValidRelationType(root.Guard.RelationType) {
		return nil, domain.Fail("not_found", "relation not found")
	}
	return s.GraphObjectBasis(id)
}

// GraphObjectBasis also accepts seed nodes; it preserves the same dependency
// validation and resource cap as relation projection.
func (s Snapshot) GraphObjectBasis(id string) ([]Object, error) {
	closure, err := s.sourceClosures([]string{id}, 0, MaxGraphObjects)
	if err != nil {
		return nil, err
	}
	objects := make([]Object, 0, len(closure))
	for _, object := range closure {
		objects = append(objects, object)
	}
	sort.Slice(objects, func(i, j int) bool { return objects[i].ID < objects[j].ID })
	return objects, nil
}
