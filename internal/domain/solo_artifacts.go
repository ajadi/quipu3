package domain

// SoloExternalArtifactsStatement is the fixed text of every external_artifacts
// member (SOLO-09): the references are shown so that the owner can look at
// work outside Quipu that may need attention; nothing about it is claimed.
const SoloExternalArtifactsStatement = "Quipu keeps these external artifact references only as they were supplied. It does not track, verify or undo work outside Quipu; withdrawing or correcting a record never changes the referenced artifacts."

// SoloExternalArtifacts lists the external artifact references the store holds
// for the affected records of a withdraw.preview page or an explain: a
// memory's provenance.reference and a note envelope's provenance reference and
// content reference ("only when supplied or observed"). It is publication
// metadata: it is never part of a retained preview, manifest or receipt, so
// no stored digest covers it, and it is absent when there is no reference.
// Omitted counts references left out to keep the response within its bound.
type SoloExternalArtifacts struct {
	Statement  string                 `json:"statement"`
	References []SoloExternalArtifact `json:"references"`
	Omitted    int                    `json:"omitted,omitempty"`
}

type SoloExternalArtifact struct {
	Target              SoloExactTarget           `json:"target"`
	ProvenanceReference string                    `json:"provenance_reference,omitempty"`
	Content             *EvidenceContentReference `json:"content_reference,omitempty"`
}
