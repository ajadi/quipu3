package domain

import (
	"context"
	"time"
)

const (
	SupersessionLineageVersion  = 1
	SupersessionLineageMaxNodes = 1024
	SupersessionLineageMaxEdges = 1024
	SupersessionLineageMaxDepth = 128
	SupersessionLineageMaxBytes = 1 << 20
)

type SupersessionLineageQuery struct {
	Version int    `json:"version"`
	RootID  string `json:"root_id"`
	Mode    string `json:"mode,omitempty"`
}

func NormalizeSupersessionLineage(q SupersessionLineageQuery) (SupersessionLineageQuery, error) {
	if q.Version != SupersessionLineageVersion || ValidateID(q.RootID) != nil {
		return SupersessionLineageQuery{}, Invalid("lineage requires version 1 and a participant UUID")
	}
	if q.Mode == "" {
		q.Mode = "current_graph"
	}
	if q.Mode == "as_of" {
		return SupersessionLineageQuery{}, Fail("not_available", "historical lineage is unavailable")
	}
	if q.Mode != "current_graph" && q.Mode != "historical" {
		return SupersessionLineageQuery{}, Invalid("lineage mode is invalid")
	}
	return q, nil
}

type SupersessionLineageNode struct {
	ID              string `json:"id"`
	CurrentRevision int64  `json:"current_revision"`
}

// Role revisions refer to the immutable transition, not historical Atom bodies.
// The reference selects the separately authorized captured-supersession-v1 route.
// Revisions are immutable transition versions, never current-state substitutes.
type SupersessionLineageHistoryReference struct {
	Version           int    `json:"version"`
	RelationID        string `json:"relation_id"`
	OldBeforeRevision int64  `json:"old_before_revision"`
	OldResultRevision int64  `json:"old_result_revision"`
	NewBeforeRevision int64  `json:"new_before_revision"`
	NewResultRevision int64  `json:"new_result_revision"`
	RelationRevision  int64  `json:"relation_revision"`
}

type SupersessionLineageEdge struct {
	RelationID              string                               `json:"relation_id"`
	CurrentRelationRevision int64                                `json:"current_relation_revision"`
	CommandID               string                               `json:"command_id"`
	CorrelationID           string                               `json:"correlation_id"`
	OldID                   string                               `json:"old_id"`
	OldRevision             int64                                `json:"old_revision"`
	NewID                   string                               `json:"new_id"`
	NewRevision             int64                                `json:"new_revision"`
	RecordedAt              time.Time                            `json:"recorded_at"`
	BasisState              string                               `json:"basis_state"`
	History                 *SupersessionLineageHistoryReference `json:"history,omitempty"`
}

type SupersessionLineageResult struct {
	Version        int                       `json:"version"`
	RootID         string                    `json:"root_id"`
	GraphState     string                    `json:"graph_state"`
	HistoryState   string                    `json:"history_state"`
	RetentionState string                    `json:"retention_state,omitempty"`
	Nodes          []SupersessionLineageNode `json:"nodes"`
	Edges          []SupersessionLineageEdge `json:"edges"`
}

// Buffers are internal until Publish holds the original authority through the sink.
type SupersessionLineageReadAccess interface {
	Read(context.Context, SupersessionLineageQuery) (SupersessionLineageResult, error)
	Publish(context.Context, func(context.Context) error) error
}
