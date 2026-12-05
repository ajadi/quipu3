package domain

import (
	"slices"
	"sort"
)

const (
	MaxGraphRoots = 16
	MaxGraphDepth = 8
	MaxGraphNodes = 64
	MaxGraphEdges = 32
	MaxGraphWork  = 256
)

type GraphLimits struct {
	Depth int `json:"depth"`
	Nodes int `json:"nodes"`
	Edges int `json:"edges"`
	Work  int `json:"work"`
}

type GraphExpansion struct {
	Roots  []string    `json:"roots"`
	Window GraphWindow `json:"window"`
	Limits GraphLimits `json:"limits"`
}

// Completeness describes this authorized source only, not a complete graph or
// Context Packet. Counts never include hidden adjacency or evidence dependencies.
type GraphExpansionReport struct {
	Schema     string      `json:"schema"`
	Limits     GraphLimits `json:"limits"`
	Nodes      int         `json:"nodes"`
	Edges      int         `json:"edges"`
	Work       int         `json:"work"`
	Complete   bool        `json:"complete"`
	StopReason string      `json:"stop_reason,omitempty"`
}

// GraphPath contains only authorized roots/relations, in traversal order.
type GraphPath struct {
	Root      string   `json:"root"`
	Depth     int      `json:"depth"`
	Relations []string `json:"relations"`
}

func NormalizeGraphExpansion(q GraphExpansion) (GraphExpansion, error) {
	if len(q.Roots) == 0 || len(q.Roots) > MaxGraphRoots {
		return q, Invalid("bounded graph roots are required")
	}
	q.Roots = slices.Clone(q.Roots)
	sort.Strings(q.Roots)
	for i, id := range q.Roots {
		if ValidateID(id) != nil || i > 0 && id == q.Roots[i-1] {
			return q, Invalid("distinct graph root IDs are required")
		}
	}
	bounds := []struct {
		value             *int
		fallback, maximum int
	}{
		{&q.Limits.Depth, 2, MaxGraphDepth}, {&q.Limits.Nodes, 32, MaxGraphNodes},
		{&q.Limits.Edges, 32, MaxGraphEdges}, {&q.Limits.Work, 128, MaxGraphWork},
	}
	for _, bound := range bounds {
		if *bound.value < 0 || *bound.value > bound.maximum {
			return q, Invalid("graph limits exceed bounded traversal")
		}
		if *bound.value == 0 {
			*bound.value = bound.fallback
		}
	}
	if len(q.Roots) > q.Limits.Nodes {
		return q, Invalid("graph roots exceed node limit")
	}
	var err error
	q.Window, err = NormalizeGraphWindow(q.Window)
	return q, err
}
