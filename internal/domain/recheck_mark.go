package domain

import "time"

// RecheckMark is the host-visible form of a recheck-by tag on a search result
// (FRESH-2): the earliest well-formed date of the item's tags and whether it
// has passed at the time of the search (RecheckOverdue). It is display
// metadata only. It never hides, demotes, reorders or expires the item; the
// tag itself stays part of the stored record.
type RecheckMark struct {
	By  string `json:"by"`
	Due bool   `json:"due"`
}

// RecheckMarkOf returns nil when no tag is a well-formed recheck-by tag, so a
// result without one serializes exactly as before.
func RecheckMarkOf(tags []string, now time.Time) *RecheckMark {
	day, ok := RecheckByDate(tags)
	if !ok {
		return nil
	}
	_, due := RecheckOverdue(tags, now)
	return &RecheckMark{By: day.Format(time.DateOnly), Due: due}
}
