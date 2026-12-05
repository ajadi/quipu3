package store

import (
	"encoding/json"
	"time"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

// FRESH-2: a search result whose record carries a well-formed recheck-by tag
// shows the date and whether it has passed. The mark is computed after
// selection, authorization and ordering are final and reads only text the
// caller is already receiving; nothing is hidden, demoted, reordered or
// expired by it. A record without the tag serializes exactly as before.

// reportedRecheck reads the tags of an already hydrated and authorized note
// payload (client.note/1 or /2). A payload that does not decode gives no mark.
func reportedRecheck(payload string) *domain.RecheckMark {
	var note struct {
		Tags []string `json:"tags"`
	}
	if json.Unmarshal([]byte(payload), &note) != nil {
		return nil
	}
	return domain.RecheckMarkOf(note.Tags, knowledgeNow())
}

// markSearchRecheck sets the mark on every returned local record with the tag,
// at the search's own evaluation time.
func markSearchRecheck(result *scopepolicy.Result, now time.Time) {
	for i := range result.Records {
		result.Records[i].Recheck = domain.RecheckMarkOf(result.Records[i].Atom.Tags, now)
	}
}
