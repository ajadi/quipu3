package domain

import (
	"strings"
	"time"
)

// RecheckByPrefix is the device convention for a time-sensitive note or
// memory: an ordinary tag "recheck-by:YYYY-MM-DD" (docs/windows-solo-colleague.md).
// The tag requests reverification; it never proves the item false or expired.
const RecheckByPrefix = "recheck-by:"

// ParseRecheckBy parses exactly one well-formed tag: the lowercase prefix and a
// real calendar date in YYYY-MM-DD form, nothing else (no time, no zone, no
// padding, no 2026-02-30). The date is a UTC calendar day.
func ParseRecheckBy(tag string) (time.Time, bool) {
	value, ok := strings.CutPrefix(tag, RecheckByPrefix)
	if !ok || len(value) != len("2006-01-02") {
		return time.Time{}, false
	}
	day, err := time.Parse(time.DateOnly, value)
	if err != nil || day.Format(time.DateOnly) != value {
		return time.Time{}, false
	}
	return day.UTC(), true
}

// RecheckByDate returns the earliest well-formed recheck-by date among tags.
// Malformed recheck-by tags and every other tag are ignored.
func RecheckByDate(tags []string) (time.Time, bool) {
	var earliest time.Time
	found := false
	for _, tag := range tags {
		if day, ok := ParseRecheckBy(tag); ok && (!found || day.Before(earliest)) {
			earliest, found = day, true
		}
	}
	return earliest, found
}

// RecheckOverdue reports the earliest recheck-by date of tags when it has
// passed at now: an item is due through the whole UTC day it names and is
// overdue from 00:00 UTC of the following day.
func RecheckOverdue(tags []string, now time.Time) (time.Time, bool) {
	day, ok := RecheckByDate(tags)
	if !ok || now.UTC().Before(day.AddDate(0, 0, 1)) {
		return time.Time{}, false
	}
	return day, true
}
