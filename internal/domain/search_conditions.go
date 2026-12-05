package domain

import (
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Search conditions (SOLO-03) are an optional member of local search. Require
// carries the trusted structured filters search already supports and always
// constrains selection. Applies are explicit conditions the caller states;
// Hints are context a client or a model inferred. Neither is a column of a
// memory: a memory states its applicability with ordinary tags by the
// convention below, which the host interprets when conditions are requested.
//
//	applies:<key>=<value>  the memory holds under this condition
//	except:<key>=<value>   the memory does not hold under this condition
//	verified-by:<method>   how the memory was verified
//	recheck-by:YYYY-MM-DD  when it should be verified again (RecheckByPrefix)
//
// A review deadline requests reverification; it never makes a memory
// contradicted.
const (
	AppliesTagPrefix    = "applies:"
	ExceptTagPrefix     = "except:"
	VerifiedByTagPrefix = "verified-by:"

	// MaxSearchConditions bounds Applies and, separately, Hints.
	MaxSearchConditions     = 16
	MaxSearchConditionValue = 128

	ApplicabilityConfirmed    = "confirmed"
	ApplicabilityContradicted = "contradicted"
	ApplicabilityUnknown      = "unknown"
	ApplicabilityStale        = "stale"

	ConditionBasisExplicit = "explicit"
	ConditionBasisHint     = "hint"
)

var conditionKey = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// SearchRequirement is the hard structured filter of a search: every member
// that is set must match (the store's structuredFilters).
type SearchRequirement struct {
	Tags        []string `json:"tags,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	MemoryClass string   `json:"memory_class,omitempty"`
	SessionID   string   `json:"session_id,omitempty"`
}

// SearchConditions is the conditions member of local search.
type SearchConditions struct {
	Require             *SearchRequirement `json:"require,omitempty"`
	Applies             map[string]string  `json:"applies,omitempty"`
	ExcludeContradicted bool               `json:"exclude_contradicted,omitempty"`
	Hints               map[string]string  `json:"hints,omitempty"`
}

// ConditionApplicability is the state of one requested condition.
type ConditionApplicability struct {
	Key   string `json:"key"`
	State string `json:"state"`
	Basis string `json:"basis"`
}

// Applicability is the report one search record carries when the request
// stated Applies or Hints. State is computed over the explicit conditions when
// there are any, otherwise over the hints; Basis says which. It is not a
// judgement of truth and does not change the record's KnowledgeState.
type Applicability struct {
	State      string                   `json:"state"`
	Basis      string                   `json:"basis"`
	Conditions []ConditionApplicability `json:"conditions"`
	RecheckBy  string                   `json:"recheck_by,omitempty"`
	VerifiedBy []string                 `json:"verified_by,omitempty"`
}

func validConditionValue(value string) bool {
	if len(value) == 0 || len(value) > MaxSearchConditionValue || !utf8.ValidString(value) {
		return false
	}
	return !strings.ContainsFunc(value, unicode.IsControl)
}

func validConditions(conditions map[string]string, name string) error {
	if len(conditions) > MaxSearchConditions {
		return Invalid("at most 16 " + name + " conditions are allowed")
	}
	for key, value := range conditions {
		if !conditionKey.MatchString(key) || !validConditionValue(value) {
			return Invalid(name + " conditions need keys of lowercase letters, digits, - or _ (at most 32) and values of 1 to 128 bytes without control characters")
		}
	}
	return nil
}

// NormalizeSearchConditions validates conditions. The structured filters of
// Require are validated by NormalizeSearch, which receives them. A key cannot
// be both an explicit condition and a hint.
func NormalizeSearchConditions(c SearchConditions) (SearchConditions, error) {
	if err := validConditions(c.Applies, "applies"); err != nil {
		return c, err
	}
	if err := validConditions(c.Hints, "hints"); err != nil {
		return c, err
	}
	for key := range c.Hints {
		if _, ok := c.Applies[key]; ok {
			return c, Invalid("a condition key cannot be both applies and a hint")
		}
	}
	if len(c.Applies) == 0 {
		c.Applies = nil
	}
	if len(c.Hints) == 0 {
		c.Hints = nil
	}
	return c, nil
}

// Annotates reports whether records receive an applicability report.
func (c *SearchConditions) Annotates() bool {
	return c != nil && (len(c.Applies) != 0 || len(c.Hints) != 0)
}

// Excludes reports whether conditions can remove records: only explicit
// conditions with ExcludeContradicted set ever do.
func (c *SearchConditions) Excludes() bool {
	return c != nil && c.ExcludeContradicted && len(c.Applies) != 0
}

// ExcludesTags reports whether a record with tags is removed by conditions:
// it is contradicted by an explicit condition. Hints, unknown and stale never
// remove a record.
func (c *SearchConditions) ExcludesTags(tags []string) bool {
	if !c.Excludes() {
		return false
	}
	for key, value := range c.Applies {
		if conditionState(tags, key, value) == ApplicabilityContradicted {
			return true
		}
	}
	return false
}

// conditionTag parses an applies: or except: tag with prefix into its key and
// value. Malformed tags state nothing.
func conditionTag(tag, prefix string) (string, string, bool) {
	rest, ok := strings.CutPrefix(tag, prefix)
	if !ok {
		return "", "", false
	}
	key, value, ok := strings.Cut(rest, "=")
	if !ok || !conditionKey.MatchString(key) || !validConditionValue(value) {
		return "", "", false
	}
	return key, value, true
}

// conditionState is the state of one requested condition for a record's tags:
// contradicted when an except: tag names the requested value, or when the
// record has applies: tags for the key and none names it; confirmed when an
// applies: tag names it; unknown when the record says nothing about the key.
func conditionState(tags []string, key, value string) string {
	stated, confirmed := false, false
	for _, tag := range tags {
		if k, v, ok := conditionTag(tag, ExceptTagPrefix); ok && k == key && v == value {
			return ApplicabilityContradicted
		}
		if k, v, ok := conditionTag(tag, AppliesTagPrefix); ok && k == key {
			stated = true
			confirmed = confirmed || v == value
		}
	}
	switch {
	case confirmed:
		return ApplicabilityConfirmed
	case stated:
		return ApplicabilityContradicted
	default:
		return ApplicabilityUnknown
	}
}

// ConditionsSeparate reports whether the explicit conditions two records state
// by applies: and except: tags exclude each other: for some key, no single
// value leaves both records uncontradicted (conditionState), so the two cannot
// hold in the same situation. A record that states no condition for a key
// never separates on it, and malformed tags state nothing. A value no tag
// names stands for every other value; "\x00" is not a valid condition value,
// so it cannot collide with a stated one. The result is a function of the two
// tag lists alone.
func ConditionsSeparate(a, b []string) bool {
	values := map[string][]string{}
	for _, tags := range [][]string{a, b} {
		for _, tag := range tags {
			for _, prefix := range []string{AppliesTagPrefix, ExceptTagPrefix} {
				if key, value, ok := conditionTag(tag, prefix); ok && !slices.Contains(values[key], value) {
					values[key] = append(values[key], value)
				}
			}
		}
	}
	for key, stated := range values {
		held := false
		for _, value := range slices.Concat(stated, []string{"\x00"}) {
			if conditionState(a, key, value) != ApplicabilityContradicted && conditionState(b, key, value) != ApplicabilityContradicted {
				held = true
				break
			}
		}
		if !held {
			return true
		}
	}
	return false
}

func appendConditionStates(out []ConditionApplicability, tags []string, conditions map[string]string, basis string) []ConditionApplicability {
	keys := make([]string, 0, len(conditions))
	for key := range conditions {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		out = append(out, ConditionApplicability{Key: key, State: conditionState(tags, key, conditions[key]), Basis: basis})
	}
	return out
}

// EvaluateApplicability returns the applicability report of one record's tags
// for the requested conditions at now, or nil when none were requested. The
// overall state is contradicted when any condition of the deciding basis is,
// confirmed when all are, and unknown otherwise; a confirmed or unknown record
// whose recheck-by date has passed is stale instead. Stale requests
// reverification and never becomes contradicted.
func EvaluateApplicability(tags []string, c *SearchConditions, now time.Time) *Applicability {
	if !c.Annotates() {
		return nil
	}
	report := &Applicability{Basis: ConditionBasisExplicit}
	report.Conditions = appendConditionStates(report.Conditions, tags, c.Applies, ConditionBasisExplicit)
	report.Conditions = appendConditionStates(report.Conditions, tags, c.Hints, ConditionBasisHint)
	if len(c.Applies) == 0 {
		report.Basis = ConditionBasisHint
	}
	report.State = ApplicabilityConfirmed
	for _, condition := range report.Conditions {
		if condition.Basis != report.Basis {
			continue
		}
		if condition.State == ApplicabilityContradicted {
			report.State = ApplicabilityContradicted
			break
		}
		if condition.State == ApplicabilityUnknown {
			report.State = ApplicabilityUnknown
		}
	}
	if day, ok := RecheckByDate(tags); ok {
		report.RecheckBy = day.Format(time.DateOnly)
	}
	if _, overdue := RecheckOverdue(tags, now); overdue && report.State != ApplicabilityContradicted {
		report.State = ApplicabilityStale
	}
	for _, tag := range tags {
		if method, ok := strings.CutPrefix(tag, VerifiedByTagPrefix); ok && method != "" {
			report.VerifiedBy = append(report.VerifiedBy, method)
		}
	}
	slices.Sort(report.VerifiedBy)
	report.VerifiedBy = slices.Compact(report.VerifiedBy)
	return report
}
