package domain

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Protected-condition check (SOLO-05). ProtectedChanges compares the protected
// features of source texts with one transformed text (an interpretation, a
// derived Knowledge body, a consolidation candidate) and reports the features
// the transformation omitted or introduced, by class:
//
//   - negations, conditions, exceptions: fixed English, Russian and Hebrew
//     marker words, compared by presence (a marker present in some source and
//     absent from the output is omitted; present only in the output, introduced).
//     A second occurrence of a marker that is still present once is not flagged.
//   - numbers and versions: exact tokens ("1,000" and "1000" differ; "3.0" and
//     "3" differ), compared as sets. A changed value shows as one omitted and one
//     introduced token. Digits fused to a preceding ASCII letter or digit
//     (x86, TLS1.3) belong to an identifier and are not number tokens.
//
// Words are runs of Unicode letters, marks, digits and inner apostrophes, so
// boundaries work for Cyrillic and Hebrew (Go's regexp \b is ASCII-only).
// Hebrew niqqud is ignored, and the attached conjunction prefixes ו, ש, וש, כש
// and וכש are removed before a Hebrew marker is looked up (שלא, ואם). Other
// attached prefixes and the attached "when" prefix כש- before an ordinary word
// are not recognized.
//
// Limits: this is a deterministic, bounded, model-free flagging aid. It does
// not parse sentences, scope or meaning: a paraphrase can keep every marker and
// still invert the claim, and a faithful rewording can be flagged. It never
// proves truth or semantic equivalence, and an empty report is not a
// verification of anything. Callers keep the transformed item proposed and
// require an explicit owner acknowledgement when the report is not empty.
const (
	ProtectedNegations  = "negations"
	ProtectedNumbers    = "numbers"
	ProtectedVersions   = "versions"
	ProtectedConditions = "conditions"
	ProtectedExceptions = "exceptions"
	// ProtectedUnchecked marks a comparison that could not be made: a source
	// text is unavailable or the input exceeds MaxProtectedInput. It always
	// requires review, never silently passes.
	ProtectedUnchecked = "unchecked"

	ProtectedOmitted    = "omitted"
	ProtectedIntroduced = "introduced"

	// MaxProtectedInput bounds the bytes of all compared texts together.
	MaxProtectedInput = 2 << 20
	// MaxProtectedPerClass bounds the reported features of one class, so every
	// flagged class is reported within MaxProtectedChanges.
	MaxProtectedPerClass = 12
	MaxProtectedChanges  = 6 * MaxProtectedPerClass
)

// ProtectedClassOrder is the fixed report order of the classes.
var ProtectedClassOrder = []string{ProtectedNegations, ProtectedNumbers, ProtectedVersions, ProtectedConditions, ProtectedExceptions, ProtectedUnchecked}

// ProtectedChange is one flagged feature. Feature is the exact number or
// version token, or the marker word as written in the canonical marker list;
// it is empty for an unchecked comparison, whose Change names the reason.
type ProtectedChange struct {
	Class   string `json:"class"`
	Change  string `json:"change"`
	Feature string `json:"feature,omitempty"`
}

// protectedMarkers maps a lowercase marker word to its classes. "unless" is a
// condition and an exception, as in the consolidation annotations.
var protectedMarkers = func() map[string][]string {
	m := map[string][]string{}
	add := func(class string, words ...string) {
		for _, w := range words {
			m[w] = append(m[w], class)
		}
	}
	add(ProtectedNegations,
		"not", "no", "never", "none", "nor", "neither", "nothing", "nobody", "without", "cannot",
		"can't", "don't", "doesn't", "didn't", "won't", "isn't", "aren't", "wasn't", "weren't", "mustn't", "shouldn't", "shan't",
		"не", "нет", "ни", "никогда", "нельзя", "без", "никто", "ничего", "нигде",
		"לא", "אין", "אינו", "אינה", "אינם", "אינן", "איננו", "בלי", "ללא", "מעולם", "אסור")
	add(ProtectedConditions,
		"if", "only", "unless", "when", "whenever", "provided",
		"если", "только", "при", "когда", "лишь",
		"אם", "רק", "כאשר", "בתנאי", "במקרה")
	add(ProtectedExceptions,
		"except", "excepting", "exception", "exceptions", "excluding", "unless",
		"кроме", "исключение", "исключением", "исключения", "исключая",
		"חוץ", "למעט", "מלבד", "פרט", "אלא", "חריג", "חריגה", "חריגים")
	return m
}()

// Hebrew conjunction prefixes, longest first.
var protectedHebrewPrefixes = []string{"וכש", "כש", "וש", "ו", "ש"}

type protectedFeatures map[string]map[string]bool

func (f protectedFeatures) add(class, feature string) {
	if f[class] == nil {
		f[class] = map[string]bool{}
	}
	f[class][feature] = true
}

func protectedWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

func protectedASCIIWord(r rune) bool {
	return r < utf8.RuneSelf && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
}

func protectedHebrew(r rune) bool { return r >= 0x05D0 && r <= 0x05EA }

// protectedMarker returns the marker of a lowercase word, or "".
func protectedMarker(word string) string {
	if _, ok := protectedMarkers[word]; ok {
		return word
	}
	first, _ := utf8.DecodeRuneInString(word)
	if !protectedHebrew(first) {
		return ""
	}
	for _, prefix := range protectedHebrewPrefixes {
		rest, ok := strings.CutPrefix(word, prefix)
		if ok && utf8.RuneCountInString(rest) >= 2 {
			if _, marker := protectedMarkers[rest]; marker {
				return rest
			}
		}
	}
	return ""
}

// extractProtected collects the features of one text. The scan always starts a
// token at a boundary: after a non-word rune, after a whole word, or where a
// non-ASCII word (a Hebrew or Cyrillic prefix such as ב in ב5) meets a digit.
func extractProtected(text string, f protectedFeatures) {
	runes := []rune(strings.ReplaceAll(text, "’", "'"))
	digit := func(j int) bool { return j >= 0 && j < len(runes) && unicode.IsDigit(runes[j]) }
	for i := 0; i < len(runes); {
		r := runes[i]
		if !protectedWordRune(r) {
			i++
			continue
		}
		if digit(i) || (r == 'v' || r == 'V') && digit(i+1) {
			version := !digit(i)
			if version {
				i++
			}
			j, dots := i, 0
			for j < len(runes) {
				if digit(j) {
					j++
					continue
				}
				if (runes[j] == '.' || runes[j] == ',') && digit(j+1) {
					if runes[j] == '.' {
						dots++
					}
					j++
					continue
				}
				break
			}
			if token := string(runes[i:j]); version || dots >= 2 {
				if version {
					token = "v" + token
				}
				f.add(ProtectedVersions, token)
			} else {
				f.add(ProtectedNumbers, token)
			}
			// Trailing letters (5GB, 10ms) are a unit, not part of the number.
			for j < len(runes) && protectedWordRune(runes[j]) {
				j++
			}
			i = j
			continue
		}
		var word strings.Builder
		ascii := false
		j := i
		for j < len(runes) {
			c := runes[j]
			if digit(j) && !ascii {
				break // a non-ASCII prefix attached to a number
			}
			if protectedWordRune(c) {
				ascii = ascii || protectedASCIIWord(c)
				if !unicode.Is(unicode.Mn, c) {
					word.WriteRune(unicode.ToLower(c))
				}
				j++
				continue
			}
			if c == '\'' && j > i && j+1 < len(runes) && unicode.IsLetter(runes[j+1]) {
				word.WriteRune('\'')
				j++
				continue
			}
			// An identifier keeps its dotted digit tail (TLS1.3).
			if (c == '.' || c == ',') && ascii && digit(j-1) && digit(j+1) {
				j++
				continue
			}
			break
		}
		if marker := protectedMarker(word.String()); marker != "" {
			for _, class := range protectedMarkers[marker] {
				f.add(class, marker)
			}
		}
		i = j
	}
}

// ProtectedChanges reports the protected features of sources that output
// omitted and those output introduced, in ProtectedClassOrder, then omitted
// before introduced, then by feature. Each class reports at most
// MaxProtectedPerClass features. An empty slice is returned as nil.
func ProtectedChanges(sources []string, output string) []ProtectedChange {
	return ProtectedChangesAllowing(sources, nil, output)
}

// ProtectedChangesAllowing is ProtectedChanges with context texts whose
// features the output may repeat without introducing them and need not keep:
// source metadata (tags, commit and status fields), source identifiers that the
// output cites, and reference-only material that is not a basis of the text.
func ProtectedChangesAllowing(sources, allowed []string, output string) []ProtectedChange {
	total := len(output)
	for _, s := range append(slices.Clone(sources), allowed...) {
		total += len(s)
	}
	if total > MaxProtectedInput {
		return []ProtectedChange{{Class: ProtectedUnchecked, Change: "input_bound"}}
	}
	from, context, to := protectedFeatures{}, protectedFeatures{}, protectedFeatures{}
	for _, s := range sources {
		extractProtected(s, from)
		extractProtected(s, context)
	}
	for _, s := range allowed {
		extractProtected(s, context)
	}
	extractProtected(output, to)
	var out []ProtectedChange
	for _, class := range ProtectedClassOrder[:5] {
		var found []ProtectedChange
		for _, pair := range []struct {
			change   string
			has, not map[string]bool
		}{{ProtectedOmitted, from[class], to[class]}, {ProtectedIntroduced, to[class], context[class]}} {
			var features []string
			for feature := range pair.has {
				if !pair.not[feature] {
					features = append(features, feature)
				}
			}
			slices.Sort(features)
			for _, feature := range features {
				found = append(found, ProtectedChange{Class: class, Change: pair.change, Feature: feature})
			}
		}
		if len(found) > MaxProtectedPerClass {
			found = found[:MaxProtectedPerClass]
		}
		out = append(out, found...)
	}
	return out
}

// ProtectedClasses returns the distinct classes of changes in ProtectedClassOrder.
func ProtectedClasses(changes []ProtectedChange) []string {
	var classes []string
	for _, class := range ProtectedClassOrder {
		for _, c := range changes {
			if c.Class == class {
				classes = append(classes, class)
				break
			}
		}
	}
	return classes
}

// CriticalConstraintText reports whether text carries a negation or exception
// marker: the categorical "rare critical constraint" signal of the owner review
// listing. It is a marker test, not a judgement of importance.
func CriticalConstraintText(text string) bool {
	if len(text) > MaxProtectedInput {
		return true
	}
	f := protectedFeatures{}
	extractProtected(text, f)
	return len(f[ProtectedNegations]) > 0 || len(f[ProtectedExceptions]) > 0
}

// ValidProtectedChanges checks a report decoded from a stored receipt.
func ValidProtectedChanges(changes []ProtectedChange) bool {
	if len(changes) > MaxProtectedChanges {
		return false
	}
	for _, c := range changes {
		if !slices.Contains(ProtectedClassOrder, c.Class) || !validText(c.Feature, 256) {
			return false
		}
	}
	return true
}
