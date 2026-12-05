// Package intake defines the transport-independent General Event Intake
// envelope (contract docs/contracts/event-intake.md): exact decoding,
// validation, the registered event types, the canonical form and its
// fingerprint. It performs no I/O and makes no memory, state or lifecycle
// decision; admission and delivery belong to the store and service layers.
package intake

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
)

const (
	EnvelopeVersion  = 1
	MaxEnvelopeBytes = 64 << 10
)

var (
	identifier = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	digestHex  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// RFC 3339 date-time with a numeric offset or Z, uppercase T and Z only.
	rfc3339   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})$`)
	mediaType = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,127}$`)
	uriChars  = regexp.MustCompile(`^[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$`)
	ipFuture  = regexp.MustCompile(`^[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+$`)
)

type Actor struct {
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	Authority string `json:"authority"`
}

type Hints struct {
	Project string `json:"project,omitempty"`
	Task    string `json:"task,omitempty"`
	Session string `json:"session,omitempty"`
}

type Provenance struct {
	Version   int    `json:"version"`
	Origin    string `json:"origin"`
	Reference string `json:"reference,omitempty"`
}

type Reference struct {
	URI       string `json:"uri"`
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	MediaType string `json:"media_type"`
}

type Envelope struct {
	EnvelopeVersion int             `json:"envelope_version"`
	EventID         string          `json:"event_id"`
	EventType       string          `json:"event_type"`
	Actor           Actor           `json:"actor"`
	OccurredAt      string          `json:"occurred_at"`
	CorrelationID   string          `json:"correlation_id,omitempty"`
	CausationID     string          `json:"causation_id,omitempty"`
	ContextHints    *Hints          `json:"context_hints,omitempty"`
	Provenance      Provenance      `json:"provenance"`
	Payload         json.RawMessage `json:"payload,omitempty"`
	Reference       *Reference      `json:"reference,omitempty"`
}

// Parsed is a validated envelope in canonical form. Canonical is the exact
// serialization every durable record and the fingerprint use.
type Parsed struct {
	Envelope    Envelope
	OccurredAt  time.Time
	Canonical   []byte
	Fingerprint string
}

func invalid(message string) error { return domain.Invalid("event intake: " + message) }

// text reports bounded UTF-8 without control characters (C0, DEL, C1) or tag
// characters (U+E0000..U+E007F, which hide text from human readers). Long
// multiline text may contain tab, newline, carriage return and the Unicode
// line/paragraph separators; single-line fields refuse those and every
// invisible format character (Cf: zero-width, bidirectional and BOM).
func text(value string, min, max int, multiline bool) bool {
	if len(value) < min || len(value) > max || !utf8.ValidString(value) || strings.TrimSpace(value) == "" && min > 0 {
		return false
	}
	for _, r := range value {
		switch {
		case r == '\t' || r == '\n' || r == '\r' || r == 0x2028 || r == 0x2029:
			if !multiline {
				return false
			}
		case unicode.IsControl(r), r >= 0xe0000 && r <= 0xe007f:
			return false
		case !multiline && unicode.Is(unicode.Cf, r):
			return false
		}
	}
	return true
}

// marshal is the canonical serialization: encoding/json without HTML
// escaping, so "<", ">" and "&" keep their bytes, and no trailing newline.
func marshal(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// pairedSurrogates refuses a \u escape of an unpaired UTF-16 surrogate, which
// the decoder would otherwise silently replace with U+FFFD.
func pairedSurrogates(raw []byte) bool {
	hex4 := func(b []byte) (rune, bool) {
		var v rune
		for _, c := range b {
			switch {
			case c >= '0' && c <= '9':
				v = v<<4 | rune(c-'0')
			case c >= 'a' && c <= 'f':
				v = v<<4 | rune(c-'a'+10)
			case c >= 'A' && c <= 'F':
				v = v<<4 | rune(c-'A'+10)
			default:
				return 0, false
			}
		}
		return v, true
	}
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			inString = c == '"'
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(raw) {
				return false
			}
			if raw[i+1] != 'u' {
				i++
				continue
			}
			if i+6 > len(raw) {
				return false
			}
			v, ok := hex4(raw[i+2 : i+6])
			if !ok || v >= 0xdc00 && v <= 0xdfff {
				return false
			}
			i += 5
			if v >= 0xd800 && v <= 0xdbff {
				if i+7 > len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
					return false
				}
				w, ok := hex4(raw[i+3 : i+7])
				if !ok || w < 0xdc00 || w > 0xdfff {
					return false
				}
				i += 6
			}
		}
	}
	return true
}

// exact decodes raw into value and refuses anything its re-encoding does not
// reproduce: duplicate or differently cased keys, unknown fields, empty
// optional values, invalid UTF-8, unpaired surrogates and trailing data.
func exact(raw []byte, value any) error {
	if !utf8.Valid(raw) || !json.Valid(raw) || !pairedSurrogates(raw) {
		return errors.New("not exact JSON")
	}
	input, err := tree(raw)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(value); err != nil {
		return err
	}
	canonical, err := marshal(value)
	if err != nil {
		return err
	}
	output, err := tree(canonical)
	if err != nil || !reflect.DeepEqual(input, output) {
		return errors.New("not exact JSON")
	}
	return nil
}

func tree(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	value, err := token(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return value, nil
}

func token(d *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, errors.New("too deep")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		if s, isString := t.(string); isString && !utf8.ValidString(s) {
			return nil, errors.New("invalid string")
		}
		return t, nil
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for d.More() {
			k, err := d.Token()
			key, ok := k.(string)
			if err != nil || !ok {
				return nil, errors.New("invalid key")
			}
			if _, dup := object[key]; dup {
				return nil, errors.New("duplicate key")
			}
			if object[key], err = token(d, depth+1); err != nil {
				return nil, err
			}
		}
		_, err = d.Token()
		return object, err
	case '[':
		array := []any{}
		for d.More() {
			item, err := token(d, depth+1)
			if err != nil {
				return nil, err
			}
			array = append(array, item)
		}
		_, err = d.Token()
		return array, err
	}
	return nil, errors.New("invalid JSON")
}

// Parse validates one submitted envelope and returns its canonical form. The
// error never contains submitted values.
func Parse(raw []byte) (Parsed, error) {
	var p Parsed
	if len(raw) == 0 || len(raw) > MaxEnvelopeBytes {
		return p, invalid("envelope must be non-empty and at most 64 KiB")
	}
	var e Envelope
	if exact(raw, &e) != nil {
		return p, invalid("envelope is not exact version-1 JSON")
	}
	if e.EnvelopeVersion != EnvelopeVersion {
		return p, invalid("unsupported envelope_version")
	}
	if !identifier.MatchString(e.EventID) {
		return p, invalid("event_id must be 1..128 characters of [A-Za-z0-9._:-]")
	}
	kind, known := types[e.EventType]
	if !known {
		return p, invalid("event_type is not registered")
	}
	switch e.Actor.Kind {
	case "user", "agent", "service", "unknown":
	default:
		return p, invalid("actor.kind must be user, agent, service or unknown")
	}
	if !text(e.Actor.ID, 1, 256, false) || e.Actor.Authority != "asserted" {
		return p, invalid("actor.id must be bounded text and actor.authority must be asserted")
	}
	occurred, err := time.Parse(time.RFC3339Nano, e.OccurredAt)
	if err == nil && !rfc3339.MatchString(e.OccurredAt) {
		err = errors.New("lenient date-time")
	}
	if n := len(e.OccurredAt); err == nil && e.OccurredAt[n-1] != 'Z' && (e.OccurredAt[n-5:n-3] > "23" || e.OccurredAt[n-2:] > "59") {
		err = errors.New("offset out of range")
	}
	occurred = occurred.UTC().Truncate(time.Microsecond)
	if err != nil || occurred.Year() < 1970 || occurred.Year() > 9999 {
		return p, invalid("occurred_at must be an RFC3339 date-time with an offset, between 1970 and 9999 in UTC")
	}
	e.OccurredAt = occurred.Format(time.RFC3339Nano)
	for _, id := range []string{e.CorrelationID, e.CausationID} {
		if id != "" && !identifier.MatchString(id) {
			return p, invalid("correlation_id and causation_id must be bounded identifiers")
		}
	}
	if e.CausationID == e.EventID && e.CausationID != "" {
		return p, invalid("an event cannot cause itself")
	}
	if h := e.ContextHints; h != nil {
		if *h == (Hints{}) || h.Project != "" && (domain.Scope{Mode: "project", ProjectID: h.Project}).Validate() != nil || h.Task != "" && !identifier.MatchString(h.Task) || h.Session != "" && !identifier.MatchString(h.Session) {
			return p, invalid("context_hints must name a valid project, task or session")
		}
	}
	if e.Provenance.Version != 1 || !text(e.Provenance.Origin, 1, 512, false) || e.Provenance.Reference != "" && !text(e.Provenance.Reference, 1, 2048, false) {
		return p, invalid("provenance must be version 1 with a bounded origin")
	}
	if (len(e.Payload) == 0) == (e.Reference == nil) {
		return p, invalid("exactly one of payload or reference is required")
	}
	if r := e.Reference; r != nil {
		if !validReferenceURI(r.URI) || !digestHex.MatchString(r.SHA256) || r.Bytes < 0 || r.Bytes > 1<<40 || !mediaType.MatchString(r.MediaType) {
			return p, invalid("reference must carry a bounded URI, lowercase SHA-256, size and media type")
		}
	} else {
		canonical, err := kind.canonical(e.Payload)
		if err != nil {
			return p, err
		}
		e.Payload = canonical
	}
	canonical, err := marshal(e)
	if err != nil || len(canonical) > MaxEnvelopeBytes {
		return p, invalid("canonical envelope exceeds 64 KiB")
	}
	sum := sha256.Sum256(canonical)
	return Parsed{Envelope: e, OccurredAt: occurred, Canonical: canonical, Fingerprint: hex.EncodeToString(sum[:])}, nil
}

func validReferenceURI(raw string) bool {
	if !text(raw, 1, 2048, false) || !uriChars.MatchString(raw) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' {
			if i+2 >= len(raw) || !uriHex(raw[i+1]) || !uriHex(raw[i+2]) {
				return false
			}
			i += 2
		}
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" && u.Opaque == "" && u.Path == "" {
		return false
	}
	if strings.ContainsAny(raw, "[]") {
		open, close := strings.IndexByte(raw, '['), strings.IndexByte(raw, ']')
		if open < 0 || close <= open+1 || strings.Count(raw, "[") != 1 || strings.Count(raw, "]") != 1 {
			return false
		}
		authorityStart := strings.Index(raw, "://")
		if authorityStart < 0 {
			return false
		}
		authorityStart += 3
		authorityEnd := len(raw)
		if end := strings.IndexAny(raw[authorityStart:], "/?#"); end >= 0 {
			authorityEnd = authorityStart + end
		}
		hostStart := authorityStart
		if at := strings.LastIndexByte(raw[authorityStart:authorityEnd], '@'); at >= 0 {
			hostStart += at + 1
		}
		if open != hostStart || close >= authorityEnd || !strings.HasPrefix(u.Host, raw[open:close+1]) {
			return false
		}
		literal := raw[open+1 : close]
		if !ipFuture.MatchString(literal) && (net.ParseIP(literal) == nil || !strings.Contains(literal, ":")) {
			return false
		}
	}
	return true
}

func uriHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// ProjectScope returns the scope a project hint resolves to, or "".
func (p Parsed) ProjectScope() string {
	if p.Envelope.ContextHints == nil || p.Envelope.ContextHints.Project == "" {
		return ""
	}
	return "project:" + p.Envelope.ContextHints.Project
}
