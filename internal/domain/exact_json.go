package domain

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"unicode/utf8"
)

// DecodeExactJSON validates a bounded, closed versioned message before applying
// defaults. Re-encoding must preserve every field and value; duplicate keys,
// case aliases, unknown fields, missing required fields and null substitutions
// are rejected. Optional fields must use omitempty and their canonical absence.
func DecodeExactJSON(raw []byte, value any, maxBytes int) error {
	if len(raw) == 0 || maxBytes < 1 || len(raw) > maxBytes || !utf8.Valid(raw) || !json.Valid(raw) || !pairedSurrogates(raw) {
		return Invalid("invalid bounded JSON message")
	}
	tree, err := exactJSONTree(raw)
	if err != nil {
		return Invalid("invalid exact JSON message")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || decoder.Decode(new(any)) != io.EOF {
		return Invalid("invalid JSON fields")
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return Invalid("invalid JSON value")
	}
	expected, err := exactJSONTree(canonical)
	if err != nil || !reflect.DeepEqual(tree, expected) {
		return Invalid("noncanonical JSON fields")
	}
	return nil
}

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

func exactJSONTree(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	tree, err := exactJSONToken(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, Invalid("trailing JSON message")
	}
	return tree, nil
}

func exactJSONToken(d *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, Invalid("JSON message nesting exceeds bound")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		object := map[string]any{}
		for d.More() {
			key, e := d.Token()
			name, ok := key.(string)
			if e != nil || !ok {
				return nil, Invalid("invalid JSON key")
			}
			if _, found := object[name]; found {
				return nil, Invalid("duplicate JSON key")
			}
			object[name], err = exactJSONToken(d, depth+1)
			if err != nil {
				return nil, err
			}
		}
		_, err = d.Token()
		return object, err
	case json.Delim('['):
		values := []any{}
		for d.More() {
			v, e := exactJSONToken(d, depth+1)
			if e != nil {
				return nil, e
			}
			values = append(values, v)
		}
		_, err = d.Token()
		return values, err
	}
	return t, nil
}
