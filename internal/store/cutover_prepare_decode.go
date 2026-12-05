package store

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ajadi/quipu3/internal/domain"
	"github.com/ajadi/quipu3/internal/scopepolicy"
)

const cutoverPrepareMaxBytes = 64 << 20
const cutoverPrepareMaxItems = 100000

func cutoverPrepareInvalid() error { return domain.Invalid("invalid or oversized cutover preparation") }

// DecodeCutoverPrepare accepts one bounded, exact-case JSON object. Duplicate
// keys, unknown fields, explicit nulls, malformed Unicode and non-integer numeric
// representations are rejected before a request can reach filesystem access.
func DecodeCutoverPrepare(r io.Reader) (CutoverPrepareRequest, error) {
	var req CutoverPrepareRequest
	if r == nil {
		return req, cutoverPrepareInvalid()
	}
	raw, err := io.ReadAll(io.LimitReader(r, cutoverPrepareMaxBytes+1))
	if err != nil || len(raw) > cutoverPrepareMaxBytes || !utf8.Valid(raw) || !cutoverJSONSurrogatesValid(string(raw)) {
		return req, cutoverPrepareInvalid()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	p := cutoverPrepareDecoder{decoder: d}
	if p.value(reflect.ValueOf(&req).Elem(), 0) != nil {
		return CutoverPrepareRequest{}, cutoverPrepareInvalid()
	}
	if _, err = d.Token(); err != io.EOF {
		return CutoverPrepareRequest{}, cutoverPrepareInvalid()
	}
	if err = validateCutoverPrepareRequest(req); err != nil {
		return CutoverPrepareRequest{}, err
	}
	normalizeCutoverPrepare(&req)
	return req, nil
}

type cutoverPrepareDecoder struct {
	decoder *json.Decoder
	items   int
}

func (p *cutoverPrepareDecoder) value(v reflect.Value, depth int) error {
	if depth > 32 {
		return cutoverPrepareInvalid()
	}
	if v.Kind() == reflect.Pointer {
		v.Set(reflect.New(v.Type().Elem()))
		return p.value(v.Elem(), depth+1)
	}
	token, err := p.decoder.Token()
	if err != nil || token == nil {
		return cutoverPrepareInvalid()
	}
	switch v.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return cutoverPrepareInvalid()
		}
		fields := map[string]int{}
		required := map[string]bool{}
		for i := 0; i < v.NumField(); i++ {
			tag := v.Type().Field(i).Tag.Get("json")
			name, opts, _ := strings.Cut(tag, ",")
			if name == "" || name == "-" {
				return cutoverPrepareInvalid()
			}
			fields[name] = i
			required[name] = opts != "omitempty"
		}
		seen := map[string]bool{}
		for p.decoder.More() {
			key, e := p.decoder.Token()
			name, ok := key.(string)
			index, known := fields[name]
			if e != nil || !ok || !known || seen[name] {
				return cutoverPrepareInvalid()
			}
			seen[name] = true
			if p.value(v.Field(index), depth+1) != nil {
				return cutoverPrepareInvalid()
			}
		}
		if end, e := p.decoder.Token(); e != nil || end != json.Delim('}') {
			return cutoverPrepareInvalid()
		}
		for name, req := range required {
			if req && !seen[name] {
				return cutoverPrepareInvalid()
			}
		}
	case reflect.Slice:
		if token != json.Delim('[') {
			return cutoverPrepareInvalid()
		}
		limit := cutoverPrepareSliceLimit(v.Type())
		for p.decoder.More() {
			if v.Len() >= limit || p.items >= cutoverPrepareMaxItems {
				return cutoverPrepareInvalid()
			}
			p.items++
			item := reflect.New(v.Type().Elem()).Elem()
			if p.value(item, depth+1) != nil {
				return cutoverPrepareInvalid()
			}
			v.Set(reflect.Append(v, item))
		}
		if end, e := p.decoder.Token(); e != nil || end != json.Delim(']') {
			return cutoverPrepareInvalid()
		}
		if v.IsNil() {
			v.Set(reflect.MakeSlice(v.Type(), 0, 0))
		}
	case reflect.Array:
		if token != json.Delim('[') {
			return cutoverPrepareInvalid()
		}
		for i := 0; i < v.Len(); i++ {
			if !p.decoder.More() || p.value(v.Index(i), depth+1) != nil {
				return cutoverPrepareInvalid()
			}
		}
		if end, e := p.decoder.Token(); e != nil || end != json.Delim(']') {
			return cutoverPrepareInvalid()
		}
	case reflect.String:
		s, ok := token.(string)
		if !ok || len(s) > 8192 {
			return cutoverPrepareInvalid()
		}
		v.SetString(s)
	case reflect.Int, reflect.Int64:
		n, ok := token.(json.Number)
		if !ok || string(n) == "-0" || strings.ContainsAny(string(n), ".eE+") {
			return cutoverPrepareInvalid()
		}
		i, e := strconv.ParseInt(string(n), 10, v.Type().Bits())
		if e != nil {
			return cutoverPrepareInvalid()
		}
		v.SetInt(i)
	case reflect.Bool:
		b, ok := token.(bool)
		if !ok {
			return cutoverPrepareInvalid()
		}
		v.SetBool(b)
	default:
		return cutoverPrepareInvalid()
	}
	return nil
}

func cutoverPrepareSliceLimit(t reflect.Type) int {
	switch t.Elem() {
	case reflect.TypeFor[CutoverPrepareSource](), reflect.TypeFor[CutoverPrepareConfig]():
		return 16
	case reflect.TypeFor[scopepolicy.Source]():
		return 256
	default:
		return cutoverPrepareMaxItems
	}
}

// Bound direct Go callers before marshaling or invoking an external callback.
// The subsequent strict round trip also freezes every nested caller-owned slice.
func freezeCutoverPrepare(req CutoverPrepareRequest) (CutoverPrepareRequest, error) {
	items, total := 0, 0
	var check func(reflect.Value, int) bool
	check = func(v reflect.Value, depth int) bool {
		if depth > 32 {
			return false
		}
		total += 32
		if total > cutoverPrepareMaxBytes {
			return false
		}
		switch v.Kind() {
		case reflect.Pointer:
			return v.IsNil() || check(v.Elem(), depth+1)
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				if !check(v.Field(i), depth+1) {
					return false
				}
			}
		case reflect.Slice:
			if v.Len() > cutoverPrepareSliceLimit(v.Type()) || items+v.Len() > cutoverPrepareMaxItems {
				return false
			}
			items += v.Len()
			for i := 0; i < v.Len(); i++ {
				if !check(v.Index(i), depth+1) {
					return false
				}
			}
		case reflect.String:
			s := v.String()
			total += len(s) * 6
			if len(s) > 8192 || !utf8.ValidString(s) || total > cutoverPrepareMaxBytes {
				return false
			}
		}
		return true
	}
	if !check(reflect.ValueOf(req), 0) {
		return CutoverPrepareRequest{}, cutoverPrepareInvalid()
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return CutoverPrepareRequest{}, cutoverPrepareInvalid()
	}
	return DecodeCutoverPrepare(bytes.NewReader(raw))
}

func cutoverPrepareSpec(target CutoverPrepareTarget, sources []CutoverPrepareSource) (cutoverInventoryAuthoritySpec, error) {
	spec := cutoverInventoryAuthoritySpec{TargetCoreID: target.CoreID, TargetPath: target.Path}
	if len(sources) == 0 || len(sources) > 16 {
		return spec, cutoverPrepareInvalid()
	}
	for _, s := range sources {
		spec.Sources = append(spec.Sources, cutoverInventorySourceSpec{SourceID: s.SourceID, Path: s.Path})
	}
	if validateCutoverInventoryAuthoritySpec(spec) != nil {
		return spec, cutoverPrepareInvalid()
	}
	// The platform-independent validator historically compares exact strings;
	// the public boundary must also reject Windows case aliases.
	paths := map[string]bool{}
	for _, path := range append([]string{target.Path}, func() []string {
		var p []string
		for _, s := range sources {
			p = append(p, s.Path)
		}
		return p
	}()...) {
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			key := cutoverConfigPathKey(path + suffix)
			if paths[key] {
				return spec, cutoverPrepareInvalid()
			}
			paths[key] = true
		}
	}
	return spec, nil
}

func validateCutoverPrepareRequest(req CutoverPrepareRequest) error {
	if req.Format != 1 || !canonicalCutoverID(req.Run.ID) || req.Run.CreatedAt < 0 || !scopepolicy.Text(req.Run.Reason) || len(req.Configs) < 1 || len(req.Configs) > 16 {
		return cutoverPrepareInvalid()
	}
	if _, err := cutoverPrepareSpec(req.Target, req.Sources); err != nil {
		return err
	}
	if req.ExpectedSourcePlanDigest != "" && !cutoverHashValid(req.ExpectedSourcePlanDigest) || req.Decisions != nil && req.ExpectedSourcePlanDigest == "" {
		return cutoverPrepareInvalid()
	}
	paths := map[string]bool{}
	sources := map[string]string{}
	for _, s := range append([]CutoverPrepareSource{{Path: req.Target.Path}}, req.Sources...) {
		sources[s.SourceID] = s.Path
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			paths[cutoverConfigPathKey(s.Path+suffix)] = true
		}
	}
	for _, c := range req.Configs {
		key := cutoverConfigPathKey(c.ConfigPath)
		if !cutoverConfigPath(c.ConfigPath) || c.SourceID == "" || sources[c.SourceID] != c.SourcePath || paths[key] || len(c.Original) == 0 || len(c.Original) > cutoverConfigMaxBytes || !utf8.ValidString(c.Original) {
			return cutoverPrepareInvalid()
		}
		if _, err := decodeCutoverProjectConfig([]byte(c.Original)); err != nil {
			return cutoverPrepareInvalid()
		}
		paths[key] = true
	}
	return nil
}

func normalizeCutoverPrepare(req *CutoverPrepareRequest) {
	slices.SortFunc(req.Sources, func(a, b CutoverPrepareSource) int { return strings.Compare(a.SourceID, b.SourceID) })
	slices.SortFunc(req.Configs, func(a, b CutoverPrepareConfig) int { return strings.Compare(a.ConfigPath, b.ConfigPath) })
	if d := req.Decisions; d != nil {
		// The chosen values themselves participate in the key, so duplicate
		// conflicting choices remain present for the existing validators to reject.
		cutoverPrepareSort(d.Scopes)
		cutoverPrepareSort(d.Objects)
		cutoverPrepareSort(d.Events)
		cutoverPrepareSort(d.Generations)
		cutoverPrepareSort(d.Adoptions)
		cutoverPrepareSort(d.Principals)
		cutoverPrepareSort(d.Denies)
		slices.Sort(d.ResolvedQuarantines)
		for i := range d.Adoptions {
			if l := d.Adoptions[i].Legacy; l != nil {
				cutoverPrepareSort(l.Memberships)
				cutoverPrepareSort(l.Guard.Sources)
				slices.Sort(l.Guard.Restrictions)
			}
		}
	}
}
func cutoverPrepareSort[T any](items []T) {
	type keyed struct {
		value T
		key   string
	}
	ordered := make([]keyed, len(items))
	for i, item := range items {
		raw, _ := json.Marshal(item)
		ordered[i] = keyed{item, string(raw)}
	}
	slices.SortFunc(ordered, func(a, b keyed) int { return strings.Compare(a.key, b.key) })
	for i, item := range ordered {
		items[i] = item.value
	}
}
