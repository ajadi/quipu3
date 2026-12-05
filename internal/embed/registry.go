package embed

import (
	"fmt"
	"reflect"
	"slices"
	"sync"
)

// AdapterConfig selects one registered embedding adapter. Options belongs to
// that adapter's factory and is intentionally opaque to Registry: artifact
// paths, providers, and model-specific validation stay with the adapter.
// TASK-073 owns any durable configuration-file schema.
type AdapterConfig struct {
	Name    string
	Options any
}

// AdapterFactory opens one adapter from its configuration. A factory owns
// validation of Options and must not require a network service.
type AdapterFactory func(AdapterConfig) (Adapter, error)

// Registry selects explicitly registered adapters. It has no default: a
// caller must name an adapter in AdapterConfig, so adding a candidate never
// changes which embedding contract an existing composition uses.
type Registry struct {
	mu        sync.RWMutex
	factories map[string]AdapterFactory
}

// NewRegistry constructs an empty registry. The zero Registry value is also
// ready for use.
func NewRegistry() *Registry { return &Registry{} }

// Register adds one stable, lower-case adapter name. Duplicate names are
// rejected instead of replacing an already configured adapter.
func (r *Registry) Register(name string, factory AdapterFactory) error {
	if !validAdapterName(name) {
		return NewError("invalid_argument", "embedding adapter name is invalid", nil)
	}
	if factory == nil {
		return NewError("invalid_argument", "embedding adapter factory is required", nil)
	}
	if r == nil {
		return NewError("not_available", "embedding registry is unavailable", nil)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.factories == nil {
		r.factories = make(map[string]AdapterFactory)
	}
	if _, exists := r.factories[name]; exists {
		return NewError("invalid_argument", "embedding adapter name is already registered", nil)
	}
	r.factories[name] = factory
	return nil
}

// Open selects the adapter named by config. Configuration is never inferred:
// an absent, malformed, or unregistered name fails before a factory runs.
// The returned Adapter is owned by the caller, which must Close it.
func (r *Registry) Open(config AdapterConfig) (Adapter, error) {
	if !validAdapterName(config.Name) {
		return nil, NewError("invalid_argument", "embedding adapter name is invalid", nil)
	}
	if r == nil {
		return nil, NewError("not_available", "embedding registry is unavailable", nil)
	}

	r.mu.RLock()
	factory, exists := r.factories[config.Name]
	r.mu.RUnlock()
	if !exists {
		return nil, NewError("not_available", "configured embedding adapter is not registered", nil)
	}

	adapter, err := factory(config)
	if err != nil {
		if !nilAdapter(adapter) {
			_ = adapter.Close()
		}
		return nil, NewError("invalid_argument", "embedding adapter configuration was rejected", err)
	}
	if nilAdapter(adapter) {
		return nil, NewError("not_available", "embedding adapter factory returned no adapter", nil)
	}
	if err := adapter.Identity().Validate(); err != nil {
		_ = adapter.Close()
		return nil, NewError("not_available", "embedding adapter exposed an invalid identity", err)
	}
	return adapter, nil
}

// Names returns the registered configuration names in lexical order. It is a
// copy, so callers cannot mutate registry state.
func (r *Registry) Names() []string {
	if r == nil {
		return []string{}
	}
	r.mu.RLock()
	names := make([]string, 0, len(r.factories))
	for name := range r.factories {
		names = append(names, name)
	}
	r.mu.RUnlock()
	slices.Sort(names)
	return names
}

func validAdapterName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := range name {
		isLowerLetter := name[i] >= 'a' && name[i] <= 'z'
		isDigit := name[i] >= '0' && name[i] <= '9'
		if !isLowerLetter && !isDigit && name[i] != '-' {
			return false
		}
	}
	return name[0] >= 'a' && name[0] <= 'z' && name[len(name)-1] != '-'
}

// nilAdapter handles a typed nil returned through Adapter. Without this check,
// an arbitrary registered factory could make identity validation panic instead
// of returning the stable boundary error promised by Open.
func nilAdapter(adapter Adapter) bool {
	if adapter == nil {
		return true
	}
	value := reflect.ValueOf(adapter)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func (c AdapterConfig) String() string {
	return fmt.Sprintf("AdapterConfig{Name: %q}", c.Name)
}
