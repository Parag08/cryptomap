package collector

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
)

// Registration describes one collector. Packages call Register from init, and
// internal/collector/all imports every such package.
type Registration struct {
	Name  string
	Kinds []TargetKind // the targets it can scan
	New   func(Deps) (Collector, error)
}

var (
	mu            sync.RWMutex
	registrations = map[string]Registration{}
	invalid       []error // bad registrations, reported by New and For
)

// Register adds a collector. A nameless, incomplete or duplicate registration
// is a programming error; it is kept and returned by every later New and For,
// so the binary fails at start-up instead of panicking in init.
func Register(r Registration) {
	mu.Lock()
	defer mu.Unlock()
	switch _, dup := registrations[r.Name]; {
	case r.Name == "" || r.New == nil || len(r.Kinds) == 0:
		invalid = append(invalid, fmt.Errorf("collector: incomplete registration %q", r.Name))
	case dup:
		invalid = append(invalid, fmt.Errorf("collector: %q registered twice", r.Name))
	default:
		registrations[r.Name] = r
	}
}

// Names returns the registered collectors that handle kind, sorted.
func Names(kind TargetKind) []string {
	mu.RLock()
	defer mu.RUnlock()
	var names []string
	for name, r := range registrations {
		if slices.Contains(r.Kinds, kind) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// New builds the named collector.
func New(name string, d Deps) (Collector, error) {
	mu.RLock()
	r, ok := registrations[name]
	bad := errors.Join(invalid...)
	mu.RUnlock()
	if bad != nil {
		return nil, bad
	}
	if !ok {
		return nil, fmt.Errorf("collector %q is not registered", name)
	}
	c, err := r.New(d)
	if err != nil {
		return nil, fmt.Errorf("collector %s: %w", name, err)
	}
	return c, nil
}

// For builds every collector that handles kind, in name order.
func For(kind TargetKind, d Deps) ([]Collector, error) {
	mu.RLock()
	bad := errors.Join(invalid...)
	mu.RUnlock()
	if bad != nil {
		return nil, bad
	}
	var out []Collector
	for _, name := range Names(kind) {
		c, err := New(name, d)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}
