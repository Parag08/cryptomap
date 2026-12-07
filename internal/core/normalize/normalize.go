// Package normalize turns raw observations into assets, crypto uses and
// links. Each observation kind has one file with its normalizer; this file
// dispatches to them.
package normalize

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
)

// Func normalizes one observation. index is the observation's position in the
// batch, which evidence refers to.
type Func func(n *Normalizer, o model.Observation, index int) (inventory.Batch, error)

type kind struct {
	maxVersion int
	fn         Func
}

// kinds is filled by the init function of each observation kind's file.
var kinds = map[model.ObsKind]kind{}

// register binds a normalizer to an observation kind, for payload versions 1
// to maxVersion.
func register(k model.ObsKind, maxVersion int, fn Func) { kinds[k] = kind{maxVersion, fn} }

// Confidence is the confidence (C) of each kind of evidence (RISK_MODEL §1b).
type Confidence struct {
	Live       float64 // observed on a live system: a handshake, a cloud API
	ConfigFile float64 // a configuration file in a repository
	CodeRecent float64 // a call in code, in a file changed within CodeOldYears
	CodeOld    float64 // a call in code, in an older file
	CodeLow    float64 // a match under a low-confidence path (tests, vendored code)
	// CodeOldYears is the age from which a file counts as old.
	CodeOldYears int
}

// Normalizer resolves algorithm names through the registry.
type Normalizer struct {
	reg        *classify.Registry
	confidence Confidence
}

// New builds a normalizer.
func New(reg *classify.Registry, c Confidence) *Normalizer {
	return &Normalizer{reg: reg, confidence: c}
}

// Normalize dispatches one observation to the normalizer of its kind.
func (n *Normalizer) Normalize(o model.Observation, index int) (inventory.Batch, error) {
	k, ok := kinds[o.Kind]
	switch {
	case !ok:
		return inventory.Batch{}, fmt.Errorf("observation %d: no normalizer for kind %q", index, o.Kind)
	case o.PayloadVersion < 1 || o.PayloadVersion > k.maxVersion:
		return inventory.Batch{}, fmt.Errorf("observation %d: %s payload version %d is not supported (1 to %d are)",
			index, o.Kind, o.PayloadVersion, k.maxVersion)
	}
	b, err := k.fn(n, o, index)
	if err != nil {
		return inventory.Batch{}, fmt.Errorf("observation %d (%s): %w", index, o.Kind, err)
	}
	return b, nil
}

// endpointRef is the natural key of an endpoint: host:port.
func endpointRef(s model.SubjectRef) (inventory.Ref, error) {
	if s.Host == "" || s.Port < 1 || s.Port > 65535 {
		return inventory.Ref{}, fmt.Errorf("subject is not an endpoint: host %q, port %d", s.Host, s.Port)
	}
	return inventory.Ref{Type: model.AssetEndpoint, Natural: net.JoinHostPort(s.Host, strconv.Itoa(s.Port))}, nil
}

// use builds a live-observed crypto use with one piece of evidence.
func (n *Normalizer) use(asset inventory.Ref, a classify.Algorithm, purpose model.Purpose, context string, o model.Observation, index int, excerpt map[string]any) inventory.Use {
	return n.useWith(n.confidence.Live, asset, a, purpose, context, o, index, excerpt)
}

// useWith builds a crypto use with one piece of evidence.
func (n *Normalizer) useWith(confidence float64, asset inventory.Ref, a classify.Algorithm, purpose model.Purpose, context string, o model.Observation, index int, excerpt map[string]any) inventory.Use {
	raw, err := json.Marshal(excerpt)
	if err != nil { // unreachable: excerpts hold strings and numbers
		raw = []byte("{}")
	}
	return inventory.Use{
		UseKey:          inventory.UseKey{Asset: asset, Algorithm: a.Qualified(), Purpose: purpose, Context: context},
		Status:          a.Status,
		Deprecated:      a.Deprecated,
		Confidence:      confidence,
		RegistryVersion: n.reg.Version(),
		Evidence:        []inventory.Evidence{{Source: o.Source, ObservedAt: o.ObservedAt, Observation: index, Excerpt: raw}},
	}
}
