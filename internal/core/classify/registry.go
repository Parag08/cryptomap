package classify

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/Parag08/cryptomap/internal/model"
)

// File is the registry's name inside the data directory.
const File = "algorithms.yaml"

// UnknownID is the id of the Algorithm returned for an unrecognized spelling.
const UnknownID = "unknown"

// Hygiene marks an algorithm that is weak against today's computers, which
// the quantum status does not cover (docs/CLASSIFICATION.md).
type Hygiene string

// Hygiene levels.
const (
	HygieneNone   Hygiene = ""
	HygieneLow    Hygiene = "low"
	HygieneBroken Hygiene = "broken"
)

// Parameter kinds of a parameterized entry.
const (
	paramBits  = "bits"
	paramCurve = "curve"
)

// Algorithm is one resolved algorithm.
type Algorithm struct {
	ID             string
	Family         string
	Purposes       []model.Purpose // more than one means the context decides
	Status         model.QuantumStatus
	Hygiene        Hygiene
	Deprecated     bool // a pre-standard draft that should be upgraded
	Standards      []string
	Recommendation string
	// Primitive is the CycloneDX primitive (kem, ae, block-cipher...) where
	// the purpose alone does not say it; "" otherwise.
	Primitive string
	// NISTLevel is the NIST post-quantum security category, 1 to 5; nil
	// where the registry gives none.
	NISTLevel *int

	Bits  int    // key size, for entries parameterized by bits; 0 if not known
	Curve string // canonical curve name, for entries parameterized by curve
	Raw   string // the spelling that was resolved
}

// Qualified is the id with its key size or curve, as stored on a crypto use:
// "rsa-2048", "ecdsa-p256", "x25519mlkem768".
func (a Algorithm) Qualified() string {
	switch {
	case a.Bits > 0:
		return a.ID + "-" + strconv.Itoa(a.Bits)
	case a.Curve != "":
		return a.ID + "-" + strings.ToLower(strings.ReplaceAll(a.Curve, "-", ""))
	}
	return a.ID
}

// Hints is what a collector knows about an algorithm besides its name.
type Hints struct {
	Bits  int    // public key size
	Curve string // curve name in any spelling the registry knows
}

// Registry resolves algorithm spellings. It is safe for concurrent use.
type Registry struct {
	version  int
	entries  []entry
	exact    map[string]target
	codes    map[int][]uint16 // entry -> its TLS codepoint aliases
	prefixes []prefix         // longest first
	curves   map[string]string
	markers  map[string]struct{}
	log      *slog.Logger

	mu     sync.Mutex
	logged map[string]struct{}
}

type target struct {
	entry int
	bits  int
	curve string
}

type prefix struct {
	text  string
	entry int
}

type entry struct {
	ID             string            `yaml:"id"`
	Family         string            `yaml:"family"`
	Purpose        purposes          `yaml:"purpose"`
	Status         string            `yaml:"status"`
	Hygiene        string            `yaml:"hygiene"`
	Deprecated     bool              `yaml:"deprecated"`
	Parameterized  string            `yaml:"parameterized"`
	Aliases        []string          `yaml:"aliases"`
	Prefixes       []string          `yaml:"prefixes"`
	AliasParams    map[string]string `yaml:"alias_params"`
	Standards      []string          `yaml:"standards"`
	Recommendation string            `yaml:"recommendation"`
	Primitive      string            `yaml:"primitive"`
	NISTLevel      *int              `yaml:"nist_level"`
}

// primitives are the values of `primitive:`, the CycloneDX 1.6 names.
var primitives = []string{
	"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown",
}

// purposes reads `purpose: x` and `purpose: [x, y]`.
type purposes []string

func (p *purposes) UnmarshalYAML(n *yaml.Node) error {
	var one string
	if n.Decode(&one) == nil {
		*p = purposes{one}
		return nil
	}
	var many []string
	if err := n.Decode(&many); err != nil {
		return fmt.Errorf("line %d: purpose must be a name or a list of names", n.Line)
	}
	*p = many
	return nil
}

type file struct {
	Version    int                 `yaml:"version"`
	Curves     map[string][]string `yaml:"curves"`
	Markers    []string            `yaml:"markers"`
	Algorithms []entry             `yaml:"algorithms"`
}

// Load reads and checks algorithms.yaml from fsys (see data.FS).
func Load(fsys fs.FS, log *slog.Logger) (*Registry, error) {
	b, err := fs.ReadFile(fsys, File)
	if err != nil {
		return nil, fmt.Errorf("read algorithm registry: %w", err)
	}
	return Parse(b, log)
}

// Parse builds a Registry from the YAML in b. It reports every problem in the
// file at once.
func Parse(b []byte, log *slog.Logger) (*Registry, error) {
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", File, err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse %s: the file must hold one YAML document, found another after ---", File)
	}
	r := &Registry{
		version: f.Version, entries: f.Algorithms, log: log,
		exact: map[string]target{}, codes: map[int][]uint16{}, curves: map[string]string{}, markers: map[string]struct{}{}, logged: map[string]struct{}{},
	}
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if f.Version < 1 {
		fail("version must be 1 or more, got %d", f.Version)
	}
	if len(f.Algorithms) == 0 {
		fail("no algorithms")
	}

	for _, m := range f.Markers {
		k := key(m)
		if _, dup := r.markers[k]; dup || k == "" {
			fail("markers: %q is empty or listed twice", m)
		}
		r.markers[k] = struct{}{}
	}
	for _, canonical := range sortedKeys(f.Curves) {
		for _, name := range append([]string{canonical}, f.Curves[canonical]...) {
			k := strings.ToLower(strings.TrimSpace(name))
			if prev, dup := r.curves[k]; dup {
				fail("curve name %q is listed for both %s and %s", name, prev, canonical)
				continue
			}
			r.curves[k] = canonical
		}
	}

	ids := map[string]bool{}
	owner := map[string]string{}       // exact key -> id
	prefixOwner := map[string]string{} // prefix -> id
	for i, e := range f.Algorithms {
		name := e.ID
		if name == "" {
			name = fmt.Sprintf("algorithm #%d", i+1)
			fail("%s: no id", name)
		} else if e.ID != strings.ToLower(e.ID) || e.ID == UnknownID {
			fail("%s: an id must be lower-case and not %q", e.ID, UnknownID)
		}
		if ids[e.ID] {
			fail("%s: duplicate id", name)
			continue
		}
		ids[e.ID] = true

		if !validStatus(e.Status) {
			fail("%s: status %q is not one of vulnerable, weakened, safe, hybrid", name, e.Status)
		}
		if len(e.Purpose) == 0 {
			fail("%s: no purpose", name)
		}
		for _, p := range e.Purpose {
			if !validPurpose(p) {
				fail("%s: unknown purpose %q", name, p)
			}
		}
		switch Hygiene(e.Hygiene) {
		case HygieneNone, HygieneLow, HygieneBroken:
		default:
			fail("%s: hygiene %q is not low or broken", name, e.Hygiene)
		}
		if e.Primitive != "" && !slices.Contains(primitives, e.Primitive) {
			fail("%s: primitive %q is not one of %s", name, e.Primitive, strings.Join(primitives, ", "))
		}
		if e.NISTLevel != nil && (*e.NISTLevel < 1 || *e.NISTLevel > 5) {
			fail("%s: nist_level %d is not 1 to 5", name, *e.NISTLevel)
		}
		switch e.Parameterized {
		case "", paramBits, paramCurve:
		default:
			fail("%s: parameterized %q is not bits or curve", name, e.Parameterized)
		}
		if len(e.AliasParams) > 0 && e.Parameterized == "" {
			fail("%s: alias_params needs parameterized", name)
		}

		add := func(alias string, t target) {
			k := key(alias)
			if k == "" {
				fail("%s: empty alias", name)
				return
			}
			if prev, dup := owner[k]; dup {
				if prev == e.ID {
					fail("%s: alias %q is listed twice", name, alias)
				} else {
					fail("%s: alias %q already belongs to %s", name, alias, prev)
				}
				return
			}
			owner[k] = e.ID
			r.exact[k] = t
			if code, isCode := codepoint(k); isCode {
				r.codes[t.entry] = append(r.codes[t.entry], code)
			}
		}
		add(e.ID, target{entry: i})
		for _, a := range e.Aliases {
			if key(a) == key(e.ID) { // the id written in its usual capitals
				continue
			}
			add(a, target{entry: i})
		}
		for _, a := range sortedKeys(e.AliasParams) {
			t := target{entry: i}
			v := e.AliasParams[a]
			switch e.Parameterized {
			case paramBits:
				n, err := strconv.Atoi(v)
				if err != nil || n <= 0 {
					fail("%s: alias_params %q: %q is not a key size", name, a, v)
				}
				t.bits = n
			case paramCurve:
				c, ok := r.curves[strings.ToLower(v)]
				if !ok {
					fail("%s: alias_params %q: curve %q is not under curves", name, a, v)
				}
				t.curve = c
			}
			add(a, t)
		}
		for _, p := range e.Prefixes {
			k := strings.ToLower(strings.TrimSpace(p))
			if k == "" {
				fail("%s: empty prefix", name)
				continue
			}
			if prev, dup := prefixOwner[k]; dup {
				fail("%s: prefix %q already belongs to %s", name, p, prev)
				continue
			}
			prefixOwner[k] = e.ID
			r.prefixes = append(r.prefixes, prefix{text: k, entry: i})
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("%s is invalid:\n%w", File, err)
	}
	sort.SliceStable(r.prefixes, func(a, b int) bool { return len(r.prefixes[a].text) > len(r.prefixes[b].text) })
	return r, nil
}

// Version is the registry version, stored with each crypto use so results can
// be recomputed when the file changes.
func (r *Registry) Version() int { return r.version }

// IDs returns every canonical id, in file order.
func (r *Registry) IDs() []string {
	ids := make([]string, len(r.entries))
	for i, e := range r.entries {
		ids[i] = e.ID
	}
	return ids
}

// Resolve maps a collector's spelling of an algorithm to its registry entry.
// For an unrecognized spelling it returns an Algorithm with id and status
// "unknown" and false, and logs the spelling the first time it is seen.
func (r *Registry) Resolve(raw string, h Hints) (Algorithm, bool) {
	k := key(raw)
	t, ok := r.exact[k]
	if !ok {
		for _, p := range r.prefixes {
			if strings.HasPrefix(k, p.text) {
				t, ok = target{entry: p.entry}, true
				break
			}
		}
	}
	if !ok {
		r.logUnknown(raw, k)
		return Algorithm{
			ID: UnknownID, Purposes: []model.Purpose{model.PurposeUnknown}, Status: model.StatusUnknown, Raw: raw,
		}, false
	}
	return r.algorithm(t, raw, h), true
}

// Describe returns the registry entry of an algorithm as stored on a crypto
// use (Algorithm.Qualified): "rsa-2048", "ecdsa-p256", "x25519mlkem768". It
// logs nothing, and returns false for a name the registry does not have.
func (r *Registry) Describe(qualified string) (Algorithm, bool) {
	k := key(qualified)
	if t, ok := r.exact[k]; ok {
		return r.algorithm(t, qualified, Hints{}), true
	}
	i := strings.LastIndex(k, "-")
	if i < 0 {
		return Algorithm{}, false
	}
	t, ok := r.exact[k[:i]]
	if !ok || r.entries[t.entry].ID != k[:i] {
		return Algorithm{}, false
	}
	var h Hints
	switch param := k[i+1:]; r.entries[t.entry].Parameterized {
	case paramBits:
		n, err := strconv.Atoi(param)
		if err != nil || n <= 0 {
			return Algorithm{}, false
		}
		h.Bits = n
	case paramCurve:
		h.Curve = param
	default:
		return Algorithm{}, false
	}
	return r.algorithm(t, qualified, h), true
}

func (r *Registry) algorithm(t target, raw string, h Hints) Algorithm {
	e := r.entries[t.entry]
	a := Algorithm{
		ID: e.ID, Family: e.Family, Status: model.QuantumStatus(e.Status), Hygiene: Hygiene(e.Hygiene),
		Deprecated: e.Deprecated, Recommendation: e.Recommendation, Raw: raw,
		Standards: append([]string(nil), e.Standards...), Primitive: e.Primitive,
	}
	if e.NISTLevel != nil {
		lvl := *e.NISTLevel
		a.NISTLevel = &lvl
	}
	for _, p := range e.Purpose {
		a.Purposes = append(a.Purposes, model.Purpose(p))
	}
	// What the collector measured wins over what the name implies.
	switch e.Parameterized {
	case paramBits:
		a.Bits = t.bits
		if h.Bits > 0 {
			a.Bits = h.Bits
		}
	case paramCurve:
		a.Curve = t.curve
		if c := strings.TrimSpace(h.Curve); c != "" {
			a.Curve = c // an unlisted curve is kept as reported
			if canonical, ok := r.curves[strings.ToLower(c)]; ok {
				a.Curve = canonical
			}
		}
	}
	return a
}

// Marker reports whether a name that appears in a protocol's algorithm list
// is a signalling value and not an algorithm (the `markers:` list).
func (r *Registry) Marker(raw string) bool {
	_, ok := r.markers[key(raw)]
	return ok
}

// TLSGroup returns the TLS NamedGroup codepoint of a key-exchange group given
// in any spelling ("X25519MLKEM768", "P-256", "0x11ec"), with its canonical
// id. It reports false for anything that is not one group with one codepoint.
func (r *Registry) TLSGroup(raw string) (id string, code uint16, ok bool) {
	t, found := r.exact[key(raw)]
	if !found || len(r.codes[t.entry]) != 1 || !slices.Contains(r.entries[t.entry].Purpose, string(model.PurposeKeyExchange)) {
		return "", 0, false
	}
	return r.entries[t.entry].ID, r.codes[t.entry][0], true
}

// codepoint reads a key in the "0x001d" form that key produces.
func codepoint(k string) (uint16, bool) {
	if len(k) != 6 || !strings.HasPrefix(k, "0x") {
		return 0, false
	}
	n, err := strconv.ParseUint(k[2:], 16, 16)
	return uint16(n), err == nil
}

// maxLoggedUnknown bounds the memory spent remembering what was logged; names
// come from scanned hosts. Past it, new unknown names are no longer logged.
const (
	maxLoggedUnknown = 4096
	maxLoggedLength  = 128
)

func (r *Registry) logUnknown(raw, k string) {
	if len(k) > maxLoggedLength {
		k, raw = k[:maxLoggedLength], strings.ToValidUTF8(raw[:min(len(raw), maxLoggedLength)], "")
	}
	r.mu.Lock()
	_, seen := r.logged[k]
	full := len(r.logged) >= maxLoggedUnknown
	if !seen && !full {
		r.logged[k] = struct{}{}
	}
	r.mu.Unlock()
	if seen || full || r.log == nil {
		return
	}
	r.log.Warn("unknown algorithm; add it to data/algorithms.yaml", "algorithm", raw, "registry_version", r.version)
}

// key is the form aliases are compared in: trimmed, lower-case, and a TLS
// codepoint in hex or decimal as four hex digits ("0x1D", "29" -> "0x001d").
func key(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var n uint64
	var err error
	switch {
	case s == "" || len(s) > 6:
		return s
	case strings.HasPrefix(s, "0x"):
		n, err = strconv.ParseUint(s[2:], 16, 16)
	case s[0] >= '0' && s[0] <= '9':
		n, err = strconv.ParseUint(s, 10, 16)
	default:
		return s
	}
	if err != nil {
		return s
	}
	return fmt.Sprintf("0x%04x", n)
}

func validStatus(s string) bool {
	switch model.QuantumStatus(s) {
	case model.StatusVulnerable, model.StatusWeakened, model.StatusSafe, model.StatusHybrid:
		return true // "unknown" is only for what the registry does not list
	}
	return false
}

func validPurpose(p string) bool {
	switch model.Purpose(p) {
	case model.PurposeKeyExchange, model.PurposeSignature, model.PurposeEncryption,
		model.PurposeHash, model.PurposeKeyWrap, model.PurposeMAC:
		return true
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
