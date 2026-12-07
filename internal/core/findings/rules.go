// Package findings is the rule engine: data/rules.yaml declares each finding
// rule and binds it to a named predicate in predicates.go
// (docs/RISK_MODEL.md §3 and §4).
package findings

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/core/risk"
	"github.com/Parag08/cryptomap/internal/model"
)

// File is the rules file's name inside the data directory.
const File = "rules.yaml"

// Params are a predicate's arguments from the rule.
type Params struct {
	Versions   []string `yaml:"versions"`
	Algorithms []string `yaml:"algorithms"`
	Hashes     []string `yaml:"hashes"`
	MinBits    int      `yaml:"min_bits"`
}

// Rule is one finding rule.
type Rule struct {
	ID             string          `yaml:"id"`
	Kind           string          `yaml:"kind"`
	Asset          model.AssetType `yaml:"asset"`
	Protocols      []string        `yaml:"protocols"`
	When           string          `yaml:"when"`
	Params         Params          `yaml:"params"`
	Wave           model.Wave      `yaml:"wave"`
	Difficulty     risk.Difficulty `yaml:"difficulty"`
	Severity       model.Severity  `yaml:"severity"`
	Title          string          `yaml:"title"`
	Recommendation string          `yaml:"recommendation"`
}

type file struct {
	Version int    `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

// Options are the inputs of an evaluation that do not come from data files.
type Options struct {
	Now                 time.Time
	CertExpiryWarnDays  int // CRYPTOMAP_CERT_EXPIRY_WARN_DAYS
	DefaultSecrecyYears int // CRYPTOMAP_RISK_DEFAULT_SECRECY_YEARS
	// Secrecy returns the secrecy lifetime a user set on an asset, or nil.
	// It wins over what the scan itself found (docs/RISK_MODEL.md §1a).
	Secrecy func(t model.AssetType, natural string) *int
}

// Engine evaluates the rules.
type Engine struct {
	rules   []Rule
	risk    *risk.Model
	version int
}

// Version is the version of rules.yaml, stored with each scan run.
func (e *Engine) Version() int { return e.version }

// Load reads and validates rules.yaml. It reports every problem at once.
func Load(fsys fs.FS, m *risk.Model) (*Engine, error) {
	var f file
	if err := data.Decode(fsys, File, &f); err != nil {
		return nil, err
	}
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(File+": "+format, args...)) }
	if f.Version < 1 {
		fail("version must be 1 or more, got %d", f.Version)
	}
	if len(f.Rules) == 0 {
		fail("no rules")
	}
	seen := map[string]bool{}
	for i, r := range f.Rules {
		name := fmt.Sprintf("rule %q", r.ID)
		if r.ID == "" {
			name = fmt.Sprintf("rules[%d]", i)
			fail("%s has no id", name)
		}
		if seen[r.ID] {
			fail("%s is declared twice", name)
		}
		seen[r.ID] = true
		p, ok := predicates[r.When]
		if !ok {
			fail("%s: unknown predicate %q", name, r.When)
		} else if err := p.check(r.Params); err != nil {
			fail("%s: %w", name, err)
		}
		if r.Asset != "" && !r.Asset.Valid() {
			fail("%s: unknown asset type %q", name, r.Asset)
		}
		for _, p := range r.Protocols {
			if !slices.Contains(inventory.Protocols, p) {
				fail("%s: unknown protocol %q", name, p)
			}
		}
		if !slices.Contains([]model.Wave{model.WaveNow, model.WaveNext, model.WaveBlocked}, r.Wave) {
			fail("%s: wave must be now, next or blocked, got %q", name, r.Wave)
		}
		if r.Title == "" || r.Recommendation == "" {
			fail("%s needs a title and a recommendation", name)
		}
		switch r.Kind {
		case inventory.KindPQ:
			if !slices.Contains([]risk.Difficulty{risk.DifficultyConfig, risk.DifficultyCode, risk.DifficultyVendor}, r.Difficulty) {
				fail("%s: difficulty must be config, code or vendor, got %q", name, r.Difficulty)
			}
			if r.Severity != "" {
				fail("%s: a pq rule's severity comes from its score; remove severity", name)
			}
		case inventory.KindHygiene:
			if !slices.Contains([]model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo}, r.Severity) {
				fail("%s: unknown severity %q", name, r.Severity)
			}
			if r.Difficulty != "" {
				fail("%s: difficulty applies to pq rules only", name)
			}
		default:
			fail("%s: kind must be pq or hygiene, got %q", name, r.Kind)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return &Engine{rules: f.Rules, risk: m, version: f.Version}, nil
}

// Rules returns the loaded rules, in file order.
func (e *Engine) Rules() []Rule { return slices.Clone(e.rules) }

// view is one asset with its crypto uses, as a predicate sees it.
type view struct {
	asset *inventory.Asset
	uses  []*inventory.Use
	opts  Options
}

// Evaluate runs every rule against every asset and returns the findings,
// highest risk first. At most one finding per (asset, rule).
func (e *Engine) Evaluate(assets []inventory.Asset, uses []inventory.Use, o Options) []inventory.Finding {
	byAsset := map[inventory.Ref][]*inventory.Use{}
	for i := range uses {
		byAsset[uses[i].Asset] = append(byAsset[uses[i].Asset], &uses[i])
	}
	var out []inventory.Finding
	for i := range assets {
		v := view{asset: &assets[i], uses: byAsset[assets[i].Ref], opts: o}
		for _, r := range e.rules {
			if r.Asset != "" && r.Asset != v.asset.Type {
				continue
			}
			if len(r.Protocols) > 0 && !slices.Contains(r.Protocols, v.asset.Labels[inventory.LabelProtocol]) {
				continue
			}
			triggers, ok := predicates[r.When].match(v, r.Params)
			if !ok {
				continue
			}
			f := inventory.Finding{
				Asset: v.asset.Ref, RuleID: r.ID, Kind: r.Kind, Wave: r.Wave, Title: r.Title, Recommendation: r.Recommendation,
				Uses: []inventory.UseKey{},
			}
			for _, u := range triggers {
				f.Uses = append(f.Uses, u.UseKey)
			}
			if r.Kind == inventory.KindHygiene {
				f.Severity, f.RiskScore = r.Severity, e.risk.HygieneScore(r.Severity)
			} else if !e.score(&f, v, r, triggers) {
				continue // every triggering use is quantum-safe: nothing to fix
			}
			out = append(out, f)
		}
	}
	inv := inventory.Inventory{Findings: out}
	inv.Sort()
	return inv.Findings
}

// score sets a PQ finding's risk to the highest among its triggering uses. It
// reports false when that is zero.
func (e *Engine) score(f *inventory.Finding, v view, r Rule, triggers []*inventory.Use) bool {
	// The user's value is only read here, never copied onto the asset: a
	// scan that stored it again would undo an edit made while it ran.
	var set *int
	if v.opts.Secrecy != nil {
		set = v.opts.Secrecy(v.asset.Type, v.asset.Natural)
	}
	secrecy := risk.SecrecyYears(v.opts.DefaultSecrecyYears, set, v.asset.SecrecyYears)
	for _, u := range triggers {
		score, factors, severity := e.risk.Score(risk.Input{
			Purpose: u.Purpose, Status: u.Status, LongLived: v.longLivedRoot(e.risk.LongLivedYears()),
			Exposure: v.asset.Exposure, Difficulty: r.Difficulty, Confidence: u.Confidence, SecrecyYears: secrecy,
		})
		if score > f.RiskScore || f.Severity == "" {
			f.RiskScore, f.RiskFactors, f.Severity = score, factors, severity
		}
	}
	return f.RiskScore > 0
}

// RuleIDs returns the id of every loaded rule, in file order.
func (e *Engine) RuleIDs() []string {
	ids := make([]string, len(e.rules))
	for i, r := range e.rules {
		ids[i] = r.ID
	}
	return ids
}
