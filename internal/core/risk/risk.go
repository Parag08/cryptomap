// Package risk computes the PQ risk score and severity of
// docs/RISK_MODEL.md §1. Every constant comes from data/risk.yaml.
package risk

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"slices"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/model"
)

// File is the model's file name inside the data directory.
const File = "risk.yaml"

// Difficulty is how hard a fix is; a finding rule declares it.
type Difficulty string

// Difficulties.
const (
	DifficultyConfig Difficulty = "config" // a configuration change
	DifficultyCode   Difficulty = "code"   // a library or code change
	DifficultyVendor Difficulty = "vendor" // blocked on a vendor or platform
)

// Evidence kinds of the confidence table (RISK_MODEL §1b).
const (
	EvidenceLive       = "live"
	EvidenceConfigFile = "config-file"
	EvidenceCodeRecent = "code-recent"
	EvidenceCodeOld    = "code-old"
	EvidenceCodeLow    = "code-low"
)

type band struct {
	Min      float64        `yaml:"min"`
	Severity model.Severity `yaml:"severity"`
}

type file struct {
	Version         int            `yaml:"version"`
	HorizonYears    int            `yaml:"horizon_years"`
	SaturationRatio float64        `yaml:"saturation_ratio"`
	UrgencyFloor    float64        `yaml:"urgency_floor"`
	MigrationYears  map[string]int `yaml:"migration_years"`
	Urgency         struct {
		SignatureLongLived float64 `yaml:"signature_long_lived"`
		Signature          float64 `yaml:"signature"`
		UnknownPurpose     float64 `yaml:"unknown_purpose"`
		Weakened           float64 `yaml:"weakened"`
		UnknownStatus      float64 `yaml:"unknown_status"`
	} `yaml:"urgency"`
	LongLivedRootYears int                        `yaml:"long_lived_root_years"`
	CodeOldYears       int                        `yaml:"code_old_years"`
	Exposure           map[model.Exposure]float64 `yaml:"exposure"`
	Difficulty         map[Difficulty]float64     `yaml:"difficulty"`
	Confidence         map[string]float64         `yaml:"confidence"`
	AgreementBonus     float64                    `yaml:"agreement_bonus"`
	SeverityBands      []band                     `yaml:"severity_bands"`
	HygieneScores      map[model.Severity]float64 `yaml:"hygiene_scores"`
	ReadinessWeights   map[model.Exposure]float64 `yaml:"readiness_weights"`
}

// Model is the loaded risk model.
type Model struct{ f file }

const defaultPurpose = "default"

var (
	exposures  = []model.Exposure{model.ExposureInternet, model.ExposureUnknown, model.ExposureInternal}
	severities = []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo}
)

// Load reads and validates risk.yaml. It reports every problem at once.
func Load(fsys fs.FS) (*Model, error) {
	var f file
	if err := data.Decode(fsys, File, &f); err != nil {
		return nil, err
	}
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(File+": "+format, args...)) }
	unit := func(name string, v float64) {
		if v < 0 || v > 1 || math.IsNaN(v) {
			fail("%s must be between 0 and 1, got %v", name, v)
		}
	}
	if f.Version < 1 {
		fail("version must be 1 or more, got %d", f.Version)
	}
	if f.HorizonYears < 1 {
		fail("horizon_years must be 1 or more, got %d", f.HorizonYears)
	}
	if !(f.SaturationRatio > 0) {
		fail("saturation_ratio must be positive, got %v", f.SaturationRatio)
	}
	if f.CodeOldYears < 1 {
		fail("code_old_years must be 1 or more, got %d", f.CodeOldYears)
	}
	if f.LongLivedRootYears < 1 {
		fail("long_lived_root_years must be 1 or more, got %d", f.LongLivedRootYears)
	}
	if _, ok := f.MigrationYears[defaultPurpose]; !ok {
		fail("migration_years needs a %q entry", defaultPurpose)
	}
	for purpose, years := range f.MigrationYears {
		if years < 0 {
			fail("migration_years.%s must not be negative", purpose)
		}
	}
	unit("urgency_floor", f.UrgencyFloor)
	unit("urgency.signature_long_lived", f.Urgency.SignatureLongLived)
	unit("urgency.signature", f.Urgency.Signature)
	unit("urgency.unknown_purpose", f.Urgency.UnknownPurpose)
	unit("urgency.weakened", f.Urgency.Weakened)
	unit("urgency.unknown_status", f.Urgency.UnknownStatus)
	unit("agreement_bonus", f.AgreementBonus)
	for _, e := range exposures {
		if _, ok := f.Exposure[e]; !ok {
			fail("exposure.%s is missing", e)
		}
		if _, ok := f.ReadinessWeights[e]; !ok {
			fail("readiness_weights.%s is missing", e)
		}
		unit("exposure."+string(e), f.Exposure[e])
		unit("readiness_weights."+string(e), f.ReadinessWeights[e])
	}
	for _, d := range []Difficulty{DifficultyConfig, DifficultyCode, DifficultyVendor} {
		if _, ok := f.Difficulty[d]; !ok {
			fail("difficulty.%s is missing", d)
		}
		unit("difficulty."+string(d), f.Difficulty[d])
	}
	for _, kind := range []string{EvidenceLive, EvidenceConfigFile, EvidenceCodeRecent, EvidenceCodeOld, EvidenceCodeLow} {
		if _, ok := f.Confidence[kind]; !ok {
			fail("confidence.%s is missing", kind)
		}
		unit("confidence."+kind, f.Confidence[kind])
	}
	for _, s := range severities {
		score, ok := f.HygieneScores[s]
		if !ok || score < 0 || score > 100 {
			fail("hygiene_scores.%s must be between 0 and 100", s)
		}
	}
	if len(f.SeverityBands) == 0 || f.SeverityBands[len(f.SeverityBands)-1].Min != 0 {
		fail("severity_bands must end with a band whose min is 0")
	}
	for i, b := range f.SeverityBands {
		if !slices.Contains(severities, b.Severity) {
			fail("severity_bands[%d]: unknown severity %q", i, b.Severity)
		}
		if i > 0 && b.Min >= f.SeverityBands[i-1].Min {
			fail("severity_bands must be ordered from the highest min to the lowest")
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return &Model{f: f}, nil
}

// SecrecyYears resolves how long an asset's data must stay secret
// (RISK_MODEL §1a): the first value that is set, in order: the asset's own, a
// data-retention tag on the resource, the source's default; otherwise fallback.
func SecrecyYears(fallback int, inOrder ...*int) int {
	for _, v := range inOrder {
		if v != nil {
			return *v
		}
	}
	return fallback
}

// Input describes one crypto use to score.
type Input struct {
	Purpose      model.Purpose
	Status       model.QuantumStatus
	LongLived    bool // a signature by a long-lived root: CA certificate, code signing, KMS signing key
	Exposure     model.Exposure
	Difficulty   Difficulty
	Confidence   float64
	SecrecyYears int
}

// LongLivedYears is the validity above which a CA certificate counts as a
// long-lived root.
func (m *Model) LongLivedYears() int { return m.f.LongLivedRootYears }

// CodeOldYears is the age from which a source file counts as old: a call in
// it has the lower "code-old" confidence (RISK_MODEL §1b).
func (m *Model) CodeOldYears() int { return m.f.CodeOldYears }

func (m *Model) migrationYears(p model.Purpose) int {
	if y, ok := m.f.MigrationYears[string(p)]; ok {
		return y
	}
	return m.f.MigrationYears[defaultPurpose]
}

// urgency is the U factor (RISK_MODEL §1a).
func (m *Model) urgency(in Input) float64 {
	switch in.Status {
	case model.StatusSafe, model.StatusHybrid:
		return 0
	case model.StatusWeakened:
		return m.f.Urgency.Weakened
	case model.StatusVulnerable:
	default:
		return m.f.Urgency.UnknownStatus
	}
	switch in.Purpose {
	case model.PurposeKeyExchange, model.PurposeKeyWrap, model.PurposeEncryption:
		ratio := float64(in.SecrecyYears+m.migrationYears(in.Purpose)) / float64(m.f.HorizonYears)
		return min(max(ratio/m.f.SaturationRatio, m.f.UrgencyFloor), 1)
	case model.PurposeSignature:
		if in.LongLived {
			return m.f.Urgency.SignatureLongLived
		}
		return m.f.Urgency.Signature
	default:
		return m.f.Urgency.UnknownPurpose
	}
}

// Score is risk = 100 × U × E × D × C, rounded to one decimal, with the
// factors behind it and its severity.
func (m *Model) Score(in Input) (float64, model.RiskFactors, model.Severity) {
	exposure, ok := m.f.Exposure[in.Exposure]
	if !ok {
		exposure = m.f.Exposure[model.ExposureUnknown]
	}
	f := model.RiskFactors{
		Urgency:        m.urgency(in),
		Exposure:       exposure,
		Doability:      m.f.Difficulty[in.Difficulty],
		Confidence:     min(max(in.Confidence, 0), 1),
		SecrecyYears:   in.SecrecyYears,
		MigrationYears: m.migrationYears(in.Purpose),
		HorizonYears:   m.f.HorizonYears,
	}
	score := math.Round(1000*f.Urgency*f.Exposure*f.Doability*f.Confidence) / 10
	return score, f, m.Severity(score)
}

// Severity is the band a score falls in (RISK_MODEL §1c).
func (m *Model) Severity(score float64) model.Severity {
	for _, b := range m.f.SeverityBands {
		if score >= b.Min {
			return b.Severity
		}
	}
	return model.SeverityInfo
}

// HygieneScore is the score a hygiene finding of the given severity sorts by.
func (m *Model) HygieneScore(s model.Severity) float64 { return m.f.HygieneScores[s] }

// Confidence is the C factor for one kind of evidence (RISK_MODEL §1b); 0 for
// an unknown kind.
func (m *Model) Confidence(evidence string) float64 { return m.f.Confidence[evidence] }

// Agree is the confidence when several independent sources report the same
// use: the highest, plus a bonus, capped at 1.
func (m *Model) Agree(confidences ...float64) float64 {
	if len(confidences) == 0 {
		return 0
	}
	best := slices.Max(confidences)
	if len(confidences) > 1 {
		best = min(math.Round((best+m.f.AgreementBonus)*100)/100, 1)
	}
	return best
}

// ReadinessWeight is an asset's weight in the readiness score (RISK_MODEL §5).
func (m *Model) ReadinessWeight(e model.Exposure) float64 {
	if w, ok := m.f.ReadinessWeights[e]; ok {
		return w
	}
	return m.f.ReadinessWeights[model.ExposureUnknown]
}
