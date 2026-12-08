package risk

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/model"
)

func load(t *testing.T) *Model {
	t.Helper()
	m, err := Load(data.FS(""))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The scoring rows of docs/RISK_MODEL.md §6 and the table in §1a.
func TestScore(t *testing.T) {
	m := load(t)
	kex := Input{Purpose: model.PurposeKeyExchange, Status: model.StatusVulnerable, Exposure: model.ExposureInternet, Difficulty: DifficultyConfig, Confidence: 1}
	withSecrecy := func(years int) Input { in := kex; in.SecrecyYears = years; return in }
	for name, tc := range map[string]struct {
		in       Input
		u        float64
		score    float64
		severity model.Severity
	}{
		"internet key exchange, default secrecy 10": {withSecrecy(10), 0.65, 65, model.SeverityHigh},
		"secrecy 25 saturates":                      {withSecrecy(25), 1, 100, model.SeverityCritical},
		"secrecy 17 reaches the ceiling":            {withSecrecy(17), 1, 100, model.SeverityCritical},
		"secrecy 5":                                 {withSecrecy(5), 0.4, 40, model.SeverityMedium},
		"secrecy 1 hits the floor":                  {withSecrecy(1), 0.3, 30, model.SeverityMedium},
		"secrecy 0 hits the floor":                  {withSecrecy(0), 0.3, 30, model.SeverityMedium},
		"KMS RSA signing key, internal": {
			Input{Purpose: model.PurposeSignature, Status: model.StatusVulnerable, LongLived: true, Exposure: model.ExposureInternal, Difficulty: DifficultyCode, Confidence: 1},
			0.8, 34, model.SeverityMedium,
		},
		"rsa.GenerateKey in recent code": {
			Input{Purpose: model.PurposeUnknown, Status: model.StatusVulnerable, Exposure: model.ExposureUnknown, Difficulty: DifficultyCode, Confidence: 0.7},
			0.5, 20.8, model.SeverityLow,
		},
		"the same call in testdata": {
			Input{Purpose: model.PurposeUnknown, Status: model.StatusVulnerable, Exposure: model.ExposureUnknown, Difficulty: DifficultyCode, Confidence: 0.2},
			0.5, 6, model.SeverityInfo,
		},
		"leaf certificate signature, blocked on WebPKI": {
			Input{Purpose: model.PurposeSignature, Status: model.StatusVulnerable, Exposure: model.ExposureInternet, Difficulty: DifficultyVendor, Confidence: 1},
			0.5, 30, model.SeverityMedium,
		},
		"key wrap is harvest-now-decrypt-later too": {
			Input{Purpose: model.PurposeKeyWrap, Status: model.StatusVulnerable, Exposure: model.ExposureInternet, Difficulty: DifficultyConfig, Confidence: 1, SecrecyYears: 10},
			0.65, 65, model.SeverityHigh,
		},
		"weakened": {
			Input{Purpose: model.PurposeEncryption, Status: model.StatusWeakened, Exposure: model.ExposureInternet, Difficulty: DifficultyConfig, Confidence: 1},
			0.25, 25, model.SeverityLow,
		},
		"unknown status needs review": {
			Input{Purpose: model.PurposeUnknown, Status: model.StatusUnknown, Exposure: model.ExposureInternet, Difficulty: DifficultyCode, Confidence: 1},
			0.6, 51, model.SeverityHigh,
		},
		"hybrid has no risk": {
			Input{Purpose: model.PurposeKeyExchange, Status: model.StatusHybrid, Exposure: model.ExposureInternet, Difficulty: DifficultyConfig, Confidence: 1, SecrecyYears: 25},
			0, 0, model.SeverityInfo,
		},
		"safe has no risk": {
			Input{Purpose: model.PurposeSignature, Status: model.StatusSafe, Exposure: model.ExposureInternet, Difficulty: DifficultyConfig, Confidence: 1},
			0, 0, model.SeverityInfo,
		},
		"an exposure that is not set counts as unknown": {
			Input{Purpose: model.PurposeSignature, Status: model.StatusVulnerable, Difficulty: DifficultyConfig, Confidence: 1},
			0.5, 35, model.SeverityMedium,
		},
		"confidence above 1 is capped": {
			Input{Purpose: model.PurposeSignature, Status: model.StatusVulnerable, Exposure: model.ExposureInternet, Difficulty: DifficultyConfig, Confidence: 7},
			0.5, 50, model.SeverityHigh,
		},
	} {
		t.Run(name, func(t *testing.T) {
			score, f, severity := m.Score(tc.in)
			if f.Urgency != tc.u || score != tc.score || severity != tc.severity {
				t.Errorf("U=%v score=%v %s; want U=%v score=%v %s (factors %+v)", f.Urgency, score, severity, tc.u, tc.score, tc.severity, f)
			}
			if f.HorizonYears != 10 || f.MigrationYears != 3 || f.SecrecyYears != tc.in.SecrecyYears {
				t.Errorf("inputs not recorded: %+v", f)
			}
		})
	}
}

func TestSeverityBands(t *testing.T) {
	m := load(t)
	for score, want := range map[float64]model.Severity{
		100: model.SeverityCritical, 70: model.SeverityCritical, 69.9: model.SeverityHigh, 50: model.SeverityHigh,
		49.9: model.SeverityMedium, 30: model.SeverityMedium, 29.9: model.SeverityLow, 10: model.SeverityLow, 9.9: model.SeverityInfo, 0: model.SeverityInfo,
	} {
		if got := m.Severity(score); got != want {
			t.Errorf("Severity(%v) = %s, want %s", score, got, want)
		}
	}
	// A hygiene finding's score falls inside its own severity's band.
	for _, s := range severities {
		if got := m.Severity(m.HygieneScore(s)); got != s {
			t.Errorf("hygiene score for %s is in the %s band", s, got)
		}
	}
}

func TestSecrecyYears(t *testing.T) {
	n := func(v int) *int { return &v }
	for name, tc := range map[string]struct {
		in   []*int
		want int
	}{
		"asset wins":       {[]*int{n(25), n(7), n(3)}, 25},
		"then the tag":     {[]*int{nil, n(7), n(3)}, 7},
		"then the source":  {[]*int{nil, nil, n(3)}, 3},
		"then the default": {[]*int{nil, nil, nil}, 10},
		"zero is a value":  {[]*int{n(0), n(7)}, 0},
		"nothing given":    {nil, 10},
	} {
		if got := SecrecyYears(10, tc.in...); got != tc.want {
			t.Errorf("%s: got %d, want %d", name, got, tc.want)
		}
	}
}

func TestConfidenceAndWeights(t *testing.T) {
	m := load(t)
	for kind, want := range map[string]float64{EvidenceLive: 1, EvidenceConfigFile: 0.8, EvidenceCodeRecent: 0.7, EvidenceCodeOld: 0.5, EvidenceCodeLow: 0.2, "nope": 0} {
		if got := m.Confidence(kind); got != want {
			t.Errorf("Confidence(%s) = %v, want %v", kind, got, want)
		}
	}
	for name, tc := range map[string]struct {
		in   []float64
		want float64
	}{
		"one source":         {[]float64{0.7}, 0.7},
		"two agree":          {[]float64{0.7, 0.5}, 0.8},
		"capped at one":      {[]float64{1, 0.8}, 1},
		"no source":          {nil, 0},
		"three sources once": {[]float64{0.2, 0.5, 0.2}, 0.6},
	} {
		if got := m.Agree(tc.in...); got != tc.want {
			t.Errorf("%s: Agree = %v, want %v", name, got, tc.want)
		}
	}
	for e, want := range map[model.Exposure]float64{model.ExposureInternet: 1, model.ExposureUnknown: 0.6, model.ExposureInternal: 0.4, "": 0.6} {
		if got := m.ReadinessWeight(e); got != want {
			t.Errorf("ReadinessWeight(%q) = %v, want %v", e, got, want)
		}
	}
	if m.LongLivedYears() != 5 {
		t.Errorf("LongLivedYears = %d", m.LongLivedYears())
	}
}

func TestLoadRejects(t *testing.T) {
	good, err := data.FS("").(interface {
		ReadFile(string) ([]byte, error)
	}).ReadFile(File)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(old, replacement string) string {
		if !strings.Contains(string(good), old) {
			t.Fatalf("risk.yaml no longer contains %q", old)
		}
		return strings.Replace(string(good), old, replacement, 1)
	}
	for name, tc := range map[string]struct {
		yaml string
		want string
	}{
		"not YAML":               {"{", "parse risk.yaml"},
		"unknown field":          {edit("version: 1", "version: 1\nhorizon: 3"), "field horizon not found"},
		"second document":        {string(good) + "\n---\nversion: 2\n", "one YAML document"},
		"no version":             {edit("version: 1", "version: 0"), "version must be 1 or more"},
		"zero horizon":           {edit("horizon_years: 10", "horizon_years: 0"), "horizon_years must be 1 or more"},
		"zero saturation":        {edit("saturation_ratio: 2.0", "saturation_ratio: 0"), "saturation_ratio must be positive"},
		"floor above one":        {edit("urgency_floor: 0.3", "urgency_floor: 3"), "urgency_floor must be between 0 and 1"},
		"no default migration":   {edit("  default: 3", "  signature: 3"), `migration_years needs a "default" entry`},
		"negative migration":     {edit("  default: 3", "  default: -1"), "must not be negative"},
		"missing exposure":       {edit("exposure: {internet: 1.0, unknown: 0.7, internal: 0.5}", "exposure: {internet: 1.0}"), "exposure.internal is missing"},
		"weight out of range":    {edit("difficulty: {config: 1.0,", "difficulty: {config: 1.5,"), "difficulty.config must be between 0 and 1"},
		"missing difficulty":     {edit("code: 0.85, ", ""), "difficulty.code is missing"},
		"missing confidence":     {edit("  live: 1.0\n", ""), "confidence.live is missing"},
		"bands out of order":     {edit("{min: 50, severity: high}", "{min: 80, severity: high}"), "ordered from the highest min"},
		"bands do not reach 0":   {edit("  - {min: 0, severity: info}\n", ""), "must end with a band whose min is 0"},
		"unknown band severity":  {edit("severity: medium}", "severity: meh}"), `unknown severity "meh"`},
		"missing hygiene score":  {edit("critical: 85, ", ""), "hygiene_scores.critical"},
		"missing readiness":      {edit("readiness_weights: {internet: 1.0, ", "readiness_weights: {"), "readiness_weights.internet is missing"},
		"long-lived years unset": {edit("long_lived_root_years: 5", "long_lived_root_years: 0"), "long_lived_root_years"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(fstest.MapFS{File: {Data: []byte(tc.yaml)}})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
	if _, err := Load(fstest.MapFS{}); err == nil || !strings.Contains(err.Error(), "read risk.yaml") {
		t.Errorf("missing file: %v", err)
	}
	// Every problem is reported at once.
	_, err = Load(fstest.MapFS{File: {Data: []byte("version: 1\n")}})
	if err == nil || strings.Count(err.Error(), "\n") < 10 {
		t.Errorf("an empty model reported too little: %v", err)
	}
}
