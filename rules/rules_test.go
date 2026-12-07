package rules

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/model"
)

type ruleFile struct {
	Rules []rule `yaml:"rules"`
}

type rule struct {
	ID        string   `yaml:"id"`
	Languages []string `yaml:"languages"`
	Severity  string   `yaml:"severity"`
	Message   string   `yaml:"message"`
	Metadata  struct {
		Algorithm     string        `yaml:"algorithm"`
		Purpose       model.Purpose `yaml:"purpose"`
		CryptomapRule string        `yaml:"cryptomap_rule"`
	} `yaml:"metadata"`
	Paths         yaml.Node `yaml:"paths"`
	Pattern       yaml.Node `yaml:"pattern"`
	Patterns      yaml.Node `yaml:"patterns"`
	PatternEither yaml.Node `yaml:"pattern-either"`
	PatternRegex  yaml.Node `yaml:"pattern-regex"`
}

// Values of metadata.cryptomap_rule and metadata.algorithm that are not a
// finding rule or a registry name; the rule files' header explains them.
const (
	inventoryOnly    = "none"
	unknownAlgorithm = "unknown"
	legacyTLSRule    = "hygiene.tls.legacy-version"
)

// SSH host keys are classical signatures, but docs/RISK_MODEL.md has no
// finding rule for them: they are recorded for the inventory only.
const noFindingRulePrefix = "cryptomap.config.sshd-hostkey-"

var legacyTLSVersions = []string{"TLSv1.0", "TLSv1.1"}

// files maps each rule file to the languages its rules may be written for.
var files = map[string][]string{
	"go.yaml":     {"go"},
	"java.yaml":   {"java"},
	"python.yaml": {"python"},
	"js.yaml":     {"javascript", "typescript"},
	"config.yaml": {"generic", "hcl"},
}

func load(t *testing.T) map[string][]rule {
	t.Helper()
	out := map[string][]rule{}
	entries, err := fs.ReadDir(FS(""), Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		body, err := fs.ReadFile(FS(""), path.Join(Dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(body))
		dec.KnownFields(true)
		var f ruleFile
		if err := dec.Decode(&f); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		out[e.Name()] = f.Rules
	}
	return out
}

// findingRules reads the finding rule ids of docs/RISK_MODEL.md: the rules of
// later tasks are documented there before data/rules.yaml has them.
func findingRules(t *testing.T) []string {
	t.Helper()
	doc, err := os.ReadFile("../docs/RISK_MODEL.md")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range regexp.MustCompile("(?m)^\\| `((?:pq|hygiene)\\.[a-z0-9.-]+)` \\|").FindAllSubmatch(doc, -1) {
		ids = append(ids, string(m[1]))
	}
	if len(ids) < 15 {
		t.Fatalf("found only %d finding rules in docs/RISK_MODEL.md: %v", len(ids), ids)
	}
	return ids
}

// TestRuleMetadata: every rule carries the metadata the code collector and
// the core rely on, and it names things that exist.
func TestRuleMetadata(t *testing.T) {
	reg, err := classify.Load(data.FS(""), nil)
	if err != nil {
		t.Fatal(err)
	}
	known := findingRules(t)
	purposes := []model.Purpose{
		model.PurposeKeyExchange, model.PurposeSignature, model.PurposeEncryption, model.PurposeHash, model.PurposeUnknown,
	}
	all := load(t)
	if len(all) != len(files) {
		t.Fatalf("rule files %v, want %v", all, files)
	}
	seen := map[string]bool{}
	for file, rs := range all {
		langs, ok := files[file]
		if !ok {
			t.Errorf("unexpected rule file %s", file)
			continue
		}
		if len(rs) == 0 {
			t.Errorf("%s has no rules", file)
		}
		prefix := "cryptomap." + strings.TrimSuffix(file, ".yaml") + "."
		for _, r := range rs {
			if !strings.HasPrefix(r.ID, prefix) || seen[r.ID] {
				t.Errorf("%s: id %q is not unique with the prefix %s", file, r.ID, prefix)
			}
			seen[r.ID] = true
			for _, l := range r.Languages {
				if !slices.Contains(langs, l) {
					t.Errorf("%s: language %s in %s", r.ID, l, file)
				}
			}
			if len(r.Languages) == 0 || r.Message == "" || r.Severity == "" {
				t.Errorf("%s: languages, message and severity are required", r.ID)
			}
			m := r.Metadata
			if !slices.Contains(purposes, m.Purpose) {
				t.Errorf("%s: purpose %q", r.ID, m.Purpose)
			}
			if m.CryptomapRule != inventoryOnly && !slices.Contains(known, m.CryptomapRule) {
				t.Errorf("%s: cryptomap_rule %q is not a rule of docs/RISK_MODEL.md", r.ID, m.CryptomapRule)
			}
			if err := checkAlgorithm(reg, r.ID, m.Algorithm, m.CryptomapRule); err != nil {
				t.Errorf("%s: %v", r.ID, err)
			}
		}
	}
}

func checkAlgorithm(reg *classify.Registry, id, name, findingRule string) error {
	if findingRule == legacyTLSRule {
		if !slices.Contains(legacyTLSVersions, name) {
			return fmt.Errorf("algorithm %q, want one of %v for %s", name, legacyTLSVersions, legacyTLSRule)
		}
		return nil
	}
	if name == unknownAlgorithm {
		if findingRule == inventoryOnly {
			return fmt.Errorf("an unknown algorithm cannot be inventory only")
		}
		return nil
	}
	a, ok := reg.Resolve(name, classify.Hints{})
	if !ok {
		return fmt.Errorf("algorithm %q is not in data/algorithms.yaml", name)
	}
	// Inventory-only rules are for what needs no migration, and only those.
	safe := a.Status == model.StatusSafe || a.Status == model.StatusHybrid
	if safe != (findingRule == inventoryOnly) && !strings.HasPrefix(id, noFindingRulePrefix) {
		return fmt.Errorf("algorithm %q is %s but cryptomap_rule is %q", name, a.Status, findingRule)
	}
	return nil
}
