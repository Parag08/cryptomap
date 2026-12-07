//go:build semgrep

package code

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const reposDir = "../../../test/repos"

type sampleMatch struct {
	Path string `yaml:"path"`
	Line int    `yaml:"line"`
	Rule string `yaml:"rule"`
}

func sortSamples(ms []sampleMatch) {
	slices.SortFunc(ms, func(a, b sampleMatch) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Rule, b.Rule))
	})
}

// realSemgrep is a collector that runs the Semgrep `make test-rules` names,
// with the embedded rules.
func realSemgrep(t *testing.T) *env {
	t.Helper()
	cfg := testConfig()
	cfg.SemgrepBin = cmp.Or(os.Getenv("CRYPTOMAP_SEMGREP_BIN"), "semgrep")
	cfg.SemgrepTimeout = 5 * time.Minute
	return newEnv(t, cfg)
}

// TestSampleRepos: scanned by the collector, each sample repository yields
// exactly the matches of its expected.yaml, each with the rule's hints.
func TestSampleRepos(t *testing.T) {
	entries, err := os.ReadDir(reposDir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		n++
		t.Run(entry.Name(), func(t *testing.T) {
			e := realSemgrep(t)
			// A copy without expected.yaml: that file is not part of the sample.
			dir := filepath.Join(t.TempDir(), entry.Name())
			if err := os.CopyFS(dir, os.DirFS(filepath.Join(reposDir, entry.Name()))); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, "expected.yaml")); err != nil {
				t.Fatal(err)
			}
			body, err := os.ReadFile(filepath.Join(reposDir, entry.Name(), "expected.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var want struct {
				Matches []sampleMatch `yaml:"matches"`
			}
			if err := yaml.Unmarshal(body, &want); err != nil {
				t.Fatal(err)
			}
			sortSamples(want.Matches)

			r := e.mustCollect(dir)
			if len(r.errors) != 0 {
				t.Fatalf("errors: %+v", r.errors)
			}
			var got []sampleMatch
			for _, m := range r.matches {
				got = append(got, sampleMatch{m.Path, m.Line, m.RuleID})
				if m.Repo != "local/"+entry.Name() || m.AlgorithmHint == "" || m.PurposeHint == "" || m.FindingRuleHint == "" ||
					m.Snippet == "" || m.Language == "" || m.FileMTime == nil || m.LowConfidence {
					t.Errorf("incomplete match: %+v", m)
				}
			}
			sortSamples(got)
			// The Go sample has a go.mod; no other sample has a manifest.
			if entry.Name() == "go" {
				if len(r.deps) != 1 || r.deps[0].Name != "go" || r.deps[0].ManifestPath != "go.mod" || r.deps[0].MeetsPQMin == nil {
					t.Errorf("dependencies: %+v", r.deps)
				}
			} else if len(r.deps) != 0 {
				t.Errorf("dependencies: %+v", r.deps)
			}
			if !slices.Equal(got, want.Matches) {
				t.Errorf("matches differ from expected.yaml\n got %v\nwant %v", got, want.Matches)
			}
			e.assertNoTemp()
		})
	}
	if n == 0 {
		t.Fatal("no sample repository")
	}
}

// TestIgnoredPathsAreScanned: Semgrep's own ignore list skips test and vendor
// directories; the collector scans them and marks them low confidence. This
// fails if the Semgrep flag that switches the list off stops working.
func TestIgnoredPathsAreScanned(t *testing.T) {
	e := realSemgrep(t)
	dir := t.TempDir()
	src := "import hashlib\nhashlib.md5(b\"x\")\n"
	write(t, dir, map[string]string{
		"src/a.py": src, "test/a.py": src, "vendor/lib/a.py": src,
		".semgrepignore": "src/\n",
	})
	r := e.mustCollect(dir)
	low := map[string]bool{}
	for _, m := range r.matches {
		low[m.Path] = m.LowConfidence
		if m.RuleID != "cryptomap.python.md5" || m.Line != 2 || m.Snippet != `hashlib.md5(b"x")` {
			t.Errorf("match: %+v", m)
		}
	}
	want := map[string]bool{"src/a.py": false, "test/a.py": true, "vendor/lib/a.py": true}
	if len(low) != len(want) {
		t.Fatalf("matched %v, want %v", low, want)
	}
	for p, l := range want {
		if got, ok := low[p]; !ok || got != l {
			t.Errorf("%s: matched %v, low confidence %v, want %v", p, ok, got, l)
		}
	}
}
