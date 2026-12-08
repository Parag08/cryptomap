//go:build semgrep

package rules

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var update = flag.Bool("update", false, "rewrite each sample repository's expected.yaml")

const (
	reposDir     = "../test/repos"
	expectedFile = "expected.yaml"
)

// match is one line of expected.yaml.
type match struct {
	Path string `yaml:"path"`
	Line int    `yaml:"line"`
	Rule string `yaml:"rule"`
}

type expected struct {
	Matches []match `yaml:"matches"`
}

// semgrepBin is the binary under test: the one `make test-rules` names.
func semgrepBin(t *testing.T) string {
	t.Helper()
	bin := cmp.Or(os.Getenv("CRYPTOMAP_SEMGREP_BIN"), "semgrep")
	if _, err := exec.LookPath(bin); err != nil {
		t.Fatalf("semgrep is needed for this test (pip install semgrep): %v", err)
	}
	return bin
}

// scan runs the rule pack over a copy of the repository. A copy, because
// Semgrep skips directories named test, and the samples live under one; the
// code collector scans a fresh clone the same way.
func scan(t *testing.T, bin, repo string, ids []string) []match {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(repo)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, expectedFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	rulesDir, err := filepath.Abs(Dir)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "scan", "--config", rulesDir, "--json", "--metrics=off", "--quiet", "--disable-version-check", ".")
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("semgrep: %v\n%s", err, stderr.String())
	}
	var report struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
		} `json:"results"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("semgrep output: %v", err)
	}
	if len(report.Errors) != 0 {
		t.Fatalf("semgrep reported errors: %s", report.Errors)
	}
	var got []match
	for _, r := range report.Results {
		// Semgrep prefixes a rule id with the path of its file.
		i := slices.IndexFunc(ids, func(id string) bool { return r.CheckID == id || strings.HasSuffix(r.CheckID, "."+id) })
		if i < 0 {
			t.Fatalf("match of an unknown rule %s", r.CheckID)
		}
		got = append(got, match{filepath.ToSlash(r.Path), r.Start.Line, ids[i]})
	}
	sortMatches(got)
	return got
}

func sortMatches(ms []match) {
	slices.SortFunc(ms, func(a, b match) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Rule, b.Rule))
	})
}

// TestSampleRepos: each sample repository produces exactly the matches of its
// expected.yaml.
func TestSampleRepos(t *testing.T) {
	bin := semgrepBin(t)
	var ids []string
	for _, rs := range load(t) {
		for _, r := range rs {
			ids = append(ids, r.ID)
		}
	}
	repos := []string{"go", "java", "python", "js", "config"}
	entries, err := os.ReadDir(reposDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() && !slices.Contains(repos, e.Name()) {
			t.Errorf("sample repository %s is not tested", e.Name())
		}
	}
	for _, name := range repos {
		t.Run(name, func(t *testing.T) {
			repo := filepath.Join(reposDir, name)
			got := scan(t, bin, repo, ids)
			file := filepath.Join(repo, expectedFile)
			if *update {
				var buf bytes.Buffer
				buf.WriteString("# The exact matches of a scan of this repository with rules/semgrep.\n" +
					"# Regenerate with `go test -tags=semgrep ./rules/ -update`, then review the diff.\n")
				enc := yaml.NewEncoder(&buf)
				enc.SetIndent(2)
				if err := enc.Encode(expected{got}); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, buf.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			body, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var want expected
			dec := yaml.NewDecoder(bytes.NewReader(body))
			dec.KnownFields(true)
			if err := dec.Decode(&want); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			if len(want.Matches) == 0 {
				t.Fatalf("%s expects no match", file)
			}
			sortMatches(want.Matches)
			for _, m := range got {
				if !slices.Contains(want.Matches, m) {
					t.Errorf("unexpected match %s", line(m))
				}
			}
			for _, m := range want.Matches {
				if !slices.Contains(got, m) {
					t.Errorf("missing match %s", line(m))
				}
			}
		})
	}
}

func line(m match) string { return fmt.Sprintf("%s:%d %s", m.Path, m.Line, m.Rule) }
