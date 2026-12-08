package code

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

const (
	goMod        = "module example.com/billing\n\ngo 1.22\n\nrequire golang.org/x/text v0.14.0\n"
	requirements = "cryptography==41.0.7\npyOpenSSL==24.0.0\nliboqs-python==0.10.0\nrequests==2.31.0\npycryptodome>=3.20\n"
	packageLock  = `{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"6.1.0"},"node_modules/a/node_modules/jose":{"version":"4.15.4"},"node_modules/node-forge":{"version":"1.3.1"},"node_modules/left-pad":{"version":"1.3.0"}}}`
)

// brief is a Dependency as one line: "manifest ecosystem name version meets".
func brief(d payload.Dependency) string {
	meets := "unknown"
	if d.MeetsPQMin != nil {
		meets = fmt.Sprint(*d.MeetsPQMin)
	}
	return strings.Join([]string{d.ManifestPath, d.Ecosystem, d.Name, d.Version, meets, d.PQMinVersion}, " ")
}

func TestDependencies(t *testing.T) {
	e := newEnv(t, testConfig())
	dir, commit := repo(t, filepath.Join(t.TempDir(), "billing"), map[string]string{
		"go.mod":                        goMod,
		"services/api/requirements.txt": requirements,
		"web/package-lock.json":         packageLock,
		"web/package.json":              `{"dependencies":{"jose":"^6.1.0"}}`,
		"test/requirements.txt":         "cryptography==3.4.8\n",
	})
	e.fakeSemgrep(semgrepReport())
	r := e.mustCollect(dir)
	if len(r.errors) != 0 || len(r.matches) != 0 {
		t.Fatalf("matches %+v, errors %+v", r.matches, r.errors)
	}
	var got []string
	for _, d := range r.deps {
		got = append(got, brief(d))
		if d.Repo != "local/billing" || d.Commit != commit {
			t.Errorf("repo or commit: %+v", d)
		}
		if low := d.ManifestPath == "test/requirements.txt"; d.LowConfidence != low {
			t.Errorf("%s: low confidence %v", d.ManifestPath, d.LowConfidence)
		}
	}
	// Only crypto libraries, in the order of the walk; a version the manifest
	// does not fix, or support the version does not tell, is unknown.
	want := []string{
		"go.mod go go 1.22 false 1.24",
		"services/api/requirements.txt pypi cryptography 41.0.7 false 48.0.0",
		"services/api/requirements.txt pypi liboqs-python 0.10.0 true ",
		"services/api/requirements.txt pypi pycryptodome  unknown 4.2.0",
		"services/api/requirements.txt pypi pyopenssl 24.0.0 unknown ",
		"test/requirements.txt pypi cryptography 3.4.8 false 48.0.0",
		"web/package-lock.json npm jose 4.15.4 false 6.1.0",
		"web/package-lock.json npm jose 6.1.0 true 6.1.0",
		"web/package-lock.json npm node-forge 1.3.1 false ",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("dependencies\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
	o := r.depObs[0]
	if o.Source != DepsSource || o.Kind != model.ObsDependency || o.PayloadVersion != payload.DependencyVersion || !o.ObservedAt.Equal(scanTime) ||
		(o.Subject != model.SubjectRef{Repo: "local/billing", Path: "go.mod"}) {
		t.Errorf("observation: %+v", o)
	}
	// The unknown is null in the payload, not false.
	if body := string(r.depObs[3].Payload); !strings.Contains(body, `"meets_pq_min":null`) || !strings.Contains(body, `"version":""`) {
		t.Errorf("payload: %s", body)
	}
}

func TestDependenciesFailures(t *testing.T) {
	cfg := testConfig()
	cfg.ManifestMaxBytes = 200
	e := newEnv(t, cfg)
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "requirements.txt")
	if err := os.WriteFile(outside, []byte("cryptography==1.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	write(t, dir, map[string]string{
		"go.mod":                goMod,
		"broken/go.mod":         "module x\nrequire (\n\tpassword = \"hunter2\"\n",
		"big/requirements.txt":  requirements + strings.Repeat("# padding\n", 30),
		"web/package-lock.json": `{"packages":`,
		".git/requirements.txt": "cryptography==1.0\n",
		"pom.xml/placeholder":   "a directory named like a manifest",
		"docs/requirements.md":  "cryptography==1.0\n",
	})
	if err := os.Symlink(outside, filepath.Join(dir, "requirements.txt")); err != nil {
		t.Fatal(err)
	}
	e.fakeSemgrep(semgrepReport())
	r := e.mustCollect(dir)

	// The manifests that can be read still are; the link and .git are not followed.
	if len(r.deps) != 1 || brief(r.deps[0]) != "go.mod go go 1.22 false 1.24" {
		t.Errorf("dependencies: %+v", r.deps)
	}
	for _, want := range []string{
		"broken/go.mod go.mod:",
		"big/requirements.txt requirements.txt is larger than 200 bytes (CRYPTOMAP_CODE_MANIFEST_MAX_BYTES)",
		"web/package-lock.json package-lock.json:",
	} {
		if r.errorsWith(want) != 1 {
			t.Errorf("no scan error with %q: %+v", want, r.errors)
		}
	}
	if len(r.errors) != 3 {
		t.Errorf("got %d scan errors, want 3: %+v", len(r.errors), r.errors)
	}
	for _, e := range r.errors {
		if e.Source != DepsSource || strings.Contains(e.Message, "hunter2") {
			t.Errorf("scan error: %+v", e)
		}
	}
}

// A repository whose Semgrep run fails has still had its manifests read.
func TestDependenciesBeforeSemgrep(t *testing.T) {
	e := newEnv(t, testConfig())
	dir := t.TempDir()
	write(t, dir, map[string]string{"go.mod": goMod})
	e.c.cfg.SemgrepBin = e.script("semgrep", "exit 2")
	r, err := e.collect(dir)
	if err == nil || len(r.deps) != 1 {
		t.Fatalf("error %v, dependencies %+v", err, r.deps)
	}
}

func TestDependenciesCancelled(t *testing.T) {
	e := newEnv(t, testConfig())
	dir := t.TempDir()
	write(t, dir, map[string]string{"go.mod": goMod})
	e.fakeSemgrep(semgrepReport())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &result{}
	err := e.c.Collect(ctx, collector.Target{Kind: collector.TargetRepo, Ref: dir}, r)
	if err == nil || len(r.deps) != 0 {
		t.Fatalf("error %v, dependencies %+v", err, r.deps)
	}
	e.assertNoTemp()
}

func TestLibrariesFromDataDir(t *testing.T) {
	dataDir := t.TempDir()
	write(t, dataDir, map[string]string{"crypto-libraries.yaml": "libraries:\n  - ecosystem: go\n    name: golang.org/x/text\n    support: none\n    source: https://example.com\n"})
	c, err := New(collector.Deps{Code: testConfig(), DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, c: c, tmp: t.TempDir(), bin: t.TempDir()}
	c.tmp = e.tmp
	dir := t.TempDir()
	write(t, dir, map[string]string{"go.mod": goMod})
	e.fakeSemgrep(semgrepReport())
	r := e.mustCollect(dir)
	if len(r.deps) != 1 || r.deps[0].Name != "golang.org/x/text" || r.deps[0].MeetsPQMin == nil || *r.deps[0].MeetsPQMin {
		t.Errorf("dependencies: %+v", r.deps)
	}

	write(t, dataDir, map[string]string{"crypto-libraries.yaml": "libraries: [{ecosystem: cargo}]\n"})
	if _, err := New(collector.Deps{Code: testConfig(), DataDir: dataDir}); err == nil || !strings.Contains(err.Error(), "crypto-libraries.yaml") {
		t.Errorf("a broken crypto-libraries.yaml: %v", err)
	}
	if _, err := New(collector.Deps{Code: testConfig(), DataDir: t.TempDir()}); err == nil {
		t.Error("a data directory without crypto-libraries.yaml is accepted")
	}
}
