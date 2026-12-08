package code

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

var scanTime = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)

// commitTime is the date of every commit the tests make.
var commitTime = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func testConfig() config.Code {
	return config.Code{
		GitHubURL: "https://github.com", GitHubAPIURL: "https://api.github.com", GitHubAPITimeout: 5 * time.Second,
		GitBin: "git", CloneTimeout: 30 * time.Second,
		SemgrepBin: "semgrep", SemgrepTimeout: 30 * time.Second, SemgrepJobs: 2,
		LowConfidenceGlobs:  []string{"**/test/**", "**/*_test.go", "**/vendor/**"},
		SnippetMaxLines:     5,
		SnippetMaxLineBytes: 300,
		SecretMinLength:     32,
		ManifestMaxBytes:    1 << 20,
	}
}

// result keeps what a scan emits: obs and matches are the CodeMatch
// observations, deps and depObs the Dependency ones.
type result struct {
	matches []payload.CodeMatch
	obs     []model.Observation
	deps    []payload.Dependency
	depObs  []model.Observation
	errors  []model.ScanError
}

func (r *result) Observation(o model.Observation) {
	if o.Kind == model.ObsDependency {
		var d payload.Dependency
		if err := json.Unmarshal(o.Payload, &d); err != nil {
			panic(err)
		}
		r.deps, r.depObs = append(r.deps, d), append(r.depObs, o)
		return
	}
	r.obs = append(r.obs, o)
	var m payload.CodeMatch
	if err := json.Unmarshal(o.Payload, &m); err != nil {
		panic(err)
	}
	r.matches = append(r.matches, m)
}

func (r *result) Error(e model.ScanError) { r.errors = append(r.errors, e) }

func (r *result) errorsWith(part string) int {
	n := 0
	for _, e := range r.errors {
		if strings.Contains(e.Subject.Repo+" "+e.Subject.Path+" "+e.Message, part) {
			n++
		}
	}
	return n
}

// env is one test's collector with a temporary-directory parent of its own.
type env struct {
	t   *testing.T
	c   *Collector
	tmp string
	bin string // where the fake binaries and their records live
}

func newEnv(t *testing.T, cfg config.Code) *env {
	t.Helper()
	c, err := New(collector.Deps{Code: cfg, Scan: config.Scan{UserAgent: "cryptomap-test"}})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, c: c, tmp: t.TempDir(), bin: t.TempDir()}
	c.tmp = e.tmp
	c.now = func() time.Time { return scanTime }
	return e
}

// script writes an executable shell script and returns its path.
func (e *env) script(name, body string) string {
	e.t.Helper()
	p := filepath.Join(e.bin, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // a test script must be executable
		e.t.Fatal(err)
	}
	return p
}

// fakeSemgrep makes the collector run a script that records its arguments and
// environment and prints the given report.
func (e *env) fakeSemgrep(report string) {
	e.t.Helper()
	out := filepath.Join(e.bin, "report.json")
	if err := os.WriteFile(out, []byte(report), 0o600); err != nil {
		e.t.Fatal(err)
	}
	e.c.cfg.SemgrepBin = e.script("semgrep", fmt.Sprintf(`echo "$@" > %q; env > %q; pwd > %q; cat %q`,
		filepath.Join(e.bin, "semgrep.args"), filepath.Join(e.bin, "semgrep.env"), filepath.Join(e.bin, "semgrep.pwd"), out))
}

func (e *env) recorded(name string) string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.bin, name)) //nolint:gosec // a file the test wrote
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func (e *env) collect(ref string) (*result, error) {
	r := &result{}
	err := e.c.Collect(context.Background(), collector.Target{Kind: collector.TargetRepo, Ref: ref}, r)
	return r, err
}

func (e *env) mustCollect(ref string) *result {
	e.t.Helper()
	r, err := e.collect(ref)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// assertNoTemp fails when a temporary directory was left behind.
func (e *env) assertNoTemp() {
	e.t.Helper()
	left, err := os.ReadDir(e.tmp)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, l := range left {
		e.t.Errorf("temporary directory %s was not removed", l.Name())
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...) //nolint:gosec // the test's own arguments
	cmd.Dir = dir
	date := commitTime.Format(time.RFC3339)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		"GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// repo makes a git repository with one commit of the given files and returns
// its directory and the commit.
func repo(t *testing.T, dir string, files map[string]string) (string, string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	write(t, dir, files)
	git(t, dir, "init", "--quiet", "--initial-branch=main")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "--quiet", "-m", "one")
	return dir, git(t, dir, "rev-parse", "HEAD")
}

// hit is one result of a fake Semgrep report.
func hit(rule, path string, start, end int) string {
	return fmt.Sprintf(`{"check_id":"tmp.cryptomap-rules-1.%s","path":%q,"start":{"line":%d},"end":{"line":%d},
		"extra":{"lines":"requires login","metadata":{"algorithm":"rsa","purpose":"signature","cryptomap_rule":"pq.code.asym-call"}}}`,
		rule, path, start, end)
}

func semgrepReport(hits ...string) string {
	return `{"results":[` + strings.Join(hits, ",") + `],"errors":[]}`
}

var sampleFiles = map[string]string{
	"app/keys.py":       "import rsa\n\nkey = generate(\n    2048,\n    e=65537,\n    backend=None,\n    extra=1,\n    more=2,\n)\n",
	"test/keys_test.py": "key = generate(2048)\n",
	"web/enroll.ts":     "const k = await crypto.subtle.generateKey('ECDSA')\n",
	"deploy/site.conf":  "ssl_protocols TLSv1;\n",
}

func TestLocalGitRepository(t *testing.T) {
	e := newEnv(t, testConfig())
	dir, commit := repo(t, filepath.Join(t.TempDir(), "billing"), sampleFiles)
	t.Setenv("CRYPTOMAP_DATABASE_URL", "postgres://u:hunter2@db/c")
	e.fakeSemgrep(semgrepReport(
		hit("cryptomap.js.webcrypto-ecdsa", "web/enroll.ts", 1, 1),
		hit("cryptomap.python.cryptography-rsa-keygen", "test/keys_test.py", 1, 1),
		hit("cryptomap.python.cryptography-rsa-keygen", "app/keys.py", 3, 9),
		hit("cryptomap.config.nginx-tls-legacy", "deploy/site.conf", 1, 1),
	))
	r := e.mustCollect(dir)
	if len(r.errors) != 0 {
		t.Fatalf("errors: %v", r.errors)
	}
	if len(r.matches) != 4 {
		t.Fatalf("got %d matches, want 4", len(r.matches))
	}

	// Matches come out in path order.
	m, o := r.matches[0], r.obs[0]
	want := payload.CodeMatch{
		Repo: "local/billing", Commit: commit, Path: "app/keys.py", Line: 3, EndLine: 9,
		RuleID: "cryptomap.python.cryptography-rsa-keygen", AlgorithmHint: "rsa", PurposeHint: "signature",
		FindingRuleHint: "pq.code.asym-call",
		Snippet:         "key = generate(\n    2048,\n    e=65537,\n    backend=None,\n    extra=1,",
		Language:        "python", FileMTime: &commitTime,
	}
	if got, wantJSON := string(o.Payload), mustJSON(t, want); got != wantJSON {
		t.Errorf("payload\n got %s\nwant %s", got, wantJSON)
	}
	if o.Source != Name || o.Kind != model.ObsCodeMatch || o.PayloadVersion != payload.CodeMatchVersion || !o.ObservedAt.Equal(scanTime) {
		t.Errorf("observation header: %+v", o)
	}
	if (o.Subject != model.SubjectRef{Repo: "local/billing", Path: "app/keys.py", Line: 3}) {
		t.Errorf("subject: %+v", o.Subject)
	}
	if m.LowConfidence {
		t.Error("app/keys.py is not a low-confidence path")
	}

	langs := map[string]string{}
	for _, m := range r.matches {
		langs[m.Path] = m.Language
	}
	for p, lang := range map[string]string{"deploy/site.conf": "nginx", "web/enroll.ts": "typescript", "test/keys_test.py": "python"} {
		if langs[p] != lang {
			t.Errorf("%s: language %q, want %q", p, langs[p], lang)
		}
	}
	if !r.matches[2].LowConfidence || r.matches[2].Path != "test/keys_test.py" {
		t.Errorf("test/keys_test.py should be low confidence: %+v", r.matches[2])
	}

	args := e.recorded("semgrep.args")
	for _, a := range []string{"scan", "--json", "--metrics=off", "--x-ignore-semgrepignore-files", "--config " + e.tmp} {
		if !strings.Contains(args, a) {
			t.Errorf("semgrep arguments %q lack %q", args, a)
		}
	}
	if pwd := strings.TrimSpace(e.recorded("semgrep.pwd")); pwd != dir {
		t.Errorf("semgrep ran in %s, want %s", pwd, dir)
	}
	if env := e.recorded("semgrep.env"); strings.Contains(env, "hunter2") || !strings.Contains(env, "PATH=") {
		t.Errorf("semgrep must get PATH and none of Cryptomap's secrets, got:\n%s", env)
	}
	e.assertNoTemp()
	if st := git(t, dir, "status", "--porcelain"); st != "" {
		t.Errorf("the scan changed the repository: %s", st)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRepositoryNameFromOrigin(t *testing.T) {
	e := newEnv(t, testConfig())
	dir, _ := repo(t, t.TempDir(), sampleFiles)
	git(t, dir, "remote", "add", "origin", "https://user:s3cret@github.com/acme/billing.git")
	e.fakeSemgrep(semgrepReport(hit("cryptomap.python.md5", "app/keys.py", 1, 1)))
	r := e.mustCollect(dir)
	if len(r.matches) != 1 || r.matches[0].Repo != "github.com/acme/billing" {
		t.Fatalf("matches: %+v", r.matches)
	}
}

func TestRemoteName(t *testing.T) {
	for remote, want := range map[string]string{
		"https://github.com/acme/billing.git":           "github.com/acme/billing",
		"https://user:tok@github.com/acme/billing":      "github.com/acme/billing",
		"git@github.com:acme/billing.git":               "github.com/acme/billing",
		"ssh://git@git.example.com:2222/team/x/app.git": "git.example.com/team/x/app",
		"/srv/git/app.git":                              "",
		"":                                              "",
	} {
		if got := remoteName(remote); got != want {
			t.Errorf("remoteName(%q) = %q, want %q", remote, got, want)
		}
	}
}

func TestDirectoryThatIsNotARepository(t *testing.T) {
	e := newEnv(t, testConfig())
	dir := filepath.Join(t.TempDir(), "plain")
	write(t, dir, sampleFiles)
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(dir, "app", "keys.py"), mtime, mtime); err != nil {
		t.Fatal(err)
	}
	e.fakeSemgrep(semgrepReport(hit("cryptomap.python.md5", "app/keys.py", 1, 1)))
	r := e.mustCollect(dir)
	if len(r.matches) != 1 {
		t.Fatalf("matches: %+v", r.matches)
	}
	m := r.matches[0]
	if m.Repo != "local/plain" || m.Commit != "" || m.FileMTime == nil || !m.FileMTime.Equal(mtime) {
		t.Errorf("match: %+v", m)
	}
}

// fakePEM is not a key: its body is filler.
const fakePEM = "-----BEGIN RSA PRIVATE KEY-----\n" +
	"MIIEowIBAAKCAQEAfakefakefakefakefakefakefakefakefakefakefake0123\n" +
	"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2Vj\n" +
	"-----END RSA PRIVATE KEY-----"

func TestSnippetWithPrivateKeyIsRedacted(t *testing.T) {
	e := newEnv(t, testConfig())
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"app/sign.py":  "key = load_pem_private_key(b\"\"\"" + fakePEM + "\"\"\")\nsig = key.sign(data)\n",
		"app/long.py":  "x = 1\nKEY = \"\"\"" + fakePEM + "\"\"\"\n",
		"app/login.py": "password = \"hunter2\"\nsig = rsa.sign(data, password)\n",
	})
	e.fakeSemgrep(semgrepReport(
		hit("cryptomap.python.cryptography-rsa-sign", "app/sign.py", 1, 5),
		// Starts inside the block: the BEGIN line is outside the snippet.
		hit("cryptomap.python.cryptography-rsa-sign", "app/long.py", 3, 5),
		hit("cryptomap.python.cryptography-rsa-sign", "app/login.py", 1, 2),
	))
	r := e.mustCollect(dir)
	if len(r.matches) != 3 {
		t.Fatalf("matches: %+v", r.matches)
	}
	for _, m := range r.matches {
		for _, secret := range []string{"MIIEow", "c2VjcmV0", "fakefake", "hunter2"} {
			if strings.Contains(m.Snippet, secret) {
				t.Errorf("%s: snippet still holds %q:\n%s", m.Path, secret, m.Snippet)
			}
		}
		if !strings.Contains(m.Snippet, redacted) {
			t.Errorf("%s: nothing was redacted:\n%s", m.Path, m.Snippet)
		}
	}
	if got, want := r.matches[2].Snippet, "key = load_pem_private_key(b\"\"\""+redacted+"\"\"\")\nsig = key.sign(data)"; got != want {
		t.Errorf("snippet\n got %q\nwant %q", got, want)
	}
}

func TestRedact(t *testing.T) {
	r, err := newRedactor(32)
	if err != nil {
		t.Fatal(err)
	}
	hex40 := strings.Repeat("0a1b", 10)
	b64 := "QUtJQVRFU1RLRVkwMTIzNDU2Nzg5YWJjZGVmZ2hpams="
	for _, tc := range []struct{ name, in, want string }{
		{"plain code", `h = hashlib.md5(data).hexdigest()`, `h = hashlib.md5(data).hexdigest()`},
		{"pem", "a\n-----BEGIN EC PRIVATE KEY-----\nMHcC\n-----END EC PRIVATE KEY-----\nb", "a\n" + redacted + "\nb"},
		{"pem cut at the end", "a\n-----BEGIN PRIVATE KEY-----\nMHcC", "a\n" + redacted},
		{"pem cut at the start", "MHcC\n-----END PRIVATE KEY-----\nb", redacted + "\nb"},
		{"hex", "key = bytes.fromhex('" + hex40 + "')", "key = bytes.fromhex('" + redacted + "')"},
		{"base64", "k = b64decode('" + b64 + "')", "k = b64decode('" + redacted + "')"},
		{"long path", "import com/example/billing/internal/signing/keys/Rotation", "import com/example/billing/internal/signing/keys/Rotation"},
		{"long identifier", "cryptography_hazmat_primitives_asymmetric_padding()", "cryptography_hazmat_primitives_asymmetric_padding()"},
		{"password", `password = "hunter2"`, `password = ` + redacted},
		{"single quotes", `db_password='pa ss'`, `db_password=` + redacted},
		{"unquoted", "secret=abc.def;", "secret=" + redacted + ";"},
		{"json", `{"client_secret": "abc", "n": 1}`, `{"client_secret": ` + redacted + `, "n": 1}`},
		{"yaml", "api_key: abc123", "api_key: " + redacted},
		{"go", `token := "abc"`, `token := ` + redacted},
		{"annotated", `token: str = "abc"`, `token: ` + redacted + ` = ` + redacted},
		{"comparison", `if token == "abc" {`, `if token == ` + redacted + ` {`},
		{"call is kept", `token = jwt.encode(claims, key, algorithm="RS256")`, `token = jwt.encode(claims, key, algorithm="RS256")`},
		{"lookup is kept", `secret = os.environ["APP_SECRET"]`, `secret = os.environ["APP_SECRET"]`},
		{"escaped quote", `password = "a\"b" + x`, `password = ` + redacted + ` + x`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := r.redact(tc.in); got != tc.want {
				t.Errorf("redact(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSnippetLimits(t *testing.T) {
	cfg := testConfig()
	cfg.SnippetMaxLines, cfg.SnippetMaxLineBytes = 2, 10
	e := newEnv(t, cfg)
	lines := []string{"one", "a very long line é indeed", "three", "four"}
	for _, tc := range []struct {
		start, end int
		want       string
	}{
		{1, 1, "one"},
		{1, 4, "one\na very lon…"},
		{2, 2, "a very lon…"},
		{4, 9, "four"},
		{3, 2, "three"},
		{5, 5, ""},
	} {
		if got := e.c.snippet(lines, tc.start, tc.end); got != tc.want {
			t.Errorf("snippet(%d, %d) = %q, want %q", tc.start, tc.end, got, tc.want)
		}
	}
	// A secret is redacted before the cut, not left as a prefix too short to recognise.
	if got := e.c.snippet([]string{"k = '" + strings.Repeat("0a1b", 10) + "'"}, 1, 1); got != "k = '[reda…" {
		t.Errorf("got %q", got)
	}
	// A cut never leaves half a character.
	if got := e.c.snippet([]string{"123456789é"}, 1, 1); got != "123456789…" {
		t.Errorf("got %q", got)
	}
}

func TestGlobs(t *testing.T) {
	g, err := compileGlobs([]string{"**/test/**", "**/*_test.go", "**/vendor/**", "docs/*.md", "a?.txt"})
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{
		"test/a.py":            true,
		"pkg/test/deep/a.py":   true,
		"pkg/testing/a.py":     false,
		"latest/a.py":          false,
		"a_test.go":            true,
		"pkg/x/a_test.go":      true,
		"pkg/x/a_test.go.orig": false,
		"vendor/x/y.go":        true,
		"docs/a.md":            true,
		"docs/sub/a.md":        false,
		"ab.txt":               true,
		"a/.txt":               false,
		"src/main.go":          false,
	} {
		if got := g.match(p); got != want {
			t.Errorf("match(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestSemgrepErrorsAndBadResults(t *testing.T) {
	e := newEnv(t, testConfig())
	dir := t.TempDir()
	write(t, dir, sampleFiles)
	outside := filepath.Join(t.TempDir(), "outside.py")
	if err := os.WriteFile(outside, []byte("secret = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "app", "link.py")); err != nil {
		t.Fatal(err)
	}
	e.fakeSemgrep(`{"results":[` + strings.Join([]string{
		hit("cryptomap.python.md5", "app/keys.py", 1, 1),
		hit("cryptomap.python.md5", "../outside.py", 1, 1),
		hit("cryptomap.python.md5", "app/link.py", 1, 1),
		hit("cryptomap.python.md5", "app/gone.py", 1, 1),
		hit("cryptomap.python.md5", "app/keys.py", 0, 0),
		hit("acme.custom-rule", "app/keys.py", 99, 99),
	}, ",") + `],"errors":[{"message":"Syntax error at line 3: password = \"hunter2\"","path":"app/broken.py","level":"warn","type":"Syntax error"}]}`)
	r := e.mustCollect(dir)

	if r.errorsWith("app/broken.py semgrep: Syntax error at line 3: password = "+redacted) != 1 || r.errorsWith("hunter2") != 0 {
		t.Errorf("the Semgrep error is not reported: %+v", r.errors)
	}
	if r.errorsWith("outside the repository") != 2 {
		t.Errorf("results outside the repository or without a line are not refused: %+v", r.errors)
	}
	for _, p := range []string{"app/link.py snippet", "app/gone.py snippet"} {
		if r.errorsWith(p) != 1 {
			t.Errorf("no error for %q: %+v", p, r.errors)
		}
	}
	byPath := map[string]payload.CodeMatch{}
	for _, m := range r.matches {
		byPath[fmt.Sprintf("%s:%d", m.Path, m.Line)] = m
		if strings.Contains(m.Snippet, "secret") || strings.Contains(m.Path, "..") {
			t.Errorf("a file outside the repository was read: %+v", m)
		}
	}
	if len(r.matches) != 4 {
		t.Errorf("got %d matches, want 4: %+v", len(r.matches), r.matches)
	}
	// A file that cannot be read still yields its match, without a snippet.
	if m, ok := byPath["app/link.py:1"]; !ok || m.Snippet != "" || m.FileMTime != nil {
		t.Errorf("app/link.py: %+v", m)
	}
	// A rule from a replaced rule pack keeps its id; a line past the end has no snippet.
	if m := byPath["app/keys.py:99"]; m.RuleID != "tmp.cryptomap-rules-1.acme.custom-rule" || m.Language != "" || m.Snippet != "" {
		t.Errorf("custom rule: %+v", m)
	}
}

func TestSemgrepFailures(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, sampleFiles)
	for _, tc := range []struct {
		name, script, want string
		timeout            time.Duration
	}{
		{"exit status", `echo "rule file is broken" >&2; exit 2`, "semgrep: exit status 2: rule file is broken", time.Minute},
		{"output quoting a secret", `echo "cannot parse: token = 'abc'" >&2; exit 2`, "cannot parse: token = " + redacted, time.Minute},
		{"bad output", `echo "not json"`, "semgrep output:", time.Minute},
		{"timeout", `sleep 60`, "semgrep timed out after 200ms (CRYPTOMAP_SEMGREP_TIMEOUT)", 200 * time.Millisecond},
		{"missing binary", "", "semgrep:", time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.SemgrepTimeout = tc.timeout
			e := newEnv(t, cfg)
			e.c.cfg.SemgrepBin = filepath.Join(e.bin, "absent")
			if tc.script != "" {
				e.c.cfg.SemgrepBin = e.script("semgrep", tc.script)
			}
			start := time.Now()
			r, err := e.collect(dir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
			if time.Since(start) > 20*time.Second {
				t.Errorf("the failure took %s", time.Since(start))
			}
			if len(r.matches) != 0 {
				t.Errorf("matches from a failed run: %+v", r.matches)
			}
			e.assertNoTemp()
		})
	}
}

func TestCancelledScan(t *testing.T) {
	e := newEnv(t, testConfig())
	dir := t.TempDir()
	e.c.cfg.SemgrepBin = e.script("semgrep", "sleep 60")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := e.c.Collect(ctx, collector.Target{Kind: collector.TargetRepo, Ref: dir}, &result{})
	if err == nil || strings.Contains(err.Error(), "CRYPTOMAP_SEMGREP_TIMEOUT") {
		t.Fatalf("error %v, want the context's", err)
	}
	e.assertNoTemp()
}

func TestBadTargets(t *testing.T) {
	e := newEnv(t, testConfig())
	e.fakeSemgrep(semgrepReport())
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{
		filepath.Join(t.TempDir(), "absent"): "no such file",
		file:                                 "is not a directory",
		"github.com/acme/billing/extra":      "is not github.com/org or github.com/org/repo",
		"github.com/acme/..":                 "is not github.com/org or github.com/org/repo",
		"github.com/ac me/x":                 "is not github.com/org or github.com/org/repo",
	} {
		if _, err := e.collect(ref); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", ref, err, want)
		}
	}
	err := e.c.Collect(context.Background(), collector.Target{Kind: collector.TargetDomain, Ref: "example.com"}, &result{})
	if err == nil || !strings.Contains(err.Error(), "not a domain target") {
		t.Errorf("domain target: %v", err)
	}
	e.assertNoTemp()
}

func TestNewRejectsBadSettings(t *testing.T) {
	for name, change := range map[string]func(*config.Code){
		"no semgrep":       func(c *config.Code) { c.SemgrepBin = "" },
		"no git":           func(c *config.Code) { c.GitBin = "" },
		"no timeout":       func(c *config.Code) { c.SemgrepTimeout = 0 },
		"no clone time":    func(c *config.Code) { c.CloneTimeout = 0 },
		"no api time":      func(c *config.Code) { c.GitHubAPITimeout = 0 },
		"no lines":         func(c *config.Code) { c.SnippetMaxLines = 0 },
		"no line bytes":    func(c *config.Code) { c.SnippetMaxLineBytes = 0 },
		"no secret size":   func(c *config.Code) { c.SecretMinLength = 0 },
		"no manifest size": func(c *config.Code) { c.ManifestMaxBytes = 0 },
		"huge secret":      func(c *config.Code) { c.SecretMinLength = 100000 },
		"bad github url":   func(c *config.Code) { c.GitHubURL = "github" },
		"bad api url":      func(c *config.Code) { c.GitHubAPIURL = "" },
		"unparsable url":   func(c *config.Code) { c.GitHubURL = "https://%zz" },
	} {
		cfg := testConfig()
		change(&cfg)
		if _, err := New(collector.Deps{Code: cfg}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := New(collector.Deps{Code: testConfig()})
	if err != nil || c.Name() != Name {
		t.Fatalf("New: %v", err)
	}
}

// hosting makes bare repositories the way a git host lays them out,
// <base>/<org>/<repo>.git, and returns the base as a file URL.
func hosting(t *testing.T, org string, repos map[string]map[string]string) (string, map[string]string) {
	t.Helper()
	base := t.TempDir()
	commits := map[string]string{}
	for name, files := range repos {
		work, commit := repo(t, filepath.Join(t.TempDir(), name), files)
		commits[name] = commit
		git(t, work, "clone", "--quiet", "--bare", work, filepath.Join(base, org, name+".git"))
	}
	return "file://" + base, commits
}

func TestGitHubRepositoryIsClonedAndRemoved(t *testing.T) {
	cfg := testConfig()
	url, commits := hosting(t, "acme", map[string]map[string]string{"billing": sampleFiles})
	cfg.GitHubURL = url
	e := newEnv(t, cfg)
	e.fakeSemgrep(semgrepReport(hit("cryptomap.python.md5", "app/keys.py", 1, 1)))
	r := e.mustCollect("github.com/acme/billing")
	if len(r.errors) != 0 || len(r.matches) != 1 {
		t.Fatalf("matches %+v, errors %+v", r.matches, r.errors)
	}
	m := r.matches[0]
	if m.Repo != "github.com/acme/billing" || m.Commit != commits["billing"] || m.FileMTime == nil || !m.FileMTime.Equal(commitTime) ||
		m.Snippet != "import rsa" {
		t.Errorf("match: %+v", m)
	}
	if pwd := strings.TrimSpace(e.recorded("semgrep.pwd")); !strings.HasPrefix(pwd, e.tmp) {
		t.Errorf("semgrep ran in %s, not in a clone under %s", pwd, e.tmp)
	}
	e.assertNoTemp()
}

func TestTempDirsRemovedOnFailure(t *testing.T) {
	url, _ := hosting(t, "acme", map[string]map[string]string{"billing": sampleFiles})
	t.Run("clone fails", func(t *testing.T) {
		cfg := testConfig()
		cfg.GitHubURL = url
		e := newEnv(t, cfg)
		e.fakeSemgrep(semgrepReport())
		if _, err := e.collect("github.com/acme/absent"); err == nil || !strings.Contains(err.Error(), "clone github.com/acme/absent") {
			t.Fatalf("error: %v", err)
		}
		e.assertNoTemp()
	})
	t.Run("clone times out", func(t *testing.T) {
		cfg := testConfig()
		cfg.GitHubURL, cfg.CloneTimeout = url, 200*time.Millisecond
		e := newEnv(t, cfg)
		// The clone is left half made.
		e.c.cfg.GitBin = e.script("git", `for a; do d=$a; done; mkdir -p "$d/.git"; sleep 60`)
		if _, err := e.collect("github.com/acme/billing"); err == nil || !strings.Contains(err.Error(), "clone timed out after 200ms") {
			t.Fatalf("error: %v", err)
		}
		e.assertNoTemp()
	})
	t.Run("semgrep fails on a clone", func(t *testing.T) {
		cfg := testConfig()
		cfg.GitHubURL = url
		e := newEnv(t, cfg)
		e.c.cfg.SemgrepBin = e.script("semgrep", `ls -d "$PWD" > `+filepath.Join(e.bin, "ran")+`; exit 7`)
		if _, err := e.collect("github.com/acme/billing"); err == nil || !strings.Contains(err.Error(), "exit status 7") {
			t.Fatalf("error: %v", err)
		}
		if ran := strings.TrimSpace(e.recorded("ran")); !strings.HasPrefix(ran, e.tmp) {
			t.Fatalf("semgrep did not run in a clone: %s", ran)
		}
		e.assertNoTemp()
	})
	t.Run("semgrep times out on a clone", func(t *testing.T) {
		cfg := testConfig()
		cfg.GitHubURL, cfg.SemgrepTimeout = url, 200*time.Millisecond
		e := newEnv(t, cfg)
		e.c.cfg.SemgrepBin = e.script("semgrep", `sleep 60`)
		if _, err := e.collect("github.com/acme/billing"); err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("error: %v", err)
		}
		e.assertNoTemp()
	})
}

func TestTokenIsNotAnArgument(t *testing.T) {
	cfg := testConfig()
	cfg.GitHubURL = "https://git.example.com/"
	cfg.GitHubToken = "ghp_sup3rs3cret"
	e := newEnv(t, cfg)
	e.fakeSemgrep(semgrepReport())
	e.c.cfg.GitBin = e.script("git", fmt.Sprintf(`if [ "$1" = clone ]; then echo "$@" > %q; env > %q; for a; do d=$a; done; mkdir -p "$d"; fi`,
		filepath.Join(e.bin, "git.args"), filepath.Join(e.bin, "git.env")))
	e.mustCollect("git.example.com/acme/billing")

	args := e.recorded("git.args")
	if strings.Contains(args, "sup3rs3cret") || strings.Contains(args, "eC1hY2Nlc3MtdG9rZW46") {
		t.Errorf("the token is in git's arguments: %s", args)
	}
	if !strings.HasPrefix(args, "clone --depth 1 --single-branch --no-tags --quiet -- https://git.example.com/acme/billing.git "+e.tmp) {
		t.Errorf("git arguments: %s", args)
	}
	env := e.recorded("git.env")
	for _, want := range []string{
		"GIT_CONFIG_COUNT=2\n",
		"GIT_CONFIG_KEY_0=credential.helper\n", "GIT_CONFIG_VALUE_0=\n", // no helper of the machine's git config
		"GIT_CONFIG_KEY_1=http.https://git.example.com/.extraHeader",
		"GIT_CONFIG_VALUE_1=Authorization: Basic eC1hY2Nlc3MtdG9rZW46Z2hwX3N1cDNyczNjcmV0",
		"GIT_TERMINAL_PROMPT=0",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("git environment lacks %q", want)
		}
	}
	if senv := e.recorded("semgrep.env"); strings.Contains(senv, "GIT_CONFIG") || strings.Contains(senv, "sup3rs3cret") {
		t.Errorf("semgrep was given the token:\n%s", senv)
	}
	e.assertNoTemp()
}

func TestOrganization(t *testing.T) {
	url, commits := hosting(t, "acme", map[string]map[string]string{"billing": sampleFiles, "portal": sampleFiles})
	var requests []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.String()+" "+r.Header.Get("Authorization")+" "+r.Header.Get("User-Agent"))
		if r.URL.Path != "/orgs/acme/repos" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`[{"name":"billing"},{"name":"gone"},{"name":"portal"}]`))
	}))
	defer api.Close()
	cfg := testConfig()
	cfg.GitHubURL, cfg.GitHubAPIURL, cfg.GitHubToken = url, api.URL, "ghp_tok"
	e := newEnv(t, cfg)
	e.fakeSemgrep(semgrepReport(hit("cryptomap.python.md5", "app/keys.py", 1, 1)))
	r := e.mustCollect("github.com/acme")

	if len(requests) != 1 || requests[0] != "GET /orgs/acme/repos?per_page=100&page=1 Bearer ghp_tok cryptomap-test" {
		t.Errorf("requests: %q", requests)
	}
	if len(r.matches) != 2 || r.matches[0].Repo != "github.com/acme/billing" || r.matches[1].Repo != "github.com/acme/portal" ||
		r.matches[1].Commit != commits["portal"] {
		t.Errorf("matches: %+v", r.matches)
	}
	// The repository that cannot be cloned is an error; the others are scanned.
	if len(r.errors) != 1 || r.errors[0].Subject.Repo != "github.com/acme/gone" || !strings.Contains(r.errors[0].Message, "clone github.com/acme/gone") {
		t.Errorf("errors: %+v", r.errors)
	}
	e.assertNoTemp()
}

func TestListRepos(t *testing.T) {
	page := func(n, from int) string {
		names := make([]string, n)
		for i := range names {
			names[i] = fmt.Sprintf(`{"name":"r%d"}`, from+i)
		}
		return "[" + strings.Join(names, ",") + "]"
	}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		want    int
		wantErr string
	}{
		{"two pages", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("page") == "1" {
				_, _ = w.Write([]byte(page(100, 0)))
				return
			}
			_, _ = w.Write([]byte(page(3, 100)))
		}, 103, ""},
		{"none", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) }, 0, ""},
		{"unauthorized", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		}, 0, "list the repositories of acme: GitHub answered 401 Unauthorized"},
		{"not json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, 0, "GitHub answer"},
		{"hostile name", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`[{"name":"../../etc"}]`))
		}, 0, "unexpected repository name"},
		{"slow", func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}, 0, "deadline exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := httptest.NewServer(tc.handler)
			defer api.Close()
			cfg := testConfig()
			cfg.GitHubAPIURL, cfg.GitHubAPITimeout = api.URL+"/", 300*time.Millisecond
			e := newEnv(t, cfg)
			got, err := e.c.listRepos(context.Background(), "acme", e.c.cfg.GitHubToken.Reveal())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || len(got) != tc.want {
				t.Fatalf("got %d repositories (%v), want %d", len(got), err, tc.want)
			}
		})
	}
	// A failed listing fails the scan.
	api := httptest.NewServer(http.NotFoundHandler())
	defer api.Close()
	cfg := testConfig()
	cfg.GitHubAPIURL = api.URL
	e := newEnv(t, cfg)
	e.fakeSemgrep(semgrepReport())
	if _, err := e.collect("github.com/acme"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("error: %v", err)
	}
	e.assertNoTemp()
}

// The server passes each source's own token as a target param; it replaces
// the configured one for the API call and for the clone.
func TestTargetTokenReplacesTheConfiguredOne(t *testing.T) {
	url, _ := hosting(t, "acme", map[string]map[string]string{"billing": sampleFiles})
	var auth []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`[{"name":"billing"}]`))
	}))
	defer api.Close()
	cfg := testConfig()
	cfg.GitHubURL, cfg.GitHubAPIURL, cfg.GitHubToken = url, api.URL, "ghp_operator"
	e := newEnv(t, cfg)
	e.fakeSemgrep(semgrepReport())
	r := &result{}
	target := collector.Target{Kind: collector.TargetRepo, Ref: "github.com/acme", Params: map[string]string{ParamToken: "ghp_source"}}
	if err := e.c.Collect(context.Background(), target, r); err != nil {
		t.Fatal(err)
	}
	if len(auth) != 1 || auth[0] != "Bearer ghp_source" {
		t.Errorf("the API was asked with %q, want the source's token", auth)
	}
	if len(r.errors) != 0 {
		t.Errorf("errors: %+v", r.errors)
	}
	e.assertNoTemp()
}
