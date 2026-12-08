package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Parag08/cryptomap/internal/collector"
)

// codeRepo is a directory with one crypto library that has no post-quantum
// release, and a Semgrep stand-in that reports no match.
func codeRepo(t *testing.T) string {
	t.Helper()
	t.Setenv("CRYPTOMAP_ENV", "production")
	dir := t.TempDir()
	lock := `{"name":"portal","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"portal","version":"1.0.0"},"node_modules/node-forge":{"version":"1.3.1"}}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	semgrep := filepath.Join(t.TempDir(), "semgrep")
	if err := os.WriteFile(semgrep, []byte("#!/bin/sh\necho '{\"results\":[],\"errors\":[]}'\n"), 0o700); err != nil { //nolint:gosec // a test script must be executable
		t.Fatal(err)
	}
	t.Setenv("CRYPTOMAP_SEMGREP_BIN", semgrep)
	return dir
}

func scanFileOf(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "scan.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type jsonReport struct {
	Target struct {
		Kind string `json:"target_kind"`
		Ref  string `json:"target"`
	} `json:"scan"`
	Findings []struct {
		RuleID string `json:"rule_id"`
	} `json:"findings"`
	Errors []struct {
		Source  string `json:"source"`
		Message string `json:"message"`
	} `json:"errors"`
}

func parseReport(t *testing.T, out string) jsonReport {
	t.Helper()
	var r jsonReport
	// Log lines go to standard error, which run captures with the report.
	if i := strings.Index(out, "{\n"); i > 0 {
		out = out[i:]
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("the report is not JSON: %v\n%s", err, out)
	}
	return r
}

func TestScanRepo(t *testing.T) {
	dir := codeRepo(t)
	out, err := run(t, "scan", "repo", dir, "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	r := parseReport(t, out)
	if r.Target.Kind != "repo" || r.Target.Ref != dir || len(r.Findings) != 1 || len(r.Errors) != 0 {
		t.Fatalf("report: %+v", r)
	}
	rule := r.Findings[0].RuleID

	// The same conventions as scan domain: --out, the table, --fail-on.
	file := filepath.Join(t.TempDir(), "report.json")
	if out, err := run(t, "scan", "repo", dir, "--format", "json", "--out", file); err != nil || out != "" {
		t.Fatalf("--out: %v, printed %q", err, out)
	}
	if written, err := os.ReadFile(file); err != nil || len(parseReport(t, string(written)).Findings) != 1 { //nolint:gosec // a file the test wrote
		t.Errorf("--out file: %v", err)
	}
	if out, err := run(t, "scan", "repo", dir); err != nil || !strings.Contains(out, "Readiness") || !strings.Contains(out, "node-forge") {
		t.Errorf("table: %v\n%s", err, out)
	}
	_, err = run(t, "scan", "repo", dir, "--fail-on", rule)
	if ec, ok := errors.AsType[*exitCodeError](err); !ok || ec.code != 2 {
		t.Errorf("--fail-on %s: %v, want exit code 2", rule, err)
	}
}

func TestScanRepoRefusals(t *testing.T) {
	dir := codeRepo(t)
	for name, tc := range map[string]struct {
		args []string
		env  map[string]string
		want string
	}{
		"no target":      {nil, nil, "accepts 1 arg"},
		"blank target":   {[]string{" "}, nil, "give a directory"},
		"no such dir":    {[]string{filepath.Join(dir, "nope")}, nil, "nope"},
		"unknown format": {[]string{dir, "--format", "xml"}, nil, "--format must be one of"},
		"empty fail-on":  {[]string{dir, "--fail-on", ""}, nil, "--fail-on is empty"},
		"no semgrep":     {[]string{dir}, map[string]string{"CRYPTOMAP_SEMGREP_BIN": filepath.Join(dir, "no-semgrep")}, "no-semgrep"},
		"bad config":     {[]string{dir}, map[string]string{"CRYPTOMAP_SEMGREP_TIMEOUT": "soon"}, "CRYPTOMAP_SEMGREP_TIMEOUT"},
		"db without url": {[]string{dir, "--db"}, nil, "CRYPTOMAP_DATABASE_URL"},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			out, err := run(t, append([]string{"scan", "repo"}, tc.args...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %v, want one containing %q", err, tc.want)
			}
			if strings.Contains(out, "Readiness") {
				t.Errorf("a report was written:\n%s", out)
			}
		})
	}
}

func TestScanAWSRefusals(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production")
	const role = "arn:aws:iam::123456789012:role/cryptomap-readonly"
	for name, tc := range map[string]struct {
		args []string
		env  map[string]string
		want string
	}{
		"no account":       {nil, nil, "accepts 1 arg"},
		"not an account":   {[]string{"acme-prod"}, nil, "is not an AWS account id"},
		"short account":    {[]string{"12345678901"}, nil, "is not an AWS account id"},
		"id without role":  {[]string{"123456789012", "--external-id", "abc"}, nil, "needs a role"},
		"unknown format":   {[]string{"123456789012", "--format", "xml"}, nil, "--format must be one of"},
		"unknown fail-on":  {[]string{"123456789012", "--fail-on", "severe"}, nil, `--fail-on "severe" is neither`},
		"empty regions":    {[]string{"123456789012", "--regions", ""}, nil, "--regions is"},
		"all and a region": {[]string{"123456789012", "--regions", "all,eu-west-1"}, nil, "not both"},
		"bad config":       {[]string{"123456789012"}, map[string]string{"CRYPTOMAP_AWS_MAX_ATTEMPTS": "many"}, "CRYPTOMAP_AWS_MAX_ATTEMPTS"},
		"no such profile":  {[]string{"123456789012", "--profile", "cryptomap-test-no-such-profile"}, nil, "cryptomap-test-no-such-profile"},
		"role, bad format": {[]string{"123456789012", "--role-arn", role, "--external-id", "abc", "--format", "pdf"}, nil, "--format must be one of"},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			out, err := run(t, append([]string{"scan", "aws"}, tc.args...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %v, want one containing %q", err, tc.want)
			}
			if strings.Contains(out, "Readiness") {
				t.Errorf("a report was written:\n%s", out)
			}
		})
	}
}

// stsServer stands in for AWS STS and answers that the credentials belong
// to the given account. Every other call is refused.
func stsServer(t *testing.T, account string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("Action") != "GetCallerIdentity" {
			http.Error(w, "<ErrorResponse><Error><Code>AccessDenied</Code><Message>not allowed</Message></Error></ErrorResponse>", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::` +
			account + `:user/audit</Arn><UserId>AIDAEXAMPLE</UserId><Account>` + account + `</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIATESTTESTTESTTEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-access-key")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("CRYPTOMAP_AWS_REGIONS", "us-east-1")
	t.Setenv("CRYPTOMAP_AWS_MAX_ATTEMPTS", "1")
}

// Credentials of another account: the scan refuses before it lists anything.
func TestScanAWSRefusesAnotherAccount(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production")
	stsServer(t, "999999999999")
	out, err := run(t, "scan", "aws", "123456789012", "--format", "json")
	if err == nil || !strings.Contains(err.Error(), "999999999999") {
		t.Fatalf("got %v, want a refusal naming the account the credentials belong to", err)
	}
	if strings.Contains(out, `"findings"`) || strings.Contains(err.Error(), "test-secret-access-key") {
		t.Errorf("a report was written, or the error holds the secret key: %v\n%s", err, out)
	}
}

func TestScanAllRefusals(t *testing.T) {
	dir := codeRepo(t)
	for name, tc := range map[string]struct {
		file string
		args []string
		want string
	}{
		"empty file":       {"", nil, "lists nothing to scan"},
		"only comments":    {"# nothing yet\n", nil, "lists nothing to scan"},
		"not YAML":         {"domains: [", nil, "--config"},
		"unknown key":      {"repos: [.]\ndomain:\n  - name: example.com\n", nil, "field domain not found"},
		"a token":          {"repos: [.]\ngithub_token: ghp_x\n", nil, "field github_token not found"},
		"domain unproven":  {"domains:\n  - name: example.com\n", nil, "pass --i-own-this"},
		"not a domain":     {"domains:\n  - name: https://example.com/\n", []string{"--i-own-this"}, "domains[0]"},
		"bad port":         {"domains:\n  - name: example.com\n    ports: [443, 70000]\n", []string{"--i-own-this"}, "port 70000"},
		"two hosts in one": {"domains:\n  - name: example.com\n    hosts: [\"a.example.com b.example.com\"]\n", []string{"--i-own-this"}, "one host or host:port per entry"},
		"bad account":      {"aws:\n  - account: 12345\n", nil, "aws[0]"},
		"id without role":  {"aws:\n  - account: \"123456789012\"\n    external_id: abc\n", nil, "needs a role"},
		"blank repo":       {"repos: [\"\"]\n", nil, "repos[0]"},
		"unknown format":   {"repos: [" + dir + "]\n", []string{"--format", "xml"}, "--format must be one of"},
		"db flag":          {"repos: [" + dir + "]\n", []string{"--db"}, "unknown flag: --db"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := run(t, append([]string{"scan", "all", "--config", scanFileOf(t, tc.file)}, tc.args...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %v, want one containing %q", err, tc.want)
			}
			if strings.Contains(out, "Readiness") {
				t.Errorf("a report was written:\n%s", out)
			}
		})
	}
	if _, err := run(t, "scan", "all"); err == nil || !strings.Contains(err.Error(), "--config is required") {
		t.Errorf("no --config: %v", err)
	}
	if _, err := run(t, "scan", "all", "--config", filepath.Join(dir, "nope.yaml")); err == nil || !strings.Contains(err.Error(), "nope.yaml") {
		t.Errorf("missing file: %v", err)
	}
	_, err := run(t, "scan", "all", "--config", scanFileOf(t, "domains:\n  - name: example.com\n"))
	if !errors.Is(err, collector.ErrOwnershipNotProven) {
		t.Errorf("got %v, want ErrOwnershipNotProven", err)
	}
}

// One report from a repository, a domain whose host is down and an AWS
// account whose credentials are another's: the repository's finding is
// there and the two failures are listed, each under its own source.
func TestScanAllOneReport(t *testing.T) {
	dir := codeRepo(t)
	stsServer(t, "999999999999")
	file := scanFileOf(t, "domains:\n  - name: example.com\n    hosts: [\"127.0.0.1:1\"]\n    ports: [1]\naws:\n  - account: \"123456789012\"\nrepos:\n  - "+dir+"\n")
	out, err := run(t, "scan", "all", "--config", file, "--i-own-this", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	r := parseReport(t, out)
	if r.Target.Kind != "all" || r.Target.Ref != "example.com,123456789012,"+dir {
		t.Errorf("target: %+v", r.Target)
	}
	if len(r.Findings) != 1 {
		t.Errorf("findings: %+v", r.Findings)
	}
	var host, account bool
	for _, e := range r.Errors {
		host = host || e.Source == "external.tls" && strings.Contains(e.Message, "127.0.0.1:1")
		account = account || e.Source == "scan" && strings.Contains(e.Message, "aws-account 123456789012 was not scanned") && strings.Contains(e.Message, "999999999999")
	}
	if !host || !account {
		t.Errorf("errors: %+v", r.Errors)
	}

	// Nothing scanned at all exits 1, as for one target.
	file = scanFileOf(t, "aws:\n  - account: \"123456789012\"\n")
	if _, err := run(t, "scan", "all", "--config", file); err == nil {
		t.Error("a scan of nothing succeeded")
	} else if ec, ok := errors.AsType[*exitCodeError](err); ok {
		t.Errorf("exit code %d, want the default 1", ec.code)
	}
}

func TestScanSourcesHelpIsComplete(t *testing.T) {
	for cmd, wants := range map[string][]string{
		"aws":  {"--profile", "--role-arn", "--external-id", "--regions", "--db", "--out", "--format", "--fail-on", "deploy/aws/readonly-policy.json", "CRYPTOMAP_AWS_REGIONS", "Examples:"},
		"repo": {"--db", "--out", "--format", "--fail-on", "CRYPTOMAP_GITHUB_TOKEN", "CRYPTOMAP_SEMGREP_BIN", "github.com/org", "Examples:"},
		"all":  {"--config", "--i-own-this", "--out", "--format", "--fail-on", "domains:", "aws:", "repos:", "Examples:"},
	} {
		out, err := run(t, "scan", cmd, "--help")
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("scan %s --help does not mention %s", cmd, want)
			}
		}
	}
}

func TestRepoTargetNamesADirectoryInFull(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	got, err := repoTarget(".", "https://github.com")
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(got.Ref) || filepath.Base(got.Ref) != filepath.Base(dir) {
		t.Errorf(`repoTarget("."): %q, want the full path of %s`, got.Ref, dir)
	}
	// A GitHub reference stays one, in lower case, even when a directory of
	// that name exists here.
	if err := os.MkdirAll(filepath.Join(dir, "github.com", "Acme", "Payments"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := repoTarget("github.com/Acme/Payments", "https://github.com"); err != nil || got.Ref != "github.com/acme/payments" {
		t.Errorf("a GitHub reference: %+v, %v", got, err)
	}
	if got, err := repoTarget("git.example.com/Acme", "https://git.example.com/"); err != nil || got.Ref != "git.example.com/acme" {
		t.Errorf("a GitHub Enterprise reference: %+v, %v", got, err)
	}
}
