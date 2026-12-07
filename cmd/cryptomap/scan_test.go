package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/export"
	"github.com/Parag08/cryptomap/internal/model"
)

func hostsFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hosts.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// None of these may open a connection: each is refused first. The hosts are
// in 192.0.2.0/24 (TEST-NET-1), which is never routed.
func TestScanDomainRefusals(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production") // do not read a developer's .env
	missing := filepath.Join(t.TempDir(), "nope.txt")
	tests := []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{"no ownership proof", []string{"example.com"}, nil, "pass --i-own-this"},
		{"no domain", []string{"--i-own-this"}, nil, "accepts 1 arg"},
		{"two domains", []string{"a.example.com", "b.example.com", "--i-own-this"}, nil, "accepts 1 arg"},
		{"not a domain", []string{"https://example.com/", "--i-own-this"}, nil, "is not a domain name"},
		{"unknown format", []string{"example.com", "--i-own-this", "--format", "xml"}, nil, "--format must be table or json"},
		{"unknown fail-on", []string{"example.com", "--i-own-this", "--fail-on", "severe"}, nil, `--fail-on "severe" is neither`},
		// An unset CI variable must not switch the gate off.
		{"empty fail-on", []string{"example.com", "--i-own-this", "--fail-on", ""}, nil, "--fail-on is empty"},
		{"empty fail-on entry", []string{"example.com", "--i-own-this", "--fail-on", "high,"}, nil, `--fail-on "" is neither`},
		{"hosts file missing", []string{"example.com", "--i-own-this", "--hosts", missing}, nil, "--hosts: open"},
		{"hosts file empty", []string{"example.com", "--i-own-this", "--hosts", hostsFile(t, "# none\n\n")}, nil, "lists no host"},
		{"two hosts on a line", []string{"example.com", "--i-own-this", "--hosts", hostsFile(t, "192.0.2.1\n192.0.2.2 192.0.2.3\n")}, nil, "line 2"},
		{"bad host", []string{"example.com", "--i-own-this", "--hosts", hostsFile(t, "192.0.2.1:https\n")}, nil, "is not a host or host:port"},
		{"bad port", []string{"example.com", "--i-own-this", "--ports", "443,0"}, nil, `"0" is not a port`},
		{"bad config", []string{"example.com", "--i-own-this"}, map[string]string{"CRYPTOMAP_SCAN_TIMEOUT": "soon"}, "CRYPTOMAP_SCAN_TIMEOUT"},
		{"bad probe group", []string{"example.com", "--i-own-this"}, map[string]string{"CRYPTOMAP_TLS_PROBE_GROUPS": "X448"}, "CRYPTOMAP_TLS_PROBE_GROUPS"},
		{"bad data dir", []string{"example.com", "--i-own-this"}, map[string]string{"CRYPTOMAP_DATA_DIR": t.TempDir()}, "algorithms.yaml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			out, err := run(t, append([]string{"scan", "domain"}, tt.args...)...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got error %v, want one containing %q", err, tt.want)
			}
			if strings.Contains(out, "Readiness") {
				t.Errorf("a report was written:\n%s", out)
			}
		})
	}
	if _, err := run(t, "scan", "domain", "example.com"); !errors.Is(err, collector.ErrOwnershipNotProven) {
		t.Errorf("got %v, want ErrOwnershipNotProven", err)
	}
}

func TestScanRejectsUnknownSubcommand(t *testing.T) {
	if _, err := run(t, "scan", "domian"); err == nil || !strings.Contains(err.Error(), "domian") {
		t.Errorf("got %v, want an error naming the unknown subcommand", err)
	}
}

// A closed local port: the scan runs, reports the host as an error, and
// exits 1 because nothing answered.
func TestScanDomainNothingReachable(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production")
	out, err := run(t, "scan", "domain", "example.com", "--i-own-this", "--hosts", hostsFile(t, "127.0.0.1:1\n"))
	if err == nil || !strings.Contains(err.Error(), "no endpoint could be scanned") {
		t.Fatalf("got %v, want the scan to fail as empty", err)
	}
	if ec, ok := errors.AsType[*exitCodeError](err); ok {
		t.Errorf("exit code %d, want the default 1", ec.code)
	}
	if !strings.Contains(out, "1 error(s):") || !strings.Contains(out, "127.0.0.1:1") {
		t.Errorf("the report does not list the host:\n%s", out)
	}
}

func TestScanHelpIsComplete(t *testing.T) {
	out, err := run(t, "scan", "domain", "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"--hosts", "--ports", "--i-own-this", "--out", "--format", "--fail-on",
		"Exit codes", "docs/output-schema.md", "CRYPTOMAP_SCAN_PORTS", "Examples:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("--help does not mention %s", want)
		}
	}
}

func TestParseFailOn(t *testing.T) {
	rules := []string{"pq.kex.classical-only", "hygiene.cert.expired"}
	finding := func(rule string, s model.Severity) inventory.Finding {
		return inventory.Finding{RuleID: rule, Severity: s}
	}
	rep := export.Report{Findings: []inventory.Finding{
		finding("pq.kex.classical-only", model.SeverityHigh),
		finding("hygiene.cert.expired", model.SeverityCritical),
		finding("pq.cert.classical", model.SeverityMedium),
		finding("pq.unknown", model.SeverityInfo),
	}}
	tests := []struct {
		name   string
		values []string
		want   int // findings matched
	}{
		{"nothing", nil, 0},
		{"critical only", []string{"critical"}, 1},
		{"high or worse", []string{"high"}, 2},
		{"info is everything", []string{"info"}, 4},
		{"a rule", []string{"pq.kex.classical-only"}, 1},
		{"rule and severity overlap once", []string{"hygiene.cert.expired", "critical"}, 1},
		{"rule plus severity", []string{" pq.kex.classical-only", "critical"}, 2},
		{"low matches nothing lower", []string{"low"}, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := parseFailOn(tt.values, rules)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(f.matches(rep)); got != tt.want {
				t.Errorf("matched %d findings, want %d", got, tt.want)
			}
		})
	}
	// Every bad value is reported, and a rule that does not exist is an
	// error: a typo must not turn a CI gate into one that always passes.
	_, err := parseFailOn([]string{"hgih", "pq.kex.classical", "high"}, rules)
	if err == nil || !strings.Contains(err.Error(), `"hgih"`) || !strings.Contains(err.Error(), `"pq.kex.classical"`) {
		t.Errorf("got %v, want both bad values named", err)
	}
}

func TestReplaceFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	// An earlier report that other users could read.
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if err := replaceFile(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path) //nolint:gosec // a file this test wrote
	info, statErr := os.Stat(path)
	if err != nil || statErr != nil || string(got) != "new" || info.Mode().Perm() != 0o600 {
		t.Errorf("content %q, mode %v, errors %v %v; want new, 0600", got, info.Mode().Perm(), err, statErr)
	}

	// Through a symbolic link, the file it points to is replaced and the link stays.
	link := filepath.Join(t.TempDir(), "latest.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(link, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced by a file (%v)", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "newer" { //nolint:gosec // as above
		t.Errorf("the link's target holds %q, want newer", got)
	}
	if err := replaceFile(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(t.TempDir(), "dangling.json")
	if err := os.Symlink(filepath.Join(dir, "gone", "x.json"), dangling); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(dangling, []byte("x")); err == nil {
		t.Error("want an error for a link that points nowhere")
	}

	// A write that cannot happen leaves the previous report and no debris.
	if err := replaceFile(filepath.Join(dir, "missing", "report.json"), []byte("x")); err == nil {
		t.Error("want an error for a directory that does not exist")
	}
	if err := replaceFile(dir, []byte("x")); err == nil {
		t.Error("want an error when the path is a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("directory has %d entries, want only the report (%v)", len(entries), err)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" { //nolint:gosec // as above
		t.Errorf("the previous report changed to %q", got)
	}
}
