//go:build integration

package main

import (
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/Parag08/cryptomap/internal/export"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store/postgres"
)

func fixtureHosts(t *testing.T) (file, pq, classic, legacy string) {
	t.Helper()
	addr := func(portVar, port string) string {
		return net.JoinHostPort("127.0.0.1", cmp.Or(os.Getenv(portVar), port))
	}
	pq = addr("FIXTURE_NGINX_PQ_PORT", "18443")
	classic = addr("FIXTURE_NGINX_CLASSIC_PORT", "18444")
	legacy = addr("FIXTURE_NGINX_LEGACY_PORT", "18445")
	return hostsFile(t, "# the fixtures of test/fixtures\n"+pq+"\n"+classic+"\n\n"+legacy+"\n"), pq, classic, legacy
}

// The end-of-week demo: scan the three fixtures from the command line.
func TestScanDomainFixturesJSON(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production")
	t.Setenv("CRYPTOMAP_SCAN_RATE_PER_HOST", "1000") // local fixtures; the default would take minutes
	hosts, pq, classic, legacy := fixtureHosts(t)
	out := filepath.Join(t.TempDir(), "report.json")
	stdout, err := run(t, "scan", "domain", "fixtures.test", "--i-own-this", "--hosts", hosts, "--format", "json", "--out", out)
	if err != nil {
		t.Fatalf("scan (start the fixtures with `make fixtures-up`): %v", err)
	}
	if stdout != "" {
		t.Errorf("with --out nothing goes to stdout, got %q", stdout)
	}
	raw, err := os.ReadFile(out) //nolint:gosec // a file this test wrote
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("report mode %v, want 0600 (%v)", info.Mode().Perm(), err)
	}
	var rep export.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Scan.Target != "fixtures.test" || rep.Scan.Readiness == nil || len(rep.Errors) != 0 {
		t.Fatalf("scan %+v, errors %+v", rep.Scan, rep.Errors)
	}
	if r := rep.Scan.Readiness; r.Readiness <= 0 || r.Readiness >= 100 || r.Achievable <= r.Readiness {
		t.Errorf("readiness %+v: want a partial score and a higher achievable one", r)
	}
	rules := map[string][]string{}
	for i, f := range rep.Findings {
		rules[f.Asset.Natural] = append(rules[f.Asset.Natural], f.RuleID)
		if i > 0 && f.RiskScore > rep.Findings[i-1].RiskScore {
			t.Errorf("findings are not sorted by risk at %d", i)
		}
	}
	has := func(host, rule string) bool {
		for _, r := range rules[host] {
			if r == rule {
				return true
			}
		}
		return false
	}
	if has(pq, "pq.kex.classical-only") || !has(classic, "pq.kex.classical-only") || !has(legacy, "pq.kex.classical-only") ||
		!has(legacy, "hygiene.tls.legacy-version") {
		t.Errorf("findings by endpoint: %v", rules)
	}
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Error("the report contains key material")
	}
}

// --format cbom and csv of the fixture scan. That the CBOM validates against
// the CycloneDX schema is tested in internal/export, on this same inventory.
func TestScanDomainFixturesCBOMAndCSV(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production")
	t.Setenv("CRYPTOMAP_SCAN_RATE_PER_HOST", "1000") // local fixtures; the default would take minutes
	hosts, pq, classic, _ := fixtureHosts(t)
	out, err := run(t, "scan", "domain", "fixtures.test", "--i-own-this", "--hosts", hosts, "--format", "cbom")
	if err != nil {
		t.Fatalf("scan (start the fixtures with `make fixtures-up`): %v", err)
	}
	var bom struct {
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Ref    string `json:"bom-ref"`
			Type   string `json:"type"`
			Crypto struct {
				AssetType string `json:"assetType"`
			} `json:"cryptoProperties"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(out), &bom); err != nil {
		t.Fatalf("%v in\n%s", err, out)
	}
	types := map[string]int{}
	for _, c := range bom.Components {
		if c.Type != "cryptographic-asset" {
			t.Errorf("%s has type %s", c.Ref, c.Type)
		}
		types[c.Crypto.AssetType]++
	}
	if bom.SpecVersion != "1.6" || types["protocol"] != 3 || types["certificate"] == 0 || types["related-crypto-material"] == 0 || types["algorithm"] == 0 {
		t.Errorf("spec %s, components %v", bom.SpecVersion, types)
	}
	// endpoint -> certificate -> algorithm
	deps := map[string][]string{}
	for _, d := range bom.Dependencies {
		deps[d.Ref] = d.DependsOn
	}
	chain := false
	for _, on := range deps["asset:endpoint:"+pq] {
		if strings.HasPrefix(on, "asset:certificate:") {
			for _, alg := range deps[on] {
				chain = chain || strings.HasPrefix(alg, "algorithm:")
			}
		}
	}
	if !chain || !slices.Contains(deps["asset:endpoint:"+pq], "algorithm:x25519mlkem768") {
		t.Errorf("no endpoint -> certificate -> algorithm chain from %s: %v", pq, deps["asset:endpoint:"+pq])
	}

	out, err = run(t, "scan", "domain", "fixtures.test", "--i-own-this", "--hosts", hosts, "--format", "csv")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("%v in\n%s", err, out)
	}
	if len(rows) < 2 || rows[0][0] != "asset_type" || rows[0][4] != "rule_id" {
		t.Fatalf("rows: %q", rows)
	}
	found := false
	for _, r := range rows[1:] {
		found = found || (r[1] == classic && r[4] == "pq.kex.classical-only" && r[9] == "open")
	}
	if !found {
		t.Errorf("no classical key-exchange row for %s in\n%s", classic, out)
	}
}

func TestScanDomainFixturesTableAndFailOn(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production")
	t.Setenv("CRYPTOMAP_SCAN_RATE_PER_HOST", "1000") // local fixtures; the default would take minutes
	hosts, _, classic, _ := fixtureHosts(t)
	tests := []struct {
		name   string
		failOn string
		code   int // 0: no error
	}{
		{"no gate", "", 0},
		{"severity present", "high", exitFindings},
		{"severity absent", "critical", 0},
		{"rule present", "pq.kex.classical-only", exitFindings},
		{"rule absent", "pq.kex.draft-kyber", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"scan", "domain", "fixtures.test", "--i-own-this", "--hosts", hosts}
			if tt.failOn != "" {
				args = append(args, "--fail-on", tt.failOn)
			}
			out, err := run(t, args...)
			// The report is written whether or not the gate fails.
			for _, want := range []string{"Target      fixtures.test", "Readiness   ", "RISK  SEVERITY", classic} {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in\n%s", want, out)
				}
			}
			ec, isExit := errors.AsType[*exitCodeError](err)
			switch {
			case tt.code == 0 && err != nil:
				t.Errorf("got %v, want success", err)
			case tt.code != 0 && (!isExit || ec.code != tt.code):
				t.Errorf("got %v, want exit code %d", err, tt.code)
			}
		})
	}
}

// The whole path with discovery: the CT log and DNS name the host, the probe
// scans it. "localhost" is the one name that resolves to the fixtures.
func TestScanDomainDiscoveryToFindings(t *testing.T) {
	t.Setenv("CRYPTOMAP_ENV", "production")
	t.Setenv("CRYPTOMAP_SCAN_RATE_PER_HOST", "1000")
	discoveryServers(t, `[{"common_name":"localhost","name_value":"gone.localhost"}]`, "localhost")
	_, pq, classic, _ := fixtureHosts(t)
	_, pqPort, _ := net.SplitHostPort(pq)
	_, classicPort, _ := net.SplitHostPort(classic)
	out, err := run(t, "scan", "domain", "localhost", "--i-own-this", "--ports", pqPort+","+classicPort, "--format", "json")
	if err != nil {
		t.Fatalf("scan (start the fixtures with `make fixtures-up`): %v", err)
	}
	var rep export.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Scan.HostsDiscovered) != 1 || len(rep.Errors) != 0 || rep.Scan.Readiness == nil {
		t.Fatalf("scan %+v, errors %+v", rep.Scan, rep.Errors)
	}
	var classical []string
	for _, f := range rep.Findings {
		if f.RuleID == "pq.kex.classical-only" {
			classical = append(classical, f.Asset.Natural)
		}
	}
	if len(classical) != 1 || classical[0] != "localhost:"+classicPort {
		t.Errorf("classical-only findings on %v, want only localhost:%s", classical, classicPort)
	}
}

// W2-02: the SSH and mail fixtures, from the command line. Which probe a port
// gets comes from CRYPTOMAP_SCAN_SSH_PORTS and CRYPTOMAP_SCAN_SMTP_PORTS.
func TestScanDomainSSHAndSMTPFixtures(t *testing.T) {
	port := func(portVar, port string) string { return cmp.Or(os.Getenv(portVar), port) }
	sshNew, sshOld := port("FIXTURE_OPENSSH_NEW_PORT", "18022"), port("FIXTURE_OPENSSH_OLD_PORT", "18023")
	smtp, submission := port("FIXTURE_POSTFIX_SMTP_PORT", "18025"), port("FIXTURE_POSTFIX_SUBMISSION_PORT", "18587")
	t.Setenv("CRYPTOMAP_ENV", "production")
	t.Setenv("CRYPTOMAP_SCAN_RATE_PER_HOST", "1000")
	t.Setenv("CRYPTOMAP_SCAN_SSH_PORTS", sshNew+","+sshOld)
	t.Setenv("CRYPTOMAP_SCAN_SMTP_PORTS", smtp+","+submission)
	hosts := hostsFile(t, "127.0.0.1\n")
	stdout, err := run(t, "scan", "domain", "fixtures.test", "--i-own-this", "--hosts", hosts,
		"--ports", strings.Join([]string{sshNew, sshOld, smtp, submission}, ","), "--format", "json")
	if err != nil {
		t.Fatalf("scan (start the fixtures with `make fixtures-up`): %v", err)
	}
	var rep export.Report
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("errors %+v", rep.Errors)
	}
	rules := map[string][]string{}
	for _, f := range rep.Findings {
		rules[f.Asset.Natural] = append(rules[f.Asset.Natural], f.RuleID)
	}
	at := func(port string) string { return "127.0.0.1:" + port }
	if len(rules[at(sshNew)]) != 0 {
		t.Errorf("openssh-new: %v, want no finding", rules[at(sshNew)])
	}
	if got, want := rules[at(sshOld)], []string{"pq.ssh.classical-kex", "hygiene.ssh.weak-algos"}; !slices.Equal(got, want) {
		t.Errorf("openssh-old: %v, want %v", got, want)
	}
	for _, p := range []string{smtp, submission} {
		if got, want := rules[at(p)], []string{"pq.kex.classical-only"}; !slices.Equal(got, want) {
			t.Errorf("postfix %s: %v, want %v", p, got, want)
		}
	}
	hybrid := false
	for _, u := range rep.Uses {
		hybrid = hybrid || (u.Asset.Natural == at(sshNew) && u.Algorithm == "mlkem768x25519-sha256" && u.Status == "hybrid")
	}
	if !hybrid {
		t.Error("openssh-new has no hybrid mlkem768x25519-sha256 use")
	}
}

// W2-04: with a database, the scan is also stored as a scan run.
func TestScanDomainStoresIntoDatabase(t *testing.T) {
	ctx := context.Background()
	c, err := tcpostgres.Run(ctx, "postgres:16-alpine",
		tcpostgres.WithDatabase("cryptomap"), tcpostgres.WithUsername("cryptomap"), tcpostgres.WithPassword("cryptomap"),
		tcpostgres.BasicWaitStrategies())
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	url, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CRYPTOMAP_ENV", "production")
	t.Setenv("CRYPTOMAP_SCAN_RATE_PER_HOST", "1000")
	hosts, _, _, _ := fixtureHosts(t)
	scan := []string{"scan", "domain", "Fixtures.Test", "--i-own-this", "--hosts", hosts, "--format", "json"}

	// --db without a database URL is refused before anything is scanned.
	if out, err := run(t, append(scan, "--db")...); err == nil || !strings.Contains(err.Error(), "CRYPTOMAP_DATABASE_URL") {
		t.Fatalf("--db without a URL: %v %s", err, out)
	}

	t.Setenv("CRYPTOMAP_DATABASE_URL", url)
	// Not migrated yet: a clear error, and --db=false still scans.
	if out, err := run(t, scan...); err == nil || !strings.Contains(err.Error(), "migrate up") {
		t.Fatalf("scan into an empty database: %v %s", err, out)
	}
	if out, err := run(t, append(scan, "--db=false")...); err != nil {
		t.Fatalf("--db=false: %v %s", err, out)
	}
	if out, err := run(t, "migrate", "up"); err != nil {
		t.Fatalf("migrate up: %v %s", err, out)
	}

	pool, err := postgres.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	st := postgres.NewStore(pool)
	orgs, err := postgres.NewAuthStore(pool).OrgIDs(ctx)
	if err != nil || len(orgs) != 1 {
		t.Fatalf("organizations: %v, %v", orgs, err)
	}

	for i := 1; i <= 2; i++ { // the URL alone turns storing on; twice, to see the source reused
		out, err := run(t, scan...)
		if err != nil {
			t.Fatalf("scan %d: %v %s", i, err, out)
		}
		if !strings.Contains(out, `"findings"`) || !strings.Contains(out, "scan stored") {
			t.Fatalf("scan %d printed no report or no log line:\n%s", i, out)
		}
	}
	sources, err := st.Sources(ctx, orgs[0])
	if err != nil || len(sources) != 1 || sources[0].Kind != "domain" || sources[0].Ref != "fixtures.test" || sources[0].VerifiedAt != nil {
		t.Fatalf("sources: %+v, %v", sources, err)
	}
	runs, err := st.ScanRuns(ctx, orgs[0], sources[0].ID)
	if err != nil || len(runs) != 2 {
		t.Fatalf("scan runs: %+v, %v", runs, err)
	}
	for _, r := range runs {
		// --hosts covers only part of the domain: stored as partial, which resolves nothing.
		if r.Status != model.ScanPartial || r.RegistryVersion < 1 || r.RulesVersion < 1 {
			t.Errorf("run: %+v", r)
		}
	}
	endpoints, err := st.Assets(ctx, orgs[0], model.AssetEndpoint)
	if err != nil || len(endpoints) != 3 {
		t.Errorf("stored endpoints: %d, %v", len(endpoints), err)
	}
	findings, err := st.Findings(ctx, orgs[0])
	if err != nil || len(findings) == 0 {
		t.Errorf("stored findings: %d, %v", len(findings), err)
	}

	// Nothing answers: the report is still printed, exit 1, and the run is stored as failed.
	dead := hostsFile(t, "127.0.0.1:1\n")
	out, err := run(t, "scan", "domain", "dead.test", "--i-own-this", "--hosts", dead, "--format", "json")
	if err == nil || !strings.Contains(err.Error(), "no endpoint could be scanned") || !strings.Contains(out, `"errors"`) {
		t.Fatalf("scan of a dead host: %v\n%s", err, out)
	}
	sources, _ = st.Sources(ctx, orgs[0])
	for _, s := range sources {
		if s.Ref != "dead.test" {
			continue
		}
		runs, err := st.ScanRuns(ctx, orgs[0], s.ID)
		if err != nil || len(runs) != 1 || runs[0].Status != model.ScanFailed || runs[0].Error == "" {
			t.Errorf("runs of the dead domain: %+v, %v", runs, err)
		}
	}

	// A second organization makes the choice ambiguous.
	if _, err := pool.Exec(ctx, `INSERT INTO orgs (name) VALUES ('second')`); err != nil {
		t.Fatal(err)
	}
	if out, err := run(t, scan...); err == nil || !strings.Contains(err.Error(), "2 organizations") {
		t.Errorf("scan with two organizations: %v %s", err, out)
	}
}
