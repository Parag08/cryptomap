//go:build integration

package jobs_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/collector"
	_ "github.com/Parag08/cryptomap/internal/collector/all"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/pipeline"
	"github.com/Parag08/cryptomap/internal/jobs"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/secrets"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store/postgres"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func database(t *testing.T) (*pgxpool.Pool, uuid.UUID) {
	t.Helper()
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
	m, err := postgres.NewMigrator(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var org uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('test') RETURNING id`).Scan(&org); err != nil {
		t.Fatal(err)
	}
	return pool, org
}

// fixtures scans the hosts of test/fixtures whatever target it is given:
// the worker's target has no host list, and discovery would ask crt.sh.
type fixtures struct {
	scan  *service.Scan
	hosts string
}

func (f fixtures) RunWith(ctx context.Context, t collector.Target, ov service.ScanOverrides) (service.ScanResult, error) {
	t.Params = maps.Clone(t.Params)
	t.Params[collector.ParamHosts] = f.hosts
	delete(t.Params, collector.ParamDiscover)
	return f.scan.RunWith(ctx, t, ov)
}

// blocked is a scan that never finishes on its own.
type blocked struct{ started chan struct{} }

func (b blocked) RunWith(ctx context.Context, _ collector.Target, _ service.ScanOverrides) (service.ScanResult, error) {
	close(b.started)
	<-ctx.Done()
	return service.ScanResult{}, ctx.Err()
}

type stack struct {
	runs    *service.ScanRuns
	scanner jobs.Scanner
	reg     *classify.Registry
	engine  *pipeline.Engine
}

func newStack(t *testing.T, pool *pgxpool.Pool) stack {
	t.Helper()
	env := map[string]string{"CRYPTOMAP_ENV": "production", "CRYPTOMAP_SCAN_RATE_PER_HOST": "1000"}
	src, err := config.NewSource(func(k string) (string, bool) { v, ok := env[k]; return v, ok }, "")
	if err != nil {
		t.Fatal(err)
	}
	var (
		scan config.Scan
		rk   config.Risk
	)
	if err := config.Load(src, &scan, &rk); err != nil {
		t.Fatal(err)
	}
	fsys := data.FS("")
	reg, err := classify.Load(fsys, quiet)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := pipeline.New(fsys, reg)
	if err != nil {
		t.Fatal(err)
	}
	collectors, err := collector.For(collector.TargetDomain, collector.Deps{Scan: scan, Algorithms: reg, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	addr := func(portVar, port string) string {
		return net.JoinHostPort("127.0.0.1", cmp.Or(os.Getenv(portVar), port))
	}
	hosts := []string{
		addr("FIXTURE_NGINX_PQ_PORT", "18443"), addr("FIXTURE_NGINX_CLASSIC_PORT", "18444"), addr("FIXTURE_NGINX_LEGACY_PORT", "18445"),
	}
	return stack{
		runs: service.NewScanRuns(postgres.NewStore(pool), quiet, service.RunsConfig{
			RegistryVersion: reg.Version(), RulesVersion: engine.RulesVersion(), MaxStoredErrors: 5,
		}, time.Now),
		scanner: fixtures{
			scan: service.NewScan(collectors, engine, quiet,
				service.ScanConfig{CertExpiryWarnDays: scan.CertExpiryWarnDays, DefaultSecrecyYears: rk.DefaultSecrecyYears}, time.Now),
			hosts: strings.Join(hosts, ","),
		},
		reg: reg, engine: engine,
	}
}

type noRetention struct{}

func (noRetention) Run(context.Context) error { return nil }

func startQueue(t *testing.T, pool *pgxpool.Pool, s stack, scanner jobs.Scanner) *jobs.Queue {
	t.Helper()
	q, err := jobs.New(pool, jobs.Config{
		Workers: true, Concurrency: 2, ScanTimeout: time.Minute, ScanMaxAttempts: 3, RescueAfter: 2 * time.Minute,
		RetentionInterval: time.Hour, Ports: "443",
	}, jobs.Deps{Runs: s.runs, Domain: scanner, Retention: noRetention{}}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return q
}

func stop(t *testing.T, q *jobs.Queue, grace time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	if err := q.Stop(ctx); err != nil {
		t.Errorf("stop the queue: %v", err)
	}
}

// waitFor polls the run until it reaches the status.
func waitFor(t *testing.T, st *postgres.Store, org, run uuid.UUID, want ...model.ScanStatus) model.ScanRun {
	t.Helper()
	var got model.ScanRun
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		var err error
		if got, err = st.ScanRun(context.Background(), org, run); err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if got.Status == w {
				return got
			}
		}
	}
	t.Fatalf("scan run is %s (error %q) after 90s, want %v (are the fixtures up? `make fixtures-up`)", got.Status, got.Error, want)
	return got
}

func source(t *testing.T, st *postgres.Store, org uuid.UUID, ref string, verified bool) model.Source {
	t.Helper()
	now := time.Now()
	src := model.Source{Kind: "domain", Ref: ref}
	if verified {
		src.VerifiedAt = &now
	}
	out, err := st.CreateSource(context.Background(), org, src, now)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// W2-04 "Done when": a queued domain scan of the fixtures ends up as stored
// assets and findings.
func TestQueuedDomainScanIsStored(t *testing.T) {
	ctx := context.Background()
	pool, org := database(t)
	st := postgres.NewStore(pool)
	s := newStack(t, pool)
	q := startQueue(t, pool, s, s.scanner)
	defer stop(t, q, 30*time.Second)

	src := source(t, st, org, "fixtures.test", true)
	queued, err := q.EnqueueScan(ctx, org, src.ID, service.KindDomain)
	if err != nil {
		t.Fatal(err)
	}
	if queued.Status != model.ScanQueued || queued.SourceID != src.ID {
		t.Fatalf("queued run: %+v", queued)
	}
	run := waitFor(t, st, org, queued.ID, model.ScanSucceeded, model.ScanPartial, model.ScanFailed)
	if run.Status != model.ScanSucceeded || run.StartedAt == nil || run.FinishedAt == nil ||
		run.RegistryVersion != s.reg.Version() || run.RulesVersion != s.engine.RulesVersion() {
		t.Fatalf("run: %+v", run)
	}

	endpoints, err := st.Assets(ctx, org, model.AssetEndpoint)
	if err != nil || len(endpoints) != 3 {
		t.Fatalf("stored endpoints: %d, %v", len(endpoints), err)
	}
	for _, a := range endpoints {
		from, err := st.AssetSources(ctx, org, a.ID)
		if err != nil || len(from) != 1 || from[0].SourceID != src.ID || from[0].LastScanRunID != run.ID {
			t.Errorf("sources of %s: %+v, %v", a.Natural, from, err)
		}
	}
	findings, err := st.Findings(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	classical := 0
	for _, f := range findings {
		if f.LastScanRunID != run.ID || f.Status != model.FindingOpen {
			t.Errorf("finding %s: run %s, status %s", f.RuleID, f.LastScanRunID, f.Status)
		}
		if f.RuleID == "pq.kex.classical-only" {
			classical++
		}
	}
	if classical != 2 { // the classic and the legacy fixture
		t.Errorf("%d classical-only findings among %d, want 2", classical, len(findings))
	}
	var counts service.RunCounts
	if err := json.Unmarshal(run.Counts, &counts); err != nil || counts.Findings != len(findings) || counts.Assets < 3 ||
		counts.Observations == 0 || counts.Errors != 0 {
		t.Errorf("counts %s: %v", run.Counts, err)
	}

	// The same scan again: same findings, nothing new.
	second, err := q.EnqueueScan(ctx, org, src.ID, service.KindDomain)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, st, org, second.ID, model.ScanSucceeded, model.ScanPartial, model.ScanFailed)
	again, err := st.Findings(ctx, org)
	if err != nil || len(again) != len(findings) {
		t.Errorf("after a second scan: %d findings, %v; want %d", len(again), err, len(findings))
	}

	// A source whose ownership is not verified is never scanned.
	unverified := source(t, st, org, "unverified.test", false)
	refused, err := q.EnqueueScan(ctx, org, unverified.ID, service.KindDomain)
	if err != nil {
		t.Fatal(err)
	}
	if got := waitFor(t, st, org, refused.ID, model.ScanSucceeded, model.ScanPartial, model.ScanFailed); got.Status != model.ScanFailed ||
		!strings.Contains(got.Error, "ownership of the target is not proven") {
		t.Errorf("scan of an unverified source: %s, %q", got.Status, got.Error)
	}

	if _, err := q.EnqueueScan(ctx, org, uuid.New(), service.KindDomain); err == nil {
		t.Error("queued a scan of an unknown source")
	}
	if _, err := q.EnqueueScan(ctx, uuid.New(), src.ID, service.KindDomain); err == nil {
		t.Error("queued a scan of another organization's source")
	}
}

// W2-04 "Done when": a killed worker leaves the run retryable.
func TestKilledWorkerLeavesRunRetryable(t *testing.T) {
	ctx := context.Background()
	pool, org := database(t)
	st := postgres.NewStore(pool)
	s := newStack(t, pool)
	src := source(t, st, org, "fixtures.test", true)

	stuck := blocked{started: make(chan struct{})}
	first := startQueue(t, pool, s, stuck)
	queued, err := first.EnqueueScan(ctx, org, src.ID, service.KindDomain)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-stuck.started:
	case <-time.After(60 * time.Second):
		t.Fatal("the scan never started")
	}
	stop(t, first, time.Millisecond) // no grace: the running scan is cancelled

	if run, err := st.ScanRun(ctx, org, queued.ID); err != nil || run.Status != model.ScanRunning {
		t.Fatalf("after the worker died the run is %s, %v; want running", run.Status, err)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM river_job WHERE kind = $1`, jobs.KindScanDomain).Scan(&state); err != nil ||
		(state != "retryable" && state != "available") {
		t.Fatalf("job state %q, %v; want retryable", state, err)
	}

	second := startQueue(t, pool, s, s.scanner)
	defer stop(t, second, 30*time.Second)
	run := waitFor(t, st, org, queued.ID, model.ScanSucceeded, model.ScanPartial, model.ScanFailed)
	if run.Status != model.ScanSucceeded {
		t.Fatalf("picked-up run: %s, %q", run.Status, run.Error)
	}
	if findings, err := st.Findings(ctx, org); err != nil || len(findings) == 0 {
		t.Errorf("findings after the retry: %d, %v", len(findings), err)
	}
}

func TestQueueConfig(t *testing.T) {
	pool, _ := database(t)
	s := newStack(t, pool)
	good := jobs.Config{Workers: true, Concurrency: 1, ScanTimeout: time.Minute, ScanMaxAttempts: 1, RescueAfter: time.Hour, RetentionInterval: time.Hour}
	for name, change := range map[string]func(*jobs.Config){
		"no concurrency":        func(c *jobs.Config) { c.Concurrency = 0 },
		"no attempts":           func(c *jobs.Config) { c.ScanMaxAttempts = 0 },
		"no timeout":            func(c *jobs.Config) { c.ScanTimeout = 0 },
		"rescue before timeout": func(c *jobs.Config) { c.RescueAfter = c.ScanTimeout },
		"no retention interval": func(c *jobs.Config) { c.RetentionInterval = 0 },
	} {
		cfg := good
		change(&cfg)
		if _, err := jobs.New(pool, cfg, jobs.Deps{Runs: s.runs, Domain: s.scanner, Retention: noRetention{}}, quiet); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A queue without workers needs none of the worker settings, and starts and stops as a no-op.
	q, err := jobs.New(pool, jobs.Config{ScanMaxAttempts: 3}, jobs.Deps{Runs: s.runs}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Start(context.Background()); err != nil {
		t.Error(err)
	}
	stop(t, q, time.Second)
}

// recorder is a scanner that keeps the target it was given and scans nothing.
type recorder struct {
	got chan collector.Target
	err error
}

func (r recorder) RunWith(_ context.Context, t collector.Target, _ service.ScanOverrides) (service.ScanResult, error) {
	r.got <- t
	return service.ScanResult{Target: t, StartedAt: time.Now(), FinishedAt: time.Now()}, r.err
}

type noDNS struct{}

func (noDNS) TXT(context.Context, string) ([]string, error) { return nil, nil }

// W3-07: an AWS account and a GitHub organization added through the service
// are scanned by the scan.aws and scan.repo workers with the credentials
// stored for them, and the queue never holds those credentials.
func TestQueuedAWSAndRepoScansUseStoredCredentials(t *testing.T) {
	ctx := context.Background()
	pool, org := database(t)
	st := postgres.NewStore(pool)
	s := newStack(t, pool)
	box, err := secrets.New(bytes.Repeat([]byte{3}, secrets.KeyLen))
	if err != nil {
		t.Fatal(err)
	}
	connectors, err := service.NewConnectors(service.NewCredentials(st, box), "github.com")
	if err != nil {
		t.Fatal(err)
	}
	awsScans, repoScans := recorder{got: make(chan collector.Target, 4)}, recorder{got: make(chan collector.Target, 4)}
	cfg := jobs.Config{
		Workers: true, Concurrency: 2, ScanTimeout: time.Minute, ScanMaxAttempts: 1, RescueAfter: 2 * time.Minute,
		RetentionInterval: time.Hour, Ports: "443",
	}
	deps := jobs.Deps{Runs: s.runs, Domain: s.scanner, AWS: awsScans, Repo: repoScans, Targets: connectors, Retention: noRetention{}}
	if _, err := jobs.New(pool, cfg, jobs.Deps{Runs: s.runs, Domain: s.scanner, Targets: connectors, Retention: noRetention{}}, quiet); err == nil {
		t.Error("a queue for connected sources was built without their scanners")
	}
	q, err := jobs.New(pool, cfg, deps, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer stop(t, q, 30*time.Second)
	sources := service.NewSources(st, q, noDNS{}, quiet, time.Now).WithConnectors(connectors)

	const role = "arn:aws:iam::123456789012:role/cryptomap-readonly"
	account, err := sources.CreateAWS(ctx, org, "123456789012", role, "s3cret-external-id", "")
	if err != nil {
		t.Fatal(err)
	}
	run, err := sources.StartScan(ctx, org, account.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-awsScans.got:
		if got.Kind != collector.TargetAWSAccount || got.Ref != "123456789012" || !got.OwnershipProven ||
			got.Params["role_arn"] != role || got.Params["external_id"] != "s3cret-external-id" {
			t.Errorf("AWS target: %+v", got)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the scan.aws worker did not run")
	}
	// The recorder saw nothing, so the run fails as an empty scan; what
	// matters is that it ran and ended.
	waitFor(t, st, org, run.ID, model.ScanSucceeded, model.ScanPartial, model.ScanFailed)

	github, err := sources.CreateGitHub(ctx, org, "github.com/acme", "ghp_s3crettoken", "")
	if err != nil {
		t.Fatal(err)
	}
	run, err = sources.StartScan(ctx, org, github.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-repoScans.got:
		if got.Kind != collector.TargetRepo || got.Ref != "github.com/acme" || got.Params["token"] != "ghp_s3crettoken" {
			t.Errorf("repository target: kind %s ref %s", got.Kind, got.Ref)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the scan.repo worker did not run")
	}
	waitFor(t, st, org, run.ID, model.ScanSucceeded, model.ScanPartial, model.ScanFailed)

	// An account with no stored role is never scanned: the run fails and
	// says why, and the scanner is not called.
	bare, err := st.CreateSource(ctx, org, model.Source{Kind: service.KindAWS, Ref: "210987654321", DisplayName: "cli"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	queued, err := q.EnqueueScan(ctx, org, bare.ID, service.KindAWS)
	if err != nil {
		t.Fatal(err)
	}
	if got := waitFor(t, st, org, queued.ID, model.ScanFailed); !strings.Contains(got.Error, "credentials") {
		t.Errorf("scan without a role: %q", got.Error)
	}
	// A job of the wrong kind for its source is refused too.
	queued, err = q.EnqueueScan(ctx, org, github.ID, service.KindAWS)
	if err != nil {
		t.Fatal(err)
	}
	if got := waitFor(t, st, org, queued.ID, model.ScanFailed); !strings.Contains(got.Error, "not aws") {
		t.Errorf("an AWS job for a repository source: %q", got.Error)
	}
	if len(awsScans.got) != 0 {
		t.Error("the AWS scanner ran for a source it must not scan")
	}
	if _, err := q.EnqueueScan(ctx, org, github.ID, "ldap"); err == nil {
		t.Error("queued a scan of an unknown kind")
	}

	// Nothing the queue or the runs table holds contains a credential.
	for _, table := range []string{"river_job", "scan_runs", "sources"} {
		var dump string
		if err := pool.QueryRow(ctx, `SELECT coalesce(string_agg(t::text, ' '), '') FROM `+table+` t`).Scan(&dump); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"s3cret-external-id", "ghp_s3crettoken", "cryptomap-readonly"} {
			if strings.Contains(dump, secret) {
				t.Errorf("%s holds %q in clear", table, secret)
			}
		}
	}
}
