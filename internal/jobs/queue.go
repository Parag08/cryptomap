package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store"
)

// Config is the queue's configuration; every value comes from internal/config.
type Config struct {
	// Workers is false for a process that only queues jobs (an API-only replica).
	Workers           bool
	Concurrency       int           // CRYPTOMAP_WORKER_CONCURRENCY
	ScanTimeout       time.Duration // CRYPTOMAP_SCAN_JOB_TIMEOUT
	ScanMaxAttempts   int           // CRYPTOMAP_SCAN_JOB_MAX_ATTEMPTS
	RescueAfter       time.Duration // CRYPTOMAP_JOB_RESCUE_AFTER
	RetentionInterval time.Duration // CRYPTOMAP_RETENTION_INTERVAL
	// Ports is the comma-separated list probed on every host (CRYPTOMAP_SCAN_PORTS).
	Ports string
}

// Runs is the scan-run use case (service.ScanRuns).
type Runs interface {
	Create(ctx context.Context, orgID, sourceID uuid.UUID) (model.ScanRun, error)
	Execute(ctx context.Context, orgID, runID uuid.UUID, scan service.ScanFunc) (model.ScanRun, error)
	Abandon(ctx context.Context, orgID, runID uuid.UUID, reason string) error
}

// Scanner scans one target (service.Scan).
type Scanner interface {
	RunWith(ctx context.Context, t collector.Target, ov service.ScanOverrides) (service.ScanResult, error)
}

// Retention is the housekeeping pass (service.Retention).
type Retention interface {
	Run(ctx context.Context) error
}

// Deps are the use cases the workers call.
type Deps struct {
	Runs Runs
	// Domain scans a domain source. Its collectors come from the collector registry.
	Domain Scanner
	// AWS and Repo scan the sources reached through a connector; Targets
	// builds their targets from the stored credentials. All three are nil on
	// a server without connectors, which then has no scan.aws and scan.repo
	// workers.
	AWS       Scanner
	Repo      Scanner
	Targets   Targets
	Retention Retention
}

// Targets builds the scan target of a connected source (service.Connectors).
type Targets interface {
	Target(ctx context.Context, src model.Source) (collector.Target, error)
}

// Queue queues jobs and, when it has workers, runs them.
type Queue struct {
	client *river.Client[pgx.Tx]
	runs   Runs
	cfg    Config
	log    *slog.Logger
}

// New builds the queue on the database's river tables (migration 00003).
func New(pool *pgxpool.Pool, cfg Config, d Deps, log *slog.Logger) (*Queue, error) {
	if cfg.ScanMaxAttempts < 1 {
		return nil, fmt.Errorf("scan job attempts must be at least 1, got %d", cfg.ScanMaxAttempts)
	}
	rc := &river.Config{Logger: log, MaxAttempts: cfg.ScanMaxAttempts}
	if cfg.Workers {
		switch {
		case cfg.Concurrency < 1:
			return nil, fmt.Errorf("worker concurrency must be at least 1, got %d", cfg.Concurrency)
		case cfg.ScanTimeout <= 0 || cfg.RetentionInterval <= 0:
			return nil, errors.New("scan job timeout and retention interval must be positive")
		case cfg.RescueAfter <= cfg.ScanTimeout:
			// Otherwise a scan still running would be handed to a second worker.
			return nil, fmt.Errorf("CRYPTOMAP_JOB_RESCUE_AFTER (%s) must be longer than CRYPTOMAP_SCAN_JOB_TIMEOUT (%s)",
				cfg.RescueAfter, cfg.ScanTimeout)
		}
		workers := river.NewWorkers()
		if err := river.AddWorkerSafely(workers, &scanDomainWorker{runs: d.Runs, scanner: d.Domain, ports: cfg.Ports, timeout: cfg.ScanTimeout}); err != nil {
			return nil, fmt.Errorf("register the %s worker: %w", KindScanDomain, err)
		}
		if d.Targets != nil {
			if d.AWS == nil || d.Repo == nil {
				return nil, errors.New("connected sources need both the AWS and the repository scanner")
			}
			aws := &scanAWSWorker{connected: connected{runs: d.Runs, scanner: d.AWS, targets: d.Targets, kind: service.KindAWS, timeout: cfg.ScanTimeout}}
			if err := river.AddWorkerSafely(workers, aws); err != nil {
				return nil, fmt.Errorf("register the %s worker: %w", KindScanAWS, err)
			}
			repo := &scanRepoWorker{connected: connected{runs: d.Runs, scanner: d.Repo, targets: d.Targets, kind: service.KindRepo, timeout: cfg.ScanTimeout}}
			if err := river.AddWorkerSafely(workers, repo); err != nil {
				return nil, fmt.Errorf("register the %s worker: %w", KindScanRepo, err)
			}
		}
		if err := river.AddWorkerSafely(workers, &retentionWorker{job: d.Retention, timeout: cfg.ScanTimeout}); err != nil {
			return nil, fmt.Errorf("register the %s worker: %w", KindRetention, err)
		}
		rc.Workers = workers
		rc.Queues = map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: cfg.Concurrency}}
		rc.JobTimeout = cfg.ScanTimeout
		rc.RescueStuckJobsAfter = cfg.RescueAfter
		rc.PeriodicJobs = []*river.PeriodicJob{
			river.NewPeriodicJob(river.PeriodicInterval(cfg.RetentionInterval),
				func() (river.JobArgs, *river.InsertOpts) { return RetentionArgs{}, &river.InsertOpts{MaxAttempts: 1} },
				&river.PeriodicJobOpts{RunOnStart: true}),
		}
	}
	client, err := river.NewClient(riverpgxv5.New(pool), rc)
	if err != nil {
		return nil, fmt.Errorf("job queue: %w", err)
	}
	return &Queue{client: client, runs: d.Runs, cfg: cfg, log: log}, nil
}

// Start begins working jobs. It is a no-op for a queue without workers.
func (q *Queue) Start(ctx context.Context) error {
	if !q.cfg.Workers {
		return nil
	}
	if err := q.client.Start(ctx); err != nil {
		return fmt.Errorf("start job workers: %w", err)
	}
	q.log.InfoContext(ctx, "job workers started", "concurrency", q.cfg.Concurrency)
	return nil
}

// Stop waits for running jobs until ctx ends, then cancels them. A cancelled
// scan stays queued and its run stays running: the next worker picks it up.
func (q *Queue) Stop(ctx context.Context) error {
	if !q.cfg.Workers {
		return nil
	}
	if err := q.client.Stop(ctx); err == nil {
		return nil
	}
	q.log.WarnContext(ctx, "jobs still running at shutdown; cancelling them")
	if err := q.client.StopAndCancel(context.WithoutCancel(ctx)); err != nil {
		return fmt.Errorf("stop job workers: %w", err)
	}
	return nil
}

// EnqueueScan queues a scan of a source of the given kind and returns its
// run. A domain scan runs only if the source's ownership is verified by then.
func (q *Queue) EnqueueScan(ctx context.Context, orgID, sourceID uuid.UUID, kind string) (model.ScanRun, error) {
	var args func(runID uuid.UUID) river.JobArgs
	switch kind {
	case service.KindDomain:
		args = func(id uuid.UUID) river.JobArgs { return ScanDomainArgs{OrgID: orgID, RunID: id} }
	case service.KindAWS:
		args = func(id uuid.UUID) river.JobArgs { return ScanAWSArgs{OrgID: orgID, RunID: id} }
	case service.KindRepo:
		args = func(id uuid.UUID) river.JobArgs { return ScanRepoArgs{OrgID: orgID, RunID: id} }
	default:
		return model.ScanRun{}, fmt.Errorf("%w: no scan job for a %s source", store.ErrInvalid, kind)
	}
	run, err := q.runs.Create(ctx, orgID, sourceID)
	if err != nil {
		return model.ScanRun{}, err
	}
	if _, err := q.client.Insert(ctx, args(run.ID), nil); err != nil {
		err = fmt.Errorf("queue scan run %s: %w", run.ID, err)
		// Without a job the run would stay queued for ever.
		if abandonErr := q.runs.Abandon(context.WithoutCancel(ctx), orgID, run.ID, "the scan could not be queued"); abandonErr != nil {
			err = errors.Join(err, abandonErr)
		}
		return model.ScanRun{}, err
	}
	return run, nil
}

// Job kinds, as stored in river_job.
const (
	KindScanDomain = "scan.domain"
	KindScanAWS    = "scan.aws"
	KindScanRepo   = "scan.repo"
	KindRetention  = "maintenance.retention"
)

// ScanDomainArgs is the scan.domain job: IDs only, never a target or a secret.
type ScanDomainArgs struct {
	OrgID uuid.UUID `json:"org_id"`
	RunID uuid.UUID `json:"run_id"`
}

// Kind implements river.JobArgs.
func (ScanDomainArgs) Kind() string { return KindScanDomain }

// ScanAWSArgs is the scan.aws job. The role to assume is read from the
// source's encrypted credentials when the job runs, never queued.
type ScanAWSArgs struct {
	OrgID uuid.UUID `json:"org_id"`
	RunID uuid.UUID `json:"run_id"`
}

// Kind implements river.JobArgs.
func (ScanAWSArgs) Kind() string { return KindScanAWS }

// ScanRepoArgs is the scan.repo job; the GitHub token is read when it runs.
type ScanRepoArgs struct {
	OrgID uuid.UUID `json:"org_id"`
	RunID uuid.UUID `json:"run_id"`
}

// Kind implements river.JobArgs.
func (ScanRepoArgs) Kind() string { return KindScanRepo }

type scanDomainWorker struct {
	river.WorkerDefaults[ScanDomainArgs]
	runs    Runs
	scanner Scanner
	ports   string
	timeout time.Duration
}

func (w *scanDomainWorker) Timeout(*river.Job[ScanDomainArgs]) time.Duration { return w.timeout }

func (w *scanDomainWorker) Work(ctx context.Context, job *river.Job[ScanDomainArgs]) error {
	a := job.Args
	return execute(ctx, w.runs, a.OrgID, a.RunID, job.Attempt, job.MaxAttempts, func(ctx context.Context, src model.Source, ov service.ScanOverrides) (service.ScanResult, error) {
		if src.Kind != service.KindDomain {
			return service.ScanResult{}, fmt.Errorf("source %s is a %s, not a domain", src.ID, src.Kind)
		}
		// In server mode the proof of ownership is the source's verification.
		return w.scanner.RunWith(ctx, domainTarget(src, w.ports), ov)
	})
}

// domainTarget is what a scan of a domain source covers. A TXT record proves
// the whole domain, so its subdomains are looked for; a file proves the host
// that serves it and nothing under it.
func domainTarget(src model.Source, ports string) collector.Target {
	return collector.Target{
		Kind: collector.TargetDomain, Ref: src.Ref, OwnershipProven: src.VerifiedAt != nil,
		Params: map[string]string{
			collector.ParamPorts:    ports,
			collector.ParamDiscover: strconv.FormatBool(src.VerifiedBy != model.VerifiedByFile),
		},
	}
}

// execute runs one attempt of a scan job and maps its outcome to river's.
func execute(ctx context.Context, runs Runs, orgID, runID uuid.UUID, attempt, maxAttempts int, scan service.ScanFunc) error {
	_, err := runs.Execute(ctx, orgID, runID, scan)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, service.ErrScanFailed), errors.Is(err, store.ErrNotFound):
		// The run is finished as failed, or gone: another attempt cannot help.
		return river.JobCancel(err)
	case attempt >= maxAttempts:
		// The last attempt: do not leave the run running for ever.
		reason := fmt.Sprintf("gave up after %d attempts: %v", attempt, err)
		if abandonErr := runs.Abandon(context.WithoutCancel(ctx), orgID, runID, reason); abandonErr != nil {
			return errors.Join(err, abandonErr)
		}
	}
	return err
}

// connected is the work shared by the scan.aws and scan.repo workers.
type connected struct {
	runs    Runs
	scanner Scanner
	targets Targets
	kind    string
	timeout time.Duration
}

func (c connected) work(ctx context.Context, orgID, runID uuid.UUID, attempt, maxAttempts int) error {
	return execute(ctx, c.runs, orgID, runID, attempt, maxAttempts, func(ctx context.Context, src model.Source, ov service.ScanOverrides) (service.ScanResult, error) {
		if src.Kind != c.kind {
			return service.ScanResult{}, fmt.Errorf("source %s is a %s source, not %s", src.ID, src.Kind, c.kind)
		}
		t, err := c.targets.Target(ctx, src)
		if err != nil {
			return service.ScanResult{}, err
		}
		return c.scanner.RunWith(ctx, t, ov)
	})
}

type scanAWSWorker struct {
	river.WorkerDefaults[ScanAWSArgs]
	connected
}

func (w *scanAWSWorker) Timeout(*river.Job[ScanAWSArgs]) time.Duration { return w.timeout }

func (w *scanAWSWorker) Work(ctx context.Context, job *river.Job[ScanAWSArgs]) error {
	return w.work(ctx, job.Args.OrgID, job.Args.RunID, job.Attempt, job.MaxAttempts)
}

type scanRepoWorker struct {
	river.WorkerDefaults[ScanRepoArgs]
	connected
}

func (w *scanRepoWorker) Timeout(*river.Job[ScanRepoArgs]) time.Duration { return w.timeout }

func (w *scanRepoWorker) Work(ctx context.Context, job *river.Job[ScanRepoArgs]) error {
	return w.work(ctx, job.Args.OrgID, job.Args.RunID, job.Attempt, job.MaxAttempts)
}

// RetentionArgs is the periodic maintenance.retention job.
type RetentionArgs struct{}

// Kind implements river.JobArgs.
func (RetentionArgs) Kind() string { return KindRetention }

type retentionWorker struct {
	river.WorkerDefaults[RetentionArgs]
	job     Retention
	timeout time.Duration
}

func (w *retentionWorker) Timeout(*river.Job[RetentionArgs]) time.Duration { return w.timeout }

func (w *retentionWorker) Work(ctx context.Context, _ *river.Job[RetentionArgs]) error {
	return w.job.Run(ctx)
}
