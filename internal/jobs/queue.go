package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	Domain    Scanner
	Retention Retention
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

// EnqueueDomainScan queues a scan of a domain source and returns its run.
// The scan runs only if the source's ownership is verified by then.
func (q *Queue) EnqueueDomainScan(ctx context.Context, orgID, sourceID uuid.UUID) (model.ScanRun, error) {
	run, err := q.runs.Create(ctx, orgID, sourceID)
	if err != nil {
		return model.ScanRun{}, err
	}
	if _, err := q.client.Insert(ctx, ScanDomainArgs{OrgID: orgID, RunID: run.ID}, nil); err != nil {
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
	KindRetention  = "maintenance.retention"
)

// ScanDomainArgs is the scan.domain job: IDs only, never a target or a secret.
type ScanDomainArgs struct {
	OrgID uuid.UUID `json:"org_id"`
	RunID uuid.UUID `json:"run_id"`
}

// Kind implements river.JobArgs.
func (ScanDomainArgs) Kind() string { return KindScanDomain }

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
	_, err := w.runs.Execute(ctx, a.OrgID, a.RunID, func(ctx context.Context, src model.Source, ov service.ScanOverrides) (service.ScanResult, error) {
		if src.Kind != string(collector.TargetDomain) {
			return service.ScanResult{}, fmt.Errorf("source %s is a %s, not a domain", src.ID, src.Kind)
		}
		// In server mode the proof of ownership is the source's verification.
		return w.scanner.RunWith(ctx, collector.Target{
			Kind: collector.TargetDomain, Ref: src.Ref, OwnershipProven: src.VerifiedAt != nil,
			Params: map[string]string{collector.ParamPorts: w.ports, collector.ParamDiscover: "true"},
		}, ov)
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, service.ErrScanFailed), errors.Is(err, store.ErrNotFound):
		// The run is finished as failed, or gone: another attempt cannot help.
		return river.JobCancel(err)
	case job.Attempt >= job.MaxAttempts:
		// The last attempt: do not leave the run running for ever.
		reason := fmt.Sprintf("gave up after %d attempts: %v", job.Attempt, err)
		if abandonErr := w.runs.Abandon(context.WithoutCancel(ctx), a.OrgID, a.RunID, reason); abandonErr != nil {
			return errors.Join(err, abandonErr)
		}
	}
	return err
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
