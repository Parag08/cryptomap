package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/collector"
	_ "github.com/Parag08/cryptomap/internal/collector/all" // registers the collectors
	"github.com/Parag08/cryptomap/internal/collector/external/discover"
	"github.com/Parag08/cryptomap/internal/collector/external/dns"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/pipeline"
	"github.com/Parag08/cryptomap/internal/jobs"
	"github.com/Parag08/cryptomap/internal/ownerfile"

	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/httpapi"
	"github.com/Parag08/cryptomap/internal/secrets"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store/postgres"
	"github.com/Parag08/cryptomap/internal/version"
	"github.com/Parag08/cryptomap/internal/web"
)

func newLogger(w io.Writer, level string) (*slog.Logger, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log level: %w", err)
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l})), nil
}

// newJobQueue builds the job queue and the scan stack its workers run:
// the collectors the registry lists for a domain, subdomain discovery, and
// the classification and risk data.
//
// It also returns the readiness scores, which the workers store after each
// run and the Overview reads: both must score with the same data files.
//
// connectors builds the targets of AWS and repository sources from their
// stored credentials; the scan.aws and scan.repo workers use it.
func newJobQueue(pool *pgxpool.Pool, log *slog.Logger, workers bool, fsys fs.FS, reg *classify.Registry, gen config.General, scan config.Scan, ac config.AWS, cc config.Code, connectors *service.Connectors, rk config.Risk, jc config.Jobs, ov config.Overview, retentionDays int) (*jobs.Queue, *service.Readiness, *service.Pushes, error) {
	engine, err := pipeline.New(fsys, reg)
	if err != nil {
		return nil, nil, nil, err
	}
	deps := collector.Deps{Scan: scan, AWS: ac, Code: cc, DataDir: gen.DataDir, RulesDir: gen.RulesDir, Algorithms: reg, Logger: log, PublicOnly: true}
	scanCfg := service.ScanConfig{CertExpiryWarnDays: scan.CertExpiryWarnDays, DefaultSecrecyYears: rk.DefaultSecrecyYears}
	scanOf := func(kind collector.TargetKind) (*service.Scan, error) {
		cs, err := collector.For(kind, deps)
		if err != nil {
			return nil, err
		}
		return service.NewScan(cs, engine, log, scanCfg, time.Now), nil
	}
	domainScan, err := scanOf(collector.TargetDomain)
	if err != nil {
		return nil, nil, nil, err
	}
	awsScan, err := scanOf(collector.TargetAWSAccount)
	if err != nil {
		return nil, nil, nil, err
	}
	repoScan, err := scanOf(collector.TargetRepo)
	if err != nil {
		return nil, nil, nil, err
	}
	discoverer, err := discover.New(scan)
	if err != nil {
		return nil, nil, nil, err
	}
	st := postgres.NewStore(pool)
	retention, err := service.NewRetention(st, retentionDays, log)
	if err != nil {
		return nil, nil, nil, err
	}
	scores, err := service.NewReadiness(st, engine, service.ReadinessConfig{TopFindings: ov.TopFindings, TrendRuns: ov.TrendRuns}, time.Now)
	if err != nil {
		return nil, nil, nil, err
	}
	ports := make([]string, len(scan.Ports))
	for i, p := range scan.Ports {
		ports[i] = strconv.Itoa(p)
	}
	runs := service.NewScanRuns(st, log, service.RunsConfig{
		RegistryVersion: reg.Version(), RulesVersion: engine.RulesVersion(), MaxStoredErrors: jc.MaxStoredErrors,
	}, time.Now).WithReadiness(scores)
	// A pushed scan is scored here, with this server's rules; nothing is collected.
	pushes := service.NewPushes(runs, service.NewScan(nil, engine, log, scanCfg, time.Now))
	queue, err := jobs.New(pool, jobs.Config{
		Workers: workers, Concurrency: jc.WorkerConcurrency, ScanTimeout: jc.ScanTimeout, ScanMaxAttempts: jc.ScanMaxAttempts,
		RescueAfter: jc.RescueAfter, RetentionInterval: jc.RetentionInterval, Ports: strings.Join(ports, ","),
	}, jobs.Deps{
		Runs:   runs,
		Domain: domainScan.WithDiscovery(discoverer),
		AWS:    awsScan, Repo: repoScan, Targets: connectors,
		Retention: retention,
	}, log)
	return queue, scores, pushes, err
}

func newServeCmd() *cobra.Command {
	var workers bool
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the web server",
		Long: "Runs the dashboard and API. Needs CRYPTOMAP_HTTP_ADDR, CRYPTOMAP_DATABASE_URL and " +
			"CRYPTOMAP_SECRET_KEY. Stops cleanly on SIGINT or SIGTERM.\n\n" +
			"The same process runs the background jobs: queued scans and the daily clean-up " +
			"(CRYPTOMAP_WORKER_CONCURRENCY scans at once). --workers=false runs the web server only, " +
			"for a replica that leaves the jobs to another process.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			src, err := config.FromOS()
			if err != nil {
				return err
			}
			var (
				gen config.General
				db  config.Database
				srv config.Server
				ac  config.Auth
				sc  config.Scan
				rk  config.Risk
				jc  config.Jobs
				ov  config.Overview
				awc config.AWS
				cc  config.Code
			)
			if err := config.Load(src, &gen, &db, &srv, &ac, &sc, &rk, &jc, &ov, &awc, &cc); err != nil {
				return err
			}
			log, err := newLogger(cmd.ErrOrStderr(), gen.LogLevel)
			if err != nil {
				return err
			}
			params, err := hashParams(ac)
			if err != nil {
				return err
			}
			proxies, err := httpapi.ParseTrustedProxies(srv.TrustedProxies)
			if err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			pool, err := postgres.Open(ctx, db.URL.Reveal())
			if err != nil {
				return err
			}
			defer pool.Close()
			migrator, err := postgres.NewMigrator(db.URL.Reveal())
			if err != nil {
				return err
			}
			defer func() { _ = migrator.Close() }()

			authSvc := service.NewAuth(postgres.NewAuthStore(pool), log, service.AuthConfig{
				SessionTTL:          srv.SessionTTL,
				LoginRatePerMinute:  srv.LoginRatePerMinute,
				PasswordMinLength:   ac.PasswordMinLength,
				MaxConcurrentHashes: ac.MaxConcurrentHashes,
				Hash:                params,
			}, time.Now)
			fsys := data.FS(gen.DataDir)
			reg, err := classify.Load(fsys, log)
			if err != nil {
				return err
			}
			st := postgres.NewStore(pool)
			box, err := secrets.New(srv.SecretKey.Bytes())
			if err != nil {
				return err
			}
			githubURL, err := url.Parse(cc.GitHubURL)
			if err != nil || githubURL.Host == "" {
				return fmt.Errorf("CRYPTOMAP_GITHUB_URL %q is not a URL with a host", cc.GitHubURL)
			}
			connectors, err := service.NewConnectors(service.NewCredentials(st, box), githubURL.Host)
			if err != nil {
				return err
			}
			// The server reads a repository with its source's own token only.
			// CRYPTOMAP_GITHUB_TOKEN is the operator's, for the command line:
			// used here it would open the operator's private repositories to
			// any organization that names them.
			cc.GitHubToken = ""
			queue, scores, pushes, err := newJobQueue(pool, log, workers, fsys, reg, gen, sc, awc, cc, connectors, rk, jc, ov, srv.ObservationRetentionDays)
			if err != nil {
				return err
			}
			resolver, err := dns.New(sc)
			if err != nil {
				return err
			}
			inventory, err := service.NewInventory(st, service.PageConfig{DefaultSize: srv.APIPageSize, MaxSize: srv.APIMaxPageSize}, time.Now)
			if err != nil {
				return err
			}
			stats, err := service.NewPublicStats(st, srv.HomeScanCountTTL, time.Now)
			if err != nil {
				return err
			}
			files, err := ownerfile.New(service.VerifyFilePath, srv.VerifyFileTimeout, srv.VerifyFileMaxBytes)
			if err != nil {
				return err
			}
			sources := service.NewSources(st, queue, resolver, log, time.Now).WithConnectors(connectors).WithFileCheck(files)
			api := &httpapi.API{Sources: sources, Inventory: inventory, Readiness: scores, Pushes: pushes, Algorithms: reg, Logger: log, Now: time.Now}
			dashboard := &httpapi.Dashboard{Sources: sources, Inventory: inventory, Readiness: scores, Tokens: authSvc, Logger: log, Now: time.Now}
			handler := httpapi.New(httpapi.Options{
				Home: dashboard.Overview, ScansDone: stats.ScansDone, HomeAnalyticsID: srv.HomeAnalyticsID,
				App: func(r chi.Router) {
					api.Routes(r)
					dashboard.Routes(r)
				},
				Auth:           authSvc,
				TrustedProxies: proxies,
				Logger:         log,
				Ready:          postgres.Health{Pool: pool, Migrator: migrator},
				Static:         web.Static(),
				SecretKey:      srv.SecretKey.Bytes(),
				RequestTimeout: srv.RequestTimeout,
				MaxBodyBytes:   int64(srv.MaxBodyBytes),
				MaxPushBytes:   int64(srv.MaxPushBytes),
			})
			if err := queue.Start(ctx); err != nil {
				return err
			}
			err = serve(ctx, log, srv, handler)
			// Running scans get the same grace period as requests, then are
			// cancelled; a cancelled scan is picked up again at the next start.
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), srv.ShutdownTimeout)
			defer cancel()
			return errors.Join(err, queue.Stop(stopCtx))
		},
	}
	cmd.Flags().BoolVar(&workers, "workers", true, "run background jobs (scans, clean-up) in this process")
	return cmd
}

// serve listens until ctx is cancelled, then gives in-flight requests
// ShutdownTimeout to finish.
func serve(ctx context.Context, log *slog.Logger, cfg config.Server, handler http.Handler) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.HTTPAddr, err)
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	errc := make(chan error, 1)
	go func() { errc <- server.Serve(ln) }()
	log.InfoContext(ctx, "listening", "addr", ln.Addr().String(), "version", version.Version, "commit", version.Commit)

	select {
	case err := <-errc:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}

	log.InfoContext(ctx, "shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}
