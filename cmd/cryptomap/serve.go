package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/httpapi"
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

func newServeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Run the web server",
		Long: "Runs the dashboard and API. Needs CRYPTOMAP_HTTP_ADDR, CRYPTOMAP_DATABASE_URL and " +
			"CRYPTOMAP_SECRET_KEY. Stops cleanly on SIGINT or SIGTERM.",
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
			)
			if err := config.Load(src, &gen, &db, &srv, &ac); err != nil {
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
			handler := httpapi.New(httpapi.Options{
				Auth:           authSvc,
				TrustedProxies: proxies,
				Logger:         log,
				Ready:          postgres.Health{Pool: pool, Migrator: migrator},
				Static:         web.Static(),
				SecretKey:      srv.SecretKey.Bytes(),
				RequestTimeout: srv.RequestTimeout,
				MaxBodyBytes:   int64(srv.MaxBodyBytes),
			})
			return serve(ctx, log, srv, handler)
		},
	}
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
