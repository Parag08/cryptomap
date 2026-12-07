package httpapi

import (
	"context"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// ReadyChecker reports whether the server can serve traffic: the database is
// reachable and its migrations are current.
type ReadyChecker interface {
	Ready(ctx context.Context) error
}

// Options is everything the router needs. All fields are required except App.
type Options struct {
	Logger         *slog.Logger
	Ready          ReadyChecker
	Static         fs.FS
	SecretKey      []byte        // signs CSRF tokens
	RequestTimeout time.Duration // handlers are cancelled after this
	MaxBodyBytes   int64

	// App registers the application routes. They sit behind CSRF protection.
	App func(r chi.Router)
}

// New builds the router with every middleware in place.
func New(o Options) http.Handler {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := newMetrics(reg)

	r := chi.NewRouter()
	r.Use(
		requestID,
		middleware.GetHead, // HEAD is answered by the GET handler (health probes use it)
		metrics.middleware,
		requestLogger(o.Logger),
		recoverer(o.Logger),
		secureHeaders,
		limitBody(o.MaxBodyBytes),
		middleware.Timeout(o.RequestTimeout),
		middleware.Compress(5),
	)
	r.NotFound(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "not found", http.StatusNotFound) })
	r.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})

	r.Get("/healthz", healthz)
	r.Get("/readyz", readyz(o.Ready, o.Logger))
	r.Method(http.MethodGet, "/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	r.Method(http.MethodGet, "/static/*", staticHandler(o.Static))

	r.Group(func(r chi.Router) {
		r.Use(newCSRF(o.SecretKey).middleware)
		if o.App != nil {
			o.App(r)
		}
	})
	return r
}

func staticHandler(files fs.FS) http.Handler {
	fileServer := http.StripPrefix("/static/", http.FileServerFS(files))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// No directory listings.
		if p := r.URL.Path; p == "/static/" || p[len(p)-1] == '/' {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}
