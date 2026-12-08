package httpapi

import (
	"context"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Parag08/cryptomap/internal/web"
)

// ReadyChecker reports whether the server can serve traffic: the database is
// reachable and its migrations are current.
type ReadyChecker interface {
	Ready(ctx context.Context) error
}

// Options is everything the router needs. All fields are required except
// TrustedProxies and App.
type Options struct {
	Logger         *slog.Logger
	Ready          ReadyChecker
	Static         fs.FS
	SecretKey      []byte        // signs CSRF tokens
	RequestTimeout time.Duration // handlers are cancelled after this
	MaxBodyBytes   int64
	MaxPushBytes   int64 // body of a pushed scan (POST /api/v1/scans)

	Auth           Authenticator
	TrustedProxies []netip.Prefix // reverse proxies whose X-Forwarded-For is believed

	// ScansDone, when set, is the number the public homepage shows: the
	// scans finished on this server.
	ScansDone func(ctx context.Context) (int64, error)

	// HomeAnalyticsID, when set to a valid GA4 (G-...) or GTM (GTM-...) ID,
	// enables analytics on the public homepage only.
	HomeAnalyticsID string

	// Home is the page at "/" for a signed-in user. Without it the page
	// shows its empty state.
	Home http.HandlerFunc

	// App registers further routes. They require a session and sit behind
	// CSRF protection, like the dashboard pages; under /api/ an API token
	// does instead of both.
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
		limitBody(o.MaxBodyBytes, o.MaxPushBytes),
		middleware.Timeout(o.RequestTimeout),
		middleware.Compress(5),
	)
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		fail(w, r, http.StatusNotFound, codeNotFound, "not found")
	})
	// chi's default 405 handler is kept: it sets the Allow header.

	// Public: probes, static files and the login form. Everything else
	// requires a session.
	r.Get("/healthz", healthz)
	r.Get("/readyz", readyz(o.Ready, o.Logger))
	r.Method(http.MethodGet, "/static/*", staticHandler(o.Static))

	a := &authHandlers{auth: o.Auth, log: o.Logger, proxies: o.TrustedProxies}
	csrf := newCSRF(o.SecretKey).middleware
	r.Group(func(r chi.Router) {
		r.Use(csrf)
		r.Get(loginPath, a.loginForm)
		r.Post(loginPath, a.login)
	})
	// "/" is the public homepage for a visitor and the Overview for a
	// signed-in user.
	for _, p := range web.Pages() {
		if p.Path == homePath {
			overview := a.page(p)
			if o.Home != nil {
				overview = o.Home
			}
			r.Get(homePath, a.home(o.Static, o.ScansDone, o.HomeAnalyticsID, csrf(a.requireSession(overview))))
		}
	}
	r.Group(func(r chi.Router) {
		r.Use(a.requireSession)
		r.Method(http.MethodGet, "/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
		r.Group(func(r chi.Router) {
			r.Use(csrf)
			r.Post("/logout", a.logout)
			if o.App != nil {
				o.App(r)
			}
			// A page the app has not built yet shows its empty state.
			for _, p := range web.Pages() {
				if p.Path != homePath && !r.Match(chi.NewRouteContext(), http.MethodGet, p.Path) {
					r.Get(p.Path, a.page(p))
				}
			}
		})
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
