# `internal/httpapi`

HTTP router, middleware, JSON API (`/api/v1`), and HTML dashboard handlers for `cryptomap serve`. Built on `go-chi/chi/v5`.

## Structure

| File | Responsibility |
|---|---|
| `server.go` | `New(Options)` router assembly, middleware stack, Prometheus registry, `/static/*` file server (no directory listings) |
| `middleware.go` | Server-generated `X-Request-ID`, structured request logging (no query strings/headers/cookies), panic recovery, strict security headers & CSP, body size limits (`MaxBodyBytes` vs `MaxPushBytes` on `POST /api/v1/scans`), Prometheus request metrics |
| `auth.go` | Session cookie (`__Host-cryptomap_session`), `Authorization: Bearer` API token auth under `/api/`, `/login`, `/logout`, and `/` split (public homepage vs signed-in Overview) |
| `csrf.go` | Signed double-submit CSRF cookie (`__Host-cryptomap_csrf`), `X-CSRF-Token` header / `csrf_token` form field |
| `api.go`, `api_json.go` | `/api/v1` JSON endpoints, scope enforcement (`read`, `write`, `push`), exports (CycloneDX CBOM, JSON, CSV), JSON error envelope |
| `dashboard.go` | HTML dashboard routes (`/sources`, `/findings`, `/assets`, `/roadmap`, `/exports`, `/settings`, `/sources/aws/readonly-policy.json`) rendering `internal/web` templates |
| `health.go` | Liveness (`/healthz`) and readiness (`/readyz`, delegates to `ReadyChecker`) probes |

## Key Invariants

- **Handlers call `internal/service`, never `internal/store`.** Both `API` and `Dashboard` depend on narrow consumer-defined service interfaces (`SourceService`, `InventoryService`, `ReadinessService`, `PushService`, `TokenService`, `Authenticator`), keeping API and UI behavior identical.
- **Auth boundaries:**
  - Public routes: `/healthz`, `/readyz`, `/static/*`, `/login` (GET/POST), and `/` when unauthenticated (serves `internal/web/static/home.html` with only the cross-org finished-scan count per decision 0008).
  - Every other route—including `/metrics`—requires an authenticated session (`requireSession`). A router-walk test fails if a new route is exposed without auth.
  - Under `/api/`, `Authorization: Bearer <token>` is accepted in place of a session cookie (judged by the token alone, with no fallback to cookies) and checked by `requireScope`: `read` for safe methods, `push` for `POST /api/v1/scans`, `write` for all other mutations. Sessions hold all scopes.
  - Cross-organization access returns `404` with the same body as a missing resource.
- **CSRF & CSP:**
  - Every non-safe method (`POST`, `PATCH`, etc.) authenticated by a session cookie must echo the HMAC-signed `__Host-cryptomap_csrf` token via `X-CSRF-Token` or `csrf_token`. Requests authenticated by a Bearer API token bypass CSRF (browsers do not auto-attach `Authorization`).
  - Every response sets strict same-origin CSP (`default-src 'self'`, no inline scripts or styles, `frame-ancestors 'none'`, `form-action 'self'`), `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, COOP/CORP, `Permissions-Policy`, and HSTS. When `CRYPTOMAP_HOME_ANALYTICS_ID` is set, `homeAnalyticsCSP` applies only to the unauthenticated public homepage.
- **Contract-first JSON API:** `api/openapi.yaml` is the contract. Errors under `/api/` always return `{"error":{"code","message","request_id"}}` (never leaking internal causes on `500`).

## Tests

```sh
go test -race ./internal/httpapi/...
```

Covers OpenAPI response validation (`api_test.go`), auth & route-protection enforcement (`auth_test.go`, `tokens_test.go`), dashboard HTML/htmx flows (`dashboard_test.go`, `overview_test.go`), exports (`exports_test.go`), and middleware/CSRF/CSP (`server_test.go`).
