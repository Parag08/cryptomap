package httpapi

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/web"
)

// Authenticator is the part of the auth service the HTTP layer uses.
type Authenticator interface {
	Login(ctx context.Context, email, password, ip, userAgent string) (auth.Session, error)
	Authenticate(ctx context.Context, token string) (auth.Identity, error)
	// AuthenticateToken resolves an API token; service.ErrNoSession when it
	// is unknown, revoked or expired.
	AuthenticateToken(ctx context.Context, token string) (auth.Identity, error)
	Logout(ctx context.Context, token string) error
}

// sessionCookie holds the session token. __Host- requires Secure, Path=/ and
// no Domain, so a sibling subdomain cannot set or read it.
const sessionCookie = "__Host-cryptomap_session"

const (
	loginPath = "/login"
	homePath  = "/"
)

type authHandlers struct {
	auth    Authenticator
	log     *slog.Logger
	proxies []netip.Prefix
}

// render writes an HTML page. Pages carry per-user content and CSRF tokens,
// so they are never cached.
func render(w http.ResponseWriter, r *http.Request, log *slog.Logger, status int, page templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := page.Render(r.Context(), w); err != nil {
		log.ErrorContext(r.Context(), "render page", "error", err.Error(), "request_id", RequestID(r.Context()))
	}
}

func (a *authHandlers) serverError(w http.ResponseWriter, r *http.Request, what string, err error) {
	a.log.ErrorContext(r.Context(), what, "error", err.Error(), "request_id", RequestID(r.Context()))
	fail(w, r, http.StatusInternalServerError, codeInternal, "internal server error")
}

func setSessionCookie(w http.ResponseWriter, s auth.Session) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: s.Token, Path: "/", Expires: s.ExpiresAt,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func sessionToken(r *http.Request) string {
	if ck, err := r.Cookie(sessionCookie); err == nil {
		return ck.Value
	}
	return ""
}

// bearerToken is the token of an `Authorization: Bearer` header. ok is false
// when the request has no such header.
func bearerToken(r *http.Request) (token string, ok bool) {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	return strings.TrimSpace(token), true
}

// requireSession lets a request through only with a live session, and puts
// the signed-in user, with the organization that scopes every query, into
// the request context. Under the API an `Authorization: Bearer` API token
// does instead of a session; a request that sends one is judged by it alone,
// whatever cookies it carries.
func (a *authHandlers) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bearer, ok := bearerToken(r); ok && strings.HasPrefix(r.URL.Path, apiPrefix) {
			id, err := a.auth.AuthenticateToken(r.Context(), bearer)
			if errors.Is(err, service.ErrNoSession) {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				fail(w, r, http.StatusUnauthorized, codeUnauthenticated, "the API token is unknown, revoked or expired")
				return
			}
			if err != nil {
				a.serverError(w, r, "authenticate api token", err)
				return
			}
			next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), id)))
			return
		}
		token := sessionToken(r)
		id, err := a.auth.Authenticate(r.Context(), token)
		if errors.Is(err, service.ErrNoSession) {
			if token != "" {
				clearSessionCookie(w) // expired or revoked
			}
			w.Header().Set("Cache-Control", "no-store")
			// A browser asking for a page goes to the login form; anything else
			// (htmx, API clients, scrapers) gets a plain 401.
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !strings.HasPrefix(r.URL.Path, apiPrefix) &&
				strings.Contains(r.Header.Get("Accept"), "text/html") {
				http.Redirect(w, r, loginPath, http.StatusSeeOther)
				return
			}
			fail(w, r, http.StatusUnauthorized, codeUnauthenticated, "sign in required")
			return
		}
		if err != nil {
			a.serverError(w, r, "authenticate", err)
			return
		}
		next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), id)))
	})
}

func (a *authHandlers) loginForm(w http.ResponseWriter, r *http.Request) {
	// Already signed in: nothing to do here.
	if _, err := a.auth.Authenticate(r.Context(), sessionToken(r)); err == nil {
		http.Redirect(w, r, homePath, http.StatusSeeOther)
		return
	}
	render(w, r, a.log, http.StatusOK, web.Login(web.LoginView{CSRFField: CSRFField, CSRFToken: CSRFToken(r.Context())}))
}

func (a *authHandlers) login(w http.ResponseWriter, r *http.Request) {
	email := r.PostFormValue("email")
	sess, err := a.auth.Login(r.Context(), email, r.PostFormValue("password"), clientIP(r, a.proxies), r.UserAgent())

	status := http.StatusUnauthorized
	switch {
	case err == nil:
		setSessionCookie(w, sess)
		w.Header().Set("Cache-Control", "no-store")
		// Always the home page: a redirect target taken from the request
		// would be an open redirect.
		http.Redirect(w, r, homePath, http.StatusSeeOther)
		return
	case errors.Is(err, service.ErrRateLimited):
		status = http.StatusTooManyRequests
		w.Header().Set("Retry-After", "60")
	case errors.Is(err, service.ErrInvalidCredentials):
	default:
		a.serverError(w, r, "login", err)
		return
	}
	if len(email) > 254 {
		email = ""
	}
	msg := []rune(err.Error())
	render(w, r, a.log, status, web.Login(web.LoginView{
		CSRFField: CSRFField, CSRFToken: CSRFToken(r.Context()), Email: email,
		Error: strings.ToUpper(string(msg[:1])) + string(msg[1:]) + ".",
	}))
}

func (a *authHandlers) logout(w http.ResponseWriter, r *http.Request) {
	if err := a.auth.Logout(r.Context(), sessionToken(r)); err != nil {
		a.serverError(w, r, "logout", err)
		return
	}
	clearSessionCookie(w)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, loginPath, http.StatusSeeOther)
}

// home serves "/": the public homepage without a session, the Overview with one.
//
// The homepage is a static file in which scansMarker is replaced by the
// number of scans finished on this server, the one figure shown to a visitor.
// Without the number (no counter, or the count failed) the marker is removed
// and the page is served as it is.
func (a *authHandlers) home(static fs.FS, scans func(context.Context) (int64, error), analyticsID string, overview http.Handler) http.HandlerFunc {
	snippet := analyticsSnippet(analyticsID)
	return func(w http.ResponseWriter, r *http.Request) {
		_, err := a.auth.Authenticate(r.Context(), sessionToken(r))
		switch {
		case err == nil:
			overview.ServeHTTP(w, r)
		case errors.Is(err, service.ErrNoSession):
			// The same URL shows two different pages, so it must not be cached.
			w.Header().Set("Cache-Control", "no-store")
			page, err := fs.ReadFile(static, "home.html")
			if err != nil {
				a.serverError(w, r, "read the homepage", err)
				return
			}
			var count string
			if scans != nil {
				n, err := scans(r.Context())
				if err != nil {
					a.log.WarnContext(r.Context(), "homepage scan count", "error", err)
				} else {
					count = scansLine(n)
				}
			}
			if snippet != "" {
				w.Header().Set("Content-Security-Policy", homeAnalyticsCSP)
			}
			page = bytes.Replace(page, []byte(scansMarker), []byte(count), 1)
			page = bytes.Replace(page, []byte(analyticsMarker), []byte(snippet), 1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(page)
		default:
			a.serverError(w, r, "authenticate", err)
		}
	}
}

// page serves one dashboard page inside the app shell.
func (a *authHandlers) page(p web.Page) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := auth.FromContext(r.Context()) // set by requireSession
		render(w, r, a.log, http.StatusOK, web.EmptyPage(web.ShellView{
			CSRFField: CSRFField, CSRFToken: CSRFToken(r.Context()),
			OrgName: id.OrgName, UserEmail: id.Email, Pages: web.Pages(), Current: p,
		}))
	}
}

// clientIP is the address the login rate limit counts against. Behind a
// reverse proxy every connection comes from the proxy, so when the peer is a
// trusted proxy the client is the last X-Forwarded-For entry that is not one.
// The header is ignored from any other peer: a client could forge it to dodge
// the limit.
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !isTrusted(peer, trusted) {
		return peer.String()
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break // garbage: trust nothing further left
		}
		if hop = hop.Unmap(); !isTrusted(hop, trusted) {
			return hop.String()
		}
	}
	return peer.String()
}

func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ParseTrustedProxies turns the configured list of IPs and CIDRs into prefixes.
func ParseTrustedProxies(items []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(items))
	for _, item := range items {
		if p, err := netip.ParsePrefix(item); err == nil {
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, errors.New("CRYPTOMAP_HTTP_TRUSTED_PROXIES: " + item + " is not an IP address or CIDR")
		}
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

// scansMarker is where home.html shows the number of finished scans.
const scansMarker = "<!-- cryptomap:scans-done -->"

// analyticsMarker is where home.html injects optional Google Analytics / GTM tags.
const analyticsMarker = "<!-- cryptomap:analytics -->"

var validAnalyticsID = regexp.MustCompile(`^(?:G|GTM)-[A-Z0-9]+$`)

// analyticsSnippet returns the CSP-safe tags for a valid GA4 or GTM ID, or ""
// when unset or invalid. Initialization runs from /static/js/analytics.js so
// no inline script is required.
func analyticsSnippet(id string) string {
	id = strings.TrimSpace(id)
	if !validAnalyticsID.MatchString(id) {
		return ""
	}
	scriptURL := "https://www.googletagmanager.com/gtag/js?id=" + id
	if strings.HasPrefix(id, "GTM-") {
		scriptURL = "https://www.googletagmanager.com/gtm.js?id=" + id
	}
	return `<meta name="cryptomap-analytics" content="` + id + `">` +
		`<script async src="` + scriptURL + `"></script>` +
		`<script defer src="/static/js/analytics.js"></script>`
}

// scansLine is the homepage's line for n finished scans; nothing before the
// first one.
func scansLine(n int64) string {
	switch {
	case n <= 0:
		return ""
	case n == 1:
		return `<p class="done"><strong>1</strong> scan completed on this server</p>`
	}
	return `<p class="done"><strong>` + groupThousands(n) + `</strong> scans completed on this server</p>`
}

// groupThousands writes n with a comma between each group of three digits.
func groupThousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
