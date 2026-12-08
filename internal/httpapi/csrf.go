package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/Parag08/cryptomap/internal/auth"
)

// CSRF protection is a signed double-submit token. The token lives in a
// cookie and must come back in a form field or header on every request that
// changes state. The HMAC stops an attacker who can set cookies (for example
// from a sibling subdomain) from planting a token of their own.
const (
	csrfCookie = "__Host-cryptomap_csrf" // __Host-: Secure, no Domain, Path=/
	// CSRFField is the hidden form field that carries the token.
	CSRFField = "csrf_token"
	// CSRFHeader carries the token on htmx and fetch requests.
	CSRFHeader = "X-CSRF-Token"
)

type csrf struct{ key []byte }

func newCSRF(secretKey []byte) *csrf {
	// A separate key for this purpose, derived from the server key.
	mac := hmac.New(sha256.New, secretKey)
	mac.Write([]byte("cryptomap csrf v1"))
	return &csrf{key: mac.Sum(nil)}
}

func (c *csrf) sign(nonce string) string {
	mac := hmac.New(sha256.New, c.key)
	mac.Write([]byte(nonce))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (c *csrf) newToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) // never fails (Go 1.24+)
	nonce := base64.RawURLEncoding.EncodeToString(b[:])
	return nonce + "." + c.sign(nonce)
}

func (c *csrf) valid(token string) bool {
	nonce, sig, ok := strings.Cut(token, ".")
	return ok && nonce != "" && hmac.Equal([]byte(sig), []byte(c.sign(nonce)))
}

// CSRFToken returns the token to put in a form rendered for this request.
func CSRFToken(ctx context.Context) string {
	t, _ := ctx.Value(ctxCSRFToken).(string)
	return t
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions || m == http.MethodTrace
}

func (c *csrf) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A request with an API token carries no cookie a browser would add
		// on its own, so there is nothing for another site to ride on.
		if id, ok := auth.FromContext(r.Context()); ok && id.TokenID != nil {
			next.ServeHTTP(w, r)
			return
		}
		token := ""
		if ck, err := r.Cookie(csrfCookie); err == nil && c.valid(ck.Value) {
			token = ck.Value
		}

		if !safeMethod(r.Method) {
			sent := r.Header.Get(CSRFHeader)
			if sent == "" {
				sent = r.PostFormValue(CSRFField) // body size is already capped
			}
			if token == "" || subtle.ConstantTimeCompare([]byte(sent), []byte(token)) != 1 {
				fail(w, r, http.StatusForbidden, codeForbidden, "invalid or missing CSRF token; reload the page and try again")
				return
			}
		}

		if token == "" {
			token = c.newToken()
			http.SetCookie(w, &http.Cookie{
				Name: csrfCookie, Value: token, Path: "/",
				Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
			})
		}
		// The page embeds the token, so a cached copy must not be shared.
		w.Header().Add("Vary", "Cookie")
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxCSRFToken, token)))
	})
}
