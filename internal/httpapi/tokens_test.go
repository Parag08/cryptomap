package httpapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/httpapi"
)

// token creates an API token of the test user.
func (a *api) token(name string, expiresAt *time.Time, scopes ...string) (string, auth.APIToken) {
	a.t.Helper()
	by := auth.Identity{UserID: a.user.ID, OrgID: a.user.OrgID}
	token, stored, err := a.svc.CreateToken(context.Background(), by, name, scopes, expiresAt)
	if err != nil {
		a.t.Fatal(err)
	}
	return token, stored
}

func (a *api) storedToken(id uuid.UUID) auth.APIToken {
	a.t.Helper()
	list, err := a.svc.Tokens(context.Background(), a.org)
	if err != nil {
		a.t.Fatal(err)
	}
	for _, t := range list {
		if t.ID == id {
			return t
		}
	}
	a.t.Fatalf("token %s is not stored", id)
	return auth.APIToken{}
}

// Done-when: token auth. A token alone, with no session and no CSRF token,
// reads and writes within its scopes, and its use is stamped.
func TestAPITokenAuthenticates(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	token, stored := a.token("ci", nil, auth.ScopeRead, auth.ScopeWrite)
	if a.storedToken(stored.ID).LastUsedAt != nil {
		t.Fatal("a new token is marked used")
	}

	body := a.want(200, "")(a.callWith(token, "GET", "/api/v1/sources/"+s.source.String(), nil))
	if body["ref"] != "example.com" {
		t.Errorf("source: %v", body)
	}
	if used := a.storedToken(stored.ID).LastUsedAt; used == nil || !used.Equal(*a.now) {
		t.Errorf("last used %v, want %v", used, a.now)
	}
	*a.now = a.now.Add(time.Minute)
	// A request that changes something needs no CSRF token.
	a.dns["new.example"] = nil
	a.want(201, "")(a.callWith(token, "POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "new.example"}))
	if used := a.storedToken(stored.ID).LastUsedAt; used == nil || !used.Equal(*a.now) {
		t.Errorf("last used %v after the second request, want %v", used, a.now)
	}
	if strings.Contains(a.logs.String(), token) {
		t.Error("the token is in the logs")
	}

	// The scheme is matched whatever its case.
	req := httptest.NewRequest("GET", "/api/v1/summary", nil)
	req.Header.Set("Authorization", "bearer "+token)
	if res := a.do(req); res.StatusCode != http.StatusOK {
		t.Errorf("lower-case scheme: %d", res.StatusCode)
	}
}

// Done-when: revoked token, expired token; and tokens that never existed.
func TestAPITokenRefused(t *testing.T) {
	a := newAPI(t)
	by := auth.Identity{UserID: a.user.ID, OrgID: a.user.OrgID}

	revoked, stored := a.token("revoked", nil, auth.ScopeRead)
	a.want(200, "")(a.callWith(revoked, "GET", "/api/v1/summary", nil))
	if err := a.svc.RevokeToken(context.Background(), by, stored.ID); err != nil {
		t.Fatal(err)
	}

	in := a.now.Add(time.Hour)
	expired, _ := a.token("expired", &in, auth.ScopeRead)
	a.want(200, "")(a.callWith(expired, "GET", "/api/v1/summary", nil))
	live, _ := a.token("live", nil, auth.ScopeRead)
	*a.now = a.now.Add(time.Hour) // the expiry itself is already too late

	for name, token := range map[string]string{
		"revoked":           revoked,
		"expired":           expired,
		"unknown":           auth.APITokenPrefix + strings.Repeat("A", 43),
		"not a token":       "hunter2",
		"a session's token": a.session.Value,
		"cut short":         live[:len(live)-1],
	} {
		t.Run(name, func(t *testing.T) {
			a.bearer = token
			defer func() { a.bearer = "" }()
			// A live session does not rescue a request that sends a bad token.
			res, out := a.exchange("GET", "/api/v1/summary", nil, a.session, false)
			if res.StatusCode != http.StatusUnauthorized || !strings.Contains(string(out), `"unauthenticated"`) {
				t.Fatalf("status %d: %s", res.StatusCode, out)
			}
			if h := res.Header.Get("WWW-Authenticate"); !strings.HasPrefix(h, "Bearer") {
				t.Errorf("WWW-Authenticate %q", h)
			}
			if res.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control %q", res.Header.Get("Cache-Control"))
			}
			if strings.Contains(string(out), token) {
				t.Errorf("the answer repeats the token: %s", out)
			}
			a.want(401, "unauthenticated")(a.callWith(token, "POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "x.example"}))
		})
	}
	// An empty Bearer header is a token that failed, not a missing one.
	req := httptest.NewRequest("GET", "/api/v1/summary", nil)
	req.Header.Set("Authorization", "Bearer ")
	req.AddCookie(requestCookie(a.session.Name, a.session.Value))
	if res := a.do(req); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("empty bearer: %d", res.StatusCode)
	}
	a.want(200, "")(a.callWith(live, "GET", "/api/v1/summary", nil))
	if srcs, _ := a.store.Sources(context.Background(), a.org); len(srcs) != 0 {
		t.Errorf("a refused token added sources: %+v", srcs)
	}
}

// Done-when: insufficient scope.
func TestAPITokenScopes(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	read, _ := a.token("read", nil, auth.ScopeRead)
	write, _ := a.token("write", nil, auth.ScopeWrite)
	push, _ := a.token("push", nil, auth.ScopePush)
	until := time.Now().Add(time.Hour)
	scan := map[string]any{"kind": "domain", "ref": "pushed.example", "started_at": until, "probed": 0, "observations": []any{}}
	source := map[string]any{"kind": "domain", "ref": "new.example"}
	a.dns["new.example"] = nil

	for _, c := range []struct {
		name, token, method, path string
		in                        any
		status                    int
	}{
		{"read reads", read, "GET", "/api/v1/findings", nil, 200},
		{"read does not add a source", read, "POST", "/api/v1/sources", source, 403},
		{"read does not start a scan", read, "POST", "/api/v1/sources/" + s.source.String() + "/scans", nil, 403},
		{"read does not edit an asset", read, "PATCH", "/api/v1/assets/" + s.shop.ID.String(), `{"secrecy_years":5}`, 403},
		{"read does not accept a finding", read, "POST", "/api/v1/findings/" + s.shopFinding.ID.String() + "/accept", map[string]any{"note": "x", "expires_at": until}, 403},
		{"read does not push", read, "POST", "/api/v1/scans", scan, 403},
		{"write does not read", write, "GET", "/api/v1/findings", nil, 403},
		{"write does not push", write, "POST", "/api/v1/scans", scan, 403},
		{"write adds a source", write, "POST", "/api/v1/sources", source, 201},
		{"push does not read", push, "GET", "/api/v1/summary", nil, 403},
		{"push does not export", push, "GET", "/api/v1/sources", nil, 403},
		{"push does not add a source", push, "POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "other.example"}, 403},
		{"push pushes", push, "POST", "/api/v1/scans", scan, 201},
	} {
		t.Run(c.name, func(t *testing.T) {
			code := ""
			if c.status == 403 {
				code = "forbidden"
			}
			body := a.want(c.status, code)(a.callWith(c.token, c.method, c.path, c.in))
			if c.status == 403 && !strings.Contains(errMessage(body), "scope") {
				t.Errorf("message %q does not name the scope", errMessage(body))
			}
		})
	}
	// The refusals changed nothing: one source was added and one pushed.
	srcs, _ := a.store.Sources(context.Background(), a.org)
	var refs []string
	for _, s := range srcs {
		refs = append(refs, s.Ref)
	}
	if len(refs) != 3 {
		t.Errorf("sources: %v", refs)
	}
	if got, _ := a.store.Asset(context.Background(), a.org, s.shop.ID); got.SecrecyYears != nil {
		t.Errorf("the asset was edited: %+v", got)
	}
	// The exports are reads too.
	a.bearer = push
	if res, _ := a.exchange("GET", "/api/v1/export/findings.csv", nil, nil, false); res.StatusCode != 403 {
		t.Errorf("export with a push token: %d", res.StatusCode)
	}
	a.bearer = read
	if res, _ := a.exchange("GET", "/api/v1/export/findings.csv", nil, nil, false); res.StatusCode != 200 {
		t.Errorf("export with a read token: %d", res.StatusCode)
	}
	a.bearer = ""
}

// Done-when: a token from another organization. It sees and changes only
// its own organization, with every scope.
func TestAPITokenOfAnotherOrganization(t *testing.T) {
	a := newAPI(t)
	ctx := context.Background()
	mine := a.seed(a.org, "example.com")
	rivalOrg := a.app.store.AddOrg("Rival Inc")
	rival, err := a.app.store.CreateUser(ctx, rivalOrg, "mallory@rival.example", "x", auth.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	theirs, _, err := a.svc.CreateToken(ctx, auth.Identity{UserID: rival.ID, OrgID: rivalOrg}, "rival", auth.Scopes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Hour)

	missing := a.want(404, "not_found")(a.callWith(theirs, "GET", "/api/v1/assets/"+uuid.NewString(), nil))
	for _, c := range []struct {
		method, path string
		in           any
	}{
		{"GET", "/api/v1/sources/" + mine.source.String(), nil},
		{"POST", "/api/v1/sources/" + mine.source.String() + "/scans", nil},
		{"GET", "/api/v1/scans/" + mine.run.String(), nil},
		{"GET", "/api/v1/assets/" + mine.shop.ID.String(), nil},
		{"PATCH", "/api/v1/assets/" + mine.shop.ID.String(), `{"owner":"Mine now"}`},
		{"POST", "/api/v1/findings/" + mine.shopFinding.ID.String() + "/accept", map[string]any{"note": "x", "expires_at": until}},
	} {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			body := a.want(404, "not_found")(a.callWith(theirs, c.method, c.path, c.in))
			if errMessage(body) != errMessage(missing) {
				t.Errorf("another organization's row answers %q, a missing one %q", errMessage(body), errMessage(missing))
			}
		})
	}
	for _, path := range []string{"/api/v1/sources", "/api/v1/assets", "/api/v1/findings"} {
		body := a.want(200, "")(a.callWith(theirs, "GET", path, nil))
		if items, _ := body["items"].([]any); len(items) != 0 {
			t.Errorf("%s shows another organization's rows: %v", path, body)
		}
	}
	// A push with their token lands in their organization, even for a
	// source name that is mine.
	before, _ := a.store.ScanRuns(ctx, a.org, mine.source)
	run := a.want(201, "")(a.callWith(theirs, "POST", "/api/v1/scans", map[string]any{
		"kind": "domain", "ref": "example.com", "started_at": until, "probed": 0, "observations": []any{},
	}))
	if run["source_id"] == mine.source.String() {
		t.Error("the push was stored on my source")
	}
	if after, _ := a.store.ScanRuns(ctx, a.org, mine.source); len(after) != len(before) {
		t.Errorf("my source has %d runs, had %d", len(after), len(before))
	}
	if srcs, _ := a.store.Sources(ctx, rivalOrg); len(srcs) != 1 || srcs[0].Ref != "example.com" {
		t.Errorf("their sources: %+v", srcs)
	}
	a.want(404, "not_found")(a.call("GET", "/api/v1/scans/"+run["id"].(string), nil))
	if got, _ := a.store.Asset(ctx, a.org, mine.shop.ID); got.OwnerID == nil || *got.OwnerID != mine.owner.ID {
		t.Errorf("my asset was changed: %+v", got)
	}
}

// A token is for the API: the dashboard and the pages that manage tokens
// take a session only.
func TestAPITokenIsNotASession(t *testing.T) {
	a := newAPI(t)
	token, stored := a.token("all", nil, auth.Scopes()...)
	for _, path := range []string{"/", "/sources", "/settings", "/metrics"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := a.do(req)
		if res.StatusCode == http.StatusOK && path != "/" { // "/" is the public homepage for a visitor
			t.Errorf("GET %s with a token: %d", path, res.StatusCode)
		}
		if out := body(t, res); strings.Contains(out, testEmail) {
			t.Errorf("GET %s with a token shows the signed-in page", path)
		}
	}
	for _, path := range []string{"/settings/tokens", "/settings/tokens/" + stored.ID.String() + "/revoke", "/logout"} {
		req := httptest.NewRequest("POST", path, strings.NewReader("name=x&scope=read"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+token)
		if res := a.do(req); res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
			t.Errorf("POST %s with a token: %d", path, res.StatusCode)
		}
	}
	if list, _ := a.svc.Tokens(context.Background(), a.org); len(list) != 1 || list[0].RevokedAt != nil {
		t.Errorf("tokens: %+v", list)
	}
}

var shownToken = regexp.MustCompile(`id="token-value">(cmt_[A-Za-z0-9_-]+)<`)

// The Settings page creates a token, shows it once, lists it without the
// token, and revokes it.
func TestSettingsTokens(t *testing.T) {
	a := newAPI(t)
	page := body(t, a.get("/settings", true, a.session))
	for _, want := range []string{"Create an API token", `name="scope"`, `value="read"`, `value="write"`, `value="push"`, "No API tokens yet", `href="/settings"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Settings page lacks %q", want)
		}
	}

	expires := a.now.UTC().AddDate(0, 0, 30).Format(time.DateOnly)
	res := a.post("/settings/tokens", url.Values{"name": {"CI <pipeline>"}, "scope": {"read", "push"}, "expires": {expires}}, "", a.session)
	created := body(t, res)
	m := shownToken.FindStringSubmatch(created)
	if res.StatusCode != http.StatusCreated || m == nil {
		t.Fatalf("create: status %d, token %v", res.StatusCode, m)
	}
	token := m[1]
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("the page with the token may be cached: %q", res.Header.Get("Cache-Control"))
	}
	if !strings.Contains(created, "CI &lt;pipeline&gt;") || strings.Contains(created, "<pipeline>") {
		t.Error("the token's name is not escaped")
	}
	list, _ := a.svc.Tokens(context.Background(), a.org)
	if len(list) != 1 || list[0].Name != "CI <pipeline>" || strings.Join(list[0].Scopes, ",") != "read,push" ||
		list[0].ExpiresAt == nil || list[0].ExpiresAt.Format(time.DateOnly) != expires || list[0].CreatedBy != a.user.ID {
		t.Fatalf("stored: %+v", list)
	}
	// The token works, within its scopes.
	a.want(200, "")(a.callWith(token, "GET", "/api/v1/summary", nil))
	a.want(403, "forbidden")(a.callWith(token, "POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "x.example"}))

	// It is listed, and never shown again.
	page = body(t, a.get("/settings", true, a.session))
	if strings.Contains(page, token) || strings.Contains(page, `id="new-token"`) {
		t.Error("the token is shown a second time")
	}
	for _, want := range []string{"CI &lt;pipeline&gt;", "read, push", expires, "active", "by " + testEmail, "/settings/tokens/" + list[0].ID.String() + "/revoke"} {
		if !strings.Contains(page, want) {
			t.Errorf("the token list lacks %q", want)
		}
	}
	if strings.Contains(a.logs.String(), token) {
		t.Error("the token is in the logs")
	}

	// Refused forms say why, keep what was typed and create nothing.
	for name, form := range map[string]url.Values{
		"no scope":      {"name": {"kept name"}},
		"unknown scope": {"name": {"kept name"}, "scope": {"admin"}},
		"no name":       {"name": {" "}, "scope": {"read"}},
		"bad date":      {"name": {"kept name"}, "scope": {"read"}, "expires": {"tomorrow"}},
		"past date":     {"name": {"kept name"}, "scope": {"read"}, "expires": {"2020-01-01"}},
	} {
		res := a.post("/settings/tokens", form, "", a.session)
		out := body(t, res)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(out, `role="alert"`) || shownToken.MatchString(out) {
			t.Errorf("%s: status %d", name, res.StatusCode)
		}
		if name != "no name" && !strings.Contains(out, `value="kept name"`) {
			t.Errorf("%s: the typed name is gone", name)
		}
	}
	if list, _ := a.svc.Tokens(context.Background(), a.org); len(list) != 1 {
		t.Errorf("refused forms created tokens: %+v", list)
	}

	// Revoke: the token stops working at once and stays listed as revoked.
	res = a.post("/settings/tokens/"+list[0].ID.String()+"/revoke", nil, "", a.session)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings?done=revoked" {
		t.Fatalf("revoke: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	a.want(401, "unauthenticated")(a.callWith(token, "GET", "/api/v1/summary", nil))
	page = body(t, a.get("/settings?done=revoked", true, a.session))
	if !strings.Contains(page, "Token revoked") || !strings.Contains(page, ">revoked<") ||
		strings.Contains(page, "/settings/tokens/"+list[0].ID.String()+"/revoke") {
		t.Error("the revoked token is not shown as revoked")
	}
}

func TestSettingsTokensRefusals(t *testing.T) {
	a := newAPI(t)
	ctx := context.Background()
	_, mine := a.token("mine", nil, auth.ScopeRead)
	rivalOrg := a.app.store.AddOrg("Rival Inc")
	rival, err := a.app.store.CreateUser(ctx, rivalOrg, "mallory@rival.example", "x", auth.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	_, theirs, err := a.svc.CreateToken(ctx, auth.Identity{UserID: rival.ID, OrgID: rivalOrg}, "rival secret name", []string{auth.ScopeRead}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Another organization's token is neither listed nor revocable.
	if page := body(t, a.get("/settings", true, a.session)); strings.Contains(page, "rival secret name") || !strings.Contains(page, "mine") {
		t.Error("the list is not scoped to the organization")
	}
	for name, path := range map[string]string{
		"another organization's": "/settings/tokens/" + theirs.ID.String() + "/revoke",
		"unknown":                "/settings/tokens/" + uuid.NewString() + "/revoke",
		"not an id":              "/settings/tokens/nope/revoke",
	} {
		if res := a.post(path, nil, "", a.session); res.StatusCode != http.StatusNotFound {
			t.Errorf("revoke %s token: %d", name, res.StatusCode)
		}
	}
	if list, _ := a.svc.Tokens(ctx, rivalOrg); len(list) != 1 || list[0].RevokedAt != nil {
		t.Errorf("their token: %+v", list)
	}

	// No session, or no CSRF token: nothing happens.
	form := "name=x&scope=read"
	for name, c := range map[string]struct {
		path    string
		session bool
	}{
		"create without CSRF":    {"/settings/tokens", true},
		"revoke without CSRF":    {"/settings/tokens/" + mine.ID.String() + "/revoke", true},
		"create without session": {"/settings/tokens", false},
		"revoke without session": {"/settings/tokens/" + mine.ID.String() + "/revoke", false},
	} {
		req := httptest.NewRequest("POST", c.path, strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		want := http.StatusUnauthorized
		if c.session {
			req.AddCookie(requestCookie(a.session.Name, a.session.Value))
			want = http.StatusForbidden
		}
		if res := a.do(req); res.StatusCode != want {
			t.Errorf("%s: %d, want %d", name, res.StatusCode, want)
		}
	}
	if res := a.get("/settings", true); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Errorf("the Settings page without a session: %d", res.StatusCode)
	}
	if list, _ := a.svc.Tokens(ctx, a.org); len(list) != 1 || list[0].RevokedAt != nil {
		t.Errorf("my tokens: %+v", list)
	}
}

// A pushed scan may be larger than other request bodies, up to its own limit.
func TestAPIPushBodyLimit(t *testing.T) {
	a := newAPI(t)
	push, _ := a.token("push", nil, auth.ScopePush, auth.ScopeWrite)
	scan := func(size int) map[string]any {
		return map[string]any{
			"kind": "domain", "ref": "pushed.example", "started_at": time.Now(), "probed": 0, "observations": []any{},
			"collectors": []string{strings.Repeat("c", size)},
		}
	}
	a.want(201, "")(a.callWith(push, "POST", "/api/v1/scans", scan(8000))) // over the 4096 of other bodies
	a.bearer = push
	defer func() { a.bearer = "" }()
	if res, _ := a.exchange("POST", "/api/v1/scans", scan(20000), nil, false); res.StatusCode != http.StatusRequestEntityTooLarge && res.StatusCode != http.StatusBadRequest {
		t.Errorf("a push over the limit: %d", res.StatusCode)
	}
	if res, _ := a.exchange("POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "x.example", "display_name": strings.Repeat("n", 8000)}, nil, false); res.StatusCode == http.StatusCreated {
		t.Error("the larger limit applies to other endpoints")
	}
	srcs, _ := a.store.Sources(context.Background(), a.org)
	if len(srcs) != 1 {
		t.Errorf("sources: %+v", srcs)
	}
}

// The push limit is the operator's, also when it is below the general one.
func TestAPIPushBodyLimitMayBeSmaller(t *testing.T) {
	a := newAPI(t, func(o *httpapi.Options) { o.MaxPushBytes = 512 })
	push, _ := a.token("push", nil, auth.ScopePush)
	a.bearer = push
	defer func() { a.bearer = "" }()
	in := map[string]any{
		"kind": "domain", "ref": "pushed.example", "started_at": time.Now(), "probed": 0, "observations": []any{},
		"collectors": []string{strings.Repeat("c", 2000)}, // within the 4096 of other bodies
	}
	if res, _ := a.exchange("POST", "/api/v1/scans", in, nil, false); res.StatusCode == http.StatusCreated {
		t.Error("a push over its own limit was stored")
	}
	if srcs, _ := a.store.Sources(context.Background(), a.org); len(srcs) != 0 {
		t.Errorf("sources: %+v", srcs)
	}
}

// What the API answers to pushes the service refuses.
func TestAPIPushRefusals(t *testing.T) {
	a := newAPI(t)
	push, _ := a.token("push", nil, auth.ScopePush)
	started := a.now.Add(-time.Minute)
	scan := map[string]any{"kind": "domain", "ref": "pushed.example", "started_at": started, "probed": 0, "observations": []any{}}
	a.want(201, "")(a.callWith(push, "POST", "/api/v1/scans", scan))

	// Without "observations" it is not a scan that saw nothing.
	a.bearer = push
	res, out := a.exchange("POST", "/api/v1/scans", map[string]any{"kind": "domain", "ref": "pushed.example", "started_at": started, "probed": 0}, nil, false)
	a.bearer = ""
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(out), "observations") {
		t.Errorf("no observations: %d %s", res.StatusCode, out)
	}
	// Without "probed" its observations would be dropped as never probed.
	a.bearer = push
	res, out = a.exchange("POST", "/api/v1/scans", map[string]any{"kind": "domain", "ref": "pushed.example", "started_at": started, "observations": []any{}}, nil, false)
	a.bearer = ""
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(out), "probed") {
		t.Errorf("no probed: %d %s", res.StatusCode, out)
	}
	// A scan from before the stored one.
	scan["started_at"] = started.Add(-time.Hour)
	body := a.want(409, "conflict")(a.callWith(push, "POST", "/api/v1/scans", scan))
	if !strings.Contains(errMessage(body), "newer scan") {
		t.Errorf("message %q", errMessage(body))
	}
	srcs, _ := a.store.Sources(context.Background(), a.org)
	if runs, _ := a.store.ScanRuns(context.Background(), a.org, srcs[0].ID); len(runs) != 1 {
		t.Errorf("runs: %+v", runs)
	}
}
