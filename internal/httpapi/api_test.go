package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/pipeline"
	"github.com/Parag08/cryptomap/internal/httpapi"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/secrets"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

// fakeQueue queues a scan run without a worker.
type fakeQueue struct {
	store *memory.Store
	now   func() time.Time
}

func (q fakeQueue) EnqueueScan(ctx context.Context, orgID, sourceID uuid.UUID, _ string) (model.ScanRun, error) {
	return q.store.CreateScanRun(ctx, orgID, sourceID, 3, 2, q.now())
}

// fakeDNS answers TXT lookups from a map; a name mapped to nil fails.
type fakeDNS map[string][]string

func (d fakeDNS) TXT(_ context.Context, name string) ([]string, error) {
	records, ok := d[name]
	if ok && records == nil {
		return nil, errors.New("resolver 10.0.0.53 timed out")
	}
	return records, nil
}

// fakeFiles serves ownership files from a map; a host not in it has none.
type fakeFiles map[string]string

func (f fakeFiles) OwnershipFile(_ context.Context, host string) (string, error) {
	body, ok := f[host]
	if !ok {
		return "", errors.New("answered 404")
	}
	return body, nil
}

// api is the real router, use cases and memory store, with every response
// under /api/ checked against api/openapi.yaml.
type api struct {
	*app
	store   *memory.Store
	dns     fakeDNS
	files   fakeFiles
	spec    routers.Router
	session *http.Cookie
	org     uuid.UUID
	scores  *service.Readiness
	// bearer, when set, is sent as the API token of every request.
	bearer string
	// operations seen, for the every-endpoint check
	seen map[string]bool
}

func loadSpec(t *testing.T) (*openapi3.T, routers.Router) {
	t.Helper()
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(loader.Context); err != nil {
		t.Fatalf("api/openapi.yaml is not valid: %v", err)
	}
	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		t.Fatal(err)
	}
	return doc, router
}

func newAPI(t *testing.T, mods ...func(*httpapi.Options)) *api {
	t.Helper()
	st := memory.New()
	dns := fakeDNS{}
	files := fakeFiles{}
	a := &api{store: st, dns: dns, files: files, seen: map[string]bool{}}
	a.app = newApp(t, func(o *httpapi.Options) {
		now := func() time.Time { return time.Now() }
		inv, err := service.NewInventory(st, service.PageConfig{DefaultSize: 2, MaxSize: 5}, now)
		if err != nil {
			t.Fatal(err)
		}
		box, err := secrets.New(bytes.Repeat([]byte{5}, secrets.KeyLen))
		if err != nil {
			t.Fatal(err)
		}
		connectors, err := service.NewConnectors(service.NewCredentials(st, box), "github.com")
		if err != nil {
			t.Fatal(err)
		}
		sources := service.NewSources(st, fakeQueue{st, now}, dns, o.Logger, now).WithConnectors(connectors).WithFileCheck(files)
		scores, err := service.NewReadiness(st, testScoring{}, service.ReadinessConfig{TopFindings: 2, TrendRuns: 3}, now)
		if err != nil {
			t.Fatal(err)
		}
		a.scores = scores
		reg, err := classify.Load(data.FS(""), nil)
		if err != nil {
			t.Fatal(err)
		}
		engine, err := pipeline.New(data.FS(""), reg)
		if err != nil {
			t.Fatal(err)
		}
		runs := service.NewScanRuns(st, o.Logger, service.RunsConfig{RegistryVersion: 3, RulesVersion: 2, MaxStoredErrors: 2}, now).WithReadiness(scores)
		pushes := service.NewPushes(runs, service.NewScan(nil, engine, o.Logger, service.ScanConfig{CertExpiryWarnDays: 30, DefaultSecrecyYears: 10}, now))
		tokens := o.Auth.(*service.Auth)
		o.MaxPushBytes = 4 * o.MaxBodyBytes
		for _, mod := range mods {
			mod(o)
		}
		h := &httpapi.API{Sources: sources, Inventory: inv, Readiness: scores, Pushes: pushes, Algorithms: reg, Logger: o.Logger, Now: now}
		d := &httpapi.Dashboard{Sources: sources, Inventory: inv, Readiness: scores, Tokens: tokens, Logger: o.Logger, Now: now}
		o.Home = d.Overview
		o.App = func(r chi.Router) {
			h.Routes(r)
			d.Routes(r)
		}
	})
	_, a.spec = loadSpec(t)
	a.session = a.signIn()
	a.org = a.user.OrgID
	return a
}

// callWith sends a request with an API token and nothing else: no session
// and no CSRF token.
func (a *api) callWith(token, method, path string, in any) (int, map[string]any) {
	a.t.Helper()
	a.bearer = token
	defer func() { a.bearer = "" }()
	return a.callAs(method, path, in, nil, false)
}

// call sends a request as the signed-in user and validates the request and
// the response against the spec. body is marshalled to JSON unless it is a
// string, which is sent as is.
func (a *api) call(method, path string, in any) (int, map[string]any) {
	a.t.Helper()
	return a.callAs(method, path, in, a.session, true)
}

func (a *api) callAs(method, path string, in any, session *http.Cookie, csrf bool) (int, map[string]any) {
	a.t.Helper()
	res, out := a.exchange(method, path, in, session, csrf)
	var decoded map[string]any
	if err := json.Unmarshal(out, &decoded); err != nil {
		a.t.Fatalf("%s %s -> %d is not a JSON object: %s", method, path, res.StatusCode, out)
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		a.t.Errorf("%s %s content type %q", method, path, ct)
	}
	return res.StatusCode, decoded
}

// exchange sends the request and validates it and the response against the
// spec, whatever the content type of the answer.
func (a *api) exchange(method, path string, in any, session *http.Cookie, csrf bool) (*http.Response, []byte) {
	a.t.Helper()
	var raw []byte
	switch v := in.(type) {
	case nil:
	case string:
		raw = []byte(v)
	default:
		var err error
		if raw, err = json.Marshal(v); err != nil {
			a.t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if session != nil {
		req.AddCookie(requestCookie(session.Name, session.Value))
	}
	if a.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+a.bearer)
	}
	if csrf {
		token, ck := a.form()
		req.Header.Set(httpapi.CSRFHeader, token)
		req.AddCookie(requestCookie(ck.Name, ck.Value))
	}
	res := a.do(req)
	out, err := io.ReadAll(res.Body)
	if err != nil {
		a.t.Fatal(err)
	}

	// Match against the spec with the server prefix in place.
	specReq := httptest.NewRequest(method, path, bytes.NewReader(raw))
	specReq.Header = req.Header.Clone()
	route, params, err := a.spec.FindRoute(specReq)
	if err != nil {
		a.t.Fatalf("%s %s is not in api/openapi.yaml: %v", method, path, err)
	}
	a.seen[route.Operation.OperationID] = true
	input := &openapi3filter.RequestValidationInput{
		Request: specReq, PathParams: params, Route: route,
		Options: &openapi3filter.Options{
			AuthenticationFunc:    openapi3filter.NoopAuthenticationFunc,
			IncludeResponseStatus: true,
		},
	}
	if err := openapi3filter.ValidateResponse(context.Background(), &openapi3filter.ResponseValidationInput{
		RequestValidationInput: input, Status: res.StatusCode, Header: res.Header,
		Body: io.NopCloser(bytes.NewReader(out)), Options: input.Options,
	}); err != nil {
		a.t.Errorf("%s %s -> %d does not match the spec: %v\n%s", method, path, res.StatusCode, err, out)
	}
	// A 2xx answer must come from a request the spec allows.
	if res.StatusCode < 300 {
		if err := openapi3filter.ValidateRequest(context.Background(), input); err != nil {
			a.t.Errorf("%s %s was accepted but the spec refuses it: %v", method, path, err)
		}
	}
	return res, out
}

func (a *api) want(status int, code string) func(int, map[string]any) map[string]any {
	a.t.Helper()
	return func(got int, body map[string]any) map[string]any {
		a.t.Helper()
		if got != status {
			a.t.Fatalf("status %d, want %d: %v", got, status, body)
		}
		if code != "" {
			e, _ := body["error"].(map[string]any)
			if e["code"] != code {
				a.t.Fatalf("error code %v, want %s: %v", e["code"], code, body)
			}
		}
		return body
	}
}

func errMessage(body map[string]any) string {
	e, _ := body["error"].(map[string]any)
	s, _ := e["message"].(string)
	return s
}

func items(body map[string]any) []map[string]any {
	var out []map[string]any
	list, _ := body["items"].([]any)
	for _, i := range list {
		out = append(out, i.(map[string]any))
	}
	return out
}

func names(list []map[string]any, field string) string {
	var out []string
	for _, i := range list {
		out = append(out, fmt.Sprint(i[field]))
	}
	return strings.Join(out, ",")
}

// seed is a small inventory: three endpoints of one verified source, with
// crypto uses, evidence and findings.
type seed struct {
	source, run                          uuid.UUID
	shop, vpn, mail                      model.Asset
	shopFinding, vpnFinding, mailFinding model.Finding
	owner                                model.Owner
}

func (a *api) seed(org uuid.UUID, domain string) seed {
	a.t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	must := func(err error) {
		a.t.Helper()
		if err != nil {
			a.t.Fatal(err)
		}
	}
	verified := t0
	src, err := a.store.CreateSource(ctx, org, model.Source{Kind: "domain", Ref: domain, DisplayName: domain, VerifyToken: "tok", VerifiedAt: &verified}, t0)
	must(err)
	run, err := a.store.CreateScanRun(ctx, org, src.ID, 3, 2, t0)
	must(err)
	_, err = a.store.StartScanRun(ctx, org, run.ID, t0)
	must(err)
	s := seed{source: src.ID, run: run.ID}
	s.owner, err = a.store.UpsertOwner(ctx, org, "Payments", "payments@"+domain)
	must(err)

	asset := func(host string, exp model.Exposure, at time.Time, owner *uuid.UUID) model.Asset {
		got, err := a.store.UpsertAsset(ctx, org, model.Asset{
			Type: model.AssetEndpoint, Natural: host + "." + domain + ":443", Name: host + "." + domain, Exposure: exp, OwnerID: owner,
		}, at)
		must(err)
		must(a.store.RecordAssetSource(ctx, org, got.ID, src.ID, run.ID))
		return got
	}
	s.shop = asset("shop", model.ExposureInternet, t0, &s.owner.ID)
	s.vpn = asset("vpn", model.ExposureInternet, t0.Add(time.Hour), nil)
	s.mail = asset("mail", model.ExposureInternal, t0.Add(2*time.Hour), nil)

	finding := func(asset model.Asset, rule string, sev model.Severity, score float64, wave model.Wave, purpose model.Purpose, alg string) model.Finding {
		use, err := a.store.UpsertCryptoUse(ctx, org, model.CryptoUse{
			AssetID: asset.ID, Algorithm: alg, Purpose: purpose, Status: model.StatusVulnerable,
			Context: model.ContextNegotiated, Confidence: 1, RegistryVersion: 3,
		}, t0)
		must(err)
		must(a.store.SetEvidence(ctx, org, model.Evidence{
			CryptoUseID: use.ID, Source: "external.tls", ObservedAt: t0, Excerpt: json.RawMessage(`{"group":"X25519"}`),
		}))
		f, err := a.store.UpsertFinding(ctx, org, model.Finding{
			AssetID: asset.ID, RuleID: rule, Severity: sev, RiskScore: score, Wave: wave,
			RiskFactors: model.RiskFactors{Urgency: .9, Exposure: 1, Doability: .8, Confidence: 1, SecrecyYears: 10, MigrationYears: 3, HorizonYears: 9},
			Title:       "Finding " + rule, Recommendation: "Fix it", CryptoUseIDs: []uuid.UUID{use.ID},
		}, t0)
		must(err)
		return f
	}
	s.shopFinding = finding(s.shop, "pq.kex.classical-only", model.SeverityHigh, 72, model.WaveNow, model.PurposeKeyExchange, "ecdhe-x25519")
	s.vpnFinding = finding(s.vpn, "pq.cert.classical-signature", model.SeverityMedium, 40, model.WaveNext, model.PurposeSignature, "rsa-2048")
	s.mailFinding = finding(s.mail, "hygiene.tls.legacy-version", model.SeverityCritical, 85, model.WaveNow, model.PurposeKeyExchange, "dhe-ffdhe2048")
	_, err = a.store.FinishScanRun(ctx, org, run.ID, store.FinishScan{
		Status: model.ScanPartial, At: t0.Add(time.Minute),
		Counts: json.RawMessage(`{"observations":9,"assets":3,"crypto_uses":3,"findings":3,"errors":1,"error_messages":[{"source":"external.ssh","host":"vpn.` + domain + `","port":22,"message":"connection refused"}]}`),
	})
	must(err)
	return s
}

// A host whose DNS its owner does not control is verified by the file it serves.
func TestAPIVerifyByFile(t *testing.T) {
	a := newAPI(t)
	src := a.want(201, "")(a.call("POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "shop.vercel.app"}))
	id := src["id"].(string)
	verification := src["verification"].(map[string]any)
	record := verification["value"].(string)
	if verification["file_url"] != "https://shop.vercel.app/.well-known/cryptomap-verify.txt" || src["verified_by"] != nil {
		t.Fatalf("new source: %v", src)
	}
	body := a.want(403, "not_verified")(a.call("POST", "/api/v1/sources/"+id+"/verify", nil))
	if msg := errMessage(body); !strings.Contains(msg, "/.well-known/cryptomap-verify.txt") {
		t.Errorf("the message does not name the file: %q", msg)
	}
	a.files["shop.vercel.app"] = "cryptomap-verify=someone-else"
	a.want(403, "not_verified")(a.call("POST", "/api/v1/sources/"+id+"/verify", nil))
	a.want(403, "not_verified")(a.call("POST", "/api/v1/sources/"+id+"/scans", nil))

	a.files["shop.vercel.app"] = record + "\n"
	got := a.want(200, "")(a.call("POST", "/api/v1/sources/"+id+"/verify", nil))
	if got["verified"] != true || got["verified_by"] != "file" {
		t.Fatalf("verified source: %v", got)
	}
	a.want(202, "")(a.call("POST", "/api/v1/sources/"+id+"/scans", nil))
}

func TestAPISourcesAndScans(t *testing.T) {
	a := newAPI(t)

	if list := items(a.want(200, "")(a.call("GET", "/api/v1/sources", nil))); len(list) != 0 {
		t.Fatalf("sources before any: %v", list)
	}
	src := a.want(201, "")(a.call("POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": " Example.COM. ", "display_name": "Main site"}))
	id := src["id"].(string)
	verification := src["verification"].(map[string]any)
	record := verification["value"].(string)
	if src["ref"] != "example.com" || src["verified"] != false || verification["name"] != "example.com" ||
		!strings.HasPrefix(record, "cryptomap-verify=") || len(record) != len("cryptomap-verify=")+32 {
		t.Fatalf("new source: %v", src)
	}
	a.want(409, "conflict")(a.call("POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "example.com"}))
	for name, in := range map[string]any{
		"not a domain":    map[string]any{"kind": "domain", "ref": "not a domain"},
		"an IP address":   map[string]any{"kind": "domain", "ref": "localhost"},
		"unknown kind":    map[string]any{"kind": "ldap", "ref": "example.com"},
		"aws, no role":    map[string]any{"kind": "aws", "ref": "123456789012"},
		"domain + token":  map[string]any{"kind": "domain", "ref": "b.example.com", "token": "ghp_x"},
		"aws + token":     map[string]any{"kind": "aws", "ref": "123456789012", "role_arn": "arn:aws:iam::123456789012:role/r", "external_id": "ext-id", "token": "ghp_x"},
		"repo + role":     map[string]any{"kind": "repo", "ref": "github.com/acme", "role_arn": "arn:aws:iam::123456789012:role/r"},
		"repo, local":     map[string]any{"kind": "repo", "ref": "/etc"},
		"unknown field":   map[string]any{"kind": "domain", "ref": "a.example.com", "verified_at": "2026-01-01T00:00:00Z"},
		"not JSON":        "kind=domain",
		"two JSON values": `{"kind":"domain","ref":"a.example.com"} {}`,
		"a stray brace":   `{"kind":"domain","ref":"a.example.com"}}`,
		"a stray bracket": `{"kind":"domain","ref":"a.example.com"} ]`,
	} {
		t.Log(name)
		a.want(400, "invalid")(a.call("POST", "/api/v1/sources", in))
	}

	// Done-when: an active scan of an unverified domain is a 403 with a
	// clear message, and nothing is queued.
	body := a.want(403, "not_verified")(a.call("POST", "/api/v1/sources/"+id+"/scans", nil))
	if msg := errMessage(body); !strings.Contains(msg, "ownership is not verified") || !strings.Contains(msg, "example.com") || !strings.Contains(msg, "TXT") {
		t.Errorf("unverified scan message: %q", msg)
	}
	if list := items(a.want(200, "")(a.call("GET", "/api/v1/sources/"+id+"/scans", nil))); len(list) != 0 {
		t.Errorf("a refused scan was queued: %v", list)
	}

	// Verification: missing record, wrong record, lookup failure, then success.
	body = a.want(403, "not_verified")(a.call("POST", "/api/v1/sources/"+id+"/verify", nil))
	if msg := errMessage(body); !strings.Contains(msg, record) {
		t.Errorf("the message does not name the record to publish: %q", msg)
	}
	a.dns["example.com"] = []string{"v=spf1 -all", "cryptomap-verify=someone-else"}
	a.want(403, "not_verified")(a.call("POST", "/api/v1/sources/"+id+"/verify", nil))
	a.dns["example.com"] = nil
	body = a.want(502, "upstream")(a.call("POST", "/api/v1/sources/"+id+"/verify", nil))
	if strings.Contains(errMessage(body), "10.0.0.53") {
		t.Errorf("the resolver address leaked: %v", body)
	}
	a.dns["example.com"] = []string{"v=spf1 -all", record}
	got := a.want(200, "")(a.call("POST", "/api/v1/sources/"+id+"/verify", nil))
	if got["verified"] != true || got["verified_at"] == nil || got["verified_by"] != "dns" {
		t.Fatalf("verified source: %v", got)
	}
	// Once verified it stays verified without the record.
	delete(a.dns, "example.com")
	a.want(200, "")(a.call("POST", "/api/v1/sources/"+id+"/verify", nil))
	if got := a.want(200, "")(a.call("GET", "/api/v1/sources/"+id, nil)); got["verified"] != true {
		t.Errorf("source after verification: %v", got)
	}

	scan := a.want(202, "")(a.call("POST", "/api/v1/sources/"+id+"/scans", nil))
	if scan["status"] != "queued" || scan["source_id"] != id {
		t.Fatalf("queued scan: %v", scan)
	}
	if got := a.want(200, "")(a.call("GET", "/api/v1/scans/"+scan["id"].(string), nil)); got["id"] != scan["id"] {
		t.Errorf("scan: %v", got)
	}
	second := a.want(202, "")(a.call("POST", "/api/v1/sources/"+id+"/scans", nil))
	if list := items(a.want(200, "")(a.call("GET", "/api/v1/sources/"+id+"/scans", nil))); names(list, "id") != second["id"].(string)+","+scan["id"].(string) {
		t.Errorf("scans, newest first: %v", list)
	}

	// A finished run shows its counts and first errors.
	s := a.seed(a.org, "seeded.example")
	done := a.want(200, "")(a.call("GET", "/api/v1/scans/"+s.run.String(), nil))
	counts := done["counts"].(map[string]any)
	if done["status"] != "partial" || counts["findings"] != float64(3) || len(counts["error_messages"].([]any)) != 1 || done["finished_at"] == nil {
		t.Errorf("finished scan: %v", done)
	}

	// A source without a token cannot be verified.
	cli, err := a.store.CreateSource(context.Background(), a.org, model.Source{Kind: "domain", Ref: "cli.example"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	a.want(403, "not_verified")(a.call("POST", "/api/v1/sources/"+cli.ID.String()+"/verify", nil))
	if got := a.want(200, "")(a.call("GET", "/api/v1/sources/"+cli.ID.String(), nil)); got["verification"] != nil {
		t.Errorf("a source without a token shows a record: %v", got)
	}
}

func TestAPIAssets(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	other := a.seed(a.org, "other.example")

	list := func(query string) ([]map[string]any, string) {
		t.Helper()
		body := a.want(200, "")(a.call("GET", "/api/v1/assets"+query, nil))
		next, _ := body["next_cursor"].(string)
		return items(body), next
	}
	for _, c := range []struct{ query, want string }{
		{"?limit=5", "mail.example.com,mail.other.example,shop.example.com,shop.other.example,vpn.example.com"},
		{"?limit=5&sort=-name", "vpn.other.example,vpn.example.com,shop.other.example,shop.example.com,mail.other.example"},
		{"?limit=5&source=" + s.source.String(), "mail.example.com,shop.example.com,vpn.example.com"},
		{"?limit=5&exposure=internal", "mail.example.com,mail.other.example"},
		{"?limit=5&purpose=signature", "vpn.example.com,vpn.other.example"},
		{"?limit=5&owner=" + s.owner.ID.String(), "shop.example.com,shop.other.example"},
		{"?limit=5&q=SHOP", "shop.example.com,shop.other.example"},
		{"?limit=5&q=shop&source=" + other.source.String() + "&exposure=internet", "shop.other.example"},
		{"?limit=5&type=certificate", ""},
		{"?limit=5&type=endpoint&sort=-last_seen&source=" + s.source.String(), "mail.example.com,vpn.example.com,shop.example.com"},
		{"?limit=5&sort=first_seen&source=" + s.source.String(), "shop.example.com,vpn.example.com,mail.example.com"},
	} {
		got, _ := list(c.query)
		if names(got, "name") != c.want {
			t.Errorf("assets%s: %s, want %s", c.query, names(got, "name"), c.want)
		}
	}

	// Cursor pagination: default page size 2, every row once, in order.
	var all []string
	query, pages := "?sort=name", 0
	for {
		got, next := list(query)
		pages++
		for _, i := range got {
			all = append(all, i["name"].(string))
		}
		if next == "" {
			break
		}
		if len(got) != 2 {
			t.Fatalf("a page before the last has %d rows", len(got))
		}
		query = "?sort=name&cursor=" + url.QueryEscape(next)
	}
	if pages != 3 || strings.Join(all, ",") != "mail.example.com,mail.other.example,shop.example.com,shop.other.example,vpn.example.com,vpn.other.example" {
		t.Errorf("%d pages: %v", pages, all)
	}
	_, next := list("?sort=name")

	for name, query := range map[string]string{
		"limit over the maximum": "?limit=6",
		"limit zero":             "?limit=0",
		"limit not a number":     "?limit=many",
		"unknown sort":           "?sort=risk",
		"unknown exposure":       "?exposure=public",
		"unknown purpose":        "?purpose=signing",
		"unknown type":           "?type=server",
		"source not a UUID":      "?source=example.com",
		"owner not a UUID":       "?owner=Payments",
		"unknown parameter":      "?severity=high",
		"garbage cursor":         "?cursor=AAAA",
		"cursor of another sort": "?sort=-name&cursor=" + url.QueryEscape(next),
	} {
		t.Log(name)
		a.want(400, "invalid")(a.call("GET", "/api/v1/assets"+query, nil))
	}

	// Detail.
	path := "/api/v1/assets/" + s.shop.ID.String()
	d := a.want(200, "")(a.call("GET", path, nil))
	uses, findings, sources := d["crypto_uses"].([]any), d["findings"].([]any), d["sources"].([]any)
	if len(uses) != 1 || len(findings) != 1 || len(sources) != 1 || d["owner"].(map[string]any)["name"] != "Payments" {
		t.Fatalf("asset detail: %v", d)
	}
	ev := uses[0].(map[string]any)["evidence"].([]any)[0].(map[string]any)
	if ev["source"] != "external.tls" || ev["excerpt"].(map[string]any)["group"] != "X25519" {
		t.Errorf("evidence: %v", ev)
	}
	a.want(400, "invalid")(a.call("GET", "/api/v1/assets/shop", nil))
	a.want(404, "not_found")(a.call("GET", "/api/v1/assets/"+uuid.NewString(), nil))

	// Update: owner by name (created on first use), secrecy years, clearing.
	d = a.want(200, "")(a.call("PATCH", path, map[string]any{"owner": " Platform ", "secrecy_years": 25}))
	if d["owner"].(map[string]any)["name"] != "Platform" || d["secrecy_years"] != float64(25) {
		t.Fatalf("updated asset: %v", d)
	}
	d = a.want(200, "")(a.call("PATCH", path, map[string]any{"owner": "Payments"}))
	if d["owner"].(map[string]any)["id"] != s.owner.ID.String() || d["secrecy_years"] != float64(25) {
		t.Errorf("an existing owner was not reused, or secrecy changed: %v", d)
	}
	d = a.want(200, "")(a.call("PATCH", path, `{"secrecy_years":0}`))
	if d["secrecy_years"] != float64(0) {
		t.Errorf("zero secrecy years: %v", d)
	}
	d = a.want(200, "")(a.call("PATCH", path, `{"owner":null,"secrecy_years":null}`))
	if d["owner"] != nil || d["secrecy_years"] != nil {
		t.Errorf("cleared asset: %v", d)
	}
	// A re-scan keeps what the user set.
	a.want(200, "")(a.call("PATCH", path, map[string]any{"owner": "Platform", "secrecy_years": 7}))
	if _, err := a.store.UpsertAsset(context.Background(), a.org, model.Asset{
		Type: model.AssetEndpoint, Natural: s.shop.Natural, Name: s.shop.Name, Exposure: model.ExposureInternet,
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if d = a.want(200, "")(a.call("GET", path, nil)); d["owner"].(map[string]any)["name"] != "Platform" || d["secrecy_years"] != float64(7) {
		t.Errorf("a re-scan undid the update: %v", d)
	}
	for name, in := range map[string]any{
		"empty body":         `{}`,
		"negative secrecy":   `{"secrecy_years":-1}`,
		"fractional secrecy": `{"secrecy_years":2.5}`,
		"owner not a string": `{"owner":7}`,
		"unknown field":      `{"exposure":"internal"}`,
		"an array":           `[]`,
	} {
		t.Log(name)
		a.want(400, "invalid")(a.call("PATCH", path, in))
	}
	a.want(404, "not_found")(a.call("PATCH", "/api/v1/assets/"+uuid.NewString(), `{"owner":"x"}`))
}

func TestAPIFindings(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	other := a.seed(a.org, "other.example")

	list := func(query string) string {
		t.Helper()
		got := items(a.want(200, "")(a.call("GET", "/api/v1/findings"+query, nil)))
		var out []string
		for _, f := range got {
			out = append(out, f["asset"].(map[string]any)["name"].(string))
		}
		// Equal scores are ordered by id, which is random here.
		if !strings.Contains(query, "source=") {
			slices.Sort(out)
		}
		return strings.Join(out, ",")
	}
	src := "&source=" + s.source.String()
	for _, c := range []struct{ query, want string }{
		// Highest risk first by default.
		{"?limit=5" + src, "mail.example.com,shop.example.com,vpn.example.com"},
		{"?limit=5&sort=risk" + src, "vpn.example.com,shop.example.com,mail.example.com"},
		{"?limit=5&sort=-severity" + src, "mail.example.com,shop.example.com,vpn.example.com"},
		{"?limit=5&severity=high", "shop.example.com,shop.other.example"},
		{"?limit=5&wave=next", "vpn.example.com,vpn.other.example"},
		{"?limit=5&status=open&exposure=internal", "mail.example.com,mail.other.example"},
		{"?limit=5&status=accepted", ""},
		{"?limit=5&purpose=signature", "vpn.example.com,vpn.other.example"},
		{"?limit=5&owner=" + s.owner.ID.String(), "shop.example.com,shop.other.example"},
		{"?limit=5&q=legacy-version", "mail.example.com,mail.other.example"},
		{"?limit=5&q=VPN.other", "vpn.other.example"},
		{"?limit=5&severity=critical&wave=now&source=" + other.source.String(), "mail.other.example"},
	} {
		if got := list(c.query); got != c.want {
			t.Errorf("findings%s: %s, want %s", c.query, got, c.want)
		}
	}
	// Paging through equal scores loses and repeats nothing.
	seen := map[string]int{}
	query := ""
	for range 4 {
		body := a.want(200, "")(a.call("GET", "/api/v1/findings"+query, nil))
		for _, f := range items(body) {
			seen[f["id"].(string)]++
		}
		next, _ := body["next_cursor"].(string)
		if next == "" {
			break
		}
		query = "?cursor=" + url.QueryEscape(next)
	}
	if len(seen) != 6 {
		t.Errorf("paged through %d findings, want 6: %v", len(seen), seen)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("finding %s appeared %d times", id, n)
		}
	}
	for name, query := range map[string]string{
		"unknown status":   "?status=closed",
		"unknown severity": "?severity=urgent",
		"unknown wave":     "?wave=later",
		"unknown sort":     "?sort=name",
		"asset parameter":  "?type=endpoint",
	} {
		t.Log(name)
		a.want(400, "invalid")(a.call("GET", "/api/v1/findings"+query, nil))
	}

	// Accept.
	path := "/api/v1/findings/" + s.shopFinding.ID.String() + "/accept"
	until := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	for name, in := range map[string]any{
		"no note":            map[string]any{"note": "  ", "expires_at": until},
		"no expiry":          map[string]any{"note": "behind the WAF"},
		"expiry in the past": map[string]any{"note": "behind the WAF", "expires_at": time.Now().Add(-time.Hour)},
		"expiry not a time":  `{"note":"behind the WAF","expires_at":"next month"}`,
		"unknown field":      map[string]any{"note": "x", "expires_at": until, "status": "resolved"},
	} {
		t.Log(name)
		a.want(400, "invalid")(a.call("POST", path, in))
	}
	got := a.want(200, "")(a.call("POST", path, map[string]any{"note": " behind the WAF until Q3 ", "expires_at": until}))
	events := got["events"].([]any)
	last := events[len(events)-1].(map[string]any)
	if owner, _ := got["asset"].(map[string]any)["owner"].(map[string]any); owner["name"] != "Payments" {
		t.Errorf("accepted finding's asset has no owner: %v", got["asset"])
	}
	if got["status"] != "accepted" || got["accepted_until"] != until.Format(time.RFC3339) || got["asset"].(map[string]any)["name"] != "shop.example.com" ||
		last["kind"] != "accepted" || last["note"] != "behind the WAF until Q3" || last["actor_user_id"] != a.user.ID.String() {
		t.Fatalf("accepted finding: %v", got)
	}
	a.want(409, "conflict")(a.call("POST", path, map[string]any{"note": "again", "expires_at": until}))
	if got := list("?status=accepted"); got != "shop.example.com" {
		t.Errorf("accepted findings: %s", got)
	}
	a.want(404, "not_found")(a.call("POST", "/api/v1/findings/"+uuid.NewString()+"/accept", map[string]any{"note": "x", "expires_at": until}))
	a.want(400, "invalid")(a.call("POST", "/api/v1/findings/first/accept", map[string]any{"note": "x", "expires_at": until}))
}

// Done-when: a request for another organization's resource is a 404, the
// same answer as for one that does not exist, and lists never show it.
func TestAPIOtherOrganizationIs404(t *testing.T) {
	a := newAPI(t)
	mine := a.seed(a.org, "example.com")
	theirs := a.seed(uuid.New(), "rival.example")
	until := time.Now().Add(time.Hour)

	missing := a.want(404, "not_found")(a.call("GET", "/api/v1/assets/"+uuid.NewString(), nil))
	for _, c := range []struct {
		method, path string
		in           any
	}{
		{"GET", "/api/v1/sources/" + theirs.source.String(), nil},
		{"POST", "/api/v1/sources/" + theirs.source.String() + "/verify", nil},
		{"GET", "/api/v1/sources/" + theirs.source.String() + "/scans", nil},
		{"POST", "/api/v1/sources/" + theirs.source.String() + "/scans", nil},
		{"GET", "/api/v1/scans/" + theirs.run.String(), nil},
		{"GET", "/api/v1/assets/" + theirs.shop.ID.String(), nil},
		{"PATCH", "/api/v1/assets/" + theirs.shop.ID.String(), `{"owner":"Mine now"}`},
		{"POST", "/api/v1/findings/" + theirs.shopFinding.ID.String() + "/accept", map[string]any{"note": "x", "expires_at": until}},
	} {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			body := a.want(404, "not_found")(a.call(c.method, c.path, c.in))
			if errMessage(body) != errMessage(missing) {
				t.Errorf("another organization's row answers %q, a missing one %q", errMessage(body), errMessage(missing))
			}
		})
	}
	ctx := context.Background()
	if got, _ := a.store.Asset(ctx, theirs.shop.OrgID, theirs.shop.ID); got.OwnerID == nil || *got.OwnerID != theirs.owner.ID {
		t.Errorf("their asset was changed: %+v", got)
	}
	theirFindings, _ := a.store.Findings(ctx, theirs.shop.OrgID)
	for _, f := range theirFindings {
		if f.Status != model.FindingOpen {
			t.Errorf("their finding was changed: %+v", f)
		}
	}
	if runs, _ := a.store.ScanRuns(ctx, theirs.shop.OrgID, theirs.source); len(runs) != 1 {
		t.Errorf("a scan of their source was queued: %d runs", len(runs))
	}

	for _, path := range []string{"/api/v1/assets?limit=5", "/api/v1/findings?limit=5", "/api/v1/sources"} {
		body := a.want(200, "")(a.call("GET", path, nil))
		if raw, _ := json.Marshal(body); strings.Contains(string(raw), "rival.example") || len(items(body)) == 0 {
			t.Errorf("%s shows another organization's rows or none of mine: %s", path, raw)
		}
	}
	// Their ids as filters match nothing of mine.
	for _, path := range []string{
		"/api/v1/assets?source=" + theirs.source.String(), "/api/v1/findings?owner=" + theirs.owner.ID.String(),
	} {
		if list := items(a.want(200, "")(a.call("GET", path, nil))); len(list) != 0 {
			t.Errorf("%s: %v", path, list)
		}
	}
	_ = mine
}

func TestAPIErrorsAreJSON(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")

	// No session.
	body := a.want(401, "unauthenticated")(a.callAs("GET", "/api/v1/assets", nil, nil, false))
	if body["error"].(map[string]any)["request_id"] == "" {
		t.Errorf("no request id: %v", body)
	}
	// Also from a browser, which would be sent to the login form for a page.
	if res := a.get("/api/v1/assets", true); res.StatusCode != 401 || !strings.Contains(body2(t, res), `"unauthenticated"`) {
		t.Errorf("API read with Accept: text/html: status %d", res.StatusCode)
	}
	a.want(401, "unauthenticated")(a.callAs("POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "example.org"}, nil, true))
	// A session but no CSRF token: nothing changes.
	a.want(403, "forbidden")(a.callAs("PATCH", "/api/v1/assets/"+s.shop.ID.String(), `{"owner":"x"}`, a.session, false))
	a.want(403, "forbidden")(a.callAs("POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "example.org"}, a.session, false))
	if list, _ := a.store.Sources(context.Background(), a.org); len(list) != 1 {
		t.Errorf("a request without a CSRF token added a source: %d", len(list))
	}

	// Outside the spec: unknown path, wrong content type, oversized body.
	get := func(method, path, contentType, in string) (*http.Response, string) {
		req := httptest.NewRequest(method, path, strings.NewReader(in))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		token, ck := a.form()
		req.Header.Set(httpapi.CSRFHeader, token)
		req.AddCookie(requestCookie(ck.Name, ck.Value))
		req.AddCookie(requestCookie(a.session.Name, a.session.Value))
		res := a.do(req)
		return res, body2(t, res)
	}
	for _, c := range []struct {
		name, method, path, contentType, in string
		status                              int
		code                                string
	}{
		{"unknown path", "GET", "/api/v1/nothing", "", "", 404, "not_found"},
		{"form body", "POST", "/api/v1/sources", "application/x-www-form-urlencoded", "kind=domain&ref=example.org", 400, "invalid"},
		{"oversized body", "POST", "/api/v1/sources", "application/json", `{"kind":"domain","ref":"` + strings.Repeat("a", 5000) + `"}`, 413, "invalid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, text := get(c.method, c.path, c.contentType, c.in)
			var e struct {
				Error struct{ Code, Message string }
			}
			if err := json.Unmarshal([]byte(text), &e); err != nil || res.StatusCode != c.status || e.Error.Code != c.code || e.Error.Message == "" {
				t.Errorf("status %d, body %s", res.StatusCode, text)
			}
		})
	}
	// A page outside the API still answers in plain text.
	if res := a.do(httptest.NewRequest("GET", "/nothing", nil)); strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		t.Error("a 404 outside /api/ is JSON")
	}
}

func body2(t *testing.T, res *http.Response) string {
	t.Helper()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type brokenInventory struct{ httpapi.InventoryService }

func (brokenInventory) Assets(context.Context, uuid.UUID, service.AssetFilter, service.Page) ([]service.AssetItem, string, error) {
	return nil, "", errors.New("pq: password authentication failed for user cryptomap")
}

func TestAPIInternalErrorHidesTheCause(t *testing.T) {
	a := newAPI(t)
	inner := newApp(t, func(o *httpapi.Options) {
		o.App = (&httpapi.API{Inventory: brokenInventory{}, Logger: o.Logger}).Routes
	})
	a.app = inner
	a.session = inner.signIn()
	body := a.want(500, "internal")(a.call("GET", "/api/v1/assets", nil))
	if msg := errMessage(body); strings.Contains(msg, "password") {
		t.Errorf("the cause leaked: %q", msg)
	}
	if !strings.Contains(inner.logs.String(), "password authentication failed") {
		t.Error("the cause was not logged")
	}
}

// Done-when: contract tests pass for every endpoint. This fails when the
// spec gains an operation that no test above called.
func TestAPIEveryOperationIsContractTested(t *testing.T) {
	doc, _ := loadSpec(t)
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	until := time.Now().Add(time.Hour)
	a.dns["new.example"] = nil
	src := a.want(201, "")(a.call("POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "new.example"}))
	a.call("GET", "/api/v1/summary", nil)
	a.call("GET", "/api/v1/sources", nil)
	a.call("GET", "/api/v1/sources/"+s.source.String(), nil)
	a.call("POST", "/api/v1/sources/"+src["id"].(string)+"/verify", nil)
	a.call("GET", "/api/v1/sources/"+s.source.String()+"/scans", nil)
	scan := a.want(202, "")(a.call("POST", "/api/v1/sources/"+s.source.String()+"/scans", nil))
	a.call("GET", "/api/v1/scans/"+scan["id"].(string), nil)
	a.want(201, "")(a.call("POST", "/api/v1/scans", map[string]any{
		"kind": "domain", "ref": "pushed.example", "started_at": until, "probed": 0, "observations": []any{},
	}))
	a.call("GET", "/api/v1/assets", nil)
	a.call("GET", "/api/v1/assets/"+s.shop.ID.String(), nil)
	a.call("PATCH", "/api/v1/assets/"+s.shop.ID.String(), `{"secrecy_years":5}`)
	a.call("GET", "/api/v1/findings", nil)
	a.call("POST", "/api/v1/findings/"+s.shopFinding.ID.String()+"/accept", map[string]any{"note": "x", "expires_at": until})

	for _, path := range []string{httpapi.ExportCBOMPath, httpapi.ExportJSONPath, httpapi.ExportCSVPath} {
		a.exchange("GET", path, nil, a.session, false)
	}

	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			if !a.seen[op.OperationID] {
				t.Errorf("%s %s (%s) has no contract test", method, path, op.OperationID)
			}
		}
	}
}

// An AWS account and a GitHub organization are added and scanned through the
// API; what was given to reach them never comes back.
func TestAPIConnectedSources(t *testing.T) {
	a := newAPI(t)
	const role = "arn:aws:iam::123456789012:role/cryptomap-readonly"

	for name, in := range map[string]map[string]any{
		"aws":  {"kind": "aws", "ref": "123456789012", "role_arn": role, "external_id": "s3cret-ext", "display_name": "Production"},
		"repo": {"kind": "repo", "ref": "https://github.com/acme", "token": "ghp_s3cret"},
	} {
		res, raw := a.exchange("POST", "/api/v1/sources", in, a.session, true)
		if res.StatusCode != 201 {
			t.Fatalf("%s: %d %s", name, res.StatusCode, raw)
		}
		for _, secret := range []string{"s3cret-ext", "ghp_s3cret", role} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s: the answer holds %q: %s", name, secret, raw)
			}
		}
		var src map[string]any
		if err := json.Unmarshal(raw, &src); err != nil {
			t.Fatal(err)
		}
		id := src["id"].(string)
		if src["kind"] != in["kind"] || src["verified"] != false || src["verification"] != nil || res.Header.Get("Location") != "/api/v1/sources/"+id {
			t.Errorf("%s: new source %v", name, src)
		}
		a.want(409, "conflict")(a.call("POST", "/api/v1/sources", in))
		// No DNS record is asked for: the scan is queued at once.
		scan := a.want(202, "")(a.call("POST", "/api/v1/sources/"+id+"/scans", nil))
		if scan["status"] != "queued" || scan["source_id"] != id {
			t.Errorf("%s: queued scan %v", name, scan)
		}
		// Verifying is for domains.
		a.want(400, "invalid")(a.call("POST", "/api/v1/sources/"+id+"/verify", nil))
		if _, raw := a.exchange("GET", "/api/v1/sources/"+id, nil, a.session, false); strings.Contains(string(raw), "s3cret") {
			t.Errorf("%s: the source holds a secret: %s", name, raw)
		}
	}
	if list := items(a.want(200, "")(a.call("GET", "/api/v1/sources", nil))); names(list, "ref") != "123456789012,github.com/acme" &&
		names(list, "ref") != "github.com/acme,123456789012" {
		t.Errorf("sources: %v", list)
	}
	if strings.Contains(a.logs.String(), "s3cret") {
		t.Error("a credential was logged")
	}
}
