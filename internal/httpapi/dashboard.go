package httpapi

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	awspolicy "github.com/Parag08/cryptomap/deploy/aws"
	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/web"
)

// DashboardSources is what the pages need from service.Sources.
type DashboardSources interface {
	SourceService
	LastScan(ctx context.Context, orgID uuid.UUID) (model.ScanRun, bool, error)
	// FileCheck reports whether a domain can be verified by a file.
	FileCheck() bool
}

// DashboardInventory is what the pages need from service.Inventory.
type DashboardInventory interface {
	InventoryService
	Finding(ctx context.Context, orgID, findingID uuid.UUID) (service.FindingDetail, error)
	Roadmap(ctx context.Context, orgID uuid.UUID) (service.Roadmap, error)
	Owners(ctx context.Context, orgID uuid.UUID) ([]model.Owner, error)
}

// Dashboard serves the HTML pages. Like the API it calls the use cases and
// never a store, so both show the same data.
type Dashboard struct {
	Sources   DashboardSources
	Inventory DashboardInventory
	Readiness ReadinessService
	// Tokens is optional: without it there is no Settings page to manage
	// API tokens on.
	Tokens TokenService
	Logger *slog.Logger
	Now    func() time.Time
}

// TokenService manages the organization's API tokens (service.Auth).
type TokenService interface {
	CreateToken(ctx context.Context, by auth.Identity, name string, scopes []string, expiresAt *time.Time) (string, auth.APIToken, error)
	Tokens(ctx context.Context, orgID uuid.UUID) ([]auth.APIToken, error)
	RevokeToken(ctx context.Context, by auth.Identity, id uuid.UUID) error
}

// Dashboard paths.
const (
	sourcesPath = "/sources"
	// awsPolicyPath has two segments under /sources, so it is no source id.
	awsPolicyPath = "/sources/aws/readonly-policy.json"
	findingsPath  = "/findings"
	assetsPath    = "/assets"
	roadmapPath   = "/roadmap"
	exportsPath   = "/exports"
	settingsPath  = "/settings"
)

// Routes registers the pages. The router it is given already requires a
// session and a CSRF token. It replaces the empty pages the server
// registers for the same paths.
func (d *Dashboard) Routes(r chi.Router) {
	r.Get(sourcesPath, d.sources)
	r.Post(sourcesPath, d.addSource)
	r.Get(awsPolicyPath, d.awsPolicy)
	r.Get(sourcesPath+"/{id}", d.source)
	r.Post(sourcesPath+"/{id}/verify", d.verifySource)
	r.Post(sourcesPath+"/{id}/scans", d.startScan)
	r.Get(findingsPath, d.findings)
	r.Get(findingsPath+"/{id}", d.finding)
	r.Post(findingsPath+"/{id}/accept", d.acceptFinding)
	r.Get(assetsPath, d.assets)
	r.Get(assetsPath+"/{id}", d.asset)
	r.Post(assetsPath+"/{id}", d.updateAsset)
	r.Get(roadmapPath, d.roadmap)
	r.Get(exportsPath, d.exports)
	if d.Tokens != nil {
		r.Get(settingsPath, d.settings)
		r.Post(settingsPath+"/tokens", d.createToken)
		r.Post(settingsPath+"/tokens/{id}/revoke", d.revokeToken)
	}
}

// shell builds the frame of a page. A failure to read the last scan only
// costs the top bar its timestamp.
func (d *Dashboard) shell(r *http.Request, path, title string) (web.ShellView, auth.Identity) {
	id, _ := auth.FromContext(r.Context()) // set by requireSession
	v := web.ShellView{
		CSRFField: CSRFField, CSRFToken: CSRFToken(r.Context()),
		OrgName: id.OrgName, UserEmail: id.Email, Pages: web.Pages(), Current: web.PageAt(path), Title: title,
	}
	if run, ok, err := d.Sources.LastScan(r.Context(), id.OrgID); err != nil {
		d.Logger.WarnContext(r.Context(), "last scan", "error", err.Error(), "request_id", RequestID(r.Context()))
	} else if ok {
		v.LastScan = &run.CreatedAt
	}
	return v, id
}

func (d *Dashboard) render(w http.ResponseWriter, r *http.Request, status int, page templ.Component) {
	render(w, r, d.Logger, status, page)
}

// userError turns a use-case error into the status and the sentence shown on
// the page. ok is false for an error the user cannot act on, which fail has
// then already answered.
func (d *Dashboard) userError(w http.ResponseWriter, r *http.Request, err error) (status int, text string, ok bool) {
	switch {
	case errors.Is(err, service.ErrNotVerified):
		return http.StatusForbidden, sentence("Ownership is not verified: " + message(err, service.ErrNotVerified)), true
	case errors.Is(err, store.ErrInvalid):
		return http.StatusBadRequest, sentence(message(err, store.ErrInvalid)), true
	case errors.Is(err, store.ErrConflict):
		return http.StatusConflict, "That conflicts with the current state. Reload the page and try again.", true
	case errors.Is(err, service.ErrLookup):
		d.Logger.WarnContext(r.Context(), "dashboard upstream", "error", err.Error(), "request_id", RequestID(r.Context()))
		return http.StatusBadGateway, "The DNS lookup failed. Try again in a moment.", true
	case errors.Is(err, store.ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	default:
		d.Logger.ErrorContext(r.Context(), "dashboard", "error", err.Error(), "request_id", RequestID(r.Context()))
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
	return 0, "", false
}

// sentence capitalizes a message and ends it with a full stop.
func sentence(s string) string {
	if s == "" {
		return s
	}
	runes := []rune(s)
	out := strings.ToUpper(string(runes[:1])) + string(runes[1:])
	if !strings.HasSuffix(out, ".") && !strings.HasSuffix(out, ")") {
		out += "."
	}
	return out
}

// pageID reads the {id} of the route. An id that is not a UUID names
// nothing, so it is a 404.
func pageID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return uuid.Nil, false
	}
	return id, true
}

// seeOther sends the browser to a page after a form changed something, so a
// reload does not post the form again.
func seeOther(w http.ResponseWriter, r *http.Request, path, notice string) {
	if notice != "" {
		path += "?done=" + url.QueryEscape(notice)
	}
	w.Header().Set("Cache-Control", "no-store")
	// Every caller builds path from a fixed prefix and a parsed UUID.
	http.Redirect(w, r, path, http.StatusSeeOther) // #nosec G710 -- not taken from the request
}

// notices are the confirmations a redirect can ask the next page to show.
// Only these keys are honoured, so a link cannot put its own text on a page.
var notices = map[string]string{
	"added":     "Domain added. Publish the TXT record below, then verify.",
	"connected": "Source added. You can scan it now.",
	"revoked":   "Token revoked. Requests that use it are refused from now on.",
	"verified":  "Ownership verified. You can scan this domain now.",
	"queued":    "Scan queued. Reload this page to follow it.",
	"saved":     "Saved. Risk scores change at the next scan.",
}

func notice(r *http.Request) string { return notices[r.URL.Query().Get("done")] }

func (d *Dashboard) sources(w http.ResponseWriter, r *http.Request) {
	d.sourcesPage(w, r, http.StatusOK, web.SourceForm{})
}

// sourcesPage shows the Sources page; form is what was typed into a refused
// form, with the reason. Secrets (external id, token) are never shown again.
func (d *Dashboard) sourcesPage(w http.ResponseWriter, r *http.Request, status int, form web.SourceForm) {
	shell, id := d.shell(r, sourcesPath, "")
	sources, err := d.Sources.List(r.Context(), id.OrgID)
	if err != nil {
		d.userError(w, r, err)
		return
	}
	v := web.SourcesView{Shell: shell, Form: form, PolicyURL: awsPolicyPath}
	for _, s := range sources {
		row := web.SourceRow{Source: s}
		runs, err := d.Sources.Scans(r.Context(), id.OrgID, s.ID)
		if err != nil {
			d.userError(w, r, err)
			return
		}
		if len(runs) > 0 {
			row.Last = &runs[0] // newest first
		}
		v.Sources = append(v.Sources, row)
	}
	d.render(w, r, status, web.Sources(v))
}

func (d *Dashboard) addSource(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.FromContext(r.Context())
	form := web.SourceForm{
		Kind: r.PostFormValue("kind"), Ref: r.PostFormValue("ref"), Name: r.PostFormValue("name"),
		RoleARN: r.PostFormValue("role_arn"),
	}
	var (
		src  model.Source
		err  error
		done = "added"
	)
	switch form.Kind {
	case service.KindDomain:
		src, err = d.Sources.CreateDomain(r.Context(), id.OrgID, form.Ref, form.Name)
	case service.KindAWS:
		src, err = d.Sources.CreateAWS(r.Context(), id.OrgID, form.Ref, form.RoleARN, r.PostFormValue("external_id"), form.Name)
		done = "connected"
	case service.KindRepo:
		src, err = d.Sources.CreateGitHub(r.Context(), id.OrgID, form.Ref, r.PostFormValue("token"), form.Name)
		done = "connected"
	default:
		form.Kind, form.Error = service.KindDomain, "Choose what to add: a domain, an AWS account or a GitHub organization."
		d.sourcesPage(w, r, http.StatusBadRequest, form)
		return
	}
	if errors.Is(err, store.ErrConflict) {
		form.Error = "That is already one of your sources."
		d.sourcesPage(w, r, http.StatusConflict, form)
		return
	}
	if err != nil {
		if status, text, ok := d.userError(w, r, err); ok {
			form.Error = text
			d.sourcesPage(w, r, status, form)
		}
		return
	}
	seeOther(w, r, sourcesPath+"/"+src.ID.String(), done)
}

// awsPolicy serves the IAM policy to attach to the role Cryptomap assumes.
func (d *Dashboard) awsPolicy(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="cryptomap-readonly-policy.json"`)
	_, _ = w.Write(awspolicy.ReadOnly)
}

func (d *Dashboard) source(w http.ResponseWriter, r *http.Request) {
	if sourceID, ok := pageID(w, r); ok {
		d.sourcePage(w, r, sourceID, http.StatusOK, "")
	}
}

func (d *Dashboard) sourcePage(w http.ResponseWriter, r *http.Request, sourceID uuid.UUID, status int, errText string) {
	id, _ := auth.FromContext(r.Context())
	src, err := d.Sources.Get(r.Context(), id.OrgID, sourceID)
	if err != nil {
		d.userError(w, r, err)
		return
	}
	runs, err := d.Sources.Scans(r.Context(), id.OrgID, sourceID)
	if err != nil {
		d.userError(w, r, err)
		return
	}
	shell, _ := d.shell(r, sourcesPath, src.DisplayName)
	v := web.SourceView{Shell: shell, Source: src, Record: service.VerifyRecord(src), Runs: runs, Error: errText}
	if d.Sources.FileCheck() {
		v.FileURL = service.VerifyFileURL(src)
	}
	if errText == "" {
		v.Notice = notice(r)
	}
	d.render(w, r, status, web.Source(v))
}

// sourceAction runs a form's action on a source and then shows the source
// again: with a confirmation after a redirect, or with the error in place.
func (d *Dashboard) sourceAction(w http.ResponseWriter, r *http.Request, done string, act func(orgID, sourceID uuid.UUID) error) {
	sourceID, ok := pageID(w, r)
	if !ok {
		return
	}
	id, _ := auth.FromContext(r.Context())
	if err := act(id.OrgID, sourceID); err != nil {
		if status, text, ok := d.userError(w, r, err); ok {
			d.sourcePage(w, r, sourceID, status, text)
		}
		return
	}
	seeOther(w, r, sourcesPath+"/"+sourceID.String(), done)
}

func (d *Dashboard) verifySource(w http.ResponseWriter, r *http.Request) {
	d.sourceAction(w, r, "verified", func(orgID, sourceID uuid.UUID) error {
		_, err := d.Sources.Verify(r.Context(), orgID, sourceID)
		return err
	})
}

func (d *Dashboard) startScan(w http.ResponseWriter, r *http.Request) {
	d.sourceAction(w, r, "queued", func(orgID, sourceID uuid.UUID) error {
		_, err := d.Sources.StartScan(r.Context(), orgID, sourceID)
		return err
	})
}

// listParams reads the filters shared by the asset and finding tables. A
// filter typed into the address bar is the user's to fix: a bad one is
// store.ErrInvalid, shown above an empty table.
func listParams(q url.Values) (service.Filter, service.Page, error) {
	f := service.Filter{
		Exposure: model.Exposure(q.Get("exposure")), Purpose: model.Purpose(q.Get("purpose")),
		Q: q.Get("q"), Sort: q.Get("sort"),
	}
	for name, into := range map[string]*uuid.UUID{"source": &f.Source, "owner": &f.Owner} {
		if raw := q.Get(name); raw != "" {
			id, err := uuid.Parse(raw)
			if err != nil {
				return f, service.Page{}, fmt.Errorf("%w: the %s filter is not one of the choices", store.ErrInvalid, name)
			}
			*into = id
		}
	}
	return f, service.Page{Cursor: q.Get("cursor")}, nil
}

// options lists the sources and owners a table can be filtered by.
func (d *Dashboard) options(ctx context.Context, orgID uuid.UUID) (sources, owners []web.Option, err error) {
	srcs, err := d.Sources.List(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range srcs {
		sources = append(sources, web.Option{Value: s.ID.String(), Label: s.DisplayName})
	}
	own, err := d.Inventory.Owners(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}
	for _, o := range own {
		owners = append(owners, web.Option{Value: o.ID.String(), Label: o.Name})
	}
	return sources, owners, nil
}

// isPartial reports whether htmx asked for the table alone. A history
// restore wants the whole page: htmx keeps no snapshots (they would outlive
// the session), so Back asks the server again.
func isPartial(r *http.Request) bool {
	return r.Header.Get("HX-Request") == "true" && r.Header.Get("HX-Boosted") == "" &&
		r.Header.Get("HX-History-Restore-Request") == ""
}

func (d *Dashboard) findings(w http.ResponseWriter, r *http.Request) {
	shell, id := d.shell(r, findingsPath, "")
	q := r.URL.Query()
	// The page opens on what needs work; "all" lifts the status filter.
	if !q.Has("status") {
		q.Set("status", string(model.FindingOpen))
	}
	v := web.FindingsView{Shell: shell, List: web.List{Path: findingsPath, Query: q}, Sort: q.Get("sort")}
	status := http.StatusOK

	base, page, err := listParams(q)
	if err == nil {
		f := service.FindingFilter{
			Filter: base, Severity: model.Severity(q.Get("severity")), Wave: model.Wave(q.Get("wave")),
		}
		if s := q.Get("status"); s != "all" {
			f.Status = model.FindingStatus(s)
		}
		v.Items, v.List.Next, err = d.Inventory.Findings(r.Context(), id.OrgID, f, page)
	}
	if err != nil {
		var ok bool
		if status, v.List.Error, ok = d.userError(w, r, err); !ok {
			return
		}
	}
	if isPartial(r) {
		d.render(w, r, status, web.FindingsTable(v))
		return
	}
	if v.Sources, v.Owners, err = d.options(r.Context(), id.OrgID); err != nil {
		d.userError(w, r, err)
		return
	}
	d.render(w, r, status, web.Findings(v))
}

func (d *Dashboard) assets(w http.ResponseWriter, r *http.Request) {
	shell, id := d.shell(r, assetsPath, "")
	q := r.URL.Query()
	v := web.AssetsView{Shell: shell, List: web.List{Path: assetsPath, Query: q}, Sort: q.Get("sort")}
	status := http.StatusOK

	base, page, err := listParams(q)
	if err == nil {
		v.Items, v.List.Next, err = d.Inventory.Assets(r.Context(), id.OrgID,
			service.AssetFilter{Filter: base, Type: model.AssetType(q.Get("type"))}, page)
	}
	if err != nil {
		var ok bool
		if status, v.List.Error, ok = d.userError(w, r, err); !ok {
			return
		}
	}
	if isPartial(r) {
		d.render(w, r, status, web.AssetsTable(v))
		return
	}
	if v.Sources, v.Owners, err = d.options(r.Context(), id.OrgID); err != nil {
		d.userError(w, r, err)
		return
	}
	d.render(w, r, status, web.Assets(v))
}

func (d *Dashboard) finding(w http.ResponseWriter, r *http.Request) {
	findingID, ok := pageID(w, r)
	if !ok {
		return
	}
	id, _ := auth.FromContext(r.Context())
	detail, err := d.Inventory.Finding(r.Context(), id.OrgID, findingID)
	if err != nil {
		d.userError(w, r, err)
		return
	}
	d.findingPage(w, r, http.StatusOK, detail, "", "", "")
}

func (d *Dashboard) findingPage(w http.ResponseWriter, r *http.Request, status int, detail service.FindingDetail, note, expires, errText string) {
	shell, _ := d.shell(r, findingsPath, detail.Finding.Title)
	d.render(w, r, status, web.Finding(web.FindingView{
		Shell: shell, Detail: detail, Note: note, Expires: expires, Error: errText,
		// An acceptance lasts through its last day, so today is allowed.
		MinDate: d.Now().UTC().Format(time.DateOnly),
	}))
}

func (d *Dashboard) acceptFinding(w http.ResponseWriter, r *http.Request) {
	findingID, ok := pageID(w, r)
	if !ok {
		return
	}
	id, _ := auth.FromContext(r.Context())
	note, expires := r.PostFormValue("note"), r.PostFormValue("expires")

	// The acceptance lasts through the day the user picked, in UTC.
	var err error
	until, parseErr := time.Parse(time.DateOnly, expires)
	if parseErr != nil {
		err = errors.Join(store.ErrInvalid, errors.New("date"))
	} else {
		_, err = d.Inventory.AcceptFinding(r.Context(), id.OrgID, findingID, id.UserID, note, until.AddDate(0, 0, 1).Add(-time.Second))
	}
	if err == nil {
		seeOther(w, r, findingsPath+"/"+findingID.String(), "")
		return
	}
	// Show the form again with what was typed and why it was refused.
	detail, getErr := d.Inventory.Finding(r.Context(), id.OrgID, findingID)
	if getErr != nil {
		d.userError(w, r, getErr)
		return
	}
	var (
		status int
		text   string
	)
	switch {
	case parseErr != nil:
		status, text = http.StatusBadRequest, "Pick the date the acceptance ends."
	case errors.Is(err, store.ErrConflict):
		status, text = http.StatusConflict, "Only an open finding can be accepted."
	default:
		if status, text, ok = d.userError(w, r, err); !ok {
			return
		}
	}
	d.findingPage(w, r, status, detail, note, expires, text)
}

func (d *Dashboard) asset(w http.ResponseWriter, r *http.Request) {
	assetID, ok := pageID(w, r)
	if !ok {
		return
	}
	id, _ := auth.FromContext(r.Context())
	detail, err := d.Inventory.Asset(r.Context(), id.OrgID, assetID)
	if err != nil {
		d.userError(w, r, err)
		return
	}
	d.assetPage(w, r, http.StatusOK, detail, nil, "")
}

func (d *Dashboard) assetPage(w http.ResponseWriter, r *http.Request, status int, detail service.AssetDetail, edit *web.AssetEdit, errText string) {
	shell, id := d.shell(r, assetsPath, cmp.Or(detail.Asset.Name, detail.Asset.Natural))
	sources, err := d.Sources.List(r.Context(), id.OrgID)
	if err != nil {
		d.userError(w, r, err)
		return
	}
	v := web.AssetView{Shell: shell, Detail: detail, Sources: map[uuid.UUID]model.Source{}, Edit: edit, Error: errText}
	for _, s := range sources {
		v.Sources[s.ID] = s
	}
	if errText == "" {
		v.Notice = notice(r)
	}
	d.render(w, r, status, web.Asset(v))
}

// updateAsset saves the owner and the secrecy lifetime together: the form
// always sends both, and an empty field clears its value.
func (d *Dashboard) updateAsset(w http.ResponseWriter, r *http.Request) {
	assetID, ok := pageID(w, r)
	if !ok {
		return
	}
	id, _ := auth.FromContext(r.Context())
	edit := &web.AssetEdit{Owner: r.PostFormValue("owner"), SecrecyYears: strings.TrimSpace(r.PostFormValue("secrecy_years"))}
	u := service.AssetUpdate{Owner: &edit.Owner}

	var err error
	badNumber := false
	if edit.SecrecyYears == "" {
		u.ClearSecrecy = true
	} else if n, ok := wholeYears(edit.SecrecyYears); ok {
		u.SecrecyYears = &n
	} else {
		badNumber = true
	}
	if !badNumber {
		if _, err = d.Inventory.UpdateAsset(r.Context(), id.OrgID, assetID, u); err == nil {
			seeOther(w, r, assetsPath+"/"+assetID.String(), "saved")
			return
		}
	}
	// Show the form again with what was typed and why it was refused.
	detail, getErr := d.Inventory.Asset(r.Context(), id.OrgID, assetID)
	if getErr != nil {
		d.userError(w, r, getErr)
		return
	}
	if badNumber {
		d.assetPage(w, r, http.StatusBadRequest, detail, edit, "The secrecy lifetime must be a whole number of years.")
		return
	}
	if status, text, ok := d.userError(w, r, err); ok {
		d.assetPage(w, r, status, detail, edit, text)
	}
}

// wholeYears reads a number of years. A number field accepts "25.0" for a
// step of one, so a decimal with nothing after the point counts as whole.
// The range is left to the use case, within what the column can hold, so
// any value the API saved can be sent back by the form.
func wholeYears(s string) (int, bool) {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f != math.Trunc(f) || math.Abs(f) > math.MaxInt32 {
		return 0, false
	}
	return int(f), true
}

// Overview is the page at "/" for a signed-in user. The server registers it
// (Options.Home), because the same path shows visitors the public homepage.
func (d *Dashboard) Overview(w http.ResponseWriter, r *http.Request) {
	shell, id := d.shell(r, homePath, "")
	sum, err := d.Readiness.Summary(r.Context(), id.OrgID)
	if err != nil {
		d.userError(w, r, err)
		return
	}
	d.render(w, r, http.StatusOK, web.Overview(web.OverviewView{Shell: shell, Summary: sum}))
}

func (d *Dashboard) exports(w http.ResponseWriter, r *http.Request) {
	shell, id := d.shell(r, exportsPath, "")
	sum, err := d.Readiness.Summary(r.Context(), id.OrgID)
	if err != nil {
		d.userError(w, r, err)
		return
	}
	v := web.ExportsView{Shell: shell, Assets: sum.Assets, CBOM: ExportCBOMPath, JSON: ExportJSONPath, CSV: ExportCSVPath}
	if n := len(sum.Trend); n > 0 {
		v.AsOf = &sum.Trend[n-1].At
	}
	d.render(w, r, http.StatusOK, web.Exports(v))
}

func (d *Dashboard) roadmap(w http.ResponseWriter, r *http.Request) {
	shell, id := d.shell(r, roadmapPath, "")
	rm, err := d.Inventory.Roadmap(r.Context(), id.OrgID)
	if err != nil {
		d.userError(w, r, err)
		return
	}
	d.render(w, r, http.StatusOK, web.Roadmap(web.RoadmapView{Shell: shell, Roadmap: rm}))
}

// --- settings ---

func (d *Dashboard) settings(w http.ResponseWriter, r *http.Request) {
	d.settingsPage(w, r, http.StatusOK, web.TokenForm{})
}

// settingsPage shows the Settings page; form is what was typed into a
// refused form with the reason, or the token that was just created.
func (d *Dashboard) settingsPage(w http.ResponseWriter, r *http.Request, status int, form web.TokenForm) {
	shell, id := d.shell(r, settingsPath, "")
	tokens, err := d.Tokens.Tokens(r.Context(), id.OrgID)
	if err != nil {
		d.userError(w, r, err)
		return
	}
	now := d.Now()
	v := web.SettingsView{
		Shell: shell, Form: form, Tokens: tokens, Now: now, Notice: notice(r),
		MinDate: now.UTC().AddDate(0, 0, 1).Format(time.DateOnly),
	}
	for _, s := range auth.Scopes() {
		v.Scopes = append(v.Scopes, web.ScopeOption{Scope: s, Checked: slices.Contains(form.Scopes, s)})
	}
	// The page may hold a token: never cached.
	w.Header().Set("Cache-Control", "no-store")
	d.render(w, r, status, web.Settings(v))
}

func (d *Dashboard) createToken(w http.ResponseWriter, r *http.Request) {
	id, _ := auth.FromContext(r.Context())
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	form := web.TokenForm{Name: r.PostFormValue("name"), Scopes: r.PostForm["scope"], Expires: r.PostFormValue("expires")}
	refuse := func(text string) {
		form.Error = text
		d.settingsPage(w, r, http.StatusBadRequest, form)
	}
	// The token works through the day the user picked, in UTC.
	var expiresAt *time.Time
	if form.Expires != "" {
		day, err := time.Parse(time.DateOnly, form.Expires)
		if err != nil {
			refuse("Give the expiry as a date, or leave it empty for a token that does not expire.")
			return
		}
		end := day.AddDate(0, 0, 1).Add(-time.Second)
		expiresAt = &end
	}
	token, created, err := d.Tokens.CreateToken(r.Context(), id, form.Name, form.Scopes, expiresAt)
	var input service.InputError
	switch {
	case errors.As(err, &input):
		refuse(sentence(input.Error()))
	case err != nil:
		d.userError(w, r, err)
	default:
		// Shown in this response only: a redirect would put the token in a URL.
		d.settingsPage(w, r, http.StatusCreated, web.TokenForm{Created: token, CreatedName: created.Name})
	}
}

func (d *Dashboard) revokeToken(w http.ResponseWriter, r *http.Request) {
	tokenID, ok := pageID(w, r)
	if !ok {
		return
	}
	id, _ := auth.FromContext(r.Context())
	err := d.Tokens.RevokeToken(r.Context(), id, tokenID)
	switch {
	case errors.Is(err, service.ErrUnknownToken):
		http.Error(w, "not found", http.StatusNotFound)
	case err != nil:
		d.userError(w, r, err)
	default:
		seeOther(w, r, settingsPath, "revoked")
	}
}
