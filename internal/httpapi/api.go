package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/export"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store"
)

// apiPrefix is where the JSON API lives. Errors under it are JSON.
const apiPrefix = "/api/"

// SourceService is the sources use case (service.Sources).
type SourceService interface {
	CreateDomain(ctx context.Context, orgID uuid.UUID, domain, displayName string) (model.Source, error)
	CreateAWS(ctx context.Context, orgID uuid.UUID, account, roleARN, externalID, displayName string) (model.Source, error)
	CreateGitHub(ctx context.Context, orgID uuid.UUID, ref, token, displayName string) (model.Source, error)
	List(ctx context.Context, orgID uuid.UUID) ([]model.Source, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (model.Source, error)
	Verify(ctx context.Context, orgID, id uuid.UUID) (model.Source, error)
	StartScan(ctx context.Context, orgID, id uuid.UUID) (model.ScanRun, error)
	Scan(ctx context.Context, orgID, runID uuid.UUID) (model.ScanRun, error)
	Scans(ctx context.Context, orgID, sourceID uuid.UUID) ([]model.ScanRun, error)
}

// InventoryService is the assets and findings use case (service.Inventory).
type InventoryService interface {
	Assets(ctx context.Context, orgID uuid.UUID, f service.AssetFilter, p service.Page) ([]service.AssetItem, string, error)
	Asset(ctx context.Context, orgID, id uuid.UUID) (service.AssetDetail, error)
	UpdateAsset(ctx context.Context, orgID, id uuid.UUID, u service.AssetUpdate) (service.AssetDetail, error)
	Findings(ctx context.Context, orgID uuid.UUID, f service.FindingFilter, p service.Page) ([]service.FindingItem, string, error)
	AcceptFinding(ctx context.Context, orgID, findingID, actor uuid.UUID, note string, expiresAt time.Time) (service.FindingDetail, error)
}

// ReadinessService is the readiness scores use case (service.Readiness).
type ReadinessService interface {
	Summary(ctx context.Context, orgID uuid.UUID) (service.Summary, error)
	Estate(ctx context.Context, orgID uuid.UUID) (service.Estate, error)
}

// PushService stores scans that ran somewhere else (service.Pushes).
type PushService interface {
	Store(ctx context.Context, orgID uuid.UUID, in service.Push) (model.ScanRun, error)
}

// PushPath is where `cryptomap scan --push` sends a scan.
const PushPath = "/api/v1/scans"

// API is the JSON API (api/openapi.yaml). Handlers call the use cases and
// never a store.
type API struct {
	Sources   SourceService
	Inventory InventoryService
	Readiness ReadinessService
	// Pushes is optional: without it a pushed scan is answered 404.
	Pushes PushService
	// Algorithms describes algorithms for the CBOM export (classify.Registry).
	Algorithms export.Algorithms
	Logger     *slog.Logger
	Now        func() time.Time
}

// requireScope refuses an API token that does not hold the scope a request
// needs: push for storing a scan, read for GET, write for the rest. A
// session is not limited.
func requireScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope := auth.ScopeWrite
		switch {
		case r.Method == http.MethodPost && r.URL.Path == PushPath:
			scope = auth.ScopePush
		case safeMethod(r.Method):
			scope = auth.ScopeRead
		}
		if id, _ := auth.FromContext(r.Context()); !id.Can(scope) {
			writeError(w, r, http.StatusForbidden, codeForbidden, fmt.Sprintf("this API token does not have the %q scope", scope))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Routes registers the API. The router it is given already requires a
// session and a CSRF token, or an API token.
func (a *API) Routes(r chi.Router) {
	r.Route("/api/v1", func(r chi.Router) {
		r.Use(requireScope)
		if a.Pushes != nil {
			r.Post(PushPath[len("/api/v1"):], a.pushScan)
		}
		r.Get("/summary", a.summary)
		r.Get(ExportCBOMPath[len("/api/v1"):], a.export(a.cbom, "application/vnd.cyclonedx+json; version=1.6", "cbom", "cdx.json"))
		r.Get(ExportJSONPath[len("/api/v1"):], a.export(export.WriteJSON, "application/json; charset=utf-8", "findings", "json"))
		r.Get(ExportCSVPath[len("/api/v1"):], a.export(export.WriteCSV, "text/csv; charset=utf-8; header=present", "findings", "csv"))
		r.Get("/sources", a.listSources)
		r.Post("/sources", a.createSource)
		r.Get("/sources/{id}", a.getSource)
		r.Post("/sources/{id}/verify", a.verifySource)
		r.Get("/sources/{id}/scans", a.listScans)
		r.Post("/sources/{id}/scans", a.startScan)
		r.Get("/scans/{id}", a.getScan)
		r.Get("/assets", a.listAssets)
		r.Get("/assets/{id}", a.getAsset)
		r.Patch("/assets/{id}", a.updateAsset)
		r.Get("/findings", a.listFindings)
		r.Post("/findings/{id}/accept", a.acceptFinding)
	})
}

// Error codes of the API (api/openapi.yaml).
const (
	codeInvalid         = "invalid"
	codeUnauthenticated = "unauthenticated"
	codeForbidden       = "forbidden"
	codeNotVerified     = "not_verified"
	codeNotFound        = "not_found"
	codeConflict        = "conflict"
	codeUpstream        = "upstream"
	codeInternal        = "internal"
)

type errorBody struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id,omitempty"`
	} `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the client went away; nothing to do
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	var body errorBody
	body.Error.Code, body.Error.Message, body.Error.RequestID = code, message, RequestID(r.Context())
	writeJSON(w, status, body)
}

// fail answers an error as JSON under the API and as plain text elsewhere.
func fail(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	if strings.HasPrefix(r.URL.Path, apiPrefix) {
		writeError(w, r, status, code, message)
		return
	}
	http.Error(w, message, status)
}

// message is the part of an error a client may see: the text after the
// sentinel, which the use cases write for the user.
func message(err, sentinel error) string {
	text := err.Error()
	if i := strings.LastIndex(text, sentinel.Error()+": "); i >= 0 {
		return text[i+len(sentinel.Error())+2:]
	}
	return sentinel.Error()
}

// serviceError maps a use-case error to a response.
func (a *API) serviceError(w http.ResponseWriter, r *http.Request, err error) {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.Is(err, service.ErrNotVerified):
		writeError(w, r, http.StatusForbidden, codeNotVerified, "ownership is not verified: "+message(err, service.ErrNotVerified))
	case errors.Is(err, store.ErrNotFound):
		// The same answer for a missing row and another organization's.
		writeError(w, r, http.StatusNotFound, codeNotFound, "not found")
	case errors.Is(err, store.ErrInvalid):
		writeError(w, r, http.StatusBadRequest, codeInvalid, message(err, store.ErrInvalid))
	case errors.Is(err, store.ErrConflict):
		writeError(w, r, http.StatusConflict, codeConflict, "the request conflicts with the current state")
	case errors.Is(err, service.ErrLookup):
		a.Logger.WarnContext(r.Context(), "api upstream", "error", err.Error(), "request_id", RequestID(r.Context()))
		writeError(w, r, http.StatusBadGateway, codeUpstream, "the DNS lookup failed; try again")
	case errors.As(err, &tooLarge):
		writeError(w, r, http.StatusRequestEntityTooLarge, codeInvalid, "the request body is too large")
	default:
		a.Logger.ErrorContext(r.Context(), "api", "error", err.Error(), "request_id", RequestID(r.Context()))
		writeError(w, r, http.StatusInternalServerError, codeInternal, "internal server error")
	}
}

func conflict(w http.ResponseWriter, r *http.Request, msg string) {
	writeError(w, r, http.StatusConflict, codeConflict, msg)
}

// pathID reads the {id} of the route. It answers 400 itself when it is not a UUID.
func pathID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, codeInvalid, "the id in the path is not a UUID")
		return uuid.Nil, false
	}
	return id, true
}

// decode reads a JSON body into v, refusing unknown fields and trailing data.
func decode(r *http.Request, v any) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		return invalidf("Content-Type must be application/json")
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return invalidf("the body is not the JSON this endpoint takes: %v", err)
	}
	// Anything after the value, even a stray bracket, is refused.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return invalidf("the body holds more than one JSON value")
	}
	return nil
}

type invalidError struct{ msg string }

func (e invalidError) Error() string { return store.ErrInvalid.Error() + ": " + e.msg }
func (e invalidError) Unwrap() error { return store.ErrInvalid }

func invalidf(format string, args ...any) error {
	return invalidError{msg: strings.TrimSpace(sprintf(format, args...))}
}

func org(r *http.Request) auth.Identity {
	id, _ := auth.FromContext(r.Context())
	return id
}

// --- sources and scans ---

func (a *API) listSources(w http.ResponseWriter, r *http.Request) {
	sources, err := a.Sources.List(r.Context(), org(r).OrgID)
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	out := listJSON[sourceJSON]{Items: []sourceJSON{}}
	for _, s := range sources {
		out.Items = append(out.Items, toSourceJSON(s))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) createSource(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind        string `json:"kind"`
		Ref         string `json:"ref"`
		DisplayName string `json:"display_name"`
		RoleARN     string `json:"role_arn"`
		ExternalID  string `json:"external_id"`
		Token       string `json:"token"`
	}
	if err := decode(r, &in); err != nil {
		a.serviceError(w, r, err)
		return
	}
	var (
		src model.Source
		err error
	)
	orgID := org(r).OrgID
	// A field of another kind is refused, not dropped: a token sent with
	// kind "domain" would otherwise look stored.
	switch {
	case in.Kind == service.KindDomain && in.RoleARN+in.ExternalID+in.Token == "":
		src, err = a.Sources.CreateDomain(r.Context(), orgID, in.Ref, in.DisplayName)
	case in.Kind == service.KindAWS && in.Token == "":
		src, err = a.Sources.CreateAWS(r.Context(), orgID, in.Ref, in.RoleARN, in.ExternalID, in.DisplayName)
	case in.Kind == service.KindRepo && in.RoleARN+in.ExternalID == "":
		src, err = a.Sources.CreateGitHub(r.Context(), orgID, in.Ref, in.Token, in.DisplayName)
	case in.Kind == service.KindDomain, in.Kind == service.KindAWS, in.Kind == service.KindRepo:
		writeError(w, r, http.StatusBadRequest, codeInvalid,
			`role_arn and external_id go with kind "aws", token with kind "repo"`)
		return
	default:
		writeError(w, r, http.StatusBadRequest, codeInvalid, `kind must be "domain", "aws" or "repo"`)
		return
	}
	if errors.Is(err, store.ErrConflict) {
		conflict(w, r, "this is already one of your sources")
		return
	}
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/sources/"+src.ID.String())
	writeJSON(w, http.StatusCreated, toSourceJSON(src))
}

func (a *API) getSource(w http.ResponseWriter, r *http.Request) {
	a.source(w, r, a.Sources.Get)
}

func (a *API) verifySource(w http.ResponseWriter, r *http.Request) {
	a.source(w, r, a.Sources.Verify)
}

func (a *API) source(w http.ResponseWriter, r *http.Request, get func(context.Context, uuid.UUID, uuid.UUID) (model.Source, error)) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	src, err := get(r.Context(), org(r).OrgID, id)
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toSourceJSON(src))
}

func (a *API) listScans(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	runs, err := a.Sources.Scans(r.Context(), org(r).OrgID, id)
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	out := listJSON[scanJSON]{Items: []scanJSON{}}
	for _, run := range runs {
		out.Items = append(out.Items, toScanJSON(run))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) startScan(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	run, err := a.Sources.StartScan(r.Context(), org(r).OrgID, id)
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/scans/"+run.ID.String())
	writeJSON(w, http.StatusAccepted, toScanJSON(run))
}

// pushScan stores a scan that ran somewhere else. The server scores the
// observations itself; the answer is the finished run.
func (a *API) pushScan(w http.ResponseWriter, r *http.Request) {
	var in service.Push
	if err := decode(r, &in); err != nil {
		a.serviceError(w, r, err)
		return
	}
	run, err := a.Pushes.Store(r.Context(), org(r).OrgID, in)
	if errors.Is(err, service.ErrStalePush) {
		conflict(w, r, "a newer scan of this source is already stored")
		return
	}
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/scans/"+run.ID.String())
	writeJSON(w, http.StatusCreated, toScanJSON(run))
}

func (a *API) getScan(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	run, err := a.Sources.Scan(r.Context(), org(r).OrgID, id)
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toScanJSON(run))
}

// --- assets and findings ---

// query reads the filters shared by both lists.
func query(r *http.Request, known ...string) (service.Filter, service.Page, error) {
	q := r.URL.Query()
	known = append(known, "source", "owner", "exposure", "purpose", "q", "sort", "limit", "cursor")
	for name := range q {
		if !contains(known, name) {
			return service.Filter{}, service.Page{}, invalidf("unknown query parameter %q", name)
		}
	}
	f := service.Filter{
		Exposure: model.Exposure(q.Get("exposure")), Purpose: model.Purpose(q.Get("purpose")), Q: q.Get("q"), Sort: q.Get("sort"),
	}
	for name, dst := range map[string]*uuid.UUID{"source": &f.Source, "owner": &f.Owner} {
		if v := q.Get(name); v != "" {
			id, err := uuid.Parse(v)
			if err != nil {
				return f, service.Page{}, invalidf("%s is not a UUID", name)
			}
			*dst = id
		}
	}
	p := service.Page{Cursor: q.Get("cursor")}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return f, p, invalidf("limit must be a positive number")
		}
		p.Limit = n
	}
	return f, p, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (a *API) listAssets(w http.ResponseWriter, r *http.Request) {
	f, p, err := query(r, "type")
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	items, next, err := a.Inventory.Assets(r.Context(), org(r).OrgID,
		service.AssetFilter{Filter: f, Type: model.AssetType(r.URL.Query().Get("type"))}, p)
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	out := listJSON[assetJSON]{Items: []assetJSON{}, NextCursor: next}
	for _, item := range items {
		out.Items = append(out.Items, toAssetJSON(item.Asset, item.Owner))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) getAsset(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	d, err := a.Inventory.Asset(r.Context(), org(r).OrgID, id)
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAssetDetailJSON(d))
}

func (a *API) updateAsset(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	// A field left out is unchanged and null clears it, so the body is read
	// field by field.
	var in map[string]json.RawMessage
	if err := decode(r, &in); err != nil {
		a.serviceError(w, r, err)
		return
	}
	if len(in) == 0 {
		writeError(w, r, http.StatusBadRequest, codeInvalid, "give owner, secrecy_years or both")
		return
	}
	var u service.AssetUpdate
	for name, raw := range in {
		null := string(raw) == "null"
		switch name {
		case "owner":
			owner := ""
			if !null && json.Unmarshal(raw, &owner) != nil {
				writeError(w, r, http.StatusBadRequest, codeInvalid, "owner must be a name or null")
				return
			}
			u.Owner = &owner
		case "secrecy_years":
			if null {
				u.ClearSecrecy = true
				continue
			}
			var years int
			if json.Unmarshal(raw, &years) != nil {
				writeError(w, r, http.StatusBadRequest, codeInvalid, "secrecy_years must be a whole number or null")
				return
			}
			u.SecrecyYears = &years
		default:
			writeError(w, r, http.StatusBadRequest, codeInvalid, "unknown field "+strconv.Quote(name))
			return
		}
	}
	d, err := a.Inventory.UpdateAsset(r.Context(), org(r).OrgID, id, u)
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAssetDetailJSON(d))
}

func (a *API) listFindings(w http.ResponseWriter, r *http.Request) {
	f, p, err := query(r, "status", "severity", "wave")
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	q := r.URL.Query()
	items, next, err := a.Inventory.Findings(r.Context(), org(r).OrgID, service.FindingFilter{
		Filter: f, Status: model.FindingStatus(q.Get("status")), Severity: model.Severity(q.Get("severity")), Wave: model.Wave(q.Get("wave")),
	}, p)
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	out := listJSON[findingWithAssetJSON]{Items: []findingWithAssetJSON{}, NextCursor: next}
	for _, item := range items {
		out.Items = append(out.Items, toFindingWithAssetJSON(item))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) acceptFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Note      string    `json:"note"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := decode(r, &in); err != nil {
		a.serviceError(w, r, err)
		return
	}
	who := org(r)
	d, err := a.Inventory.AcceptFinding(r.Context(), who.OrgID, id, who.UserID, in.Note, in.ExpiresAt)
	if errors.Is(err, store.ErrConflict) {
		conflict(w, r, "only an open finding can be accepted")
		return
	}
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	out := findingDetailJSON{findingWithAssetJSON: toFindingWithAssetJSON(d.FindingItem), Events: []eventJSON{}}
	for _, e := range d.Events {
		out.Events = append(out.Events, eventJSON{
			Kind: string(e.Kind), Note: e.Note, ActorUserID: e.ActorUserID, ExpiresAt: e.ExpiresAt, CreatedAt: e.CreatedAt.UTC(),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// Paths of the exports, which the Exports page links to.
const (
	ExportCBOMPath = "/api/v1/export/cbom"
	ExportJSONPath = "/api/v1/export/findings.json"
	ExportCSVPath  = "/api/v1/export/findings.csv"
)

func (a *API) cbom(w io.Writer, rep export.Report) error {
	return export.WriteCBOM(w, rep, a.Algorithms)
}

// export answers with the organization's stored inventory as a download. It
// is rendered completely before the first byte is sent, so a failure is a
// JSON error and never half a file.
func (a *API) export(render func(io.Writer, export.Report) error, contentType, name, ext string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := org(r)
		estate, err := a.Readiness.Estate(r.Context(), id.OrgID)
		if err != nil {
			a.serviceError(w, r, err)
			return
		}
		at := a.Now().UTC()
		var buf bytes.Buffer
		if err := render(&buf, export.NewEstateReport(estate, id.OrgName, at)); err != nil {
			a.serviceError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cryptomap-%s-%s.%s"`, name, at.Format("20060102T150405Z"), ext))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(buf.Bytes()) // the client went away; nothing to do
	}
}

func (a *API) summary(w http.ResponseWriter, r *http.Request) {
	sum, err := a.Readiness.Summary(r.Context(), org(r).OrgID)
	if err != nil {
		a.serviceError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toSummaryJSON(sum))
}
