package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
)

// Option is one choice of a filter.
type Option struct {
	Value string
	Label string
}

// List is what every filtered table shares: the query it was built from and
// where its next page is.
type List struct {
	Path  string     // the page's own path, e.g. "/findings"
	Query url.Values // the filters in effect
	Next  string     // cursor of the next page; "" on the last
	Error string     // a filter the server refused
}

// With returns the list's URL with one parameter changed and the cursor
// dropped, since a cursor belongs to one sort order and filter set.
func (l List) With(key, value string) string {
	q := url.Values{}
	for k, v := range l.Query {
		if k != "cursor" && len(v) > 0 && v[0] != "" {
			q.Set(k, v[0])
		}
	}
	if value == "" {
		q.Del(key)
	} else {
		q.Set(key, value)
	}
	if len(q) == 0 {
		return l.Path
	}
	return l.Path + "?" + q.Encode()
}

// NextURL is the URL of the next page.
func (l List) NextURL() string {
	u := l.With("cursor", l.Next)
	return u
}

// Get returns a filter's current value.
func (l List) Get(key string) string { return l.Query.Get(key) }

// SortURL is the URL that sorts by field, flipping the direction when the
// list is already sorted by it.
func (l List) SortURL(field, current string) string {
	if current == field {
		return l.With("sort", "-"+field)
	}
	return l.With("sort", field)
}

// AriaSort is the aria-sort value of a column.
func AriaSort(field, current string) string {
	switch current {
	case field:
		return "ascending"
	case "-" + field:
		return "descending"
	}
	return "none"
}

// SourcesView is the Sources page.
type SourcesView struct {
	Shell   ShellView
	Sources []SourceRow
	Form    SourceForm
	// PolicyURL is where the read-only IAM policy for an AWS role is served.
	PolicyURL string
}

// SourceForm is what was typed into one of the three "add a source" forms,
// shown again when it is refused. Kind says which form; "" is none. The
// external id and the token are left out: a secret is not sent back.
type SourceForm struct {
	Kind    string // "domain", "aws" or "repo"
	Ref     string
	Name    string
	RoleARN string
	Error   string
}

// field returns the typed value for the form of the given kind.
func (f SourceForm) field(kind, value string) string {
	if f.Kind != kind {
		return ""
	}
	return value
}

// errorFor returns the refusal for the form of the given kind.
func (f SourceForm) errorFor(kind string) string { return f.field(kind, f.Error) }

// SourceRow is one source with its latest run.
type SourceRow struct {
	Source model.Source
	Last   *model.ScanRun
}

// SourceView is one source: verification, scan and history.
type SourceView struct {
	Shell  ShellView
	Source model.Source
	Record string // the TXT record, or the file's content, that proves ownership
	// FileURL is where the host can serve Record instead; "" when the server
	// accepts the TXT record only.
	FileURL string
	Runs    []model.ScanRun
	Error   string
	Notice  string
}

// FindingsView is the Findings page.
type FindingsView struct {
	Shell   ShellView
	List    List
	Items   []service.FindingItem
	Sort    string
	Sources []Option
	Owners  []Option
}

// FindingView is one finding.
type FindingView struct {
	Shell   ShellView
	Detail  service.FindingDetail
	Note    string // typed acceptance, shown again after a failure
	Expires string
	Error   string
	MinDate string // earliest acceptance end the date picker offers
}

// AssetsView is the Assets page.
type AssetsView struct {
	Shell   ShellView
	List    List
	Items   []service.AssetItem
	Sort    string
	Sources []Option
	Owners  []Option
}

// AssetView is one asset.
type AssetView struct {
	Shell   ShellView
	Detail  service.AssetDetail
	Sources map[uuid.UUID]model.Source
	// Edit is what a refused form held, shown again instead of the saved
	// values; nil shows the saved values.
	Edit   *AssetEdit
	Error  string
	Notice string
}

// AssetEdit is the edit form as the user typed it.
type AssetEdit struct{ Owner, SecrecyYears string }

// OwnerInput is the value of the owner field.
func (v AssetView) OwnerInput() string {
	if v.Edit != nil {
		return v.Edit.Owner
	}
	return ownerName(v.Detail.Owner)
}

// SecrecyInput is the value of the secrecy-lifetime field.
func (v AssetView) SecrecyInput() string {
	if v.Edit != nil {
		return v.Edit.SecrecyYears
	}
	return secrecyValue(v.Detail.Asset.SecrecyYears)
}

// ExportsView is the Exports page.
type ExportsView struct {
	Shell  ShellView
	Assets int        // nothing to export while 0
	AsOf   *time.Time // when the last completed scan stored its scores
	// Paths of the three downloads.
	CBOM, JSON, CSV string
}

// RoadmapView is the Roadmap page.
type RoadmapView struct {
	Shell   ShellView
	Roadmap service.Roadmap
}

// Empty reports whether no wave holds anything.
func (v RoadmapView) Empty() bool {
	return len(v.Roadmap.Now)+len(v.Roadmap.Next)+len(v.Roadmap.Blocked) == 0
}

// Column is one wave of the roadmap.
type Column struct {
	Wave   model.Wave
	Hint   string
	Groups []service.RoadmapGroup
}

// Columns returns the three waves in reading order.
func (v RoadmapView) Columns() []Column {
	return []Column{
		{model.WaveNow, "Configuration changes you can make today.", v.Roadmap.Now},
		{model.WaveNext, "Needs an upgrade or a planned change.", v.Roadmap.Next},
		{model.WaveBlocked, "Waiting on a vendor or a standard.", v.Roadmap.Blocked},
	}
}

// Total counts a column's findings.
func (c Column) Total() int {
	n := 0
	for _, g := range c.Groups {
		n += g.Count
	}
	return n
}

// Filter choices, in the order shown.
var (
	FindingStatuses = []Option{{"open", "Open"}, {"accepted", "Accepted"}, {"resolved", "Resolved"}, {"all", "All"}}
	Severities      = []Option{{"", "Any"}, {"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"}, {"info", "Info"}}
	Waves           = []Option{{"", "Any"}, {"now", "Now"}, {"next", "Next"}, {"blocked", "Blocked"}}
	Exposures       = []Option{{"", "Any"}, {"internet", "Internet"}, {"internal", "Internal"}, {"unknown", "Unknown"}}
	Purposes        = []Option{
		{"", "Any"},
		{"key-exchange", "Key exchange"},
		{"signature", "Signature"},
		{"encryption", "Encryption"},
		{"hash", "Hash"},
		{"key-wrap", "Key wrap"},
		{"mac", "MAC"},
		{"unknown", "Unknown"},
	}
	AssetTypes = []Option{
		{"", "Any"},
		{"endpoint", "Endpoint"},
		{"certificate", "Certificate"},
		{"key", "Key"},
		{"cloud-resource", "Cloud resource"},
		{"repo", "Repository"},
		{"code-location", "Code location"},
		{"dependency", "Dependency"},
	}
)

// WithAny puts the "Any" choice in front of a list of sources or owners.
func WithAny(options []Option) []Option {
	return append([]Option{{"", "Any"}}, options...)
}

// severityClass maps a severity to its status colour (DESIGN.md).
func severityClass(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "pill st-vulnerable"
	case model.SeverityMedium:
		return "pill st-weakened"
	}
	return "pill st-unknown"
}

// The shape that goes with a colour, so status never rests on colour alone.
func severityShape(s model.Severity) string {
	switch s {
	case model.SeverityCritical, model.SeverityHigh:
		return "●"
	case model.SeverityMedium:
		return "◐"
	}
	return "○"
}

func statusClass(s model.QuantumStatus) string { return "pill st-" + string(s) }

func statusShape(s model.QuantumStatus) string {
	switch s {
	case model.StatusVulnerable:
		return "●"
	case model.StatusWeakened:
		return "◐"
	case model.StatusHybrid:
		return "◆"
	case model.StatusSafe:
		return "✓"
	}
	return "?"
}

func scanClass(s model.ScanStatus) string {
	switch s {
	case model.ScanSucceeded:
		return "pill st-safe"
	case model.ScanFailed:
		return "pill st-vulnerable"
	case model.ScanPartial:
		return "pill st-weakened"
	}
	return "pill st-unknown"
}

func scanShape(s model.ScanStatus) string {
	switch s {
	case model.ScanSucceeded:
		return "✓"
	case model.ScanFailed:
		return "●"
	case model.ScanPartial:
		return "◐"
	}
	return "…"
}

func findingStatusClass(s model.FindingStatus) string {
	switch s {
	case model.FindingOpen:
		return "pill st-weakened"
	case model.FindingResolved:
		return "pill st-safe"
	}
	return "pill st-unknown"
}

func waveLabel(w model.Wave) string {
	switch w {
	case model.WaveNow:
		return "Now"
	case model.WaveNext:
		return "Next"
	case model.WaveBlocked:
		return "Blocked"
	}
	return string(w)
}

func eventLabel(k model.FindingEventKind) string {
	switch k {
	case model.EventOpened:
		return "Opened"
	case model.EventResolved:
		return "Resolved"
	case model.EventReopened:
		return "Reopened"
	case model.EventAccepted:
		return "Risk accepted"
	case model.EventAcceptanceExpired:
		return "Acceptance ended"
	}
	return string(k)
}

// Times are shown in UTC, with the machine-readable value alongside.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
func day(t time.Time) string   { return t.UTC().Format("2006-01-02") }
func iso(t time.Time) string   { return t.UTC().Format(time.RFC3339) }

func risk(score float64) string { return strconv.FormatFloat(score, 'f', 1, 64) }

func factor(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }

func percent(v float64) string { return strconv.Itoa(int(v*100+0.5)) + "%" }

func years(n int) string {
	if n == 1 {
		return "1 year"
	}
	return strconv.Itoa(n) + " years"
}

func ownerName(o *model.Owner) string {
	if o == nil {
		return ""
	}
	return o.Name
}

func secrecyValue(years *int) string {
	if years == nil {
		return ""
	}
	return strconv.Itoa(*years)
}

func assetTitle(a model.Asset) string {
	if a.Name != "" {
		return a.Name
	}
	return a.Natural
}

// excerpt indents an evidence excerpt for reading.
func excerpt(raw json.RawMessage) string {
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return string(raw)
	}
	return out.String()
}

// runCounts sums up what a scan run found.
func runCounts(r model.ScanRun) string {
	var c service.RunCounts
	if len(r.Counts) == 0 || json.Unmarshal(r.Counts, &c) != nil {
		return ""
	}
	return fmt.Sprintf("%d assets, %d findings, %d errors", c.Assets, c.Findings, c.Errors)
}

func runErrors(r model.ScanRun) []service.RunError {
	var c service.RunCounts
	if len(r.Counts) == 0 || json.Unmarshal(r.Counts, &c) != nil {
		return nil
	}
	return c.ErrorMessages
}

func runErrorText(e service.RunError) string {
	where := e.Source
	if e.Host != "" {
		where += " " + e.Host
		if e.Port != 0 {
			where += ":" + strconv.Itoa(e.Port)
		}
	}
	return where + ": " + e.Message
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// kindLabel names a source kind for the Sources table.
func kindLabel(kind string) string {
	switch kind {
	case "domain":
		return "Domain"
	case "aws":
		return "AWS account"
	case "repo":
		return "Code"
	}
	return kind
}

// SettingsView is the Settings page: the organization's API tokens.
type SettingsView struct {
	Shell   ShellView
	Form    TokenForm
	Scopes  []ScopeOption
	Tokens  []auth.APIToken // newest first; never the tokens themselves
	Now     time.Time
	MinDate string // earliest expiry the form takes
	Notice  string
}

// TokenForm is what was typed into the "create a token" form, shown again
// when it is refused, or the token that was just created.
type TokenForm struct {
	Name    string
	Scopes  []string
	Expires string
	Error   string
	// Created is the new token. It is on the page once and nowhere after.
	Created     string
	CreatedName string
}

// ScopeOption is one scope checkbox of the form.
type ScopeOption struct {
	Scope   string
	Checked bool
}

// Label says what the scope allows.
func (o ScopeOption) Label() string {
	switch o.Scope {
	case auth.ScopeRead:
		return "Read the inventory, findings, scans and exports"
	case auth.ScopeWrite:
		return "Add sources, start scans, edit assets and accept findings"
	case auth.ScopePush:
		return "Store scans run with the command line (scan --push)"
	}
	return o.Scope
}

// tokenState is "active", "revoked" or "expired" at now.
func tokenState(t auth.APIToken, now time.Time) string {
	switch {
	case t.RevokedAt != nil:
		return "revoked"
	case !t.Live(now):
		return "expired"
	}
	return "active"
}
