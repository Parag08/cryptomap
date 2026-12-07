package export

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/version"
)

// SchemaVersion is the version of the JSON report (docs/output-schema.md). It
// goes up when a field is removed, renamed or changes meaning.
const SchemaVersion = 1

// Report is the JSON output of a CLI scan (docs/output-schema.md).
type Report struct {
	Scan     Scan              `json:"scan"`
	Assets   []inventory.Asset `json:"assets"`
	Uses     []inventory.Use   `json:"crypto_uses"`
	Links    []inventory.Link  `json:"links"`
	Findings []Finding         `json:"findings"`
	Errors   []Error           `json:"errors"`
}

// Scan describes the run and summarises its result.
type Scan struct {
	SchemaVersion int      `json:"schema_version"`
	Tool          string   `json:"tool"`
	Target        string   `json:"target"`
	TargetKind    string   `json:"target_kind"`
	Collectors    []string `json:"collectors"`
	// HostsDiscovered is what subdomain discovery found, the root included;
	// null when discovery did not run.
	HostsDiscovered []string   `json:"hosts_discovered"`
	StartedAt       time.Time  `json:"started_at"`
	FinishedAt      time.Time  `json:"finished_at"`
	Readiness       *Readiness `json:"readiness"` // null when nothing with cryptography was found
	// StatusCounts counts crypto uses by quantum status, SeverityCounts
	// findings by severity. Every status and severity is present.
	StatusCounts   map[model.QuantumStatus]int `json:"status_counts"`
	SeverityCounts map[model.Severity]int      `json:"severity_counts"`
}

// Finding is one finding of the report. Status is set in an export of the
// stored inventory, where a finding is open or accepted; every finding of a
// fresh scan is open and has none.
type Finding struct {
	inventory.Finding
	Status model.FindingStatus `json:"status,omitempty"`
}

// Readiness is the pair of scores of docs/RISK_MODEL.md §5.
type Readiness struct {
	Readiness  float64 `json:"readiness"`
	Achievable float64 `json:"readiness_achievable"`
	Assets     int     `json:"assets"`
	Blocked    int     `json:"blocked_findings"`
}

// Error is a host that could not be scanned, or an observation the core
// could not read.
type Error struct {
	Source  string    `json:"source"`
	Host    string    `json:"host,omitempty"`
	Port    int       `json:"port,omitempty"`
	At      time.Time `json:"at"`
	Message string    `json:"message"`
}

var (
	statuses = []model.QuantumStatus{
		model.StatusVulnerable, model.StatusWeakened, model.StatusUnknown, model.StatusHybrid, model.StatusSafe,
	}
	// severities, most severe first.
	severities = []model.Severity{
		model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo,
	}
)

// Severities returns every severity, most severe first.
func Severities() []model.Severity { return slices.Clone(severities) }

// NewReport builds the report of a scan. Lists are never null, and errors
// are ordered by host and port.
func NewReport(r service.ScanResult) Report {
	inv := r.Inventory
	rep := Report{
		Scan: Scan{
			SchemaVersion: SchemaVersion, Tool: version.String(),
			Target: r.Target.Ref, TargetKind: string(r.Target.Kind), Collectors: emptyIfNil(r.Collectors),
			HostsDiscovered: r.Hosts,
			StartedAt:       r.StartedAt.UTC(), FinishedAt: r.FinishedAt.UTC(),
			StatusCounts: map[model.QuantumStatus]int{}, SeverityCounts: map[model.Severity]int{},
		},
		Assets: emptyIfNil(inv.Assets), Uses: usesUTC(inv.Uses), Links: emptyIfNil(inv.Links),
		Findings: []Finding{}, Errors: []Error{},
	}
	for _, f := range inv.Findings {
		rep.Findings = append(rep.Findings, Finding{Finding: f})
	}
	if inv.Readiness != nil {
		rep.Scan.Readiness = &Readiness{
			Readiness: inv.Readiness.Readiness, Achievable: inv.Readiness.Achievable,
			Assets: inv.Readiness.Assets, Blocked: inv.Readiness.Blocked,
		}
	}
	for _, s := range statuses {
		rep.Scan.StatusCounts[s] = 0
	}
	for _, s := range severities {
		rep.Scan.SeverityCounts[s] = 0
	}
	for _, u := range inv.Uses {
		rep.Scan.StatusCounts[u.Status]++
	}
	for _, f := range inv.Findings {
		rep.Scan.SeverityCounts[f.Severity]++
	}
	for _, e := range r.Errors {
		rep.Errors = append(rep.Errors, Error{
			Source: e.Source, Host: e.Subject.Host, Port: e.Subject.Port, At: e.At.UTC(), Message: e.Message,
		})
	}
	slices.SortStableFunc(rep.Errors, func(a, b Error) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Source, b.Source), cmp.Compare(a.Message, b.Message))
	})
	return rep
}

// TargetOrganization is the target kind of an export of everything an
// organization has stored, where a scan's is the kind of what was scanned.
const TargetOrganization = "organization"

// NewEstateReport builds the report of an organization's stored inventory,
// in the schema of a scan's. The organization is the target, at is both
// times, and hosts_discovered and errors are empty: those belong to a run.
func NewEstateReport(e service.Estate, organization string, at time.Time) Report {
	inv := inventory.Inventory{Assets: e.Assets, Uses: e.Uses, Links: e.Links, Readiness: e.Readiness}
	rep := NewReport(service.ScanResult{
		Target:    collector.Target{Kind: TargetOrganization, Ref: organization},
		StartedAt: at, FinishedAt: at, Collectors: e.Collectors, Inventory: inv,
	})
	for _, f := range e.Findings {
		rep.Findings = append(rep.Findings, Finding{Finding: f.Finding, Status: f.Status})
		rep.Scan.SeverityCounts[f.Severity]++
	}
	return rep
}

// usesUTC copies the uses with their evidence times in UTC, like every other
// time in the report. The scan result is left as it was.
func usesUTC(uses []inventory.Use) []inventory.Use {
	out := make([]inventory.Use, len(uses))
	for i, u := range uses {
		u.Evidence = slices.Clone(emptyIfNil(u.Evidence))
		for j := range u.Evidence {
			u.Evidence[j].ObservedAt = u.Evidence[j].ObservedAt.UTC()
		}
		out[i] = u
	}
	return out
}

func emptyIfNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// WriteJSON writes the report as indented JSON.
func WriteJSON(w io.Writer, rep Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return fmt.Errorf("write json report: %w", err)
	}
	return nil
}

// WriteTable writes the report for a terminal: a summary, the findings
// sorted by risk, then the hosts that could not be scanned.
func WriteTable(w io.Writer, rep Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Target      %s\n", rep.Scan.Target)
	if rep.Scan.HostsDiscovered != nil {
		fmt.Fprintf(&b, "Discovered  %d host(s) from certificate transparency and DNS\n", len(rep.Scan.HostsDiscovered))
	}
	if r := rep.Scan.Readiness; r != nil {
		fmt.Fprintf(&b, "Readiness   %.1f / 100   (achievable now: %.1f; %d asset(s), %d blocked finding(s))\n",
			r.Readiness, r.Achievable, r.Assets, r.Blocked)
	} else {
		b.WriteString("Readiness   no score: nothing that uses cryptography was found\n")
	}
	b.WriteString("Crypto uses ")
	for i, s := range statuses {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%d %s", rep.Scan.StatusCounts[s], s)
	}
	b.WriteString("\nFindings    ")
	for i, s := range severities {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%d %s", rep.Scan.SeverityCounts[s], s)
	}
	b.WriteString("\n")

	if len(rep.Findings) > 0 {
		b.WriteString("\n")
		tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "RISK\tSEVERITY\tWAVE\tRULE\tASSET\tFINDING")
		names := map[inventory.Ref]string{}
		for _, a := range rep.Assets {
			names[a.Ref] = a.Name
		}
		for _, f := range rep.Findings {
			_, _ = fmt.Fprintf(tw, "%.1f\t%s\t%s\t%s\t%s\t%s\n", f.RiskScore, f.Severity, f.Wave, f.RuleID,
				clean(cmp.Or(names[f.Asset], f.Asset.Natural)), clean(f.Title))
		}
		if err := tw.Flush(); err != nil {
			return fmt.Errorf("write table report: %w", err)
		}
	}
	if len(rep.Errors) > 0 {
		fmt.Fprintf(&b, "\n%d error(s):\n", len(rep.Errors))
		for _, e := range rep.Errors {
			where := e.Source
			switch {
			case e.Host != "" && e.Port != 0:
				where = fmt.Sprintf("%s:%d", e.Host, e.Port)
			case e.Host != "": // discovery fails for a name, not a port
				where = e.Host
			}
			fmt.Fprintf(&b, "  %s  %s\n", clean(where), clean(e.Message))
		}
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write table report: %w", err)
	}
	return nil
}

// clean keeps text from the scanned servers (certificate names, error
// messages) from moving the cursor or breaking the table.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
}
