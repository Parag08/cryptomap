package web

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
)

// OverviewView is the Overview page.
type OverviewView struct {
	Shell   ShellView
	Summary service.Summary
}

// StatusCount is how many crypto uses have one quantum status.
type StatusCount struct {
	Status model.QuantumStatus
	Count  int
}

// statusOrder lists the statuses worst first, the order they are shown in.
var statusOrder = []model.QuantumStatus{
	model.StatusVulnerable, model.StatusWeakened, model.StatusUnknown, model.StatusHybrid, model.StatusSafe,
}

// Statuses lists the statuses that have crypto uses, worst first.
func (v OverviewView) Statuses() []StatusCount {
	var out []StatusCount
	for _, s := range statusOrder {
		if n := v.Summary.Statuses[s]; n > 0 {
			out = append(out, StatusCount{Status: s, Count: n})
		}
	}
	return out
}

// BlockedOpen is how many of the score's blocked findings are still open.
func (v OverviewView) BlockedOpen() int {
	return v.Summary.Score.Blocked - v.Summary.BlockedAccepted
}

// Uses is the number of crypto uses.
func (v OverviewView) Uses() int {
	n := 0
	for _, c := range v.Summary.Statuses {
		n += c
	}
	return n
}

// The status bar and the sparkline are drawn in these units; CSS scales them.
const (
	barWidth    = 1000
	sparkWidth  = 200
	sparkHeight = 48
	sparkPad    = 4
)

// Segment is one status's share of the status bar.
type Segment struct {
	Status   model.QuantumStatus
	X, Width string
}

// Bar lays the statuses out along the status bar, in proportion.
func (v OverviewView) Bar() []Segment {
	total := v.Uses()
	if total == 0 {
		return nil
	}
	var (
		out  []Segment
		seen int
	)
	for _, s := range v.Statuses() {
		x := barWidth * seen / total
		seen += s.Count
		out = append(out, Segment{Status: s.Status, X: strconv.Itoa(x), Width: strconv.Itoa(barWidth*seen/total - x)})
	}
	return out
}

func barViewBox() string   { return fmt.Sprintf("0 0 %d 10", barWidth) }
func sparkViewBox() string { return fmt.Sprintf("0 0 %d %d", sparkWidth, sparkHeight) }

// sparkPoints places scores (0..100) left to right, 100 at the top.
func sparkPoints(scores []float64) string {
	pts := make([]string, len(scores))
	for i, s := range scores {
		x := float64(sparkWidth) / 2
		if len(scores) > 1 {
			x = sparkPad + float64(i)*float64(sparkWidth-2*sparkPad)/float64(len(scores)-1)
		}
		y := sparkPad + (100-min(max(s, 0), 100))*float64(sparkHeight-2*sparkPad)/100
		pts[i] = strconv.FormatFloat(x, 'f', 1, 64) + "," + strconv.FormatFloat(y, 'f', 1, 64)
	}
	return strings.Join(pts, " ")
}

// AchievableLine is the sparkline of the achievable score.
func (v OverviewView) AchievableLine() string {
	scores := make([]float64, len(v.Summary.Trend))
	for i, p := range v.Summary.Trend {
		scores[i] = p.Achievable
	}
	return sparkPoints(scores)
}

// TotalLine is the sparkline of the total score.
func (v OverviewView) TotalLine() string {
	scores := make([]float64, len(v.Summary.Trend))
	for i, p := range v.Summary.Trend {
		scores[i] = p.Readiness
	}
	return sparkPoints(scores)
}

// TrendText says in words what the sparkline shows, for a screen reader
// and for anyone who wants the numbers.
func (v OverviewView) TrendText() string {
	t := v.Summary.Trend
	if len(t) < 2 {
		return ""
	}
	first, last := t[0], t[len(t)-1]
	change := last.Achievable - first.Achievable
	switch {
	case change > 0:
		return fmt.Sprintf("Achievable readiness rose from %s to %s over the last %d scans.", risk(first.Achievable), risk(last.Achievable), len(t))
	case change < 0:
		return fmt.Sprintf("Achievable readiness fell from %s to %s over the last %d scans.", risk(first.Achievable), risk(last.Achievable), len(t))
	}
	return fmt.Sprintf("Achievable readiness stayed at %s over the last %d scans.", risk(last.Achievable), len(t))
}

func surfaceLabel(s string) string {
	switch s {
	case service.SurfaceTLS:
		return "TLS endpoints"
	case service.SurfaceSSH:
		return "SSH"
	case service.SurfaceSMTP:
		return "Mail (SMTP)"
	case service.SurfaceCertificates:
		return "Certificates and keys"
	}
	return "Other"
}

func statusSegmentClass(s model.QuantumStatus) string { return "seg-" + string(s) }
