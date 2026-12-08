package export

import (
	"encoding/csv"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
)

// csvHeader is the header row of the findings CSV (docs/output-schema.md).
var csvHeader = []string{
	"asset_type", "asset", "asset_name", "exposure", "rule_id", "kind", "severity", "risk_score",
	"wave", "status", "title", "recommendation", "algorithms",
}

// WriteCSV writes the report's findings as CSV (RFC 4180): a header row,
// then one row per finding in the report's order.
func WriteCSV(w io.Writer, rep Report) error {
	assets := map[inventory.Ref]inventory.Asset{}
	for _, a := range rep.Assets {
		assets[a.Ref] = a
	}
	cw := csv.NewWriter(w)
	cw.UseCRLF = true
	rows := [][]string{csvHeader}
	for _, f := range rep.Findings {
		a := assets[f.Asset]
		status := f.Status
		if status == "" {
			status = model.FindingOpen
		}
		var algorithms []string
		for _, u := range f.Uses {
			if !slices.Contains(algorithms, u.Algorithm) {
				algorithms = append(algorithms, u.Algorithm)
			}
		}
		rows = append(rows, []string{
			string(f.Asset.Type), f.Asset.Natural, a.Name, string(a.Exposure), f.RuleID, f.Kind, string(f.Severity),
			strconv.FormatFloat(f.RiskScore, 'f', -1, 64), string(f.Wave), string(status), f.Title, f.Recommendation,
			strings.Join(algorithms, " "),
		})
	}
	for i, row := range rows {
		if i > 0 {
			for j := range row {
				row[j] = cell(row[j])
			}
		}
		if err := cw.Write(row); err != nil {
			return fmt.Errorf("write csv report: %w", err)
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("write csv report: %w", err)
	}
	return nil
}

// cell keeps a spreadsheet from running a value as a formula: names come
// from DNS and certificates, which the scanned party controls. Numbers are
// left alone so the risk column stays numeric.
func cell(s string) string {
	if s == "" || !strings.ContainsRune("=+-@\t\r\n", rune(s[0])) {
		return s
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return s
	}
	return "'" + s
}
