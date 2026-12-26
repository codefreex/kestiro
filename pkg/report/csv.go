// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/findings"
)

// CSVHeader is the column list of CSV reports.
var CSVHeader = []string{"ID", "Severity", "Proof", "Status", "Title", "File", "Line", "Rule", "CWE",
	"CVSS 4.0", "Context score", "Reported by", "First seen", "Last seen", "Accepted until", "Approver", "Kind", "CVSS 4.0 score"}

// csvCell neutralises spreadsheet formulas: a cell starting with = + - @
// or a control character is prefixed with an apostrophe.
func csvCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// isoDay is YYYY-MM-DD, or empty for an unknown date.
func isoDay(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

func writeCSV(w io.Writer, r *Report) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(CSVHeader); err != nil {
		return fmt.Errorf("write CSV: %w", err)
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		line := ""
		if f.Location.StartLine > 0 {
			line = strconv.Itoa(f.Location.StartLine)
		}
		var until, approver string
		if a := f.Acceptance; a != nil {
			until = a.ExpiresAt.UTC().Format("2006-01-02")
			approver = a.Approver
		}
		rec := []string{f.ID, findings.SeverityWord(f.Severity), findings.LabelShort(f.Label), findings.StatusText(f.Status),
			f.Title, f.Location.File, line, f.RuleID, f.CWE, findings.CVSSOf(f.CVSSVector, f.CWE, f.Severity).Vector, strconv.FormatFloat(f.ContextScore, 'f', 1, 64),
			f.Source, isoDay(f.FirstSeen), isoDay(f.LastSeen), until, approver, f.Kind,
			strconv.FormatFloat(findings.CVSSOf(f.CVSSVector, f.CWE, f.Severity).Score, 'f', 1, 64)}
		for j := range rec {
			rec[j] = csvCell(rec[j])
		}
		if err := cw.Write(rec); err != nil {
			return fmt.Errorf("write CSV: %w", err)
		}
	}
	// The footer is a final row with the same column count, so strict CSV
	// readers still accept the file.
	foot := make([]string, len(CSVHeader))
	foot[0] = Footer(r.version())
	if err := cw.Write(foot); err != nil {
		return fmt.Errorf("write CSV: %w", err)
	}
	cw.Flush()
	return cw.Error()
}
