// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/codefreex/kestiro/pkg/core"
)

// looksCSV reports a table with a header row. It is deliberately strict so a
// note or a log is not taken for findings.
func looksCSV(b []byte) bool {
	t := bytes.TrimSpace(b)
	if len(t) == 0 || t[0] == '{' || t[0] == '[' || t[0] == '<' {
		return false
	}
	line, _, _ := bytes.Cut(t, []byte("\n"))
	if !bytes.Contains(line, []byte(",")) && !bytes.Contains(line, []byte("\t")) {
		return false
	}
	r := csv.NewReader(bytes.NewReader(t))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	head, err := r.Read()
	if err != nil || len(head) < 2 {
		return false
	}
	known := 0
	for _, h := range head {
		switch csvKey(h) {
		case "title", "name", "finding", "severity", "file", "path", "rule", "cwe", "description":
			known++
		}
	}
	return known >= 2
}

func csvKey(h string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(h)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	switch b.String() {
	case "title", "name", "finding", "issue", "vulnerability":
		return "title"
	case "severity", "risk", "priority":
		return "severity"
	case "file", "path", "filename", "location", "filepath":
		return "file"
	case "line", "startline", "lineno":
		return "line"
	case "rule", "ruleid", "check", "checkid", "id":
		return "rule"
	case "cwe", "cweid":
		return "cwe"
	case "description", "details", "message", "summary":
		return "description"
	case "tool", "source", "scanner":
		return "tool"
	case "kind", "type", "category":
		return "kind"
	default:
		return b.String()
	}
}

func parseCSV(b []byte) ([]Input, string, []string, error) {
	r := csv.NewReader(bytes.NewReader(bytes.TrimSpace(b)))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	head, err := r.Read()
	if err != nil {
		return nil, "", nil, invalid("the CSV file has no header row: %v", err)
	}
	idx := map[string]int{}
	for i, h := range head {
		k := csvKey(h)
		if _, ok := idx[k]; !ok {
			idx[k] = i
		}
	}
	if _, ok := idx["title"]; !ok {
		return nil, "", nil, invalid("the CSV file needs a title column")
	}
	get := func(row []string, key string) string {
		i, ok := idx[key]
		if !ok || i >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[i])
	}
	var out []Input
	var warn []string
	tool := "CSV"
	for n := 2; ; n++ {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			warn = append(warn, fmt.Sprintf("row %d was skipped: %v", n, err))
			continue
		}
		title := get(row, "title")
		if title == "" {
			warn = append(warn, fmt.Sprintf("row %d has no title and was skipped", n))
			continue
		}
		in := Input{}
		in.Title = title
		in.Source = get(row, "tool")
		if in.Source == "" {
			in.Source = tool
		} else {
			tool = in.Source
		}
		in.Kind = get(row, "kind")
		if in.Kind == "" {
			in.Kind = "code"
		}
		in.RuleID = get(row, "rule")
		in.CWE = get(row, "cwe")
		in.Description = get(row, "description")
		in.Severity = sevOf(get(row, "severity"), core.SevMedium)
		in.Label = core.LabelLead
		in.Location.File = get(row, "file")
		if line := get(row, "line"); line != "" {
			if n, err := strconv.Atoi(line); err == nil {
				in.Location.StartLine = n
			}
		}
		out = append(out, in)
	}
	return out, tool, warn, nil
}
