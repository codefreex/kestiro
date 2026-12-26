// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"context"
	"encoding/json"
	"strings"
)

// matchAdvisory finds one existing dependency finding that names the same
// advisory under another id (a CVE for a GHSA, or the reverse). Two matches
// are left alone: merging the wrong pair would hide a finding.
func (s *Store) matchAdvisory(ctx context.Context, tx dbtx, projectID string, in Input) (uid string, seq int64, label, status, source, flow string, ok bool) {
	if !strings.EqualFold(in.Kind, "deps") {
		return "", 0, "", "", "", "", false
	}
	want := advisorySet(in.RuleID, in.Aliases, in.References)
	if len(want) == 0 {
		return "", 0, "", "", "", "", false
	}
	rows, err := tx.QueryContext(ctx, `SELECT uid, seq, label, status, source, data_flow_hash, rule_id, refs, file, snippet
		FROM findings WHERE project_id=? AND kind='deps'`, projectID)
	if err != nil {
		return "", 0, "", "", "", "", false
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, rule, refs, file, snippet string
		var nseq int64
		var nlabel, nstatus, nsource, nflow string
		if err := rows.Scan(&id, &nseq, &nlabel, &nstatus, &nsource, &nflow, &rule, &refs, &file, &snippet); err != nil {
			return "", 0, "", "", "", "", false
		}
		if in.Location.File != "" && file != "" && !strings.EqualFold(file, in.Location.File) {
			continue
		}
		if pkg := packageName(in.Location.Snippet); pkg != "" {
			if other := packageName(snippet); other != "" && !strings.EqualFold(pkg, other) {
				continue
			}
		}
		have := advisorySet(rule, nil, splitRefs(refs))
		if !overlaps(want, have) {
			continue
		}
		n++
		if n > 1 {
			return "", 0, "", "", "", "", false
		}
		uid, seq, label, status, source, flow = id, nseq, nlabel, nstatus, nsource, nflow
	}
	return uid, seq, label, status, source, flow, n == 1
}

func advisorySet(rule string, aliases, refs []string) map[string]bool {
	out := map[string]bool{}
	add := func(s string) {
		for _, m := range advisoryRe.FindAllString(s, -1) {
			out[strings.ToUpper(m)] = true
		}
	}
	add(rule)
	for _, a := range aliases {
		add(a)
	}
	for _, r := range refs {
		add(r)
	}
	return out
}

func splitRefs(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var refs []string
	if json.Unmarshal([]byte(raw), &refs) == nil {
		return refs
	}
	return []string{raw}
}

func overlaps(a, b map[string]bool) bool {
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

func packageName(snippet string) string {
	s := strings.TrimSpace(snippet)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if i := strings.LastIndex(s, "@"); i > 0 {
		return s[:i]
	}
	return s
}
