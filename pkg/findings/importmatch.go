// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"context"
	"encoding/json"
	"strings"
)

// matchAdvisory finds one existing dependency finding that names the same
// advisory under another id (a CVE for a GHSA, or the reverse). Two matches
// are left alone: merging the wrong pair would hide a finding. So is one that
// this scan reports itself: two findings of one scan are two flaws.
func (s *Store) matchAdvisory(ctx context.Context, tx dbtx, projectID, scanID string, own *batch, in Input) (uid string, seq int64, label, status, source, flow string, ok bool) {
	if !strings.EqualFold(in.Kind, "deps") {
		return "", 0, "", "", "", "", false
	}
	want := advisorySet(in.RuleID, in.Aliases, in.References)
	if len(want) == 0 {
		return "", 0, "", "", "", "", false
	}
	rows, err := tx.QueryContext(ctx, `SELECT uid, seq, label, status, source, data_flow_hash, rule_id, refs, file, snippet, fingerprint
		FROM findings WHERE project_id=? AND kind='deps'
		AND NOT EXISTS(SELECT 1 FROM scan_findings l WHERE l.scan_id=? AND l.finding_uid=findings.uid)`, projectID, scanID)
	if err != nil {
		return "", 0, "", "", "", "", false
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, rule, refs, file, snippet, print string
		var nseq int64
		var nlabel, nstatus, nsource, nflow string
		if err := rows.Scan(&id, &nseq, &nlabel, &nstatus, &nsource, &nflow, &rule, &refs, &file, &snippet, &print); err != nil {
			return "", 0, "", "", "", "", false
		}
		if own.prints[print] || own.seen[id] {
			continue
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

// batch is what one call of Ingest reports: the fingerprints of its findings,
// and the stored findings that were matched to one of them.
type batch struct{ prints, seen map[string]bool }

func newBatch(ps []*prepared) *batch {
	b := &batch{prints: map[string]bool{}, seen: map[string]bool{}}
	for _, p := range ps {
		if p != nil {
			b.prints[p.fingerprint] = true
		}
	}
	return b
}

// advisorySet is the advisory's own id and its other names. References hold
// the names too (see Input.Aliases), each on its own; an id inside a link is
// often another advisory, so links are not read.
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
		if r = strings.TrimSpace(r); advisoryRe.FindString(r) == r {
			add(r)
		}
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
