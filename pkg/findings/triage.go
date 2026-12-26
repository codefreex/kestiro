// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

// Triage details a person keeps on a finding: who is looking after it, a
// note on its business impact, and where else the same flaw occurs in the
// project. Changes to the first two are kept in the finding's history.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register(component, 3, schemaV3Triage)
}

const schemaV3Triage = `
ALTER TABLE findings ADD COLUMN assignee TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN business_impact TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN business_impact_by TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN business_impact_at TEXT;
CREATE INDEX findings_assignee ON findings(project_id, assignee);
`

// Limits on what a person types.
const (
	MaxAssigneeChars = 200
	MaxImpactChars   = 4000
)

// limitImpact cuts an impact note to MaxImpactChars characters.
func limitImpact(s string) string {
	if utf8.RuneCountInString(s) <= MaxImpactChars {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:MaxImpactChars]))
}

// CleanAssignee checks a person's name or email for a finding. Empty means
// nobody. Line breaks and control characters are not allowed.
func CleanAssignee(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if strings.ContainsAny(s, "\r\n") {
		return "", invalid("a name or email fits on one line")
	}
	s = strings.TrimSpace(CleanText(s, false))
	if strings.ContainsRune(s, '\uFFFD') {
		return "", invalid("the name or email has characters that cannot be shown")
	}
	if utf8.RuneCountInString(s) > MaxAssigneeChars {
		return "", invalid("a name or email can be at most %d characters", MaxAssigneeChars)
	}
	return s, nil
}

// SetAssignee gives a finding to a person (a name or an email), or to
// nobody when assignee is empty, and records it in the history.
func (s *Store) SetAssignee(ctx context.Context, projectID, ref, assignee, actor string) (*Finding, error) {
	who, err := CleanAssignee(assignee)
	if err != nil {
		return nil, err
	}
	if actor == "" {
		actor = "local user"
	}
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	f, err := s.get(ctx, tx, projectID, ref)
	if err != nil {
		return nil, err
	}
	if f.Assignee == who && f.OwnerSource == OwnerPerson {
		return f, nil
	}
	if f.Assignee == who { // the person keeps what was worked out
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET owner_source=?, owner_why='' WHERE uid=?`, OwnerPerson, f.UID); err != nil {
			return nil, fmt.Errorf("update finding: %w", err)
		}
		f.OwnerSource, f.OwnerWhy = OwnerPerson, ""
		return f, tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET assignee=?, owner_source=?, owner_why='', updated_at=? WHERE uid=?`, who, OwnerPerson, ts(now), f.UID); err != nil {
		return nil, fmt.Errorf("update finding: %w", err)
	}
	if err := addEvent(ctx, tx, Event{FindingUID: f.UID, At: now, Actor: actor, Kind: EventAssignee, From: f.Assignee, To: who}, f.ProjectID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("save finding: %w", err)
	}
	return s.get(ctx, s.db, projectID, f.UID)
}

// SetBusinessImpact saves a person's note on what the flaw would cost the
// business (empty clears it). Secrets in the text are hidden before it is
// stored, as everywhere else in the store.
func (s *Store) SetBusinessImpact(ctx context.Context, projectID, ref, text, actor string) (*Finding, error) {
	text = strings.TrimSpace(CleanText(text, true))
	if utf8.RuneCountInString(text) > MaxImpactChars {
		return nil, invalid("the business impact can be at most %d characters", MaxImpactChars)
	}
	text = redact.String(text)
	if actor == "" {
		actor = "local user"
	}
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	f, err := s.get(ctx, tx, projectID, ref)
	if err != nil {
		return nil, err
	}
	if f.BusinessImpact == text {
		return f, nil
	}
	var by string
	var at any
	to := "cleared"
	if text != "" {
		by, at, to = actor, ts(now), "edited"
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET business_impact=?, business_impact_by=?, business_impact_at=?, updated_at=? WHERE uid=?`,
		text, by, at, ts(now), f.UID); err != nil {
		return nil, fmt.Errorf("update finding: %w", err)
	}
	if err := addEvent(ctx, tx, Event{FindingUID: f.UID, At: now, Actor: actor, Kind: EventImpact, To: to}, f.ProjectID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("save finding: %w", err)
	}
	return s.get(ctx, s.db, projectID, f.UID)
}

// DefaultOccurrences is how many other places Occurrences returns at most.
const DefaultOccurrences = 50

// Occurrences lists the other findings in f's project with the same flaw:
// the same rule class as the fingerprint uses (the weakness when known,
// otherwise the kind and rule; the advisory for dependencies), plus any
// finding linked to f as a variant either way. Sorted by file and line; it
// returns at most limit of them and how many there are in all. Every entry
// is a stored finding; nothing is estimated.
func (s *Store) Occurrences(ctx context.Context, f *Finding, limit int) ([]Finding, int, error) {
	if limit <= 0 {
		limit = DefaultOccurrences
	}
	class := RuleClass(f.CWE, f.Kind, f.RuleID)
	// Narrow in SQL (same rule, or same weakness), then apply the exact
	// class rule in Go so this always matches how fingerprints group.
	q := `SELECT ` + findingCols + ` FROM findings f WHERE f.project_id=? AND f.uid<>? AND (
		(f.rule_id=? AND f.kind=?) OR (?<>'' AND f.cwe=?)
		OR f.uid IN (SELECT variant_uid FROM finding_variants WHERE of_uid=?)
		OR f.uid IN (SELECT of_uid FROM finding_variants WHERE variant_uid=?))`
	rows, err := s.db.QueryContext(ctx, q, f.ProjectID, f.UID, f.RuleID, f.Kind, f.CWE, f.CWE, f.UID, f.UID)
	if err != nil {
		return nil, 0, fmt.Errorf("find occurrences: %w", err)
	}
	var cands []Finding
	for rows.Next() {
		c, err := readFinding(rows)
		if err != nil {
			rows.Close()
			return nil, 0, fmt.Errorf("read finding: %w", err)
		}
		cands = append(cands, *c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	linked, err := s.variantLinks(ctx, f.UID)
	if err != nil {
		return nil, 0, err
	}
	out := []Finding{}
	for _, c := range cands {
		if linked[c.UID] || RuleClass(c.CWE, c.Kind, c.RuleID) == class {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Location.File != out[j].Location.File {
			return out[i].Location.File < out[j].Location.File
		}
		if out[i].Location.StartLine != out[j].Location.StartLine {
			return out[i].Location.StartLine < out[j].Location.StartLine
		}
		return out[i].Seq < out[j].Seq
	})
	total := len(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, total, nil
}

// variantLinks is every finding linked to uid as a variant, either way.
func (s *Store) variantLinks(ctx context.Context, uid string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT variant_uid FROM finding_variants WHERE of_uid=? UNION SELECT of_uid FROM finding_variants WHERE variant_uid=?`, uid, uid)
	if err != nil {
		return nil, fmt.Errorf("read variants: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out[u] = true
	}
	return out, rows.Err()
}
