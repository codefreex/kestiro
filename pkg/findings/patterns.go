// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

// Project memory of a person's decisions (INT-007): when someone marks a
// finding "not reproduced" or accepts its risk, Kestiro remembers the
// pattern (the same rule on the same code) for that project. A new finding
// that repeats the pattern later (the same code copied to another file, or
// moved so its fingerprint changed) gets the same decision automatically,
// with a history entry that says which finding it follows and how to undo
// it. Patterns never leave the project they were learned in.
//
// Undo, in three ways: re-open the new finding (kestiro findings status
// KST-9 open), re-open the finding the pattern was learned from (the
// pattern stops), or forget the pattern (kestiro memory forget pat_...),
// which also re-opens every finding it decided that still has its decision.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

func init() {
	store.Register(component, 2, schemaV2Patterns)
}

const schemaV2Patterns = `
CREATE TABLE finding_patterns(
	id             TEXT PRIMARY KEY,
	project_id     TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	decision       TEXT NOT NULL CHECK (decision IN ('not_reproduced','accepted')),
	match_key      TEXT NOT NULL,
	rule_id        TEXT NOT NULL DEFAULT '',
	cwe            TEXT NOT NULL DEFAULT '',
	kind           TEXT NOT NULL DEFAULT '',
	title          TEXT NOT NULL DEFAULT '',
	source_uid     TEXT NOT NULL,
	source_ref     TEXT NOT NULL,
	reason         TEXT NOT NULL,
	actor          TEXT NOT NULL,
	approver       TEXT NOT NULL DEFAULT '',
	expires_at     TEXT,
	created_at     TEXT NOT NULL,
	active         INTEGER NOT NULL DEFAULT 1,
	stopped_at     TEXT,
	stopped_reason TEXT NOT NULL DEFAULT '',
	hits           INTEGER NOT NULL DEFAULT 0,
	CHECK (decision <> 'accepted' OR (approver <> '' AND expires_at IS NOT NULL))
);
CREATE INDEX finding_patterns_match ON finding_patterns(project_id, match_key, active);
CREATE TABLE finding_suppressions(
	finding_uid TEXT PRIMARY KEY REFERENCES findings(uid) ON DELETE CASCADE,
	pattern_id  TEXT NOT NULL REFERENCES finding_patterns(id) ON DELETE CASCADE,
	project_id  TEXT NOT NULL,
	decision    TEXT NOT NULL,
	at          TEXT NOT NULL
);
CREATE INDEX finding_suppressions_pattern ON finding_suppressions(pattern_id);
`

// Pattern is a remembered decision for one project.
type Pattern struct {
	ID            string             `json:"id"`
	ProjectID     string             `json:"project_id"`
	Decision      core.FindingStatus `json:"decision"` // not_reproduced or accepted
	RuleID        string             `json:"rule_id"`
	CWE           string             `json:"cwe,omitempty"`
	Kind          string             `json:"kind,omitempty"`
	Title         string             `json:"title"`
	SourceRef     string             `json:"learned_from"`
	Reason        string             `json:"reason"`
	Actor         string             `json:"decided_by"`
	Approver      string             `json:"approver,omitempty"`
	ExpiresAt     *time.Time         `json:"expires_at,omitempty"`
	CreatedAt     time.Time          `json:"created_at"`
	Active        bool               `json:"active"`
	StoppedAt     *time.Time         `json:"stopped_at,omitempty"`
	StoppedReason string             `json:"stopped_reason,omitempty"`
	Applied       int                `json:"applied"`
}

// PatternPrefix starts every pattern ID.
const PatternPrefix = "pat_"

// patternKey is what makes two findings "the same pattern": the same rule
// on the same code, wherever it is. Secrets are also tied to the file: a
// dismissed test key must not hide a real key that looks the same once
// masked. Findings without a code snippet match on rule, file and the
// finding's location key (the text of its line read from the project, so
// other code in the same file is never covered by the decision).
func patternKey(kind, ruleID, cwe, file, title, snippet, locKey string) string {
	rule := strings.TrimSpace(ruleID)
	if rule == "" {
		rule = RuleClass(cwe, kind, ruleID)
	}
	code := strings.Join(strings.Fields(snippet), " ")
	parts := []string{"r:" + rule}
	switch {
	case code == "":
		parts = append(parts, "f:"+file, "t:"+strings.ToLower(strings.TrimSpace(title)), "l:"+locKey)
	case kind == "secrets":
		parts = append(parts, "f:"+file, "c:"+code)
	default:
		parts = append(parts, "c:"+code)
	}
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}

func findingPatternKey(ctx context.Context, tx dbtx, f *Finding) (string, error) {
	var loc string
	if err := tx.QueryRowContext(ctx, `SELECT loc_key FROM findings WHERE uid=?`, f.UID).Scan(&loc); err != nil {
		return "", fmt.Errorf("read finding location: %w", err)
	}
	return patternKey(f.Kind, f.RuleID, f.CWE, f.Location.File, f.Title, f.Location.Snippet, loc), nil
}

// learnPattern remembers a person's decision on f (inside the status change
// transaction). Kestiro's own changes are never learned.
func (s *Store) learnPattern(ctx context.Context, tx dbtx, f *Finding, ch StatusChange, now time.Time) error {
	if ch.Actor == SystemActor || (ch.To != core.StatusNotReproduced && ch.To != core.StatusAccepted) {
		return nil
	}
	key, err := findingPatternKey(ctx, tx, f)
	if err != nil {
		return err
	}
	// One active pattern per decision and key: a newer decision replaces it.
	if _, err := tx.ExecContext(ctx, `UPDATE finding_patterns SET active=0, stopped_at=?, stopped_reason=? WHERE project_id=? AND match_key=? AND active=1`,
		ts(now), "replaced by the decision on "+f.ID, f.ProjectID, key); err != nil {
		return fmt.Errorf("update remembered decisions: %w", err)
	}
	var exp any
	if ch.To == core.StatusAccepted {
		exp = ts(ch.ExpiresAt)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO finding_patterns(id,project_id,decision,match_key,rule_id,cwe,kind,title,source_uid,source_ref,
		reason,actor,approver,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		core.NewID("pat"), f.ProjectID, string(ch.To), key, f.RuleID, f.CWE, f.Kind, f.Title, f.UID, f.ID,
		redact.String(ch.Reason), redact.Secrets(ch.Actor), redact.Secrets(ch.Approver), exp, ts(now))
	if err != nil {
		return fmt.Errorf("remember the decision: %w", err)
	}
	return nil
}

// stopPatternsFrom stops the patterns learned from a finding a person has
// re-opened: the decision they were based on no longer holds.
func (s *Store) stopPatternsFrom(ctx context.Context, tx dbtx, f *Finding, ch StatusChange, now time.Time) error {
	if ch.Actor == SystemActor || !ActiveStatus(ch.To) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_patterns SET active=0, stopped_at=?, stopped_reason=? WHERE source_uid=? AND active=1`,
		ts(now), f.ID+" was re-opened by "+redact.Secrets(ch.Actor), f.UID); err != nil {
		return fmt.Errorf("update remembered decisions: %w", err)
	}
	// A person re-opening a finding a pattern decided keeps it open; the
	// link is dropped so forgetting the pattern later leaves it alone.
	if _, err := tx.ExecContext(ctx, `DELETE FROM finding_suppressions WHERE finding_uid=?`, f.UID); err != nil {
		return fmt.Errorf("update remembered decisions: %w", err)
	}
	return nil
}

// applyPattern gives a new finding the decision a person made on the same
// pattern earlier in the project. It changes p.in and returns the history
// reason, or "" when no pattern applies.
func (s *Store) applyPattern(ctx context.Context, tx dbtx, projectID string, p *prepared, now time.Time) (patternID, reason string, err error) {
	in := &p.in
	if !ActiveStatus(in.Status) {
		return "", "", nil
	}
	key := patternKey(in.Kind, in.RuleID, in.CWE, in.Location.File, in.Title, in.Location.Snippet, p.locKey)
	// A finding that arrives with a checked proof was reproduced: a
	// remembered "not reproduced" decision never applies to it.
	confirmed := 0
	if in.Label == core.LabelVerified {
		confirmed = 1
	}
	var id, decision, ref, why, actor, approver string
	var exp sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT id, decision, source_ref, reason, actor, approver, expires_at FROM finding_patterns
		WHERE project_id=? AND match_key=? AND active=1 AND (decision <> 'accepted' OR expires_at > ?)
		AND (decision <> 'not_reproduced' OR ? = 0)
		ORDER BY created_at DESC LIMIT 1`, projectID, key, ts(now), confirmed).Scan(&id, &decision, &ref, &why, &actor, &approver, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("check remembered decisions: %w", err)
	}
	switch core.FindingStatus(decision) {
	case core.StatusNotReproduced:
		in.Status = core.StatusNotReproduced
		in.Acceptance = nil
		reason = fmt.Sprintf("same code and rule as %s, which %s marked not reproduced (%s)", ref, actor, why)
	case core.StatusAccepted:
		expires := parseTS(exp.String)
		in.Status = core.StatusAccepted
		in.Acceptance = &Acceptance{Reason: "same as " + ref + ": " + why, Approver: approver, ExpiresAt: expires, AcceptedAt: now, AcceptedBy: SystemActor}
		reason = fmt.Sprintf("same code and rule as %s, whose risk %s accepted until %s (%s)", ref, actor, expires.Format("2006-01-02"), why)
	default:
		return "", "", nil
	}
	reason += ". To undo, re-open this finding, or run: kestiro memory forget " + id
	if _, err := tx.ExecContext(ctx, `UPDATE finding_patterns SET hits = hits + 1 WHERE id=?`, id); err != nil {
		return "", "", fmt.Errorf("update remembered decisions: %w", err)
	}
	return id, reason, nil
}

func linkSuppression(ctx context.Context, tx dbtx, uid, patternID, projectID string, decision core.FindingStatus, now time.Time) error {
	if patternID == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO finding_suppressions(finding_uid, pattern_id, project_id, decision, at) VALUES(?,?,?,?,?)`,
		uid, patternID, projectID, string(decision), ts(now)); err != nil {
		return fmt.Errorf("record remembered decision: %w", err)
	}
	return nil
}

const patternCols = `id, project_id, decision, rule_id, cwe, kind, title, source_ref, reason, actor, approver, expires_at, created_at,
	active, stopped_at, stopped_reason, hits`

func readPattern(r rowScanner) (*Pattern, error) {
	var p Pattern
	var decision, created string
	var exp, stopped sql.NullString
	var active int
	if err := r.Scan(&p.ID, &p.ProjectID, &decision, &p.RuleID, &p.CWE, &p.Kind, &p.Title, &p.SourceRef, &p.Reason, &p.Actor, &p.Approver,
		&exp, &created, &active, &stopped, &p.StoppedReason, &p.Applied); err != nil {
		return nil, err
	}
	p.Decision = core.FindingStatus(decision)
	p.ExpiresAt = parseNullTS(exp)
	p.CreatedAt = parseTS(created)
	p.Active = active == 1
	p.StoppedAt = parseNullTS(stopped)
	return &p, nil
}

// Patterns lists the remembered decisions of a project (every project when
// projectID is empty), newest first.
func (s *Store) Patterns(ctx context.Context, projectID string) ([]Pattern, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+patternCols+` FROM finding_patterns WHERE (?='' OR project_id=?) ORDER BY created_at DESC, id`,
		projectID, projectID)
	if err != nil {
		return nil, fmt.Errorf("list remembered decisions: %w", err)
	}
	defer rows.Close()
	var out []Pattern
	for rows.Next() {
		p, err := readPattern(rows)
		if err != nil {
			return nil, fmt.Errorf("read remembered decision: %w", err)
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// Pattern reads one remembered decision.
func (s *Store) Pattern(ctx context.Context, id string) (*Pattern, error) {
	p, err := readPattern(s.db.QueryRowContext(ctx, `SELECT `+patternCols+` FROM finding_patterns WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFound("there is no remembered decision %s", id)
	}
	if err != nil {
		return nil, fmt.Errorf("read remembered decision: %w", err)
	}
	return p, nil
}

// PatternFindings lists the display IDs of the findings a pattern decided.
func (s *Store) PatternFindings(ctx context.Context, id string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT f.seq FROM finding_suppressions x JOIN findings f ON f.uid = x.finding_uid
		WHERE x.pattern_id=? ORDER BY f.seq`, id)
	if err != nil {
		return nil, fmt.Errorf("read remembered decision: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			return nil, err
		}
		out = append(out, DisplayID(seq))
	}
	return out, rows.Err()
}

// ForgetPattern deletes a remembered decision and re-opens every finding it
// decided that still carries that decision. It returns the re-opened IDs.
func (s *Store) ForgetPattern(ctx context.Context, id, actor string) ([]string, error) {
	if actor == "" {
		actor = "local user"
	}
	p, err := s.Pattern(ctx, id)
	if err != nil {
		return nil, err
	}
	now := s.now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT f.uid, f.seq, f.status, x.decision FROM finding_suppressions x JOIN findings f ON f.uid = x.finding_uid
		WHERE x.pattern_id=?`, id)
	if err != nil {
		return nil, fmt.Errorf("read remembered decision: %w", err)
	}
	type sup struct {
		uid, status, decision string
		seq                   int64
	}
	var list []sup
	for rows.Next() {
		var x sup
		if err := rows.Scan(&x.uid, &x.seq, &x.status, &x.decision); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, x)
	}
	rows.Close()
	var reopened []string
	for _, x := range list {
		if x.status != x.decision {
			continue // someone changed it since; leave their decision alone
		}
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET status='open', accept_reason='', accept_approver='', accept_expires_at=NULL,
			accepted_at=NULL, accepted_by='', updated_at=? WHERE uid=?`, ts(now), x.uid); err != nil {
			return nil, fmt.Errorf("re-open finding: %w", err)
		}
		if err := addEvent(ctx, tx, Event{FindingUID: x.uid, At: now, Actor: actor, Kind: EventStatus, From: x.status, To: string(core.StatusOpen),
			Reason: "the remembered decision from " + p.SourceRef + " was forgotten"}, p.ProjectID); err != nil {
			return nil, err
		}
		reopened = append(reopened, DisplayID(x.seq))
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM finding_patterns WHERE id=?`, id); err != nil {
		return nil, fmt.Errorf("forget remembered decision: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("forget remembered decision: %w", err)
	}
	return reopened, nil
}
