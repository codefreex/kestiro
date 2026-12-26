// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

// Learning from repeated decisions (CMP-009). When people keep marking what
// one rule finds in one folder as not reproduced, Kestiro suggests a rule for
// that folder. A person approves it, and only then the next scan uses it.
//
// Limits that always hold: a finding with a checked proof is never covered,
// a leaked key is never covered (a rule for test keys would hide a real one),
// a folder where the same rule was confirmed gets no suggestion, and a rule
// ends after half a year.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

const (
	// SuggestAfter is how many findings people have to dismiss before a rule
	// is suggested.
	SuggestAfter = 3
	// RuleLife is how long an approved rule works.
	RuleLife = 180 * 24 * time.Hour
	// RulePrefix starts the id of every approved rule.
	RulePrefix = "frl_"
)

// Rule says that what a check finds in a part of the project is recorded as
// not reproduced.
type Rule struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	RuleID    string `json:"rule_id"`
	// Path is a folder ("tests/") or a file; never empty.
	Path       string    `json:"path"`
	Title      string    `json:"title"`
	Reason     string    `json:"reason"`
	From       []string  `json:"learned_from"`
	ApprovedBy string    `json:"approved_by"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Applied    int       `json:"applied"`
}

// RuleSuggestion is a rule a person can approve.
type RuleSuggestion struct {
	ID        string   `json:"id"`
	ProjectID string   `json:"project_id"`
	RuleID    string   `json:"rule_id"`
	Path      string   `json:"path"`
	Title     string   `json:"title"`
	From      []string `json:"learned_from"`
	Reasons   []string `json:"reasons"`
	// Open is how many open findings the rule would close now.
	Open int `json:"open_now"`
}

func suggestionID(projectID, rule, p string) string {
	h := sha256.Sum256([]byte(projectID + "\x00" + rule + "\x00" + p))
	return "sug_" + hex.EncodeToString(h[:])[:20]
}

func inPath(p, file string) bool {
	if strings.HasSuffix(p, "/") {
		return strings.HasPrefix(file, p)
	}
	return file == p
}

// commonFolder is the deepest folder that holds all files; "" is the root.
func commonFolder(files []string) string {
	if len(files) == 0 {
		return ""
	}
	dir := path.Dir(files[0])
	for _, f := range files[1:] {
		for dir != "." && dir != "/" && !strings.HasPrefix(f, dir+"/") {
			dir = path.Dir(dir)
		}
	}
	if dir == "." || dir == "/" {
		return ""
	}
	return dir + "/"
}

type dismissed struct{ ref, file, reason, title string }

// RuleSuggestions lists the rules worth having, from what people dismissed.
func (s *Store) RuleSuggestions(ctx context.Context, projectID string) ([]RuleSuggestion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT f.seq,f.rule_id,f.file,f.title,
		COALESCE((SELECT e.reason FROM finding_events e WHERE e.finding_uid=f.uid AND e.kind='status' AND e.to_value='not_reproduced' ORDER BY e.at DESC, e.id DESC LIMIT 1),''),
		COALESCE((SELECT e.actor FROM finding_events e WHERE e.finding_uid=f.uid AND e.kind='status' AND e.to_value='not_reproduced' ORDER BY e.at DESC, e.id DESC LIMIT 1),'')
		FROM findings f WHERE f.project_id=? AND f.status='not_reproduced' AND f.kind<>'secrets' AND f.rule_id<>'' AND f.file<>'' ORDER BY f.seq`, projectID)
	if err != nil {
		return nil, fmt.Errorf("read decisions: %w", err)
	}
	by := map[string][]dismissed{}
	for rows.Next() {
		var seq int64
		var rule, actor string
		var d dismissed
		if err := rows.Scan(&seq, &rule, &d.file, &d.title, &d.reason, &actor); err != nil {
			rows.Close()
			return nil, fmt.Errorf("read decisions: %w", err)
		}
		if actor == "" || actor == SystemActor {
			continue // followed a decision; it is not one of its own
		}
		d.ref = DisplayID(seq)
		by[rule] = append(by[rule], d)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	out := []RuleSuggestion{}
	if len(by) == 0 {
		return out, nil
	}
	have, err := s.Rules(ctx, projectID)
	if err != nil {
		return nil, err
	}
	declined := map[string]int{}
	drows, err := s.db.QueryContext(ctx, `SELECT key,seen FROM finding_suggestions_declined WHERE project_id=?`, projectID)
	if err != nil {
		return nil, fmt.Errorf("read decisions: %w", err)
	}
	for drows.Next() {
		var k string
		var n int
		if err := drows.Scan(&k, &n); err != nil {
			drows.Close()
			return nil, err
		}
		declined[k] = n
	}
	drows.Close()
	for _, rule := range sortedKeysOf(by) {
		for _, g := range scopes(by[rule]) {
			id := suggestionID(projectID, rule, g.path)
			if n, ok := declined[id]; ok && len(g.list) < n+SuggestAfter {
				continue // asked before; ask again only after as many new ones
			}
			covered := false
			for _, r := range have {
				covered = covered || (r.RuleID == rule && strings.HasPrefix(g.path, r.Path))
			}
			if covered {
				continue
			}
			var confirmed, open int
			if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(label='verified'),0), COALESCE(SUM(status IN ('open','fixing') AND label<>'verified'),0) FROM findings
				WHERE project_id=? AND rule_id=? AND (file=? OR (?<>'' AND substr(file,1,?)=?))`, projectID, rule, g.path, strings.TrimSuffix(g.path, "/"), len([]rune(g.path)), g.path).Scan(&confirmed, &open); err != nil {
				return nil, fmt.Errorf("read decisions: %w", err)
			}
			if confirmed > 0 {
				continue
			}
			sg := RuleSuggestion{ID: id, ProjectID: projectID, RuleID: rule, Path: g.path, Title: g.list[len(g.list)-1].title, From: []string{}, Reasons: []string{}, Open: open}
			for _, d := range g.list {
				sg.From = append(sg.From, d.ref)
				if d.reason != "" && !hasText(sg.Reasons, d.reason) && len(sg.Reasons) < 5 {
					sg.Reasons = append(sg.Reasons, d.reason)
				}
			}
			out = append(out, sg)
		}
	}
	return out, nil
}

type scope struct {
	path string
	list []dismissed
}

// scopes groups what one rule had dismissed into folders with enough of it.
// A folder is never the whole project.
func scopes(list []dismissed) []scope {
	if len(list) < SuggestAfter {
		return nil
	}
	files := make([]string, len(list))
	same := true
	for i, d := range list {
		files[i] = d.file
		same = same && d.file == list[0].file
	}
	if same {
		return []scope{{list[0].file, list}}
	}
	if dir := commonFolder(files); dir != "" {
		return []scope{{dir, list}}
	}
	// Spread over the project: look at each top folder on its own.
	top := map[string][]dismissed{}
	for _, d := range list {
		if head, _, ok := strings.Cut(d.file, "/"); ok {
			top[head] = append(top[head], d)
		}
	}
	var out []scope
	for _, k := range sortedKeysOf(top) {
		if len(top[k]) == len(list) {
			continue
		}
		out = append(out, scopes(top[k])...)
	}
	return out
}

func sortedKeysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Store) suggestion(ctx context.Context, id string) (*RuleSuggestion, error) {
	ps, err := s.Projects(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		list, err := s.RuleSuggestions(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		for i := range list {
			if list[i].ID == id {
				return &list[i], nil
			}
		}
	}
	return nil, notFound("there is no suggestion %s any more", CleanText(id, false))
}

// ApproveSuggestion turns a suggestion into a rule. With open true, the open
// findings it covers get the same decision now.
func (s *Store) ApproveSuggestion(ctx context.Context, id, reason, by string, open bool) (*Rule, []string, error) {
	sg, err := s.suggestion(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	reason = strings.TrimSpace(redact.String(CleanText(reason, false)))
	if reason == "" && len(sg.Reasons) > 0 {
		reason = sg.Reasons[len(sg.Reasons)-1]
	}
	if reason == "" {
		return nil, nil, invalid("say why these results do not count")
	}
	if by == "" {
		by = "local user"
	}
	now := s.now()
	r := &Rule{ID: core.NewID("frl"), ProjectID: sg.ProjectID, RuleID: sg.RuleID, Path: sg.Path, Title: sg.Title, Reason: reason, From: sg.From,
		ApprovedBy: redact.Secrets(by), CreatedAt: now, ExpiresAt: now.Add(RuleLife)}
	from, _ := json.Marshal(r.From)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO finding_rules(id,project_id,rule_id,path,title,reason,from_refs,approved_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.ProjectID, r.RuleID, r.Path, r.Title, r.Reason, string(from), r.ApprovedBy, ts(now), ts(r.ExpiresAt)); err != nil {
		return nil, nil, fmt.Errorf("save the rule: %w", err)
	}
	var closed []string
	if open {
		fs, err := s.List(ctx, Filter{ProjectID: r.ProjectID, Statuses: []core.FindingStatus{core.StatusOpen}, FilePrefix: r.Path})
		if err != nil {
			return r, nil, err
		}
		for _, f := range fs {
			if f.RuleID != r.RuleID || f.Label == core.LabelVerified || !inPath(r.Path, f.Location.File) {
				continue
			}
			if _, err := s.UpdateStatus(ctx, "", f.UID, StatusChange{To: core.StatusNotReproduced, Reason: r.why(), Actor: SystemActor}); err != nil {
				return r, closed, err
			}
			if _, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO finding_rule_hits(finding_uid,rule_ref) VALUES(?,?)`, f.UID, r.ID); err != nil {
				return r, closed, fmt.Errorf("save the rule: %w", err)
			}
			closed = append(closed, f.ID)
		}
		if len(closed) > 0 {
			_, _ = s.db.ExecContext(ctx, `UPDATE finding_rules SET hits=hits+? WHERE id=?`, len(closed), r.ID)
			r.Applied = len(closed)
		}
	}
	return r, closed, nil
}

func (r *Rule) why() string {
	return fmt.Sprintf("covered by the rule %s approved for %s in %s (%s)", r.ApprovedBy, r.RuleID, r.Path, r.Reason)
}

// DeclineSuggestion stops asking about a suggestion until as many new
// findings were dismissed again.
func (s *Store) DeclineSuggestion(ctx context.Context, id, by string) error {
	sg, err := s.suggestion(ctx, id)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT OR REPLACE INTO finding_suggestions_declined(project_id,key,seen,by,at) VALUES(?,?,?,?,?)`,
		sg.ProjectID, sg.ID, len(sg.From), redact.Secrets(by), ts(s.now()))
	return err
}

// Rules lists the approved rules that still work, newest first. projectID ""
// lists those of every project.
func (s *Store) Rules(ctx context.Context, projectID string) ([]Rule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,project_id,rule_id,path,title,reason,from_refs,approved_by,created_at,expires_at,hits FROM finding_rules
		WHERE (?='' OR project_id=?) AND expires_at>? ORDER BY created_at DESC, id`, projectID, projectID, ts(s.now()))
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var r Rule
		var from, created, expires string
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.RuleID, &r.Path, &r.Title, &r.Reason, &from, &r.ApprovedBy, &created, &expires, &r.Applied); err != nil {
			return nil, fmt.Errorf("list rules: %w", err)
		}
		_ = json.Unmarshal([]byte(from), &r.From)
		r.CreatedAt, r.ExpiresAt = parseTS(created), parseTS(expires)
		out = append(out, r)
	}
	return out, rows.Err()
}

// RemoveRule ends a rule and opens every finding it closed that nobody
// decided since. It returns their ids.
func (s *Store) RemoveRule(ctx context.Context, id, by string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.finding_uid FROM finding_rule_hits h JOIN findings f ON f.uid=h.finding_uid WHERE h.rule_ref=? AND f.status='not_reproduced'
		AND COALESCE((SELECT e.actor FROM finding_events e WHERE e.finding_uid=f.uid AND e.kind='status' ORDER BY e.at DESC, e.id DESC LIMIT 1),'')=?`, id, SystemActor)
	if err != nil {
		return nil, fmt.Errorf("read the rule: %w", err)
	}
	var uids []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			rows.Close()
			return nil, err
		}
		uids = append(uids, u)
	}
	rows.Close()
	res, err := s.db.ExecContext(ctx, `DELETE FROM finding_rules WHERE id=?`, id)
	if err != nil {
		return nil, fmt.Errorf("remove the rule: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, notFound("there is no rule %s", CleanText(id, false))
	}
	out := []string{}
	for _, u := range uids {
		f, err := s.UpdateStatus(ctx, "", u, StatusChange{To: core.StatusOpen, Reason: "the rule that closed it was removed", Actor: by})
		if err != nil {
			return out, err
		}
		out = append(out, f.ID)
	}
	return out, nil
}

// applyRule gives a new finding the decision of an approved rule.
func (s *Store) applyRule(ctx context.Context, tx dbtx, projectID string, p *prepared, now time.Time) (id, reason string, err error) {
	in := &p.in
	if !ActiveStatus(in.Status) || in.Label == core.LabelVerified || in.Kind == "secrets" || in.RuleID == "" || in.Location.File == "" {
		return "", "", nil
	}
	var r Rule
	err = tx.QueryRowContext(ctx, `SELECT id,rule_id,path,reason,approved_by FROM finding_rules WHERE project_id=? AND rule_id=? AND expires_at>?
		AND (path=? OR (substr(path,-1)='/' AND substr(?,1,length(path))=path)) ORDER BY length(path) DESC LIMIT 1`,
		projectID, in.RuleID, ts(now), in.Location.File, in.Location.File).Scan(&r.ID, &r.RuleID, &r.Path, &r.Reason, &r.ApprovedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("check rules: %w", err)
	}
	in.Status, in.Acceptance = core.StatusNotReproduced, nil
	if _, err := tx.ExecContext(ctx, `UPDATE finding_rules SET hits=hits+1 WHERE id=?`, r.ID); err != nil {
		return "", "", fmt.Errorf("check rules: %w", err)
	}
	return r.ID, r.why() + ". To undo, re-open this finding, or run: kestiro findings rules remove " + r.ID, nil
}
