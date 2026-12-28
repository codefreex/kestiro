// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// conflictWindow is how long after a change by one agent a change of the
// same thing by another one counts as a conflict.
const conflictWindow = 30 * time.Minute

func pickConflicts(p *policy.Policy) policy.Reaction { return p.Detect.Conflicts }

// target is something a call changes. value stands for what it is set to.
type target struct{ resource, what, value string }

// placeArgs name where a thing is, idArgs which one it is.
var (
	placeArgs = map[string]bool{"owner": true, "repo": true, "repository": true, "project": true, "project_id": true, "workspace": true, "database": true, "db": true,
		"table": true, "collection": true, "bucket": true, "namespace": true, "account": true, "region": true, "calendar_id": true, "channel": true, "board_id": true}
	idArgs  = map[string]bool{"id": true, "number": true, "key": true, "slug": true, "path": true, "file_path": true, "filename": true, "branch": true, "charge": true, "ref": false, "sku": true, "ticket": true, "issue": true, "order": true, "customer": true, "invoice": true, "email": false}
	notIDs  = []string{"idempotency", "request", "trace", "session", "correlation", "nonce", "tool_call", "message_thread", "client_token", "parent"}
	verbs   = regexp.MustCompile(`(?i)(^|[._\-/])(create|update|edit|set|put|patch|delete|remove|modify|change|write|save|add|close|open|reopen|assign|move|rename|merge|cancel|refund|archive|restore|replace|append|insert|upsert|publish|approve|reject|transition|apply|post|push|commit|file|content|contents)(?:$|([._\-/])|([A-Z]))`)
	whereRE = regexp.MustCompile(`(?is)\bwhere\b(.*)$`)
	spaces  = regexp.MustCompile(`\s+`)
)

func idName(k string) bool {
	l := strings.ToLower(k)
	for _, n := range notIDs {
		if strings.Contains(l, n) {
			return false
		}
	}
	return idArgs[l] || strings.HasSuffix(l, "_id") || strings.HasSuffix(l, "_number") || strings.HasSuffix(l, "_key") || strings.HasSuffix(k, "Id") || strings.HasSuffix(k, "Number")
}

func scalar(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		if t == "" || len(t) > 300 {
			return "", false
		}
		return t, true
	case float64:
		return strings.TrimSuffix(fmt.Sprintf("%.6f", t), ".000000"), true
	case json.Number:
		return t.String(), true
	case int, int64:
		return fmt.Sprint(t), true
	}
	return "", false
}

func digest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:12])
}

// noun is the kind of thing a tool works on: update_issue and close_issue
// are both about an issue.
func noun(tool string) string {
	s := tool
	for i := 0; i < 3; i++ {
		t := verbs.ReplaceAllString(s, "$1$3$4")
		if t == s {
			break
		}
		s = t
	}
	s = strings.Trim(strings.ToLower(s), "._-/")
	return strings.TrimSuffix(s, "s")
}

// targets lists what a call changes.
func targets(c *engine.Call) []target {
	if c.SQL != nil {
		return sqlTargets(c)
	}
	if p := c.Path; p != "" {
		if !filepath.IsAbs(p) && c.Dir != "" {
			p = filepath.Join(c.Dir, p)
		}
		full := filepath.ToSlash(filepath.Clean(p))
		if runtime.GOOS == "windows" {
			full = strings.ToLower(full) // one file, however it is written
		}
		return []target{{"file:" + full, "the file " + filepath.Base(p), digest(c.Args)}}
	}
	if engine.CommandText(c) != "" {
		return nil // what a command changes cannot be told from its text
	}
	var ids, where, what []string
	rest := map[string]any{}
	keys := make([]string, 0, len(c.Args))
	for k := range c.Args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v, ok := scalar(c.Args[k])
		switch l := strings.ToLower(k); {
		case ok && placeArgs[l]:
			where = append(where, l+"="+v)
		case ok && idName(k):
			ids = append(ids, l+"="+v)
			what = append(what, v)
		default:
			rest[k] = c.Args[k]
		}
	}
	if len(ids) == 0 {
		return nil
	}
	n := noun(c.Tool)
	return []target{{"tool:" + c.Server + ":" + n + ":" + strings.Join(append(where, ids...), "&"),
		strings.TrimSpace(strings.ReplaceAll(n, "_", " ") + " " + strings.Join(what, " ")), digest(rest)}}
}

func sqlTargets(c *engine.Call) []target {
	db, _ := c.Args["database"].(string)
	var tables []string
	switch t := c.Args["tables"].(type) {
	case []string:
		tables = t
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				tables = append(tables, s)
			}
		}
	}
	if len(tables) == 0 {
		return nil
	}
	which := ""
	if m := whereRE.FindStringSubmatch(c.SQL.Statement); m != nil {
		which = strings.ToLower(strings.TrimSpace(spaces.ReplaceAllString(m[1], " ")))
	}
	if ps, ok := c.Args["params"]; ok && strings.Contains(which, "$") || strings.Contains(which, "?") {
		b, _ := json.Marshal(ps)
		which += string(b)
	}
	switch strings.ToLower(c.SQL.Op) {
	case "insert", "copy", "select":
		return nil // new rows do not collide
	case "update", "delete", "merge":
		if which == "" {
			which = "*"
		}
		return []target{{"sql:" + c.Server + ":" + db + ":" + strings.ToLower(tables[0]) + ":" + which, "the same rows of " + tables[0], digest(c.SQL.Statement)}}
	}
	return []target{{"sql:" + c.Server + ":" + db + ":" + strings.ToLower(tables[0]) + ":", "the table " + tables[0], digest(c.SQL.Statement)}}
}

func ago(d time.Duration) string {
	switch m := int(d.Round(time.Minute) / time.Minute); {
	case d < time.Minute:
		return "less than a minute ago"
	case m == 1:
		return "a minute ago"
	default:
		return fmt.Sprintf("%d minutes ago", m)
	}
}

func (w *Watch) lookConflict(c *engine.Call, set *policy.Set, f *policy.Facts, now time.Time) []engine.Notice {
	if w.db == nil || f.Kind != policy.KindWrite || !anyWants(set, pickConflicts, policy.DefaultConflicts) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	agent := agentOf(c)
	for _, t := range targets(c) {
		rows, err := w.db.QueryContext(ctx, `SELECT agent,session_id,at,value FROM guard_changes WHERE resource=? AND at>? ORDER BY at DESC LIMIT 20`,
			t.resource, now.Add(-conflictWindow).UTC().Format(tsFormat))
		if err != nil {
			return nil
		}
		var mine time.Time
		var other struct {
			agent, value string
			at           time.Time
		}
		found, sameKind := false, false
		for rows.Next() {
			var a, s, at, v string
			if rows.Scan(&a, &s, &at, &v) != nil {
				break
			}
			switch {
			case a == agent && s == c.SessionID:
				mine = parseTime(at)
			case !found:
				found, sameKind = true, a == agent
				other.agent, other.value, other.at = a, v, parseTime(at)
			}
		}
		rows.Close()
		if !found || other.value == t.value {
			continue // nobody, or it is set to the same again
		}
		// Two sessions of the same agent are often one after the other. They
		// only collide when this one had changed it before the other did.
		if sameKind && (mine.IsZero() || !mine.Before(other.at)) {
			continue
		}
		who := "Another agent, " + other.agent + ","
		if sameKind {
			who = "Another session of " + agent
		}
		reason := who + " changed " + t.what + " " + ago(now.Sub(other.at)) + ", and this call changes it again."
		if !mine.IsZero() && mine.Before(other.at) {
			reason = strings.TrimSuffix(reason, ".") + ". Before that, this agent had changed it, so the two may be undoing each other's work."
		}
		if n, ok := engine.React(set, pickConflicts, policy.DefaultConflicts, RuleConflict, reason, t.resource+"\x00"+other.agent); ok {
			return []engine.Notice{n}
		}
	}
	return nil
}

func (w *Watch) changed(c *engine.Call, d *engine.Decision, now time.Time) {
	if d.Kind != policy.KindWrite {
		return
	}
	ts := targets(c)
	if len(ts) == 0 {
		return
	}
	agent, at := agentOf(c), now.UTC().Format(tsFormat)
	// Another agent must see this change at once, so it does not wait for
	// the next Flush.
	w.writeNow(func(ctx context.Context, tx *sql.Tx) error {
		for _, t := range ts {
			if _, err := tx.ExecContext(ctx, `INSERT INTO guard_changes(resource,agent,session_id,at,what,value) VALUES(?,?,?,?,?,?)
				ON CONFLICT(resource,agent,session_id) DO UPDATE SET at=excluded.at, value=excluded.value`, t.resource, agent, c.SessionID, at, t.what, t.value); err != nil {
				return err
			}
		}
		if now.UnixNano()%97 == 0 {
			_, err := tx.ExecContext(ctx, `DELETE FROM guard_changes WHERE at<?`, now.Add(-24*time.Hour).UTC().Format(tsFormat))
			return err
		}
		return nil
	})
}

func (w *Watch) writeNow(f func(context.Context, *sql.Tx) error) {
	if w.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := w.apply(ctx, []func(context.Context, *sql.Tx) error{f}); err != nil {
		w.mu.Lock()
		w.pending = append(w.pending, f)
		w.mu.Unlock()
	}
}
