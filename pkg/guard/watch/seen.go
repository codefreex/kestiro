// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Made-up ids. A model that does not know an id can invent one that looks
// right. Kestiro remembers which ids the results an agent got contain (only
// as a fingerprint) and notices when a change names one that none of them,
// nor the person, mentioned.

const (
	seenFor      = 24 * time.Hour
	maxSeenBatch = 5000 // ids kept of one result
)

func pickIDs(p *policy.Policy) policy.Reaction { return p.Detect.UnseenIDs }

// declaredIDs lists the arguments the policy marks as ids for this tool.
func declaredIDs(set *policy.Set, tool string) []string {
	var out []string
	for _, l := range set.Layers {
		if s, ok := l.ToolSpecFor(tool); ok {
			out = append(out, s.IDs...)
		}
	}
	return out
}

func explicitIDs(set *policy.Set) bool {
	return set.Reaction(false, pickIDs, policy.ReactOff) != policy.ReactOff
}

func wantsIDs(set *policy.Set) bool {
	if explicitIDs(set) {
		return true
	}
	for _, l := range set.Layers {
		for _, t := range l.Policy.Tools {
			if len(t.IDs) > 0 {
				return true
			}
		}
	}
	return false
}

func tokenHash(agent, s string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(agent))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(s))
	return int64(h.Sum64())
}

// idTokens splits text into the words that can be ids: they have a digit.
func idTokens(s string, f func(string) bool) {
	start, digit := -1, false
	for i := 0; i <= len(s); i++ {
		var c byte
		if i < len(s) {
			c = s[i]
		}
		switch {
		case c >= '0' && c <= '9':
			digit = true
			fallthrough
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_' && start >= 0, c == '-' && start >= 0, c >= 0x80:
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && digit && i-start <= 200 {
			if !f(strings.ToLower(strings.TrimRight(s[start:i], "-_"))) {
				return
			}
		}
		start, digit = -1, false
	}
}

func (w *Watch) sawIDs(c *engine.Call, set *policy.Set, result []byte, now time.Time) {
	if wantsIDs(set) {
		w.remember(c, string(result), now)
	}
}

// Told remembers the ids in what a person said to the agent.
func (w *Watch) Told(c *engine.Call, text string) { w.remember(c, text, w.time(c.Time)) }

func (w *Watch) remember(c *engine.Call, text string, now time.Time) {
	agent := agentOf(c)
	var add []int64
	w.mu.Lock()
	known := w.seen[agent]
	if known == nil || len(known) > 200000 {
		known = map[int64]bool{}
		w.seen[agent] = known
	}
	idTokens(text, func(t string) bool {
		h := tokenHash(agent, t)
		if !known[h] {
			known[h] = true
			add = append(add, h)
		}
		return len(add) < maxSeenBatch
	})
	w.mu.Unlock()
	if len(add) == 0 {
		return
	}
	at := now.Unix()
	w.write(func(ctx context.Context, tx *sql.Tx) error {
		for part := range slices.Chunk(add, 200) {
			args := make([]any, 0, len(part)*4)
			for _, h := range part {
				args = append(args, agent, h, c.SessionID, at)
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO guard_seen_ids(agent,token,session_id,at) VALUES (?,?,?,?)`+strings.Repeat(",(?,?,?,?)", len(part)-1), args...); err != nil {
				return err
			}
		}
		if at%50 == 0 {
			_, err := tx.ExecContext(ctx, `DELETE FROM guard_seen_ids WHERE at<?`, now.Add(-7*24*time.Hour).Unix())
			return err
		}
		return nil
	})
}

func (w *Watch) hasSeen(ctx context.Context, agent, value string, now time.Time) bool {
	ok := true
	idTokens(value, func(t string) bool {
		h := tokenHash(agent, t)
		w.mu.Lock()
		mem := w.seen[agent][h]
		w.mu.Unlock()
		if mem {
			return true
		}
		var at int64
		if err := w.db.QueryRowContext(ctx, `SELECT at FROM guard_seen_ids WHERE agent=? AND token=?`, agent, h).Scan(&at); err == sql.ErrNoRows || err == nil && now.Sub(time.Unix(at, 0)) > seenFor {
			ok = false
		}
		return ok
	})
	return ok
}

// looksID matches ids inside longer text: ORD-10293, ch_3Nab12xyz, #48211.
var looksID = regexp.MustCompile(`\b[A-Z]{2,6}-\d{3,}\b|\b[a-z]{2,6}_[A-Za-z0-9]{6,}\b|#\d{4,}\b|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }

func (w *Watch) lookIDs(c *engine.Call, set *policy.Set, f *policy.Facts, now time.Time) []engine.Notice {
	names := declaredIDs(set, c.Tool)
	explicit := explicitIDs(set)
	if len(names) == 0 && (!explicit || f.Kind != policy.KindWrite) {
		return nil
	}
	if !anyWants(set, pickIDs, policy.DefaultUnseenIDs) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	agent := agentOf(c)
	type named struct{ name, value string }
	var check []named
	for _, n := range names {
		for _, v := range valuesAt(c.Args, strings.Split(n, ".")) {
			check = append(check, named{n, v})
		}
	}
	if explicit && f.Kind == policy.KindWrite && c.SQL == nil && engine.CommandText(c) == "" && c.Path == "" {
		makes := strings.Contains(strings.ToLower(c.Tool), "create") || strings.Contains(strings.ToLower(c.Tool), "insert") || strings.Contains(strings.ToLower(c.Tool), "upsert")
		for k, v := range c.Args {
			if slices.Contains(names, k) {
				continue
			}
			s, ok := scalar(v)
			if ok && idName(k) && hasDigit(s) && len(s) >= 5 && !(makes && strings.EqualFold(k, "id")) && !strings.ContainsAny(s, " /\\") {
				check = append(check, named{k, s})
				continue
			}
			if t, isText := v.(string); isText {
				for _, m := range looksID.FindAllString(t, 20) {
					check = append(check, named{k, m})
				}
			}
		}
	}
	for _, x := range check {
		if !hasDigit(x.value) || w.hasSeen(ctx, agent, x.value, now) {
			continue
		}
		reason := fmt.Sprintf("The call names %s %q, which is in nothing this agent has read. The agent may have made it up.", strings.ReplaceAll(x.name, "_", " "), clip(x.value, 60))
		if n, ok := engine.React(set, pickIDs, policy.DefaultUnseenIDs, RuleUnseenID, reason, c.Tool+"\x00"+x.name+"\x00"+x.value); ok {
			return []engine.Notice{n}
		}
	}
	return nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n] + "..."
}

func valuesAt(v any, path []string) []string {
	if len(path) == 0 {
		switch t := v.(type) {
		case []any:
			var out []string
			for _, e := range t {
				out = append(out, valuesAt(e, nil)...)
			}
			return out
		default:
			if s, ok := scalar(v); ok {
				return []string{s}
			}
		}
		return nil
	}
	switch t := v.(type) {
	case map[string]any:
		return valuesAt(t[path[0]], path[1:])
	case []any:
		var out []string
		for _, e := range t {
			out = append(out, valuesAt(e, path)...)
		}
		return out
	}
	return nil
}

func argsOf(raw string) map[string]any {
	var m map[string]any
	_ = json.Unmarshal([]byte(raw), &m)
	return m
}

func kindIn(data, tool string) policy.ToolKind {
	var d struct {
		Kind policy.ToolKind `json:"kind"`
	}
	if json.Unmarshal([]byte(data), &d) == nil && d.Kind != "" {
		return d.Kind
	}
	return policy.GuessKind(tool)
}
