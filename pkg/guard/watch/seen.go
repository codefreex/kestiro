// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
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
// as a fingerprint) and notices when a change names one that none of them
// mentioned. What a person typed to the agent does not pass through Kestiro,
// so an id that only a person named is noticed too.

const (
	seenFor      = 24 * time.Hour
	maxSeenBatch = 100000 // ids kept of one result
)

func pickIDs(p *policy.Policy) policy.Reaction { return p.Detect.UnseenIDs }

// declaredIDs lists the arguments the policy marks as ids for this tool. The
// value is true when a layer that enforces does.
func declaredIDs(set *policy.Set, tool string) map[string]bool {
	out := map[string]bool{}
	for _, l := range set.Layers {
		if s, ok := l.ToolSpecFor(tool); ok {
			for _, id := range s.IDs {
				out[id] = out[id] || l.Mode == policy.Enforce
			}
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
		w.remember(c, stopsUnseen(set), plainText(result), now)
	}
}

// plainText is the text in a result as the agent reads it: the values and
// names of JSON, also of JSON inside its texts, without its escapes.
func plainText(raw []byte) string {
	var b strings.Builder
	var walk func(v any, depth int)
	add := func(s string) { b.WriteString(s); b.WriteByte('\n') }
	parse := func(s []byte, depth int) bool {
		if s = bytes.TrimSpace(s); len(s) < 2 || depth > 40 || s[0] != '{' && s[0] != '[' && s[0] != '"' {
			return false
		}
		dec := json.NewDecoder(bytes.NewReader(s))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) != nil || dec.More() {
			return false
		}
		walk(v, depth+1)
		return true
	}
	walk = func(v any, depth int) {
		switch t := v.(type) {
		case string:
			if !parse([]byte(t), depth) {
				add(t)
			}
		case json.Number:
			add(t.String())
		case []any:
			for _, e := range t {
				walk(e, depth+1)
			}
		case map[string]any:
			for k, e := range t {
				add(k)
				walk(e, depth+1)
			}
		}
	}
	if !parse(raw, 0) {
		return string(raw)
	}
	return b.String()
}

// approvedIDs remembers the ids of a call a person let run.
func (w *Watch) approvedIDs(c *engine.Call, set *policy.Set, d *engine.Decision, now time.Time) {
	for _, n := range d.Notices {
		if n.Rule == RuleUnseenID {
			if b, err := json.Marshal(c.Args); err == nil {
				w.remember(c, stopsUnseen(set), plainText(b), now)
			}
			return
		}
	}
}

const refreshSeen = 3600 // seconds after which an id is written again

// stopsUnseen reports whether a call with an unknown id is held or blocked.
func stopsUnseen(set *policy.Set) bool {
	return set.Reaction(true, pickIDs, policy.DefaultUnseenIDs).Action() != policy.Allow
}

// remember keeps the ids in a text as seen by the agent. With atOnce they are
// written now: the agent's next call can come through another program, which
// would refuse an id that still waits for the next Flush.
func (w *Watch) remember(c *engine.Call, atOnce bool, text string, now time.Time) {
	agent, at := agentOf(c), now.Unix()
	var add []int64
	w.mu.Lock()
	known := w.seen[agent]
	if known == nil || len(known) > 200000 {
		known = map[int64]int64{}
		w.seen[agent] = known
	}
	idTokens(text, func(t string) bool {
		h := tokenHash(agent, t)
		if last, ok := known[h]; !ok || at-last > refreshSeen {
			known[h] = at
			add = append(add, h)
		}
		return len(add) < maxSeenBatch
	})
	w.mu.Unlock()
	if len(add) == 0 {
		return
	}
	write := w.write
	if atOnce {
		write = w.writeNow
	}
	write(func(ctx context.Context, tx *sql.Tx) error {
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

// hasSeen reports whether the agent has seen a value. When that cannot be
// told it says yes.
func (w *Watch) hasSeen(ctx context.Context, agent, value string, now time.Time) bool {
	if w.db == nil {
		return true
	}
	ok := true
	oldest := now.Add(-seenFor).Unix()
	idTokens(value, func(t string) bool {
		h := tokenHash(agent, t)
		w.mu.Lock()
		at, mem := w.seen[agent][h]
		w.mu.Unlock()
		if mem && at >= oldest {
			return true
		}
		if err := w.db.QueryRowContext(ctx, `SELECT at FROM guard_seen_ids WHERE agent=? AND token=?`, agent, h).Scan(&at); err == sql.ErrNoRows || err == nil && at < oldest {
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
	type named struct {
		name, value string
		enforced    bool // a layer that enforces asks about it
	}
	var check []named
	for n, enforced := range names {
		for _, v := range valuesAt(c.Args, strings.Split(n, ".")) {
			check = append(check, named{n, v, enforced})
		}
	}
	if explicit && f.Kind == policy.KindWrite && c.SQL == nil && engine.CommandText(c) == "" && c.Path == "" {
		enforced := set.Reaction(true, pickIDs, policy.ReactOff).Action() != policy.Allow
		tool := strings.ToLower(c.Tool)
		makes := strings.Contains(tool, "create") || strings.Contains(tool, "insert") || strings.Contains(tool, "upsert")
		for k, v := range c.Args {
			if _, ok := names[k]; ok {
				continue
			}
			s, ok := scalar(v)
			if ok && idName(k) && hasDigit(s) && len(s) >= 5 && !(makes && strings.EqualFold(k, "id")) && !strings.ContainsAny(s, " /\\") {
				check = append(check, named{k, s, enforced})
				continue
			}
			if t, isText := v.(string); isText {
				for _, m := range looksID.FindAllString(t, 20) {
					check = append(check, named{k, m, enforced})
				}
			}
		}
	}
	// What is enforced first, then by name, so the same call always gets the
	// same answer.
	slices.SortFunc(check, func(a, b named) int {
		if a.enforced != b.enforced {
			if a.enforced {
				return -1
			}
			return 1
		}
		return strings.Compare(a.name+"\x00"+a.value, b.name+"\x00"+b.value)
	})
	for _, x := range check {
		if !hasDigit(x.value) || w.hasSeen(ctx, agent, x.value, now) {
			continue
		}
		reason := fmt.Sprintf("The call names %s %q, which is in no result this agent got through Kestiro. The agent may have made it up, or a person gave it.", strings.ReplaceAll(x.name, "_", " "), clip(x.value, 60))
		if n, ok := engine.React(set, pickIDs, policy.DefaultUnseenIDs, RuleUnseenID, reason, c.Tool+"\x00"+x.name+"\x00"+x.value); ok {
			if !x.enforced {
				n.Action = policy.Allow
			}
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
