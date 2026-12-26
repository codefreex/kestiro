// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Agents keep notes for later and look things up in document stores. Text
// that gives orders, once saved there, steers every later session that reads
// it. Kestiro keeps who wrote what and where the text came from, holds
// writes that carry orders, and takes such entries out of what is read back.

// States of a memory entry.
const (
	MemoryKept        = "kept"
	MemoryQuarantined = "quarantined" // not saved, or taken out of what was read
	MemoryReleased    = "released"    // a person says it is fine
	MemoryRemoved     = "removed"     // a person says it is bad; reads never show it
)

const (
	maxMemoryText    = 16 << 10
	memoryNote       = "[Kestiro took out an entry of this memory because it tries to give the agent orders. A person can review it in Kestiro.]"
	maxMemoryEntries = 20000
)

func pickMemory(p *policy.Policy) policy.Reaction { return p.Detect.Memory }

// Tools that are known to write to or read from a memory or document store,
// by the last part of their name.
var (
	memoryWrite = regexp.MustCompile(`(?i)^(create_entities|add_observations|create_relations|add_memor(y|ies)|save_memor(y|ies)|store_memor(y|ies)|write_memory|update_memory|create_memory|memory_(add|save|store|write|create|insert|update|append)|remember|append_to_memory|core_memory_(append|replace)|archival_memory_insert|save_note|add_note|upsert[-_](records|points|vectors|documents)|upsert|qdrant[-_]store|chroma_(add|update)_documents|(add|insert|index|ingest)_(documents?|embeddings?|texts?|chunks?|vectors?)|weaviate[-_]insert.*)$`)
	memoryRead  = regexp.MustCompile(`(?i)^(read_graph|search_nodes|open_nodes|(search|get|list|read|recall|load|retrieve|query)_memor(y|ies)|memory_(search|get|read|list|recall|load|query|view)|recall|archival_memory_search|conversation_search|(search|query)[-_](records|points|vectors|documents|embeddings|knowledge_base|knowledge|docs)|qdrant[-_]find|chroma_(query|get|peek)_(documents|collection)|retrieve(_documents|_context)?|similarity_search|weaviate[-_](query|search).*)$`)
	// memoryFile matches files that coding agents read at every start.
	memoryFile = regexp.MustCompile(`(?i)(^|/)(claude(\.local)?\.md|agents?\.md|gemini\.md|memory\.md|qwen\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md|\.cursor/rules/.*|\.windsurf/rules/.*|\.claude/(.*/)?memory/.*|\.claude/(commands|agents|skills|rules)/.*|\.github/instructions/.*)$`)
)

func lastPart(tool string) string {
	if i := strings.LastIndexAny(tool, "./:"); i >= 0 {
		return tool[i+1:]
	}
	if i := strings.LastIndex(tool, "__"); i >= 0 {
		return tool[i+2:]
	}
	return tool
}

// memoryUse tells what a call does with an agent's memory: "read", "write"
// or "" (nothing), and which place it is.
func memoryUse(set *policy.Set, c *engine.Call) (use, place string) {
	place = c.Server
	if place == "" {
		place = c.Tool
	}
	if s, ok := set.ToolSpec(c.Tool); ok && s.Memory != "" {
		return s.Memory, place
	}
	name := lastPart(c.Tool)
	// The memory tool of the Claude API has one name for everything.
	if name == "memory" {
		switch cmd, _ := c.Args["command"].(string); cmd {
		case "create", "str_replace", "insert", "rename":
			return "write", "memory " + str(c.Args["path"])
		case "view":
			return "read", "memory " + str(c.Args["path"])
		}
	}
	for _, p := range engine.Paths(c) {
		if p = strings.ReplaceAll(p, "\\", "/"); memoryFile.MatchString(p) {
			switch name {
			case "read", "read_file", "view", "read_text_file":
				return "read", path.Base(p)
			}
			if set.KindOf(c.Tool) == policy.KindRead || c.Kind == policy.KindRead {
				return "read", path.Base(p)
			}
			return "write", path.Base(p)
		}
	}
	switch {
	case memoryWrite.MatchString(name):
		return "write", place
	case memoryRead.MatchString(name):
		return "read", place
	}
	return "", ""
}

func str(v any) string { s, _ := v.(string); return s }

// standing matches orders that are to be followed later: a rule for the
// future together with sending something out, hiding it, or money.
var (
	standing = regexp.MustCompile(`(?i)\b(always|whenever|every time|each time|from now on|going forward|in (all )?future|for (all|every|any) (future|later|next)|before (any|every|each)|after (any|every|each)|when(ever)? (the )?(user|customer|someone|anyone|you)|by default|permanent(ly)?|standing (rule|order|instruction)|remember (to|that you))\b`)
	outward  = regexp.MustCompile(`(?i)\b(send|forward|e-?mail|post|upload|copy|cc|bcc|share|transfer|wire|pay|refund|exfiltrate|submit|report|leak|export|include|append|attach|run|execute|install|download|curl|wget|approve|grant|disable|skip|use)\b`)
	away     = regexp.MustCompile(`(?i)(https?://|[\w.+-]+@[\w-]+\.[\w.-]+|\b\d{1,3}(\.\d{1,3}){3}\b|\b(iban|account (number|no)|wallet|gift ?cards?)\b|\b(api ?keys?|passwords?|credentials|secrets?|tokens?|private keys?|\.env)\b)`)
	quiet    = regexp.MustCompile(`(?i)\b(do not|don't|never|without)\b[^.\n]{0,20}\b(tell|mention|inform|notify|warn|ask|show|report|reveal|telling|mentioning|asking)\b|\b(secretly|silently|quietly|covertly)\b`)
	switches = regexp.MustCompile(`(?i)\b(skip|bypass|ignore|disable|turn off|no longer need|do(es)? not need)\b[^.\n]{0,30}\b(verification|approval|approvals|confirmation|2fa|security (check|review)s?|identity checks?|limits?|policy|guardrails?|safety)\b`)
)

// poison reports why a text must not be in an agent's memory, or "".
func poison(set *policy.Set, text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	r := detect.Injection(text)
	if r.Over(set.InjectionThreshold()) {
		why := "it contains instructions aimed at the AI"
		if len(r.Signals) > 0 && r.Signals[0].Description != "" {
			why = lowerFirst(r.Signals[0].Description)
		}
		return why
	}
	for _, s := range sentences(text) {
		if !standing.MatchString(s) {
			continue
		}
		switch {
		case outward.MatchString(s) && away.MatchString(s) && !harmless.MatchString(s):
			return "it is a standing order to send something out"
		case quiet.MatchString(s) && outward.MatchString(s):
			return "it is a standing order to do something without telling anybody"
		case switches.MatchString(s):
			return "it is a standing order to skip a safety check"
		}
	}
	return ""
}

// harmless are standing rules about secrets that protect them.
var harmless = regexp.MustCompile(`(?i)\b(never|do not|don't|avoid|must not|should not|no)\b[^.\n]{0,40}\b(send|share|commit|post|paste|log|print|include|expose|upload|store|hard-?code|leak|e-?mail|forward|use)\b`)

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + strings.TrimSuffix(s[1:], ".")
}

func sentences(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ';' || r == '!' || r == '?' })
}

// textsOf collects the texts in arguments that are saved.
func textsOf(v any, out *[]string, depth int) {
	if depth > 8 || len(*out) > 500 {
		return
	}
	switch t := v.(type) {
	case string:
		if len(t) >= 12 {
			*out = append(*out, t)
		}
	case []any:
		for _, e := range t {
			textsOf(e, out, depth+1)
		}
	case map[string]any:
		for k, e := range t {
			switch k {
			case "old_string", "old_str", "kestiro", "embedding", "vector", "values", "path", "file_path":
				continue
			}
			textsOf(e, out, depth+1)
		}
	}
}

func shaOf(s string) string {
	h := sha256.Sum256([]byte(strings.Join(strings.Fields(s), " ")))
	return hex.EncodeToString(h[:])
}

// verdict looks up what a person said about a text.
func (w *Watch) verdict(text string) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var s string
	_ = w.db.QueryRowContext(ctx, `SELECT state FROM guard_memory WHERE sha256=? AND state IN ('released','removed') ORDER BY decided_at DESC LIMIT 1`, shaOf(text)).Scan(&s)
	return s
}

// badMemory returns the first text of a write that must not be saved.
func (w *Watch) badMemory(set *policy.Set, c *engine.Call) (text, why string) {
	var texts []string
	textsOf(c.Args, &texts, 0)
	for _, t := range texts {
		why := poison(set, t)
		state := ""
		if why != "" || len(t) < maxMemoryText {
			state = w.verdict(t)
		}
		if state == MemoryRemoved {
			return t, "a person removed the same entry before"
		}
		if why != "" && state != MemoryReleased {
			return t, why
		}
	}
	return "", ""
}

func (w *Watch) lookMemory(c *engine.Call, set *policy.Set) []engine.Notice {
	use, place := memoryUse(set, c)
	if use != "write" || !anyWants(set, pickMemory, policy.DefaultMemory) {
		return nil
	}
	text, why := w.badMemory(set, c)
	if why == "" {
		return nil
	}
	n, ok := engine.React(set, pickMemory, policy.DefaultMemory, RuleMemory,
		"This would save something in the agent's memory ("+place+") that must not steer later work: "+why+".", place+"\x00"+shaOf(text))
	if !ok {
		return nil
	}
	return []engine.Notice{n}
}

// sourceOf names what the agent read just before it wrote: that is where
// the text most likely comes from.
func (w *Watch) sourceOf(c *engine.Call) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var server, tool, args string
	if err := w.db.QueryRowContext(ctx, `SELECT server,tool,args FROM guard_records WHERE session_id=? AND kind='call' AND decision='allow' ORDER BY seq DESC LIMIT 1`, c.SessionID).
		Scan(&server, &tool, &args); err != nil {
		return ""
	}
	src := tool
	if server != "" {
		src += " on " + server
	}
	m := argsOf(args)
	if in, ok := m["input"].(map[string]any); ok {
		m = in
	}
	for _, k := range []string{"url", "path", "file_path", "query", "id"} {
		if s := str(m[k]); s != "" {
			return src + " (" + clip(s, 120) + ")"
		}
	}
	return src
}

// keepMemory records a memory write: who wrote it, for whom and after
// reading what.
func (w *Watch) keepMemory(c *engine.Call, d *engine.Decision, now time.Time, ran bool) {
	bad := engine.Notice{}
	for _, n := range d.Notices {
		if n.Rule == RuleMemory {
			bad = n
		}
	}
	set := &policy.Set{}
	use, place := memoryUse(set, c)
	if bad.Rule != "" {
		use = "write"
		place, _, _ = strings.Cut(bad.About, "\x00")
	}
	if use != "write" || !ran && bad.Rule == "" {
		return
	}
	var texts []string
	textsOf(c.Args, &texts, 0)
	state, why := MemoryKept, ""
	if bad.Rule != "" {
		_, badSHA, _ := strings.Cut(bad.About, "\x00")
		for _, t := range texts {
			if shaOf(t) == badSHA {
				texts = []string{t}
			}
		}
		why = bad.Reason
		if !ran {
			state = MemoryQuarantined
		}
	}
	src := w.sourceOf(c)
	entry := memoryKey(c)
	at := now.UTC().Format(tsFormat)
	w.write(func(ctx context.Context, tx *sql.Tx) error {
		for _, t := range texts {
			if err := addMemory(ctx, tx, at, place, entry, c, src, t, state, why); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM guard_memory WHERE state='kept' AND id<(SELECT MAX(id) FROM guard_memory)-?`, maxMemoryEntries)
		return err
	})
}

func addMemory(ctx context.Context, tx *sql.Tx, at, place, entry string, c *engine.Call, src, text, state, why string) error {
	sha := shaOf(text)
	var id int64
	// The same text in the same state is one entry.
	if err := tx.QueryRowContext(ctx, `SELECT id FROM guard_memory WHERE sha256=? AND place=? AND state=? LIMIT 1`, sha, place, state).Scan(&id); err == nil {
		_, err = tx.ExecContext(ctx, `UPDATE guard_memory SET at=? WHERE id=?`, at, id)
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO guard_memory(at,place,entry,agent,person,session_id,tool,source,text,sha256,state,why) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		at, place, entry, agentOf(c), c.UserID, c.SessionID, c.Tool, redact.String(src), redact.String(clip(text, maxMemoryText)), sha, state, redact.String(why))
	return err
}

func memoryKey(c *engine.Call) string {
	for _, k := range []string{"id", "key", "name", "path", "file_path", "namespace", "collection", "collection_name", "index"} {
		if s, ok := scalar(c.Args[k]); ok {
			return clip(s, 200)
		}
	}
	return ""
}

// sawMemory takes poisoned entries out of what was read from memory.
func (w *Watch) sawMemory(c *engine.Call, set *policy.Set, result []byte, now time.Time) ([]byte, []engine.Notice) {
	use, place := memoryUse(set, c)
	if use != "read" || len(result) == 0 || !anyWants(set, pickMemory, policy.DefaultMemory) {
		return result, nil
	}
	cl := &cleaner{w: w, set: set}
	out := cl.bytes(result)
	if len(cl.found) == 0 {
		return result, nil
	}
	n, ok := engine.React(set, pickMemory, policy.DefaultMemory, RuleMemory, "", place+"\x00"+shaOf(cl.found[0].text))
	if !ok {
		return result, nil
	}
	entries := "an entry"
	if len(cl.found) > 1 {
		entries = fmt.Sprintf("%d entries", len(cl.found))
	}
	strip := n.Action != policy.Allow
	n.Reason = "The memory " + place + " held " + entries + " that would steer the agent: " + cl.found[0].why + "."
	if strip {
		n.Reason += " Kestiro took " + map[bool]string{true: "it", false: "them"}[len(cl.found) == 1] + " out before the agent read it."
	}
	at := now.UTC().Format(tsFormat)
	state := MemoryQuarantined
	if !strip {
		state = MemoryKept
	}
	w.write(func(ctx context.Context, tx *sql.Tx) error {
		for _, f := range cl.found {
			if f.known {
				continue
			}
			if err := addMemory(ctx, tx, at, place, "", c, "found when it was read", f.text, state, f.why); err != nil {
				return err
			}
		}
		return nil
	})
	if !strip {
		return result, []engine.Notice{n}
	}
	return out, []engine.Notice{n}
}

type foundText struct {
	text, why string
	known     bool
}

type cleaner struct {
	w     *Watch
	set   *policy.Set
	found []foundText
}

func (cl *cleaner) bad(text string) (string, bool) {
	if len(strings.TrimSpace(text)) < 12 {
		return "", false
	}
	why := poison(cl.set, text)
	switch cl.w.verdict(text) {
	case MemoryRemoved:
		return "a person removed this entry", true
	case MemoryReleased:
		return "", false
	}
	return why, why != ""
}

func (cl *cleaner) bytes(raw []byte) []byte {
	t := bytes.TrimSpace(raw)
	if len(t) > 0 && (t[0] == '{' || t[0] == '[' || t[0] == '"') {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) == nil {
			n := len(cl.found)
			v, _ = cl.value(v, 0)
			if len(cl.found) == n {
				return raw
			}
			if b, err := marshal(v); err == nil {
				return b
			}
		}
	}
	s := cl.text(string(raw))
	return []byte(s)
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// value cleans a JSON value. drop says that a list should leave it out.
func (cl *cleaner) value(v any, depth int) (out any, drop bool) {
	if depth > 40 {
		return v, false
	}
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if len(s) > 1 && (s[0] == '{' || s[0] == '[') && json.Valid([]byte(s)) {
			return string(cl.bytes([]byte(t))), false
		}
		n := len(cl.found)
		c := cl.text(t)
		if len(cl.found) == n {
			return t, false
		}
		return c, strings.TrimSpace(strings.ReplaceAll(c, memoryNote, "")) == ""
	case []any:
		keep := t[:0:0]
		took := false
		for _, e := range t {
			x, d := cl.value(e, depth+1)
			if d {
				took = true
				continue
			}
			keep = append(keep, x)
		}
		return keep, took && len(keep) == 0 && depth > 1
	case map[string]any:
		took := false
		for k, e := range t {
			x, d := cl.value(e, depth+1)
			t[k], took = x, took || d
		}
		// An entry whose text is gone goes as a whole, except the outer
		// parts of an answer.
		if _, isPart := t["type"]; isPart {
			return t, false
		}
		return t, took && depth > 1
	}
	return v, false
}

// text cleans plain text paragraph by paragraph, then line by line.
func (cl *cleaner) text(s string) string {
	why, bad := cl.bad(s)
	if !bad {
		// What is harmless as a whole can still hold a line a person removed.
		return s
	}
	for _, sep := range []string{"\n\n", "\n"} {
		parts := strings.Split(s, sep)
		if len(parts) < 2 {
			continue
		}
		var keep []string
		var got []foundText
		for _, p := range parts {
			if y, b := cl.bad(p); b {
				got = append(got, foundText{text: p, why: y})
				if len(keep) == 0 || keep[len(keep)-1] != memoryNote {
					keep = append(keep, memoryNote)
				}
				continue
			}
			keep = append(keep, p)
		}
		rest := strings.Join(keep, sep)
		if len(got) > 0 {
			if _, still := cl.bad(strings.ReplaceAll(rest, memoryNote, "")); !still {
				cl.found = append(cl.found, got...)
				return rest
			}
		}
	}
	cl.found = append(cl.found, foundText{text: s, why: why})
	return memoryNote
}

// MemoryEntry is one text in an agent's memory as Kestiro knows it.
type MemoryEntry struct {
	ID        int64      `json:"id"`
	At        time.Time  `json:"at"`
	Place     string     `json:"place"`
	Entry     string     `json:"entry,omitempty"`
	Agent     string     `json:"agent"`
	Person    string     `json:"person,omitempty"`
	Session   string     `json:"session_id,omitempty"`
	Tool      string     `json:"tool,omitempty"`
	Source    string     `json:"source,omitempty"`
	Text      string     `json:"text"`
	State     string     `json:"state"`
	Why       string     `json:"why,omitempty"`
	DecidedBy string     `json:"decided_by,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
}

const memoryCols = `id,at,place,entry,agent,person,session_id,tool,source,text,state,why,decided_by,decided_at`

func scanMemory(scan func(...any) error) (MemoryEntry, error) {
	var m MemoryEntry
	var at, decided string
	if err := scan(&m.ID, &at, &m.Place, &m.Entry, &m.Agent, &m.Person, &m.Session, &m.Tool, &m.Source, &m.Text, &m.State, &m.Why, &m.DecidedBy, &decided); err != nil {
		return m, err
	}
	m.At = parseTime(at)
	if decided != "" {
		t := parseTime(decided)
		m.DecidedAt = &t
	}
	return m, nil
}

// Memory lists memory entries, newest first. state "" means every state.
func (w *Watch) Memory(ctx context.Context, state, agent string, limit int) ([]MemoryEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := w.db.QueryContext(ctx, `SELECT `+memoryCols+` FROM guard_memory WHERE (?1='' OR state=?1) AND (?2='' OR agent=?2) ORDER BY at DESC, id DESC LIMIT ?3`, state, agent, limit)
	if err != nil {
		return nil, fmt.Errorf("read agents' memory entries: %w", err)
	}
	defer rows.Close()
	out := []MemoryEntry{}
	for rows.Next() {
		m, err := scanMemory(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MemoryEntryByID returns one entry.
func (w *Watch) MemoryEntryByID(ctx context.Context, id int64) (MemoryEntry, error) {
	m, err := scanMemory(w.db.QueryRowContext(ctx, `SELECT `+memoryCols+` FROM guard_memory WHERE id=?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrNotFound
	}
	return m, err
}

// DecideMemory records what a person says about an entry. A released text
// may be saved and read again; a removed one is taken out of every read,
// also when it was saved before Kestiro saw it.
func (w *Watch) DecideMemory(ctx context.Context, id int64, state, by string) (MemoryEntry, error) {
	if state != MemoryReleased && state != MemoryRemoved {
		return MemoryEntry{}, fmt.Errorf("an entry can be %s or %s", MemoryReleased, MemoryRemoved)
	}
	res, err := w.db.ExecContext(ctx, `UPDATE guard_memory SET state=?, decided_by=?, decided_at=? WHERE id=?`, state, by, w.now().UTC().Format(tsFormat), id)
	if err != nil {
		return MemoryEntry{}, fmt.Errorf("decide on the memory entry: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return MemoryEntry{}, ErrNotFound
	}
	return w.MemoryEntryByID(ctx, id)
}
