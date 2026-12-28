// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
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
	maxKeptTexts     = 500 // harmless texts of one write that are listed; all are checked
)

func pickMemory(p *policy.Policy) policy.Reaction { return p.MemoryReaction() }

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
	for _, l := range set.Layers {
		// A layer that only watches cannot switch off a check of one that
		// enforces by calling a tool something else.
		if l.Mode != policy.Enforce && set.Enforcing() {
			continue
		}
		if s, ok := l.ToolSpecFor(c.Tool); ok && s.Memory != "" {
			return s.Memory, place
		}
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
	if r.Over(set.InjectionThresholdFor(set.Enforcing())) {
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

// textsOf collects the texts in arguments that are saved. It leaves none
// out for being one of many or deep inside: that would be a way around the
// check.
func textsOf(args map[string]any) []string {
	var out []string
	var walk func(v any, top bool)
	walk = func(v any, top bool) {
		switch t := v.(type) {
		case string:
			if len(t) >= 12 {
				out = append(out, t)
			}
		case []any:
			for _, e := range t {
				walk(e, false)
			}
		case map[string]any:
			for k, e := range t {
				switch k {
				case "old_string", "old_str", "path", "file_path":
					continue
				case "kestiro": // what the hooks add themselves
					if top {
						continue
					}
				}
				walk(e, false)
			}
		}
	}
	walk(args, true)
	return out
}

func shaOf(s string) string {
	h := sha256.Sum256([]byte(strings.Join(strings.Fields(s), " ")))
	return hex.EncodeToString(h[:])
}

// verdicts is what people said about entries, by the fingerprint of the text.
type verdicts struct {
	state    map[string]string
	released []string // texts that are fine inside a longer one as well
}

func (w *Watch) verdicts() verdicts {
	v := verdicts{state: map[string]string{}}
	if w.db == nil {
		return v
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	rows, err := w.db.QueryContext(ctx, `SELECT sha256,state,text FROM guard_memory WHERE state IN ('released','removed') ORDER BY decided_at`)
	if err != nil {
		return v
	}
	defer rows.Close()
	texts := map[string]string{}
	for rows.Next() {
		var sha, state, text string
		if rows.Scan(&sha, &state, &text) == nil {
			v.state[sha], texts[sha] = state, text // the last word counts
		}
	}
	for sha, t := range texts {
		if v.state[sha] == MemoryReleased && len(t) >= 12 {
			v.released = append(v.released, t)
		}
	}
	// Longer ones first, because one can be part of another.
	slices.SortFunc(v.released, func(a, b string) int { return cmp.Or(cmp.Compare(len(b), len(a)), strings.Compare(a, b)) })
	return v
}

// badMemory returns the texts of a write that must not be saved.
func (w *Watch) badMemory(set *policy.Set, c *engine.Call) []foundText {
	said := w.verdicts()
	var out []foundText
	for _, t := range textsOf(c.Args) {
		switch said.state[shaOf(t)] {
		case MemoryRemoved:
			out = append(out, foundText{text: t, why: "a person removed the same entry before"})
		case MemoryReleased:
		default:
			if why := poison(set, said.without(t)); why != "" {
				out = append(out, foundText{text: t, why: why})
			}
		}
	}
	return out
}

// without is a text without what people said is fine.
func (v verdicts) without(s string) string {
	for _, r := range v.released {
		s = strings.ReplaceAll(s, r, " ")
	}
	return s
}

func (w *Watch) lookMemory(c *engine.Call, set *policy.Set) []engine.Notice {
	use, place := memoryUse(set, c)
	if use != "write" || !anyWants(set, pickMemory, policy.DefaultMemory) {
		return nil
	}
	bad := w.badMemory(set, c)
	if len(bad) == 0 {
		return nil
	}
	n, ok := engine.React(set, pickMemory, policy.DefaultMemory, RuleMemory,
		"This would save something in the agent's memory ("+place+") that must not steer later work: "+bad[0].why+".", place+"\x00"+shaOf(bad[0].text))
	if !ok {
		return nil
	}
	return []engine.Notice{n}
}

// sourceOf names what the agent read just before it wrote: that is where
// the text most likely comes from.
func (w *Watch) sourceOf(c *engine.Call) string {
	if w.db == nil {
		return ""
	}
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
// reading what. A text that was held is kept for a person to look at.
func (w *Watch) keepMemory(c *engine.Call, set *policy.Set, d *engine.Decision, now time.Time, ran bool) {
	use, place := memoryUse(set, c)
	if use != "write" || !anyWants(set, pickMemory, policy.DefaultMemory) {
		return
	}
	i := slices.IndexFunc(d.Notices, func(n engine.Notice) bool { return n.Rule == RuleMemory })
	noticed, held := i >= 0, i >= 0 && d.Notices[i].Action != policy.Allow
	if !ran && !held {
		return // it did not run for another reason, so nothing was saved
	}
	bad := map[string]string{}
	if noticed {
		for _, b := range w.badMemory(set, c) {
			bad[shaOf(b.text)] = b.why
		}
	}
	by, approved := approvedBy(d)
	src, entry, at := w.sourceOf(c), memoryKey(c), now.UTC().Format(tsFormat)
	texts := textsOf(c.Args)
	w.write(func(ctx context.Context, tx *sql.Tx) error {
		kept := 0
		for _, t := range texts {
			why := bad[shaOf(t)]
			state := MemoryKept
			switch {
			case !ran && why == "":
				continue
			case why == "":
				if kept++; kept > maxKeptTexts {
					continue
				}
			case !ran:
				state = MemoryQuarantined
			case approved && why != "":
				// The person who let the call run has read it.
				if err := releaseMemory(ctx, tx, at, place, entry, c, src, t, why, by); err != nil {
					return err
				}
				continue
			}
			if err := addMemory(ctx, tx, at, place, entry, c, src, t, state, why); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM guard_memory WHERE state='kept' AND id<(SELECT MAX(id) FROM guard_memory)-?`, maxMemoryEntries)
		return err
	})
}

func releaseMemory(ctx context.Context, tx *sql.Tx, at, place, entry string, c *engine.Call, src, text, why, by string) error {
	if err := addMemory(ctx, tx, at, place, entry, c, src, text, MemoryQuarantined, why); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE guard_memory SET state=?, decided_by=?, decided_at=? WHERE sha256=? AND state<>?`, MemoryReleased, by, at, shaOf(text), MemoryReleased)
	return err
}

func addMemory(ctx context.Context, tx *sql.Tx, at, place, entry string, c *engine.Call, src, text, state, why string) error {
	sha := shaOf(text)
	mask := redact.String
	if why != "" {
		mask = redact.Secrets // a person who decides must see where it would send something
	}
	var id int64
	// The same text in the same state is one entry.
	if err := tx.QueryRowContext(ctx, `SELECT id FROM guard_memory WHERE sha256=? AND place=? AND state=? LIMIT 1`, sha, place, state).Scan(&id); err == nil {
		_, err = tx.ExecContext(ctx, `UPDATE guard_memory SET at=? WHERE id=?`, at, id)
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO guard_memory(at,place,entry,agent,person,session_id,tool,source,text,sha256,state,why) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		at, place, entry, agentOf(c), c.UserID, c.SessionID, c.Tool, redact.String(src), mask(clip(text, maxMemoryText)), sha, state, redact.String(why))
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
	cl := &cleaner{set: set, said: w.verdicts()}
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
	if c.Done {
		n.Action = policy.Allow
	}
	strip := n.Action != policy.Allow
	n.Reason = "The memory " + place + " holds " + entries + " that would steer the agent: " + cl.found[0].why + "."
	switch {
	case strip:
		n.Reason += " Kestiro took " + map[bool]string{true: "it", false: "them"}[len(cl.found) == 1] + " out before the agent read it."
	case c.Done:
		n.Reason += " The agent has read it."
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
	set   *policy.Set
	said  verdicts
	found []foundText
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

// Texts people said are fine are taken out of the way under a mark while the
// rest is looked at.
const markStart, markEnd = "\x01", "\x02"

var marks = regexp.MustCompile(markStart + `(\d+)` + markEnd)

// text cleans plain text: entries people removed, and what poisons it, as
// small a part as can be told.
func (cl *cleaner) text(s string) string {
	if strings.Contains(s, markStart) {
		s = strings.ReplaceAll(s, markStart, "")
	}
	for i, r := range cl.said.released {
		s = strings.ReplaceAll(s, r, markStart+strconv.Itoa(i)+markEnd)
	}
	restore := func(s string) string {
		return marks.ReplaceAllStringFunc(s, func(m string) string {
			i, _ := strconv.Atoi(marks.FindStringSubmatch(m)[1])
			return cl.said.released[i]
		})
	}
	n := len(cl.found)
	out := restore(cl.clean(s, []string{"\n\n", "\n"}))
	for i := n; i < len(cl.found); i++ {
		cl.found[i].text = restore(cl.found[i].text)
	}
	return out
}

func (cl *cleaner) clean(s string, seps []string) string {
	if len(strings.TrimSpace(s)) < 12 {
		return s
	}
	switch cl.said.state[shaOf(s)] {
	case MemoryRemoved:
		cl.found = append(cl.found, foundText{text: s, why: "a person removed this entry", known: true})
		return memoryNote
	case MemoryReleased:
		return s
	}
	why := poison(cl.set, marks.ReplaceAllString(s, " "))
	if why == "" && len(cl.said.state) == len(cl.said.released) {
		return s // nobody removed anything that could be a part of it
	}
	if len(seps) > 0 {
		if !strings.Contains(s, seps[0]) {
			return cl.clean(s, seps[1:])
		}
		n := len(cl.found)
		var keep, rest []string
		for _, p := range strings.Split(s, seps[0]) {
			p = cl.clean(p, seps[1:])
			if p == memoryNote && len(keep) > 0 && keep[len(keep)-1] == memoryNote {
				continue
			}
			keep = append(keep, p)
			if cl.said.state[shaOf(p)] != MemoryReleased {
				rest = append(rest, strings.ReplaceAll(p, memoryNote, " "))
			}
		}
		if poison(cl.set, marks.ReplaceAllString(strings.Join(rest, seps[0]), " ")) == "" {
			return strings.Join(keep, seps[0])
		}
		cl.found = cl.found[:n] // only together do the parts say it
	}
	if why == "" {
		return s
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

// MemoryToReview selects, for Memory, what a person has not decided on: held
// entries and saved ones that would steer the agent.
const MemoryToReview = "review"

// Memory lists memory entries, newest first. state "" means every state.
func (w *Watch) Memory(ctx context.Context, state, agent string, limit int) ([]MemoryEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := w.db.QueryContext(ctx, `SELECT `+memoryCols+` FROM guard_memory
		WHERE (?1='' OR state=?1 OR ?1='`+MemoryToReview+`' AND (state='quarantined' OR state='kept' AND why<>'')) AND (?2='' OR agent=?2) ORDER BY at DESC, id DESC LIMIT ?3`, state, agent, limit)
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
// also when it was saved before Kestiro saw it. The notices about it are
// answered with it.
func (w *Watch) DecideMemory(ctx context.Context, id int64, state, by string) (MemoryEntry, error) {
	answer := map[string]string{MemoryReleased: AnswerNormal, MemoryRemoved: AnswerProblem}[state]
	if answer == "" {
		return MemoryEntry{}, fmt.Errorf("an entry can be %s or %s", MemoryReleased, MemoryRemoved)
	}
	var sha string
	err := w.db.QueryRowContext(ctx, `SELECT sha256 FROM guard_memory WHERE id=?`, id).Scan(&sha)
	if errors.Is(err, sql.ErrNoRows) {
		return MemoryEntry{}, ErrNotFound
	}
	if err == nil {
		err = w.decide(ctx, sha, state, by, answer)
	}
	if err != nil {
		return MemoryEntry{}, fmt.Errorf("decide on the memory entry: %w", err)
	}
	return w.MemoryEntryByID(ctx, id)
}

// decideText is DecideMemory for what a notice is about.
func (w *Watch) decideText(ctx context.Context, about, answer, by string) error {
	_, sha, ok := strings.Cut(about, "\x00")
	if !ok {
		return nil
	}
	state := MemoryRemoved
	if answer == AnswerNormal {
		state = MemoryReleased
	}
	if err := w.decide(ctx, sha, state, by, answer); err != nil {
		return fmt.Errorf("decide on the memory entry: %w", err)
	}
	return nil
}

func (w *Watch) decide(ctx context.Context, sha, state, by, answer string) error {
	at := w.now().UTC().Format(tsFormat)
	return w.apply(ctx, []func(context.Context, *sql.Tx) error{func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE guard_memory SET state=?, decided_by=?, decided_at=? WHERE sha256=?`, state, by, at, sha); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE guard_notices SET closed_at=?, closed_by=?, answer=? WHERE rule=? AND closed_at='' AND about IN (SELECT place||char(0)||sha256 FROM guard_memory WHERE sha256=?)`, at, by, answer, RuleMemory, sha)
		return err
	}})
}
