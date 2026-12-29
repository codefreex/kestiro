// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/guard/watch"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// What an action returned and changed is recorded as a step of its own,
// linked to the step that decided it. The hook before the action keeps a
// masked copy of the files the action names; the hook after it compares.

const (
	maxFiles      = 20        // files looked at for one action
	maxFileRead   = 256 << 10 // larger files are compared by size and time only
	maxFileText   = 16 << 10  // of each side of one change
	maxResult     = 64 << 10  // of what a tool returned
	resultStart   = 32 << 10  // kept of a longer result
	contextLines  = 3
	forgetAfter   = 48 * time.Hour
	snapshotLimit = 30 * time.Millisecond
)

func init() {
	store.Register("guard_hook_results", 1, `
CREATE TABLE guard_hook_calls(
	session_id TEXT NOT NULL,
	call_key   TEXT NOT NULL,
	seq        INTEGER NOT NULL,
	files      TEXT NOT NULL DEFAULT '[]',
	at         TEXT NOT NULL,
	PRIMARY KEY(session_id, seq)
);
CREATE INDEX guard_hook_calls_key ON guard_hook_calls(session_id, call_key, seq);
CREATE INDEX guard_hook_calls_at ON guard_hook_calls(at);`)
}

// fileState is a file as it was at one moment. Text is masked.
type fileState struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	SHA256 string `json:"sha256,omitempty"`
	Text   string `json:"text,omitempty"`
	Note   string `json:"note,omitempty"`
}

// callKey matches the report after an action with the request before it:
// the agent's own id of the call, or the same tool with the same input.
func callKey(a Action) string {
	if a.CallID != "" {
		return "id:" + a.CallID
	}
	in := []byte(a.Input)
	switch a.Kind {
	case KindShell:
		in = []byte(a.Command)
	case KindRead, KindWrite:
		in = []byte(a.Path) // reports after a write may carry more fields
	}
	h := sha256.Sum256([]byte(a.AgentTool + "\x00" + string(in)))
	return "in:" + hex.EncodeToString(h[:16])
}

// remember keeps what the report after the action needs.
func (r *Runner) remember(ctx context.Context, rt *hookRuntime, a Action, session string, seq int64) error {
	files, err := json.Marshal(r.lookAt(a))
	if err != nil {
		return fmt.Errorf("keep the files of the action: %w", err)
	}
	if _, err := rt.DB.ExecContext(ctx, `INSERT OR REPLACE INTO guard_hook_calls(session_id,call_key,seq,files,at) VALUES(?,?,?,?,?)`,
		session, callKey(a), seq, string(files), r.now().UTC().Format(tsFormat)); err != nil {
		return fmt.Errorf("keep the action for its result: %w", err)
	}
	return nil
}

// lookAt returns the state of the files an action names.
func (r *Runner) lookAt(a Action) []fileState {
	out := []fileState{}
	for _, p := range r.filesOf(a) {
		out = append(out, r.fileState(p))
	}
	return out
}

func (r *Runner) filesOf(a Action) []string {
	switch a.Kind {
	case KindWrite:
		if a.Path == "" {
			return nil
		}
		return []string{resolve(expandHome(a.Path, r.Home), a.CWD)}
	case KindShell:
		return shellFiles(a.Command, a.CWD, r.Home)
	}
	return nil
}

// creators are commands whose arguments name files they make.
var creators = map[string]bool{"touch": true, "cp": true, "mv": true, "tee": true, "ln": true, "install": true, "copy": true, "move": true,
	"copy-item": true, "move-item": true, "new-item": true, "set-content": true, "add-content": true, "out-file": true, "ni": true, "sc": true}

// shellFiles lists the files a command names: existing files, files it
// writes with > and files in folders it deletes. A program can change other
// files as well; those are not listed.
func shellFiles(cmd, cwd, home string) []string {
	var out []string
	seen := map[string]bool{}
	deadline := time.Now().Add(snapshotLimit)
	add := func(p string) bool {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
		return len(out) < maxFiles && time.Now().Before(deadline)
	}
	for _, w := range segments(cmd) {
		if len(w) == 0 {
			continue
		}
		makes := creators[prog(w[0])]
		_, deletes := deleteTargets(w)
		redirect := false
		for _, x := range w[1:] {
			t, target := x, redirect
			redirect = false
			if u := strings.TrimLeft(x, "0123456789&"); strings.HasPrefix(u, ">") {
				if t = strings.TrimLeft(u, ">|"); t == "" {
					redirect = true
					continue
				}
				target = true
			}
			if t == "" || strings.HasPrefix(t, "-") || strings.HasPrefix(t, "&") || len(t) > 1024 || strings.ContainsAny(t, "*?\x00\n") {
				continue
			}
			p := resolve(expandHome(t, home), cwd)
			st, err := os.Lstat(p)
			switch {
			case err == nil && st.Mode().IsRegular(), errors.Is(err, os.ErrNotExist) && (target || makes):
				if !add(p) {
					return out
				}
			case err == nil && st.IsDir() && deletes:
				_ = filepath.WalkDir(p, func(q string, d os.DirEntry, err error) error {
					if err == nil && d.Type().IsRegular() && !add(q) {
						return filepath.SkipAll
					}
					return nil
				})
			}
		}
	}
	return out
}

func (r *Runner) fileState(p string) fileState {
	const unread = "This file could not be read."
	f := fileState{Path: p}
	st, err := os.Stat(p)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			f.Note = unread
		}
		return f
	}
	if !st.Mode().IsRegular() {
		return f
	}
	f.Exists = true
	fh, err := os.Open(p)
	if err != nil {
		f.Note = unread
		return f
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, maxFileRead+1))
	if err != nil {
		f.Note = unread
		return f
	}
	if len(b) > maxFileRead {
		h := sha256.Sum256([]byte(fmt.Sprintf("%d %d", st.Size(), st.ModTime().UnixNano())))
		f.SHA256, f.Note = hex.EncodeToString(h[:]), fmt.Sprintf("This file is too large to keep a copy (%.1f MB).", float64(st.Size())/(1<<20))
		return f
	}
	h := sha256.Sum256(b)
	f.SHA256 = hex.EncodeToString(h[:])
	switch {
	case secretFile(p) || underKestiro(p, "", FactOptions{Home: r.Home, KestiroHome: r.KestiroHome}):
		f.Note = secretNote
	case bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b):
		f.Note = "This file is not text."
	default:
		f.Text = redact.String(string(b))
	}
	return f
}

const secretNote = "Its contents are not kept, because this kind of file holds secrets."

func secretFile(p string) bool { _, ok := detect.SensitivePath(p); return ok }

// kept is a text the agent sent, as a file state.
func kept(path, text string) fileState {
	f := fileState{Path: path, Exists: true}
	if secretFile(path) {
		f.Note = secretNote
		return f
	}
	f.Text = redact.String(text)
	return f
}

// changeOf describes how a file went from before to after. Lines that did
// not change are left out, apart from a few around the change.
func changeOf(name string, before, after fileState) recorder.Change {
	c := recorder.Change{Kind: "file", Name: name, Action: recorder.Changed, Note: before.Note}
	switch {
	case !before.Exists:
		c.Action = recorder.Created
	case !after.Exists:
		c.Action = recorder.Deleted
	}
	if after.Note != "" {
		c.Note = after.Note
	}
	if c.Note != "" {
		return c
	}
	c.Before, c.After, c.Line = trimSame(before.Text, after.Text)
	if c.Action == recorder.Changed && c.Before == c.After {
		c.Before, c.After, c.Line, c.Note = "", "", 0, "Only values that are masked here changed."
		return c
	}
	cutText := func(s string) string {
		if len(s) <= maxFileText {
			return s
		}
		c.Note = fmt.Sprintf("Only the first %d KB of this change are kept.", maxFileText>>10)
		return s[:runeCut(s, maxFileText)]
	}
	c.Before, c.After = cutText(c.Before), cutText(c.After)
	return c
}

// runeCut returns the largest n <= max that does not split a character.
func runeCut(s string, n int) int {
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return n
}

// trimSame drops the lines a and b share at the start and the end, keeping
// contextLines of them, and returns the number of the first line kept.
func trimSame(a, b string) (string, string, int) {
	if a == "" || b == "" {
		return a, b, 1
	}
	x, y := strings.SplitAfter(a, "\n"), strings.SplitAfter(b, "\n")
	n := min(len(x), len(y))
	start := 0
	for start < n && x[start] == y[start] {
		start++
	}
	end := 0
	for end < n-start && x[len(x)-1-end] == y[len(y)-1-end] {
		end++
	}
	if start == n && len(x) == len(y) {
		return a, b, 1 // the same
	}
	start, end = max(0, start-contextLines), max(0, end-contextLines)
	return strings.Join(x[start:len(x)-end], ""), strings.Join(y[start:len(y)-end], ""), start + 1
}

// finish records the report after an action. The action has happened, so
// nothing here stops the agent; a failure raises an alert.
func (r *Runner) finish(ctx context.Context, a After) (out Outcome, err error) {
	out.Action, out.Status, out.Verdict = a.Action, HookRecorded, Verdict{Decision: Allow}
	if r.OpenDB == nil {
		return out, errors.New("no database")
	}
	db, err := r.OpenDB(ctx)
	if err != nil {
		return out, fmt.Errorf("open the Kestiro database: %w", err)
	}
	st, err := LoadState(r.Dir)
	if err != nil {
		st = &State{Mode: policy.Enforce}
		st.fill()
	}
	p, err := r.paths()
	if err != nil {
		return out, err
	}
	set, err := r.policies(st, p)
	if err != nil {
		return out, err
	}
	rt := &hookRuntime{DB: db, Recorder: recorder.New(db), Set: set}
	if out.SessionID, err = r.session(ctx, rt, a.Action); err != nil {
		return out, err
	}
	link, err := r.changesOf(ctx, db, out.SessionID, a)
	if err != nil {
		return out, err
	}
	r.filesChanged(ctx, db, a.Action, out.SessionID, link.CallSeq)
	status := "ok"
	if a.Failed {
		status = "failed"
	}
	var notices []engine.Notice
	if !st.Paused(r.now()) {
		notices = r.look(ctx, rt, st, a, out.SessionID, link.CallSeq)
	}
	data, err := json.Marshal(struct {
		recorder.Link
		Status  string          `json:"status"`
		Agent   string          `json:"agent"`
		Notices []engine.Notice `json:"notices,omitempty"`
	}{link, status, a.Agent, notices})
	if err != nil {
		return out, fmt.Errorf("record the result: %w", err)
	}
	rec, err := rt.Recorder.Append(ctx, recorder.Record{SessionID: out.SessionID, Kind: recorder.KindResult, Time: r.now(),
		Server: a.Server, Tool: a.CanonicalTool(), Result: resultJSON(a.Result), LatencyUS: a.Took.Microseconds(), Data: data})
	if err != nil {
		return out, fmt.Errorf("record the result: %w", err)
	}
	out.Seq = rec.Seq
	return out, nil
}

// look shows the checks that go beyond one call what an action returned. The
// agent has it already, so what they notice can only be told. An action that
// the agent asked its user about is counted here, where it is known that it ran.
func (r *Runner) look(ctx context.Context, rt *hookRuntime, st *State, a After, session string, seq int64) []engine.Notice {
	wanted, limits := watch.Wanted(rt.Set), rt.Set.HasLimits()
	if !wanted && !limits {
		return nil
	}
	e := &engine.Engine{Policy: rt.Set}
	if wanted {
		e.Watchers = []engine.Watcher{watch.New(rt.DB)}
	}
	var status string
	_ = rt.DB.QueryRowContext(ctx, `SELECT COALESCE(json_extract(data,'$.status'),'') FROM guard_records WHERE session_id=? AND seq=?`, session, seq).Scan(&status)
	call := a.Action.Call(session, Facts{}, r.now())
	call.Done = true
	if status == HookAsked {
		// The person at the agent let it run.
		if limits {
			// Counted as the call that was checked, with the same facts.
			facts := FindFacts(a.Action, FactOptions{Home: r.Home, KestiroHome: r.KestiroHome, ProtectedBranches: st.ProtectedBranches,
				DeleteThreshold: st.DeleteThreshold, HookFiles: st.HookFiles()})
			asked := a.Action.Call(session, facts, call.Time)
			engine.NewSharedLimiter(engine.NewStoreLedger(rt.DB)).ObserveDecision(asked, (&engine.Engine{Policy: rt.Set}).Decide(asked), asked.Time)
		}
		d := e.Decide(call)
		d.Action = policy.RequireApproval
		e.Ran(call, &d)
	}
	if !wanted {
		return nil
	}
	if len(a.Result) == 0 {
		return nil
	}
	_, notices := e.Saw(ctx, call, a.Result)
	return notices
}

// changesOf finds the call a report belongs to and compares its files.
func (r *Runner) changesOf(ctx context.Context, db *store.DB, session string, a After) (recorder.Link, error) {
	var link recorder.Link
	var files string
	err := db.QueryRowContext(ctx, `SELECT seq, files FROM guard_hook_calls WHERE session_id=? AND call_key=? ORDER BY seq LIMIT 1`,
		session, callKey(a.Action)).Scan(&link.CallSeq, &files)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return link, fmt.Errorf("find the action of this result: %w", err)
	}
	if err == nil {
		if _, err := db.ExecContext(ctx, `DELETE FROM guard_hook_calls WHERE session_id=? AND seq=?`, session, link.CallSeq); err != nil {
			return link, fmt.Errorf("find the action of this result: %w", err)
		}
		var before []fileState
		if err := json.Unmarshal([]byte(files), &before); err != nil {
			return link, fmt.Errorf("read the files kept before the action: %w", err)
		}
		for _, b := range before {
			now := r.fileState(b.Path)
			if b.Exists == now.Exists && b.SHA256 == now.SHA256 {
				continue
			}
			link.Changes = append(link.Changes, changeOf(shortPath(b.Path, a.CWD), b, now))
		}
	}
	if len(link.Changes) == 0 {
		for _, e := range a.Edits {
			e.Name = shortPath(e.Name, a.CWD)
			link.Changes = append(link.Changes, e)
		}
	}
	return link, nil
}

// shortPath is p relative to the working folder when it is inside.
func shortPath(p, cwd string) string {
	if cwd != "" {
		if rel, err := filepath.Rel(cwd, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
	}
	return agents.Slashed(p)
}

func resultJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || !json.Valid(raw) {
		return nil
	}
	if len(raw) <= maxResult {
		return raw
	}
	h := sha256.Sum256(raw)
	s := string(raw)
	return rawValue(map[string]any{"cut": true, "bytes": len(raw), "sha256": hex.EncodeToString(h[:]), "start": redact.String(s[:runeCut(s, resultStart)])})
}

// forgetCalls drops actions whose result never came.
func (r *Runner) forgetCalls(ctx context.Context, db *store.DB) error {
	if _, err := db.ExecContext(ctx, `DELETE FROM guard_hook_calls WHERE at<?`, r.now().UTC().Add(-forgetAfter).Format(tsFormat)); err != nil {
		return fmt.Errorf("forget old actions: %w", err)
	}
	return nil
}
