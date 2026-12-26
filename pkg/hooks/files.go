// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// Files keeps copies of what an action may change, so that a person can undo
// it. Nil functions mean that nothing is kept.
type Files struct {
	Before func(ctx context.Context, db *store.DB, s FileStep) error
	After  func(ctx context.Context, db *store.DB, session, step string) error
}

// FileStep is an action that is about to run and can change files.
type FileStep struct {
	Session string
	// Step is the number of the action in the session's record.
	Step string
	// What the action is, for people.
	What string
	// Folder is where the agent works.
	Folder string
	// Named are the files and folders the action names, as whole paths.
	Named []string
	// Whole says that the action can change files it does not name.
	Whole  bool
	Budget time.Duration
}

const (
	maxNamed    = 200
	filesBudget = 1500 * time.Millisecond
)

// reads are commands that change no files, however they are called.
var reads = map[string]bool{"ls": true, "dir": true, "pwd": true, "echo": true, "cat": true, "type": true, "head": true, "tail": true, "wc": true,
	"grep": true, "rg": true, "egrep": true, "fgrep": true, "which": true, "where": true, "whoami": true, "date": true, "env": true, "printenv": true,
	"ps": true, "df": true, "du": true, "stat": true, "file": true, "less": true, "more": true, "true": true, "false": true, "test": true, "[": true,
	"cd": true, "sleep": true, "uname": true, "hostname": true, "id": true, "tree": true, "cut": true, "tr": true, "diff": true, "cmp": true,
	"get-content": true, "get-childitem": true, "select-string": true, "get-location": true, "write-output": true, "write-host": true, "test-path": true}

// gitReads are Git commands that change neither files nor history.
var gitReads = map[string]bool{"status": true, "log": true, "diff": true, "show": true, "blame": true, "ls-files": true, "rev-parse": true,
	"describe": true, "grep": true, "shortlog": true, "cat-file": true, "ls-tree": true, "ls-remote": true, "version": true, "help": true}

// gitVerb is the command given to git, after its own options.
func gitVerb(w []string) string {
	for i := 1; i < len(w); i++ {
		switch {
		case w[i] == "-C" || w[i] == "-c" || w[i] == "--git-dir" || w[i] == "--work-tree":
			i++
		case strings.HasPrefix(w[i], "-"):
		default:
			return w[i]
		}
	}
	return ""
}

// changesFiles reports whether a command can change files, and whether it
// can change a repository's history.
func changesFiles(cmd string) (files, history bool) {
	segs := segments(cmd)
	if len(segs) == 0 {
		return strings.TrimSpace(cmd) != "", false
	}
	for _, w := range segs {
		if len(w) == 0 {
			continue
		}
		p := prog(w[0])
		if p == "git" {
			if !gitReads[gitVerb(w)] {
				files, history = true, true
			}
			continue
		}
		if !reads[p] {
			files = true
		}
		for _, x := range w[1:] {
			if t := strings.TrimLeft(x, "0123456789&"); strings.HasPrefix(t, ">") && !strings.Contains(t, "/dev/null") && !strings.HasPrefix(t, ">&") {
				files = true
			}
		}
	}
	return files, history
}

// repository is the folder with .git above dir, or "".
func repository(dir string) string {
	for d := filepath.Clean(dir); ; {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return d
		}
		up := filepath.Dir(d)
		if up == d {
			return ""
		}
		d = up
	}
}

// step says what has to be kept before the action runs; ok is false when it
// changes no files.
func (r *Runner) step(a Action) (s FileStep, ok bool) {
	s = FileStep{Folder: a.CWD, Budget: filesBudget, What: redact.String(clipText(describeAction(a), 200))}
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" || len(p) > 4096 || strings.ContainsAny(p, "\x00\n") || len(s.Named) >= maxNamed {
			return
		}
		if p = resolve(expandHome(p, r.Home), a.CWD); p != "" && filepath.IsAbs(p) && !seen[p] {
			seen[p] = true
			s.Named = append(s.Named, p)
		}
	}
	switch a.Kind {
	case KindWrite:
		add(a.Path)
		for _, p := range patchedFiles(a.Input) {
			add(p)
		}
		s.Whole = len(s.Named) == 0
		return s, true
	case KindShell:
		files, history := changesFiles(a.Command)
		if !files {
			return s, false
		}
		s.Whole = true
		if history {
			if root := repository(a.CWD); root != "" {
				add(filepath.Join(root, ".git"))
			}
		}
		for _, w := range segments(a.Command) {
			if len(w) == 0 || reads[prog(w[0])] {
				continue
			}
			targets, deletes := deleteTargets(w)
			if deletes {
				for _, t := range targets {
					r.expand(t, a.CWD, add)
				}
			}
			if prog(w[0]) == "git" {
				continue
			}
			for _, x := range w[1:] {
				x = strings.TrimLeft(strings.TrimLeft(x, "0123456789&"), ">|")
				if x == "" || strings.HasPrefix(x, "-") || len(x) > 1024 {
					continue
				}
				r.expand(x, a.CWD, func(p string) {
					q := resolve(expandHome(p, r.Home), a.CWD)
					if _, err := os.Lstat(q); err == nil || creators[prog(w[0])] {
						add(q)
					}
				})
			}
		}
		return s, true
	case KindMCP:
		// A connected tool can work on files too: what it names and the
		// project it is used in are kept.
		var in map[string]any
		_ = json.Unmarshal(a.Input, &in)
		for _, v := range in {
			for _, p := range pathsIn(v) {
				if q := resolve(expandHome(p, r.Home), a.CWD); q != "" {
					if _, err := os.Lstat(q); err == nil {
						add(q)
					}
				}
			}
		}
		if len(s.Named) == 0 {
			return s, false
		}
		s.Whole = true
		return s, true
	}
	return s, false
}

// expand resolves * and ? the way a shell does.
func (r *Runner) expand(p, cwd string, add func(string)) {
	if !strings.ContainsAny(p, "*?[") {
		add(p)
		return
	}
	list, err := filepath.Glob(resolve(expandHome(p, r.Home), cwd))
	if err != nil {
		return
	}
	for i, q := range list {
		if i == maxNamed {
			return
		}
		add(q)
	}
}

// patchedFiles lists the files of a patch in the form coding agents use.
func patchedFiles(input json.RawMessage) []string {
	var in map[string]any
	if json.Unmarshal(input, &in) != nil {
		return nil
	}
	var out []string
	for _, v := range in {
		t, ok := v.(string)
		if !ok || !strings.Contains(t, "*** ") {
			continue
		}
		for _, line := range strings.Split(t, "\n") {
			for _, p := range []string{"*** Update File: ", "*** Add File: ", "*** Delete File: ", "*** Move to: "} {
				if f, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), p); ok {
					out = append(out, strings.TrimSpace(f))
				}
			}
		}
	}
	return out
}

func pathsIn(v any) (out []string) {
	switch x := v.(type) {
	case string:
		if len(x) < 1024 && !strings.Contains(x, "\n") && !strings.Contains(x, "://") && strings.ContainsAny(x, `/\`) {
			out = append(out, x)
		}
	case []any:
		for _, y := range x {
			out = append(out, pathsIn(y)...)
		}
	}
	return out
}

func clipText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// keepFiles copies what the action may change. A problem is shown to the
// person but does not stop the action: Guard decides about that.
func (r *Runner) keepFiles(ctx context.Context, db *store.DB, a Action, session string, seq int64) {
	if r.Files.Before == nil {
		return
	}
	s, ok := r.step(a)
	if !ok {
		return
	}
	s.Session, s.Step = session, strconv.FormatInt(seq, 10)
	if err := r.Files.Before(ctx, db, s); err != nil {
		AddAlert(r.Dir, Alert{At: r.now(), Agent: a.Agent, Kind: "files_not_kept", Outcome: "the action was checked as usual",
			Message: "Kestiro could not copy the files before this action, so it may not be able to undo it: " + redact.String(err.Error())})
	}
}

func (r *Runner) filesChanged(ctx context.Context, db *store.DB, a Action, session string, seq int64) {
	if r.Files.After == nil || seq == 0 {
		return
	}
	if err := r.Files.After(ctx, db, session, strconv.FormatInt(seq, 10)); err != nil {
		AddAlert(r.Dir, Alert{At: r.now(), Agent: a.Agent, Kind: "files_not_kept", Outcome: "the action itself was checked before it ran",
			Message: "Kestiro could not record which files this action changed: " + redact.String(err.Error())})
	}
}
