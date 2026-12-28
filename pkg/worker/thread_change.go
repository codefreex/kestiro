// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/worker/wire"
)

// A drafted change is kept in memory (repoView.draft). It is never written
// into the clone, so a scan and the worker itself only ever see the
// repository as it was cloned.

// draftFile is one file of the drafted change.
type draftFile struct {
	content    []byte
	executable bool
	deleted    bool
	existed    bool // the clone has this file
}

const (
	hiddenValue   = "[REDACTED:"
	maxEdits      = 100 // in one use of draft_change
	maxSummary    = 2000
	maxDraftPath  = 400
	stateAdded    = "added"
	stateChanged  = "changed"
	stateDeleted  = "deleted"
	draftTooLarge = "the drafted change is too large: at most %d files, %d KB a file and %d KB together"
)

type draftEdit struct {
	Path       string  `json:"path"`
	Content    *string `json:"content"`
	OldText    *string `json:"old_text"`
	NewText    *string `json:"new_text"`
	Delete     bool    `json:"delete"`
	Undo       bool    `json:"undo"`
	Executable bool    `json:"executable"`
}

func (t *threadRun) draftChange(ctx context.Context, a struct {
	Summary string      `json:"summary"`
	Edits   []draftEdit `json:"edits"`
}) (toolResult, error) {
	if !t.task.AllowChanges {
		return toolResult{}, refusedTool("this thread only reads; the person did not allow changes")
	}
	if len(a.Edits) == 0 || len(a.Edits) > maxEdits {
		return toolResult{}, fmt.Errorf("edits must hold 1 to %d edits", maxEdits)
	}
	// All edits of one call count, or none.
	next := &repoView{root: t.repo.root, draft: maps.Clone(t.repo.draft)}
	var touched []string
	for i, e := range a.Edits {
		p, err := cleanPath(e.Path)
		if err != nil {
			return toolResult{}, refusedTool("edit %d: %v", i+1, err)
		}
		if !draftable(p) {
			return toolResult{}, refusedTool("edit %d: a file with this name cannot be drafted", i+1)
		}
		if err := next.edit(ctx, p, e); err != nil {
			var no *toolRefusal
			if errors.As(err, &no) {
				return toolResult{}, refusedTool("edit %d: %v", i+1, err)
			}
			return toolResult{}, fmt.Errorf("edit %d: %w", i+1, fileError(p, err))
		}
		if !slices.Contains(touched, p) {
			touched = append(touched, p)
		}
	}
	summary := clip(t.events.clean(strings.TrimSpace(a.Summary)), maxSummary)
	if summary == "" {
		summary = t.summary
	}
	change, err := next.change(t.commit, summary)
	if err != nil {
		return toolResult{}, err
	}
	t.repo, t.summary = next, summary
	t.noteFiles(ctx, touched)
	if change == nil {
		t.events.add(wire.ThreadEvent{Kind: wire.EventNotice, Text: "Nothing is left in the drafted change."})
		return toolResult{text: "Took back the drafted change", output: "The draft is empty now. Nothing is changed."}, nil
	}
	added, removed := 0, 0
	var list strings.Builder
	for _, f := range change.Files {
		added += f.Added
		removed += f.Removed
		fmt.Fprintf(&list, "%s %s (+%d -%d)\n", f.State, f.Path, f.Added, f.Removed)
	}
	head := fmt.Sprintf("Drafted a change to %s (+%d -%d)", count(len(change.Files), "file"), added, removed)
	t.events.add(wire.ThreadEvent{Kind: wire.EventChange, Text: head, Detail: list.String()})
	return toolResult{text: head, detail: list.String(),
		output: "The draft now holds:\n" + list.String() + "It is only a draft. Nothing was written to the repository and no test was run. A person decides whether it becomes a pull request."}, nil
}

// draftable reports whether a change may name this path. Git writes names
// with quotes in another way, and Windows can take git~1 for .git.
func draftable(p string) bool {
	return len(p) <= maxDraftPath && !strings.Contains(p, `"`) && !slices.ContainsFunc(strings.Split(p, "/"), func(name string) bool {
		return strings.EqualFold(name, "git~1")
	})
}

// edit applies one edit to the draft.
func (v *repoView) edit(ctx context.Context, p string, e draftEdit) error {
	base, err := v.base(p)
	existed := err == nil
	if err != nil && !errors.Is(err, errNoFile) {
		return err
	}
	if existed && (isBinary(base.data) || !utf8.Valid(base.data)) {
		return errors.New("only text files (UTF-8) can be drafted")
	}
	if e.Undo {
		delete(v.draft, p)
		return nil
	}
	now, haveNow := base, existed
	if d, ok := v.draft[p]; ok {
		now, haveNow = repoFile{data: d.content, executable: d.executable}, !d.deleted
	}
	file := draftFile{existed: existed, executable: now.executable}
	switch {
	case e.Delete:
		if !haveNow {
			return errNoFile
		}
		if !existed {
			delete(v.draft, p) // it was only in the draft
			return nil
		}
		file.deleted = true
	case e.OldText != nil:
		if !haveNow {
			return errNoFile
		}
		if e.NewText == nil {
			return errors.New("give new_text with old_text")
		}
		text, err := replaceText(ctx, string(now.data), *e.OldText, *e.NewText)
		if err != nil {
			return err
		}
		file.content = []byte(text)
	case e.Content != nil:
		text := *e.Content
		if strings.Contains(text, hiddenValue) && !bytesContain(now.data, hiddenValue) {
			return errors.New("content has a hidden value ([REDACTED:...]) that Kestiro cannot fill in; use old_text and new_text for the parts around it")
		}
		if haveNow {
			text = matchLineEnds(string(now.data), text)
		} else {
			if err := v.checkPlace(p); err != nil {
				return err
			}
			file.executable = e.Executable
		}
		file.content = []byte(text)
	default:
		return errors.New("give content, old_text with new_text, delete or undo")
	}
	if !file.deleted && (isBinary(file.content) || !utf8.Valid(file.content)) {
		return errors.New("only text files (UTF-8) can be drafted")
	}
	if len(file.content) > wire.MaxChangeFileBytes {
		return fmt.Errorf(draftTooLarge, wire.MaxChangeFiles, wire.MaxChangeFileBytes>>10, wire.MaxChangeBytes>>10)
	}
	if existed && !file.deleted && string(file.content) == string(base.data) {
		delete(v.draft, p)
		return nil
	}
	v.draft[p] = file
	return nil
}

func bytesContain(b []byte, s string) bool { return strings.Contains(string(b), s) }

// checkPlace refuses a new file where a folder is, or below a file.
func (v *repoView) checkPlace(p string) error {
	for q, d := range v.draft {
		if !d.deleted && q != p && under(q, p) {
			return fmt.Errorf("%s is a folder", p)
		}
	}
	for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
		if d, ok := v.draft[dir]; ok && !d.deleted {
			return fmt.Errorf("%s is a file, not a folder", dir)
		}
	}
	return nil
}

// replaceText replaces old, which must be in the text exactly once. The model
// only saw the text with its secrets hidden, so old is looked for there and
// the hidden values stay as they are.
func replaceText(ctx context.Context, text, old, repl string) (string, error) {
	if old == "" {
		return "", errors.New("old_text is empty; use content for a new file")
	}
	m, err := mask(ctx, text)
	if err != nil {
		return "", err
	}
	at := strings.Index(m.text, old)
	if at < 0 {
		old = matchLineEnds(text, old)
		at = strings.Index(m.text, old)
	}
	if at < 0 {
		return "", errors.New("old_text is not in the file; copy it exactly, with its spaces")
	}
	if strings.Contains(m.text[at+1:], old) {
		return "", errors.New("old_text is in the file more than once; give more of the lines around it")
	}
	start, okStart := m.raw(at)
	end, okEnd := m.raw(at + len(old))
	if !okStart || !okEnd {
		return "", errors.New("old_text cuts a hidden value in two; take all of it or none")
	}
	if strings.Contains(repl, hiddenValue) && !strings.Contains(text[start:end], hiddenValue) {
		return "", errors.New("new_text has a hidden value ([REDACTED:...]) that Kestiro cannot fill in; change only the text around it")
	}
	return text[:start] + matchLineEnds(text, repl) + text[end:], nil
}

// matchLineEnds gives a text the Windows line ends of the file it goes into.
func matchLineEnds(file, text string) string {
	if !strings.Contains(file, "\r\n") || strings.Contains(text, "\r") {
		return text
	}
	return strings.ReplaceAll(text, "\n", "\r\n")
}

// change builds the drafted change against the clone; nil without changes.
func (v *repoView) change(commit, summary string) (*wire.ThreadChange, error) {
	if len(v.draft) == 0 {
		return nil, nil
	}
	out := &wire.ThreadChange{BaseCommit: commit, Summary: summary}
	total := 0
	var diff strings.Builder
	for _, p := range slices.Sorted(maps.Keys(v.draft)) {
		d := v.draft[p]
		f := wire.ChangedFile{Path: p, State: stateAdded, Content: d.content, Executable: d.executable}
		var before []byte
		if d.existed {
			f.State = stateChanged
			base, err := v.base(p)
			if err != nil {
				return nil, fileError(p, err)
			}
			before = notNil(base.data)
		}
		after := notNil(d.content)
		if d.deleted {
			f.State, f.Content, after = stateDeleted, nil, nil
		}
		var part string
		part, f.Added, f.Removed = fileDiff(p, before, after, d.executable)
		diff.WriteString(part)
		total += len(d.content)
		out.Files = append(out.Files, f)
	}
	out.Diff = diff.String()
	if len(out.Files) > wire.MaxChangeFiles || total > wire.MaxChangeBytes || len(out.Diff) > wire.MaxChangeBytes {
		return nil, fmt.Errorf(draftTooLarge, wire.MaxChangeFiles, wire.MaxChangeFileBytes>>10, wire.MaxChangeBytes>>10)
	}
	return out, nil
}

// notNil keeps an empty file apart from no file.
func notNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// load starts the draft from the change of an earlier answer. It refuses the
// whole change when a file it is based on is not the same any more.
func (v *repoView) load(c *wire.ThreadChange, commit string) error {
	if len(c.Files) > wire.MaxChangeFiles {
		return errors.New("it has too many files")
	}
	draft := map[string]draftFile{}
	for _, f := range c.Files {
		p, err := cleanPath(f.Path)
		if err != nil || !draftable(p) {
			return errors.New("it names a file that cannot be changed")
		}
		base, err := v.base(p)
		existed := err == nil
		if err != nil && !errors.Is(err, errNoFile) {
			return fmt.Errorf("%s cannot be read", p)
		}
		d := draftFile{content: f.Content, executable: f.Executable, deleted: f.State == stateDeleted, existed: existed}
		if d.deleted && !existed || !d.deleted && existed && string(base.data) == string(d.content) {
			continue // the repository has this change now
		}
		if len(d.content) > wire.MaxChangeFileBytes || isBinary(d.content) || !utf8.Valid(d.content) || existed && (isBinary(base.data) || !utf8.Valid(base.data)) {
			return fmt.Errorf("%s is not a text file that can be changed", p)
		}
		was := noBlob
		if existed {
			was = blobID(base.data)
		}
		if made := baseIn(c.Diff, p); made != was && (made != "" || c.BaseCommit != commit) {
			return fmt.Errorf("%s has changed in the repository since", p)
		}
		draft[p] = d
	}
	v.draft = draft
	return nil
}

// baseIn returns the blob a file's part of a patch starts from, or "".
func baseIn(diff, p string) string {
	_, rest, ok := strings.Cut("\n"+diff, "\n"+diffHead(p)+"\n")
	if !ok {
		return ""
	}
	for range 2 { // a line with the mode may come first
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		if ids, ok := strings.CutPrefix(line, "index "); ok {
			id, _, _ := strings.Cut(ids, "..")
			return id
		}
	}
	return ""
}

// noteFiles tells the person about drafted files that need a closer look.
func (t *threadRun) noteFiles(ctx context.Context, paths []string) {
	for _, p := range paths {
		d, ok := t.repo.draft[p]
		if !ok || t.noted[p] {
			continue
		}
		var notes []string
		if runsByItself(p) {
			notes = append(notes, p+" can run commands by itself, in your build service or on a developer's computer. Read this part of the change with care before you open a pull request.")
		}
		found, err := findHidden(ctx, string(d.content))
		if err != nil {
			return
		}
		if slices.ContainsFunc(found, func(m redact.Match) bool { return m.Kind.Secret() }) {
			notes = append(notes, p+" holds a value that looks like a password or key. The drafted change has the file as it is, with that value.")
		}
		for _, n := range notes {
			t.noted[p] = true
			t.events.add(wire.ThreadEvent{Kind: wire.EventNotice, Text: n})
		}
	}
}

var (
	automationFiles = []string{".gitlab-ci.yml", ".gitlab-ci.yaml", "azure-pipelines.yml", "azure-pipelines.yaml", ".travis.yml", "bitbucket-pipelines.yml",
		"bitbucket-pipelines.yaml", ".drone.yml", ".drone.yaml", ".woodpecker.yml", ".woodpecker.yaml", "appveyor.yml", ".appveyor.yml", "cloudbuild.yaml", "cloudbuild.yml",
		"buildspec.yml", "buildspec.yaml", ".pre-commit-config.yaml", "lefthook.yml", "codeowners", "action.yml", "action.yaml"}
	automationFolders = []string{".github/workflows", ".github/actions", ".gitlab/ci", ".circleci", ".buildkite", ".teamcity", ".tekton", ".woodpecker", ".forgejo/workflows",
		".gitea/workflows", ".husky", ".githooks"}
)

// runsByItself reports files that a build service or git runs without a
// person asking, and the file that says who must review.
func runsByItself(p string) bool {
	low := strings.ToLower(p)
	name := path.Base(low)
	if slices.Contains(automationFiles, name) || strings.HasPrefix(name, "jenkinsfile") {
		return true
	}
	return slices.ContainsFunc(automationFolders, func(dir string) bool { return under(low, dir) })
}
