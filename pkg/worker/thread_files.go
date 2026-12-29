// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/verify"
)

// What one use of a tool may read and return.
const (
	maxReadBytes   = 1 << 20 // the largest file a thread reads
	maxReadLines   = 400
	maxLineShown   = 2000
	maxListed      = 400
	maxWalked      = 50000
	maxSearchBytes = 256 << 20 // read by one search
	maxHits        = 100
	maxHitsPerFile = 20
	maxHitShown    = 300
	maxPathBytes   = 400
)

var errNoFile = errors.New("there is no such file")

// repoView is the repository as a thread sees it: the clone, which is only
// read, with the drafted change on top.
type repoView struct {
	root  string
	draft map[string]draftFile
}

// repoFile is one file of the clone.
type repoFile struct {
	data       []byte
	executable bool
}

// cleanPath checks a path a model gave. It refuses everything outside the
// repository, .git, .kestiro (it holds the ownership file) and names that
// could not be shown on one line.
func cleanPath(p string) (string, error) {
	if len(p) > maxPathBytes || !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl) {
		return "", errors.New("the path is too long or has characters that are not allowed")
	}
	return verify.SafeRel(p)
}

// base reads a file of the clone, never through a link.
func (v *repoView) base(p string) (repoFile, error) {
	full, err := verify.SafeJoin(v.root, p)
	if err != nil {
		return repoFile{}, refusedTool("%v", err)
	}
	st, err := os.Lstat(full)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return repoFile{}, errNoFile
	case err != nil:
		return repoFile{}, fmt.Errorf("%s cannot be read", p)
	case st.IsDir():
		return repoFile{}, fmt.Errorf("%s is a folder; use list_files", p)
	case st.Size() > maxReadBytes:
		return repoFile{}, fmt.Errorf("%s is too large to read (%d KB; at most %d KB)", p, st.Size()>>10, maxReadBytes>>10)
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return repoFile{}, fmt.Errorf("%s cannot be read", p)
	}
	return repoFile{data: b, executable: st.Mode()&0o111 != 0}, nil
}

// text returns a text file with the drafted change applied.
func (v *repoView) text(p string) (string, error) {
	if d, ok := v.draft[p]; ok {
		if d.deleted {
			return "", errNoFile
		}
		return string(d.content), nil
	}
	f, err := v.base(p)
	if err != nil {
		return "", err
	}
	if isBinary(f.data) {
		return "", fmt.Errorf("%s is not a text file", p)
	}
	return string(f.data), nil
}

func isBinary(b []byte) bool { return bytes.IndexByte(b, 0) >= 0 }

// files lists the files under a folder ("" is the whole repository), sorted.
// cut reports that the repository has more files than it looks at.
func (v *repoView) files(ctx context.Context, folder string) (list []string, cut bool, err error) {
	start := v.root
	if folder != "" {
		if start, err = verify.SafeJoin(v.root, folder); err != nil {
			return nil, false, refusedTool("%v", err)
		}
	}
	inDraft := false
	for p, d := range v.draft {
		if !d.deleted && !d.existed && under(p, folder) {
			list = append(list, p)
			inDraft = true
		}
	}
	st, err := os.Lstat(start)
	if err == nil && st.Mode().IsRegular() && !v.draft[folder].deleted {
		return []string{folder}, false, nil
	}
	if err != nil || !st.IsDir() {
		if inDraft {
			sort.Strings(list)
			return list, false, nil
		}
		return nil, false, fmt.Errorf("there is no folder %s", folder)
	}
	err = filepath.WalkDir(start, func(full string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil // what cannot be opened is left out
		}
		if d.IsDir() {
			if strings.EqualFold(d.Name(), ".git") || strings.EqualFold(d.Name(), ".kestiro") {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(v.root, full)
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		p, err := cleanPath(filepath.ToSlash(rel))
		if err != nil || v.draft[p].deleted {
			return nil
		}
		if len(list) >= maxWalked {
			cut = true
			return filepath.SkipAll
		}
		list = append(list, p)
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	sort.Strings(list)
	return list, cut, nil
}

func under(p, folder string) bool {
	return folder == "" || p == folder || strings.HasPrefix(p, folder+"/")
}

// folderArg reads an optional folder argument; "" and "." are the root.
func folderArg(p string) (string, error) {
	p = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(p), "./"), "/")
	if p == "" || p == "." {
		return "", nil
	}
	folder, err := cleanPath(p)
	if err != nil {
		return "", refusedTool("%v", err)
	}
	return folder, nil
}

func (t *threadRun) listFiles(ctx context.Context, a struct {
	Path string `json:"path"`
	Name string `json:"name"`
}) (toolResult, error) {
	folder, err := folderArg(a.Path)
	if err != nil {
		return toolResult{}, err
	}
	all, cut, err := t.repo.files(ctx, folder)
	if err != nil {
		return toolResult{}, err
	}
	list := all
	if a.Name != "" {
		want := strings.ToLower(a.Name)
		list = slices.DeleteFunc(slices.Clone(all), func(p string) bool { return !strings.Contains(strings.ToLower(path.Base(p)), want) })
	}
	where := "the repository"
	if folder != "" {
		where = folder
	}
	res := toolResult{text: fmt.Sprintf("Listed %s: %s", where, count(len(list), "file"))}
	var b strings.Builder
	fmt.Fprintf(&b, "%s in %s", count(len(list), "file"), where)
	if cut {
		fmt.Fprintf(&b, " (only the first %d files were looked at)", maxWalked)
	}
	b.WriteString("\n")
	if len(list) > maxListed {
		b.WriteString("Too many to list. What each entry of the folder holds:\n")
		list = topLevel(list, folder)
		if len(list) > maxListed {
			list = append(list[:maxListed], "(more entries were left out; name a folder or part of a file name)")
		}
	}
	for _, p := range list {
		b.WriteString(p + "\n")
	}
	res.output = b.String()
	return res, nil
}

// topLevel sums files up by the entry of folder they are in.
func topLevel(list []string, folder string) []string {
	counts := map[string]int{}
	var names []string
	for _, p := range list {
		rest := strings.TrimPrefix(strings.TrimPrefix(p, folder), "/")
		name, _, inFolder := strings.Cut(rest, "/")
		if inFolder {
			name += "/"
		}
		if counts[name] == 0 {
			names = append(names, name)
		}
		counts[name]++
	}
	for i, n := range names {
		full := path.Join(folder, n)
		if strings.HasSuffix(n, "/") {
			names[i] = fmt.Sprintf("%s/ (%s)", full, count(counts[n], "file"))
		} else {
			names[i] = full
		}
	}
	return names
}

func (t *threadRun) readFile(ctx context.Context, a struct {
	Path  string `json:"path"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}) (toolResult, error) {
	p, err := cleanPath(a.Path)
	if err != nil {
		return toolResult{}, refusedTool("%v", err)
	}
	text, err := t.repo.text(p)
	if err != nil {
		return toolResult{}, fileError(p, err)
	}
	// The whole file is masked before a part is taken: the middle of a
	// private key does not look like a secret by itself.
	shown, err := mask(ctx, text)
	if err != nil {
		return toolResult{}, err
	}
	lines := splitForShow(shown.text)
	start := max(a.Start, 1)
	end := min(len(lines), start+maxReadLines-1)
	if a.End >= start {
		end = min(end, a.End)
	}
	if start > len(lines) {
		return toolResult{text: "Opened " + p, output: fmt.Sprintf("%s has %s.", p, count(len(lines), "line"))}, nil
	}
	t.noteInstructions(p, strings.Join(lines[start-1:end], "\n"))
	var b strings.Builder
	last := start - 1
	for _, l := range lines[start-1 : end] {
		if b.Len()+min(len(l), maxLineShown) > maxToolOutput-200 {
			break
		}
		b.WriteString(clip(l, maxLineShown) + "\n")
		last++
	}
	head := fmt.Sprintf("%s, lines %d to %d of %d", p, start, last, len(lines))
	if _, drafted := t.repo.draft[p]; drafted {
		head += ", with the drafted change"
	}
	return toolResult{text: fmt.Sprintf("Read %s, lines %d to %d", p, start, last), output: head + "\n" + b.String()}, nil
}

// fileError adds the path to errNoFile.
func fileError(p string, err error) error {
	if errors.Is(err, errNoFile) {
		return fmt.Errorf("there is no file %s", p)
	}
	return err
}

// splitForShow cuts a text into lines without their line ends.
func splitForShow(text string) []string {
	text = strings.TrimSuffix(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// searchCode looks for plain text. It takes no regular expression, so no
// query can make it run long.
func (t *threadRun) searchCode(ctx context.Context, a struct {
	Query string `json:"query"`
	Path  string `json:"path"`
}) (toolResult, error) {
	query := strings.ToLower(strings.TrimSpace(a.Query))
	if len(query) < 2 || len(query) > 200 || strings.ContainsAny(query, "\r\n") {
		return toolResult{}, errors.New("query must be 2 to 200 characters of text on one line")
	}
	folder, err := folderArg(a.Path)
	if err != nil {
		return toolResult{}, err
	}
	list, cut, err := t.repo.files(ctx, folder)
	if err != nil {
		return toolResult{}, err
	}
	var out, places strings.Builder
	hits, files, read := 0, 0, 0
	for _, p := range list {
		if ctx.Err() != nil {
			return toolResult{}, ctx.Err()
		}
		if hits >= maxHits || read >= maxSearchBytes || out.Len() > maxToolOutput/2 {
			cut = true
			break
		}
		text, err := t.repo.text(p)
		if err != nil {
			continue
		}
		read += len(text)
		if !strings.Contains(strings.ToLower(text), query) {
			continue
		}
		// Only masked text is matched, so a search cannot be used to guess a
		// secret either.
		shown, err := mask(ctx, text)
		if err != nil {
			return toolResult{}, err
		}
		inFile := 0
		for i, line := range splitForShow(shown.text) {
			at := strings.Index(strings.ToLower(line), query)
			if at < 0 {
				continue
			}
			if inFile >= maxHitsPerFile || hits >= maxHits {
				cut = true
				break
			}
			inFile++
			hits++
			if at >= maxHitShown || at > len(line) {
				at = min(at, len(line))
				line = "..." + strings.ToValidUTF8(line[max(0, at-80):], "")
			}
			line = clip(strings.TrimSpace(line), maxHitShown)
			fmt.Fprintf(&out, "%s:%d: %s\n", p, i+1, line)
			fmt.Fprintf(&places, "%s:%d\n", p, i+1)
			t.noteInstructions(p, line)
		}
		if inFile > 0 {
			files++
		}
	}
	found := fmt.Sprintf("%s in %s", count(hits, "place"), count(files, "file"))
	res := toolResult{text: fmt.Sprintf("Searched the code for %q: %s", clip(query, 80), found), detail: places.String()}
	res.output = found + "\n" + out.String()
	if cut {
		res.output += "(There may be more; search a folder or longer text.)\n"
	}
	return res, nil
}

// masked is a text with its secrets and personal data hidden, line for line
// the same as the original.
type masked struct {
	text  string
	marks []mark
}

// mark is one hidden value: where it is in the masked and the original text.
type mark struct{ start, end, rawStart, rawEnd int }

// mask hides secrets and personal data. It fails only when ctx ends.
func mask(ctx context.Context, text string) (masked, error) {
	var b strings.Builder
	var m masked
	found, err := findHidden(ctx, text)
	if err != nil {
		return m, err
	}
	prev := 0
	for _, f := range found {
		b.WriteString(text[prev:f.Start])
		start := b.Len()
		b.WriteString("[REDACTED:" + string(f.Kind) + "]")
		b.WriteString(strings.Repeat("\n", strings.Count(text[f.Start:f.End], "\n")))
		m.marks = append(m.marks, mark{start, b.Len(), f.Start, f.End})
		prev = f.End
	}
	b.WriteString(text[prev:])
	m.text = b.String()
	return m, nil
}

// findSecrets is the search itself. A test replaces it with one that does not
// end, to show that a stop does not wait for it.
var findSecrets = redact.Find

// findHidden finds secrets and personal data. A large file can take seconds,
// so a stopped job does not wait for it: the search ends by itself and
// nobody reads what it found.
func findHidden(ctx context.Context, text string) ([]redact.Match, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	found := make(chan []redact.Match, 1)
	go func() { found <- findSecrets(text, redact.Options{Personal: true}) }()
	select {
	case list := <-found:
		return list, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// raw maps a position of the masked text to the original. It is false
// inside a hidden value.
func (m masked) raw(at int) (int, bool) {
	shift := 0
	for _, k := range m.marks {
		if at <= k.start {
			break
		}
		if at < k.end {
			return 0, false
		}
		shift = k.rawEnd - k.end
	}
	return at + shift, true
}

func count(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

// clip shortens a text to n bytes without cutting a character in two.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - len("...")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
