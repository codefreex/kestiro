// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Folders (REC-014). Before a coding agent changes something, Kestiro looks
// at the folder it works in and keeps a copy of what is new or changed since
// the last look. After the action it looks again; what differs is the
// agent's change. So it does not matter how the agent did it: with its own
// tools, with rm, or with a script it wrote.
//
// A look compares sizes and times, which takes milliseconds; only what
// changed is read. Folders that a build makes again are left out, and so is
// what Git keeps by itself.

// Limits of one folder.
type FolderLimits struct {
	MaxFile  int64 // larger files are noted, not copied
	MaxTotal int64 // copies of one folder together
	MaxFiles int   // more files than this and only named files are recorded
}

// DefaultFolderLimits fit a source folder.
var DefaultFolderLimits = FolderLimits{MaxFile: 100 << 20, MaxTotal: 4 << 30, MaxFiles: 100_000}

// rebuilt are folders that a package manager or build makes again.
var rebuilt = map[string]bool{"node_modules": true, "bower_components": true, ".venv": true, "venv": true, "__pycache__": true, ".mypy_cache": true,
	".pytest_cache": true, ".ruff_cache": true, ".tox": true, ".gradle": true, ".terraform": true, ".next": true, ".nuxt": true, ".svelte-kit": true,
	".turbo": true, ".parcel-cache": true, ".cache": true, "Pods": true, "DerivedData": true}

// gitKept are the parts of a .git folder that say where branches point and
// what is staged. The commits themselves never change, so Git still has them.
func gitKept(rel string) bool {
	first, _, _ := strings.Cut(rel, "/")
	switch first {
	case "HEAD", "index", "packed-refs", "config", "refs", "info", "shallow", "MERGE_HEAD", "REBASE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD":
		return !strings.HasSuffix(rel, ".lock")
	case "logs": // the list of stashes is kept in a log
		return rel == "logs" || rel == "logs/refs" || rel == "logs/refs/stash"
	case "hooks":
		return !strings.HasSuffix(rel, ".sample")
	}
	return false
}

const (
	kindFile   = "file"
	kindLink   = "link"
	kindFolder = "folder"
)

// Folder is a recorded folder. It implements StoreConnector. With an empty
// root its ids are whole paths: files that agents changed outside any folder.
type Folder struct {
	l      *Local
	name   string
	root   string
	limits FolderLimits

	mu     sync.Mutex
	copied []keptCopy
}

func (l *Local) folder(s StoreSource) (*Folder, error) {
	if l == nil {
		return nil, errors.New("this folder is not recorded on this computer")
	}
	return &Folder{l: l, name: s.Name, root: s.URL, limits: DefaultFolderLimits}, nil
}

// Kind is files.
func (f *Folder) Kind() StoreKind { return StoreFiles }

// Currency: files cost nothing.
func (f *Folder) Currency(context.Context) (string, error) { return "USD", nil }

var (
	errOutside = &refusedErr{"the path leads out of the folder"}
	errLinked  = &refusedErr{"a folder on the way to it is a link now"}
)

// path is where an id is on the disk. Nothing on the way may be a link:
// writing through one could change a file outside the folder.
func (f *Folder) path(id string) (string, error) {
	if id == "" || strings.ContainsRune(id, 0) {
		return "", errOutside
	}
	if f.root == "" {
		p := filepath.FromSlash(id)
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return "", errOutside
		}
		return p, nil
	}
	local := filepath.FromSlash(id)
	if !filepath.IsLocal(local) {
		return "", errOutside
	}
	at := f.root
	parts := strings.Split(filepath.Clean(local), string(filepath.Separator))
	for _, p := range parts[:len(parts)-1] {
		at = filepath.Join(at, p)
		st, err := os.Lstat(at)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return "", err
		}
		if st.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return "", errLinked
		}
	}
	return filepath.Join(f.root, local), nil
}

// seen is what the last look found of one path.
type seen struct {
	Kind     string
	Size     int64
	Modified int64 // nanoseconds
	Mode     uint32
	Content  string // "" while no copy is kept
	Target   string
	SeenAt   int64
	Number   string // of a database: tells it apart from a new one with its name
}

func (s seen) row() Row {
	r := Row{"kind": s.Kind, "mode": fmt.Sprintf("%04o", s.Mode)}
	switch s.Kind {
	case kindFile:
		r["content"], r["size"] = s.Content, json.Number(strconv.FormatInt(s.Size, 10))
		r["date_modified"] = time.Unix(0, s.Modified).UTC().Format(time.RFC3339Nano)
		if s.Number != "" {
			r["file_number"] = s.Number
		}
	case kindLink:
		r["target"] = s.Target
		delete(r, "mode")
	}
	return r
}

func seenFrom(r Row) seen {
	var s seen
	s.Kind, _ = r["kind"].(string)
	s.Content, _ = r["content"].(string)
	s.Target, _ = r["target"].(string)
	s.Number, _ = r["file_number"].(string)
	m, _ := r["mode"].(string)
	n, _ := strconv.ParseUint(m, 8, 32)
	s.Mode = uint32(n)
	s.Size, _ = strconv.ParseInt(idString(r["size"]), 10, 64)
	if t, err := time.Parse(time.RFC3339Nano, idString(r["date_modified"])); err == nil {
		s.Modified = t.UnixNano()
	}
	return s
}

// stat describes a path without reading its content.
func stat(p string, st fs.FileInfo) (seen, bool) {
	s := seen{Mode: uint32(st.Mode().Perm())}
	switch {
	case st.Mode().IsRegular():
		s.Kind, s.Size, s.Modified = kindFile, st.Size(), st.ModTime().UnixNano()
	case st.Mode()&os.ModeSymlink != 0:
		t, err := os.Readlink(p)
		if err != nil {
			return s, false
		}
		s.Kind, s.Target, s.Mode = kindLink, t, 0
	case st.IsDir():
		s.Kind = kindFolder
	default:
		return s, false // a device, a socket or a junction
	}
	return s, true
}

// Get reads what is at a path now.
func (f *Folder) Get(ctx context.Context, object, id string) (Row, bool, error) {
	if err := StoreFiles.check(object); err != nil {
		return nil, false, err
	}
	p, err := f.path(id)
	if errors.Is(err, errLinked) {
		return nil, false, nil // what the link leads to is not part of the folder
	}
	if err != nil {
		return nil, false, err
	}
	st, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, plainPath(err)
	}
	s, ok := stat(p, st)
	if !ok {
		return Row{"kind": "other"}, true, nil
	}
	if s.Kind == kindFile {
		fh, err := os.Open(p)
		if err != nil {
			return nil, false, plainPath(err)
		}
		s.Number = liteNumber(fh)
		s.Content, s.Size, err = f.l.contentOf(ctxReader{ctx, fh})
		fh.Close()
		if err != nil {
			return nil, false, plainPath(err)
		}
	}
	return s.row(), true, nil
}

// plainPath gives an error of the file system without the whole path.
func plainPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s %s: %w", pe.Op, filepath.Base(pe.Path), pe.Err)
	}
	return err
}

// Kept says why content cannot be put back.
func (f *Folder) Kept(_ context.Context, _, _ string, r Row) (string, error) {
	s := seenFrom(r)
	switch {
	case s.Kind != kindFile || s.Content != "" && f.l.hasCopy(s.Content):
		return "", nil
	case s.Size > f.limits.MaxFile:
		return fmt.Sprintf("the file is larger than %d MB, so no copy was kept.", f.limits.MaxFile>>20), nil
	case s.Content == "":
		return "the agent changed it before Kestiro had made its first copy.", nil
	}
	return "its copy is older than the history that is kept.", nil
}

// Put writes fields to an existing file.
func (f *Folder) Put(ctx context.Context, object, id string, fields Row, _ string) error {
	if err := StoreFiles.check(object); err != nil {
		return err
	}
	cur, ok, err := f.Get(ctx, object, id)
	if err != nil {
		return err
	}
	if !ok {
		cur = Row{}
	}
	want := cur.Clone()
	if want == nil {
		want = Row{}
	}
	for k, v := range fields {
		want[k] = v
	}
	return f.write(ctx, id, cur, ok, want)
}

// Create puts a file, link or folder back.
func (f *Folder) Create(ctx context.Context, object string, fields Row, _ string) (string, error) {
	if err := StoreFiles.check(object); err != nil {
		return "", err
	}
	id := idString(fields["id"])
	cur, ok, err := f.Get(ctx, object, id)
	if err != nil {
		return "", err
	}
	if err := f.write(ctx, id, cur, ok, fields); err != nil {
		return "", err
	}
	if repo, ok := strings.CutSuffix(id, ".git/HEAD"); ok && (repo == "" || strings.HasSuffix(repo, "/")) {
		if err := f.returnGit(repo + ".git"); err != nil {
			return "", err
		}
	}
	return id, nil
}

// write makes the path hold want. What stands there now is copied first, so
// that this can be undone.
func (f *Folder) write(ctx context.Context, id string, cur Row, exists bool, want Row) error {
	p, err := f.path(id)
	if err != nil {
		return err
	}
	now, to := seenFrom(cur), seenFrom(want)
	if exists && (now.Kind != to.Kind || now.Content != to.Content) {
		if err := f.mayReplace(id); err != nil {
			return err
		}
	}
	if exists && now.Kind == kindFile && now.Content != to.Content {
		if err := f.keepFile(ctx, p); err != nil {
			return err
		}
	}
	if exists && now.Kind != to.Kind {
		if now.Kind == kindFolder {
			if err := os.Remove(p); err != nil {
				return &refusedErr{"a folder with files in it stands there now"}
			}
		} else if err := os.Remove(p); err != nil {
			return plainPath(err)
		}
		exists = false
	}
	if to.Kind != kindFolder || !exists {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return plainPath(err)
		}
	}
	switch to.Kind {
	case kindFolder:
		if !exists {
			if err := os.Mkdir(p, os.FileMode(to.Mode)|0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return plainPath(err)
			}
		}
		return chmod(p, to.Mode)
	case kindLink:
		if exists {
			if now.Target == to.Target {
				return nil
			}
			if err := os.Remove(p); err != nil {
				return plainPath(err)
			}
		}
		if err := os.Symlink(to.Target, p); err != nil {
			return &refusedErr{"this computer does not let Kestiro make a link there"}
		}
		return nil
	case kindFile:
		if exists && now.Content == to.Content {
			return chmod(p, to.Mode)
		}
		return f.writeFile(ctx, id, p, to)
	}
	return &refusedErr{"it is not a file, a link or a folder"}
}

func chmod(p string, mode uint32) error {
	if mode == 0 {
		return nil
	}
	if err := os.Chmod(p, os.FileMode(mode)); err != nil {
		return plainPath(err)
	}
	return nil
}

func (f *Folder) writeFile(ctx context.Context, id, p string, to seen) error {
	r, err := f.l.openCopy(to.Content)
	if errors.Is(err, ErrNoCopy) {
		return &refusedErr{ErrNoCopy.Error()}
	}
	if err != nil {
		return err
	}
	defer r.Close()
	tmp, err := os.CreateTemp(filepath.Dir(p), ".kestiro-*")
	if err != nil {
		return plainPath(err)
	}
	defer os.Remove(tmp.Name())
	got, _, err := f.l.contentOf(io.TeeReader(ctxReader{ctx, r}, tmp))
	if err == nil && got != to.Content {
		err = errors.New("a kept copy is damaged")
	}
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return plainPath(err)
	}
	if err := chmod(tmp.Name(), to.Mode); err != nil {
		return err
	}
	// A program may have made its database while the copy was written.
	if err := f.mayReplace(id); err != nil {
		return err
	}
	// Windows does not replace a file that is marked read-only.
	if st, err := os.Lstat(p); err == nil && runtime.GOOS == "windows" && st.Mode().Perm()&0o200 == 0 {
		_ = os.Chmod(p, 0o666)
	}
	for try := 0; ; try++ {
		if err = os.Rename(tmp.Name(), p); err == nil {
			return nil
		}
		if try == 5 { // an editor or a virus scanner can hold it for a moment
			return plainPath(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(20<<try) * time.Millisecond):
		}
	}
}

func (f *Folder) keepFile(ctx context.Context, p string) error {
	fh, err := os.Open(p)
	if err != nil {
		return plainPath(err)
	}
	defer fh.Close()
	_, _, err = f.l.keepCopy(ctx, fh)
	return err
}

// Delete removes a file, a link or an empty folder.
func (f *Folder) Delete(ctx context.Context, object, id, _ string) error {
	if err := StoreFiles.check(object); err != nil {
		return err
	}
	p, err := f.path(id)
	if err != nil {
		return err
	}
	st, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return plainPath(err)
	}
	if st.Mode().IsRegular() {
		if err := f.mayRemove(ctx, id); err != nil {
			return err
		}
		if err := f.keepFile(ctx, p); err != nil {
			return err
		}
		if runtime.GOOS == "windows" && st.Mode().Perm()&0o200 == 0 {
			_ = os.Chmod(p, 0o666)
		}
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		if st.IsDir() {
			return &refusedErr{"there are files in this folder that were not there before"}
		}
		return plainPath(err)
	}
	return nil
}

// List calls fn for everything in the folder that is recorded.
func (f *Folder) List(ctx context.Context, object string, fn func(id string, r Row) error) error {
	if err := StoreFiles.check(object); err != nil {
		return err
	}
	found, _, err := f.walk(ctx, nil)
	if err != nil {
		return err
	}
	for _, id := range sortedKeys(found) {
		r, ok, err := f.Get(ctx, object, id)
		if err != nil || !ok {
			continue
		}
		if err := fn(id, r); err != nil {
			return err
		}
	}
	return nil
}

var errWideFolder = errors.New("the folder has too many files")

// walk finds everything in the folder with its size and time. leftOut names
// the folders that are not recorded.
func (f *Folder) walk(ctx context.Context, idx map[string]seen) (found map[string]seen, leftOut []string, err error) {
	found = map[string]seen{}
	if f.root == "" {
		for id := range idx {
			p, err := f.path(id)
			if err != nil {
				continue
			}
			if st, err := os.Lstat(p); err == nil {
				if s, ok := stat(p, st); ok {
					found[id] = s
				}
			}
		}
		return found, nil, nil
	}
	own, _ := copiesDir()
	own = filepath.Dir(filepath.Dir(own)) // ~/.kestiro
	err = filepath.WalkDir(f.root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if p == f.root {
				return err
			}
			return nil // it went away, or may not be read
		}
		if p == f.root {
			return nil
		}
		rel, err := filepath.Rel(f.root, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rebuilt[d.Name()] || p == own || d.Name() == "target" && buildsHere(filepath.Dir(p)) {
				leftOut = append(leftOut, rel)
				return filepath.SkipDir
			}
		}
		if git, in, ok := cutGit(rel); ok && in != "" && !gitKept(in) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			_ = git
			return nil
		}
		if strings.HasPrefix(d.Name(), ".kestiro-") && !d.IsDir() {
			return nil // a file that is being written back
		}
		st, err := d.Info()
		if err != nil {
			return nil
		}
		s, ok := stat(p, st)
		if !ok {
			return nil
		}
		if found[rel] = s; len(found) > f.limits.MaxFiles {
			return errWideFolder
		}
		return nil
	})
	return found, leftOut, err
}

func buildsHere(dir string) bool {
	for _, n := range []string{"Cargo.toml", "pom.xml", "build.sbt"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			return true
		}
	}
	return false
}

// cutGit splits a path at its .git folder.
func cutGit(rel string) (git, in string, ok bool) {
	if rel == ".git" || strings.HasPrefix(rel, ".git/") {
		return ".git", strings.TrimPrefix(strings.TrimPrefix(rel, ".git"), "/"), true
	}
	if i := strings.Index(rel, "/.git/"); i >= 0 {
		return rel[:i+5], rel[i+6:], true
	}
	if strings.HasSuffix(rel, "/.git") {
		return rel, "", true
	}
	return "", "", false
}

// ---------------------------------------------------------------- the index

func (l *Local) fileIndex(ctx context.Context, source string) (map[string]seen, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT path, kind, size, modified, mode, content, target, seen_at, number FROM rewind_file_index WHERE source = ?`, source)
	if err != nil {
		return nil, fmt.Errorf("read what is known of a folder: %w", err)
	}
	defer rows.Close()
	out := map[string]seen{}
	for rows.Next() {
		var p string
		var s seen
		if err := rows.Scan(&p, &s.Kind, &s.Size, &s.Modified, &s.Mode, &s.Content, &s.Target, &s.SeenAt, &s.Number); err != nil {
			return nil, err
		}
		out[p] = s
	}
	return out, rows.Err()
}

func (l *Local) indexedFile(ctx context.Context, q queryRower, source, id string) (Row, string, bool, error) {
	var s seen
	err := q.QueryRowContext(ctx, `SELECT kind, size, modified, mode, content, target, number FROM rewind_file_index WHERE source = ? AND path = ?`, source, id).
		Scan(&s.Kind, &s.Size, &s.Modified, &s.Mode, &s.Content, &s.Target, &s.Number)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	r := s.row()
	return r, storeHash(r), true, nil
}

// indexFile keeps the last state of a path; nil means that it is gone. The
// copy of what stood there is needed for as long as the change is.
func (l *Local) indexFile(ctx context.Context, tx *sql.Tx, source, id string, r Row) error {
	now := l.now().UTC()
	if _, err := tx.ExecContext(ctx, `UPDATE rewind_copies SET used_at = ? WHERE content = (SELECT content FROM rewind_file_index WHERE source = ? AND path = ? AND content <> '')`,
		now.Format(timeFormat), source, id); err != nil {
		return err
	}
	if r == nil {
		_, err := tx.ExecContext(ctx, `DELETE FROM rewind_file_index WHERE source = ? AND path = ?`, source, id)
		return err
	}
	return saveSeen(ctx, tx, source, id, seenFrom(r), now)
}

func saveSeen(ctx context.Context, q execer, source, id string, s seen, now time.Time) error {
	_, err := q.ExecContext(ctx, `INSERT INTO rewind_file_index(source, path, kind, size, modified, mode, content, target, seen_at, number) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(source, path) DO UPDATE SET kind=excluded.kind, size=excluded.size, modified=excluded.modified, mode=excluded.mode, content=excluded.content,
		target=excluded.target, seen_at=excluded.seen_at, number=excluded.number`, source, id, s.Kind, s.Size, s.Modified, s.Mode, s.Content, s.Target, now.UnixNano(), s.Number)
	if err != nil {
		return fmt.Errorf("note a file: %w", err)
	}
	return nil
}

// settle is how long after a file's own time a look has to be, so that a
// later write in the same instant is not missed.
const settle = 2 * time.Second

func (s seen) sameAs(n seen) bool {
	if s.Kind != n.Kind || s.Mode != n.Mode || s.Target != n.Target {
		return false
	}
	return s.Kind != kindFile || s.Size == n.Size && s.Modified == n.Modified
}

// look is what one look at a folder found.
type look struct {
	changes []Observation   // against the last look
	quiet   map[string]seen // nothing changed, but more is known now
	files   int
	bytes   int64
	waiting int // files without a copy yet
	leftOut []string
}

type lookOptions struct {
	// step is the action under way that the changes belong to.
	step string
	// first are paths that matter most: copied before the rest, whatever
	// the time.
	first map[string]bool
	// budget is how long copying may take; 0 is as long as it needs.
	budget time.Duration
	// begin is a first look: what is there is the starting point.
	begin bool
	// under limits the look to these paths and what is in them (a folder
	// too large to look at as a whole, and files outside any folder).
	under []string
}

// look compares the folder with the last look and copies what is new.
func (f *Folder) look(ctx context.Context, o lookOptions) (*look, error) {
	idx, err := f.l.fileIndex(ctx, f.name)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	var found map[string]seen
	out := &look{quiet: map[string]seen{}}
	in := func(string) bool { return true }
	if o.under == nil {
		found, out.leftOut, err = f.walk(ctx, idx)
	} else {
		found = map[string]seen{}
		for _, id := range o.under {
			f.walkUnder(ctx, id, found)
		}
		in = func(id string) bool {
			for _, u := range o.under {
				if id == u || strings.HasPrefix(id, u+"/") {
					return true
				}
			}
			return false
		}
	}
	if err != nil {
		return nil, err
	}
	var work []string
	for id, s := range found {
		if s.Kind == kindFile {
			out.files++
			out.bytes += s.Size
		}
		p, known := idx[id]
		if known && p.sameAs(s) && (s.Kind != kindFile || p.Content != "" && p.SeenAt-s.Modified > int64(settle)) {
			continue
		}
		work = append(work, id)
	}
	// What was named, then what somebody worked on last.
	sort.Slice(work, func(i, j int) bool {
		a, b := work[i], work[j]
		if o.first[a] != o.first[b] {
			return o.first[a]
		}
		if found[a].Modified != found[b].Modified {
			return found[a].Modified > found[b].Modified
		}
		return a < b
	})
	var mu sync.Mutex
	var wg sync.WaitGroup
	var failed error
	jobs := make(chan string)
	total := int64(0)
	one := func(id string) {
		s := found[id]
		if s.Kind == kindFile {
			late := o.budget > 0 && time.Since(start) > o.budget && !o.first[id]
			mu.Lock()
			over := s.Size > f.limits.MaxFile || total+s.Size > f.limits.MaxTotal
			if !over && !late {
				total += s.Size
			}
			mu.Unlock()
			if !over && !late {
				k, err := f.copyNow(ctx, id, &s)
				mu.Lock()
				if err == nil {
					f.copied = append(f.copied, k)
				} else if ctx.Err() != nil {
					failed = ctx.Err()
				}
				mu.Unlock()
				if errors.Is(err, os.ErrNotExist) {
					return
				}
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if s.Kind == kindFile && s.Content == "" {
			out.waiting++
		}
		p, known := idx[id]
		switch {
		case o.begin, known && p.Kind == s.Kind && p.Mode == s.Mode && p.Target == s.Target &&
			(p.Content == s.Content && p.Size == s.Size || p.Content == "" && p.sameAs(s)):
			out.quiet[id] = s
		default:
			out.changes = append(out.changes, Observation{Object: ObjectFiles, ID: id, Row: s.row()})
		}
	}
	for range min(8, max(2, runtime.NumCPU())) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				one(id)
			}
		}()
	}
	for _, id := range work {
		jobs <- id
	}
	close(jobs)
	wg.Wait()
	if failed != nil {
		return nil, failed
	}
	for id := range idx {
		if _, ok := found[id]; !ok && in(id) {
			out.changes = append(out.changes, Observation{Object: ObjectFiles, ID: id, Deleted: true})
		}
	}
	sort.Slice(out.changes, func(i, j int) bool { return out.changes[i].ID < out.changes[j].ID })
	return out, nil
}

// copyNow copies a file and describes exactly what was copied.
func (f *Folder) copyNow(ctx context.Context, id string, s *seen) (keptCopy, error) {
	p, err := f.path(id)
	if err != nil {
		return keptCopy{}, err
	}
	fh, err := os.Open(p)
	if err != nil {
		return keptCopy{}, err
	}
	defer fh.Close()
	k, err := f.l.makeCopy(ctx, fh)
	if err != nil {
		return keptCopy{}, err
	}
	if st, err := fh.Stat(); err == nil && st.Mode().IsRegular() {
		s.Size, s.Modified = k.size, st.ModTime().UnixNano()
	}
	s.Content, s.Number = k.content, liteNumber(fh)
	return k, nil
}

func (f *Folder) walkUnder(ctx context.Context, id string, found map[string]seen) {
	p, err := f.path(id)
	if err != nil {
		return
	}
	_ = filepath.WalkDir(p, func(q string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return nil
		}
		s, ok := stat(q, st)
		rel := filepath.ToSlash(q)
		if f.root != "" {
			r, err := filepath.Rel(f.root, q)
			if err != nil {
				return nil
			}
			rel = filepath.ToSlash(r)
		}
		if ok && rel != "." {
			found[rel] = s
		}
		if len(found) > 20_000 {
			return filepath.SkipAll
		}
		return nil
	})
}

// LeftOut reports whether folders of this name are made again by tools and so
// are not recorded.
func LeftOut(name string) bool { return rebuilt[name] || name == ".git" }
