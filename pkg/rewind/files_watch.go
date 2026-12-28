// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// OtherFiles is the source of files that agents change outside any recorded
// folder. Only files an action names are recorded there.
const OtherFiles = "other-files"

// openCallFor is how long an action without a report about its end may still
// claim what changed.
const openCallFor = 6 * time.Hour

// FileCall is an action of an agent that may change files.
type FileCall struct {
	Session string
	Key     string // tells the action apart from others of the session
	What    string // for people: "rm -rf src"
	Folder  string // where the agent works
	// Named are the files and folders the action names, as whole paths.
	Named []string
	// Whole says that the action can change files it does not name.
	Whole bool
	// Budget is how long this may take; what the action names always comes
	// first.
	Budget time.Duration
}

// FilesSetting is what a person chose about recording folders.
type FilesSetting struct {
	// Automatic records the folder a coding agent works in, without anybody
	// adding it.
	Automatic bool `json:"automatic"`
}

func filesOff(home string) string { return filepath.Join(home, "recovery", "files-off") }

// FilesSetting reads the setting. It is a file, because the hook of every
// agent action asks for it.
func (l *Local) FilesSetting() (FilesSetting, error) {
	home, err := store.Home()
	if err != nil {
		return FilesSetting{}, err
	}
	_, err = os.Stat(filesOff(home))
	return FilesSetting{Automatic: errors.Is(err, os.ErrNotExist)}, nil
}

// SetFilesSetting saves the setting.
func (l *Local) SetFilesSetting(s FilesSetting) error {
	home, err := store.Home()
	if err != nil {
		return err
	}
	p := filesOff(home)
	if s.Automatic {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("save the setting: %w", err)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("save the setting: %w", err)
	}
	if err := os.WriteFile(p, []byte("Folders that agents work in are not recorded by themselves.\n"), 0o600); err != nil {
		return fmt.Errorf("save the setting: %w", err)
	}
	return nil
}

// folderName makes the name of a folder's source.
func folderName(root string) string {
	base := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return '-'
	}, filepath.Base(root))
	h := sha256.Sum256([]byte(foldPath(root)))
	return "files-" + strings.Trim(base, "-.") + "-" + hex.EncodeToString(h[:3])
}

func foldPath(p string) string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(p)
	}
	return p
}

// within reports whether p is dir or inside it, and where.
func within(p, dir string) (string, bool) {
	if foldPath(p) == foldPath(dir) {
		return "", true
	}
	pre := dir
	if !strings.HasSuffix(pre, string(filepath.Separator)) {
		pre += string(filepath.Separator)
	}
	if len(p) > len(pre) && foldPath(p[:len(pre)]) == foldPath(pre) {
		return filepath.ToSlash(p[len(pre):]), true
	}
	return "", false
}

// projectOf is the folder that a working folder belongs to: the one with its
// .git, or itself. Whole home folders, disks and Kestiro's own folder are not
// projects.
func projectOf(dir string) string {
	dir = realFolder(dir)
	if dir == "" {
		return ""
	}
	root := dir
	for at := dir; ; {
		if _, err := os.Lstat(filepath.Join(at, ".git")); err == nil {
			root = at
			break
		}
		up := filepath.Dir(at)
		if up == at {
			break
		}
		at = up
	}
	if !tooWide(root) {
		return root
	}
	if !tooWide(dir) {
		return dir
	}
	return ""
}

func tooWide(p string) bool {
	if p == "" || filepath.Dir(p) == p {
		return true
	}
	if home, err := os.UserHomeDir(); err == nil {
		if _, ok := within(realFolder(home), p); ok {
			return true // the home folder or one above it
		}
	}
	if home, err := store.Home(); err == nil {
		if _, ok := within(p, realFolder(home)); ok {
			return true
		}
	}
	return foldPath(p) == foldPath(realFolder(os.TempDir()))
}

func realFolder(p string) string {
	p, err := filepath.Abs(p)
	if err != nil {
		return ""
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// realParent resolves links in everything but the last part of a path, so
// that a file which is gone or is a link itself keeps its own name.
func realParent(p string) string {
	p, err := filepath.Abs(p)
	if err != nil {
		return ""
	}
	if filepath.Dir(p) == p {
		return p
	}
	up, rest := filepath.Dir(p), filepath.Base(p)
	for {
		if r, err := filepath.EvalSymlinks(up); err == nil {
			return filepath.Join(r, rest)
		}
		next := filepath.Dir(up)
		if next == up {
			return p
		}
		rest, up = filepath.Join(filepath.Base(up), rest), next
	}
}

// AddFolder records a folder from now on and copies what is in it.
func (l *Local) AddFolder(ctx context.Context, dir string, keepDays int) (StoreSource, error) {
	root := realFolder(dir)
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		return StoreSource{}, fmt.Errorf("%s is not a folder", dir)
	}
	if tooWide(root) {
		return StoreSource{}, errors.New("choose a folder with your work, not a whole disk, home folder or Kestiro's own folder")
	}
	s := StoreSource{Name: folderName(root), Kind: StoreFiles, URL: root, RetentionDays: keepDays, l: l}
	if old, err := l.Store(ctx, s.Name); err == nil && keepDays == 0 {
		s.RetentionDays = old.RetentionDays
	}
	if err := l.SaveStore(ctx, s); err != nil {
		return s, err
	}
	if s, err = l.Store(ctx, s.Name); err != nil {
		return s, err
	}
	if _, err := l.filesCapture(s).lookNow(ctx, lookOptions{}, "", ActorHuman); err != nil {
		return s, err
	}
	f, err := l.folder(s)
	if err != nil {
		return s, err
	}
	f.keepGit()
	return s, nil
}

func (l *Local) filesCapture(s StoreSource) *StoreCapture {
	s.l = l
	return &StoreCapture{l: l, Src: s, Unattributed: ActorHuman, Reattribute: 15 * time.Minute}
}

// FolderState is the state of the last look at a folder.
type FolderState struct {
	Name     string    `json:"name"`
	Folder   string    `json:"folder"`
	LookedAt time.Time `json:"looked_at"`
	Files    int       `json:"files"`
	Bytes    int64     `json:"bytes"`
	// Waiting are files without a copy yet, or too large for one.
	Waiting int      `json:"waiting"`
	LeftOut []string `json:"left_out"`
	Days    int      `json:"keep_days"`
}

// Folders lists the recorded folders.
func (l *Local) Folders(ctx context.Context) ([]FolderState, error) {
	all, err := l.Stores(ctx)
	if err != nil {
		return nil, err
	}
	out := []FolderState{}
	for _, s := range all {
		if s.Kind != StoreFiles || s.URL == "" {
			continue
		}
		st := FolderState{Name: s.Name, Folder: s.URL, Days: s.RetentionDays, LeftOut: []string{}}
		var at, left string
		if err := l.db.QueryRowContext(ctx, `SELECT looked_at, files, bytes, waiting, left_out FROM rewind_folder_state WHERE source = ?`, s.Name).
			Scan(&at, &st.Files, &st.Bytes, &st.Waiting, &left); err == nil {
			st.LookedAt, _ = time.Parse(timeFormat, at)
			_ = json.Unmarshal([]byte(left), &st.LeftOut)
		}
		out = append(out, st)
	}
	return out, nil
}

type openCall struct {
	session string
	step    string
	paths   []string // nil: the whole folder
}

func (l *Local) openCalls(ctx context.Context, source, session, key string) ([]openCall, error) {
	q := `SELECT session_id, call_key, paths FROM rewind_file_calls WHERE source = ? AND at >= ?`
	args := []any{source, l.now().Add(-openCallFor).UTC().Format(timeFormat)}
	if session != "" {
		q += ` AND session_id = ? AND call_key = ?`
		args = append(args, session, key)
	}
	rows, err := l.db.QueryContext(ctx, q+` ORDER BY id`, args...)
	if err != nil {
		return nil, fmt.Errorf("read the actions under way: %w", err)
	}
	defer rows.Close()
	var out []openCall
	for rows.Next() {
		var c openCall
		var paths string
		if err := rows.Scan(&c.session, &c.step, &paths); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(paths), &c.paths)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (l *Local) lookedBefore(ctx context.Context, source string) (bool, error) {
	var n int
	err := l.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rewind_folder_state WHERE source = ?`, source).Scan(&n)
	return n > 0, err
}

// lookNow looks at the folder and records what changed. Without a session,
// changes belong to an action that is still under way, or else to actor.
func (c *StoreCapture) lookNow(ctx context.Context, o lookOptions, session string, actor Actor) (*look, error) {
	f, err := c.l.folder(c.Src)
	if err != nil {
		return nil, err
	}
	known, err := c.l.lookedBefore(ctx, c.Src.Name)
	if err != nil {
		return nil, err
	}
	o.begin = !known && c.Src.URL != ""
	if session == "" {
		open, err := c.l.openCalls(ctx, c.Src.Name, "", "")
		if err != nil {
			return nil, err
		}
		if len(open) > 0 {
			last := open[len(open)-1]
			session, o.step, actor = last.session, last.step, ActorAgent
		}
	}
	whole := o.under == nil
	res, err := f.look(ctx, o)
	if errors.Is(err, errWideFolder) && whole {
		// Too large to look at as a whole: only what actions name.
		if o.under = sortedKeys(o.first); o.under == nil {
			o.under = []string{}
		}
		if res, err = f.look(ctx, o); res != nil {
			res.leftOut = []string{"everything that an action does not name"}
		}
	}
	if err != nil {
		return nil, err
	}
	now := c.l.now().UTC()
	tx, err := c.l.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := c.l.noteCopies(ctx, tx, f.copied); err != nil {
		return nil, err
	}
	for id, s := range res.quiet {
		if err := saveSeen(ctx, tx, c.Src.Name, id, s, now); err != nil {
			return nil, err
		}
	}
	for _, ob := range res.changes {
		ob.SessionID, ob.Step, ob.Actor = session, o.step, actor
		if _, err := c.observeTx(ctx, tx, ob); err != nil {
			return nil, err
		}
	}
	if whole {
		left, _ := json.Marshal(append([]string{}, res.leftOut...))
		if _, err := tx.ExecContext(ctx, `INSERT INTO rewind_folder_state(source, looked_at, files, bytes, waiting, left_out) VALUES (?,?,?,?,?,?)
			ON CONFLICT(source) DO UPDATE SET looked_at=excluded.looked_at, files=excluded.files, bytes=excluded.bytes, waiting=excluded.waiting, left_out=excluded.left_out`,
			c.Src.Name, now.Format(timeFormat), res.files, res.bytes, res.waiting, string(left)); err != nil {
			return nil, fmt.Errorf("note the look at a folder: %w", err)
		}
	}
	return res, tx.Commit()
}

// LookAtFolders looks at every recorded folder, so that people's changes are
// known before the next action of an agent. It returns problems by name.
func (l *Local) LookAtFolders(ctx context.Context) map[string]error {
	bad := map[string]error{}
	all, err := l.Stores(ctx)
	if err != nil {
		return map[string]error{"": err}
	}
	for _, s := range all {
		if s.Kind != StoreFiles || s.URL == "" {
			continue
		}
		if st, err := os.Stat(s.URL); err != nil || !st.IsDir() {
			// A disk that is not connected is not a mass deletion.
			bad[s.Name] = errors.New("the folder is not there now")
			continue
		}
		if _, err := l.filesCapture(s).lookNow(ctx, lookOptions{}, "", ActorHuman); err != nil {
			bad[s.Name] = err
		}
	}
	return bad
}

func (c *StoreCapture) lookAtFolder(ctx context.Context) (*SnapshotReport, error) {
	rep := &SnapshotReport{Source: c.Src.Name, Objects: map[string]int{}}
	o := lookOptions{}
	if c.Src.URL == "" {
		o.under = []string{}
	}
	res, err := c.lookNow(ctx, o, "", ActorHuman)
	if err != nil {
		return rep, err
	}
	rep.Objects[ObjectFiles], rep.Changes = res.files, len(res.changes)
	for _, ch := range res.changes {
		if ch.Deleted {
			rep.Removed++
		}
	}
	return rep, c.l.SaveCheckup(ctx, Checkup{Kind: CleanupStore, Name: c.Src.Name, CheckedAt: c.now(), Recording: true})
}

// LookAtFolder looks at one folder now and returns how many changes it
// recorded.
func (l *Local) LookAtFolder(ctx context.Context, name string) (int, error) {
	s, err := l.Store(ctx, name)
	if err != nil {
		return 0, err
	}
	if s.Kind != StoreFiles || s.URL == "" {
		return 0, fmt.Errorf("%s is not a recorded folder", name)
	}
	res, err := l.filesCapture(s).lookNow(ctx, lookOptions{}, "", ActorHuman)
	if err != nil {
		return 0, err
	}
	return len(res.changes), nil
}

// placesOf splits what an action names over the recorded folders.
func (l *Local) placesOf(ctx context.Context, call FileCall) (map[string][]string, map[string]StoreSource, error) {
	all, err := l.Stores(ctx)
	if err != nil {
		return nil, nil, err
	}
	var folders []StoreSource
	srcs := map[string]StoreSource{}
	for _, s := range all {
		if s.Kind == StoreFiles {
			srcs[s.Name] = s
			if s.URL != "" {
				folders = append(folders, s)
			}
		}
	}
	// The innermost folder comes first.
	sort.Slice(folders, func(i, j int) bool { return len(folders[i].URL) > len(folders[j].URL) })
	find := func(p string) (string, string, bool) {
		for _, s := range folders {
			if rel, ok := within(p, s.URL); ok {
				return s.Name, rel, true
			}
		}
		return "", "", false
	}
	add := func(name, url string) error {
		if err := l.SaveStore(ctx, StoreSource{Name: name, Kind: StoreFiles, URL: url}); err != nil {
			return err
		}
		s, err := l.Store(ctx, name)
		if err != nil {
			return err
		}
		srcs[name] = s
		if url != "" {
			folders = append(folders, s)
		}
		return nil
	}
	out := map[string][]string{}
	set, err := l.FilesSetting()
	if err != nil {
		return nil, nil, err
	}
	if call.Folder != "" {
		dir := realFolder(call.Folder)
		if n, _, ok := find(dir); ok {
			out[n] = []string{}
		} else if root := projectOf(dir); root != "" && set.Automatic {
			n := folderName(root)
			if err := add(n, root); err != nil {
				return nil, nil, err
			}
			out[n] = []string{}
		}
	}
	own := ""
	if home, err := store.Home(); err == nil {
		own = realFolder(home)
	}
	for _, p := range call.Named {
		if p = realParent(p); p == "" {
			continue
		}
		if _, ok := within(p, own); own != "" && ok {
			continue
		}
		if n, rel, ok := find(p); ok {
			out[n] = append(out[n], rel)
			continue
		}
		// A folder that is named as a whole can hold recorded ones.
		for _, s := range folders {
			if _, ok := within(s.URL, p); ok {
				out[s.Name] = append(out[s.Name], "")
			}
		}
		if !set.Automatic {
			continue
		}
		if _, ok := srcs[OtherFiles]; !ok {
			if err := add(OtherFiles, ""); err != nil {
				return nil, nil, err
			}
		}
		out[OtherFiles] = append(out[OtherFiles], filepath.ToSlash(p))
	}
	return out, srcs, nil
}

// BeforeCall copies what an action may change. An error means that the
// action could not be undone; it does not say that the action must not run.
func (l *Local) BeforeCall(ctx context.Context, call FileCall) error {
	places, srcs, err := l.placesOf(ctx, call)
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range sortedKeys(places) {
		if err := l.beforeIn(ctx, call, srcs[name], places[name]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

func (l *Local) beforeIn(ctx context.Context, call FileCall, src StoreSource, named []string) error {
	c := l.filesCapture(src)
	o := lookOptions{first: map[string]bool{}, budget: call.Budget}
	if o.budget <= 0 {
		o.budget = 1500 * time.Millisecond
	}
	f, err := l.folder(c.Src)
	if err != nil {
		return err
	}
	named = f.withSides(named)
	whole := false
	for _, id := range named {
		if id == "" { // the folder itself
			whole = true
			continue
		}
		in := map[string]seen{}
		f.walkUnder(ctx, id, in)
		o.first[id] = true
		git := false
		for x := range in {
			_, inner, ok := cutGit(x)
			if git = git || ok; ok && inner != "" && !gitKept(inner) {
				continue
			}
			o.first[x] = true
		}
		if _, _, ok := cutGit(id); ok || git {
			whole = true
		}
	}
	switch {
	case src.URL == "":
		o.under = named
	case whole:
		f.keepGit()
	case !call.Whole && len(named) > 0:
		// A tool that writes the file it names changes nothing else.
		known, err := l.lookedBefore(ctx, src.Name)
		if err != nil {
			return err
		}
		if known {
			o.under = named
		}
	}
	if _, err := c.lookNow(ctx, o, "", ActorHuman); err != nil {
		return err
	}
	paths, _ := json.Marshal(o.under) // null: the whole folder
	if _, err := l.db.ExecContext(ctx, `INSERT INTO rewind_file_calls(source, session_id, call_key, what, paths, at) VALUES (?,?,?,?,?,?)`,
		src.Name, call.Session, call.Key, call.What, string(paths), l.now().UTC().Format(timeFormat)); err != nil {
		return fmt.Errorf("note an action: %w", err)
	}
	return nil
}

// AfterCall records what an action changed and returns how many files that
// were.
func (l *Local) AfterCall(ctx context.Context, session, key string) (int, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT DISTINCT source FROM rewind_file_calls WHERE session_id = ? AND call_key = ?`, session, key)
	if err != nil {
		return 0, fmt.Errorf("read the actions under way: %w", err)
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return 0, err
		}
		names = append(names, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, name := range names {
		s, err := l.Store(ctx, name)
		if err != nil {
			continue // forgotten meanwhile
		}
		open, err := l.openCalls(ctx, name, session, key)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		o := lookOptions{budget: 5 * time.Second, under: []string{}, step: key}
		for _, c := range open {
			if c.paths == nil {
				o.under = nil
				break
			}
			o.under = append(o.under, c.paths...)
		}
		res, err := l.filesCapture(s).lookNow(ctx, o, session, ActorAgent)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		n += len(res.changes)
	}
	if _, err := l.db.ExecContext(ctx, `DELETE FROM rewind_file_calls WHERE (session_id = ? AND call_key = ?) OR at < ?`, session, key,
		l.now().Add(-openCallFor).UTC().Format(timeFormat)); err != nil {
		errs = append(errs, fmt.Errorf("note the end of an action: %w", err))
	}
	return n, errors.Join(errs...)
}

// settleFolders changes a finished plan for a folder: a folder the agent
// made stays while something is in it that this plan does not remove, and
// Git's own files go back together or not at all.
func (f *Folder) settleFolders(ctx context.Context, p *Plan) {
	gone := map[string]bool{}
	for _, s := range p.Steps {
		if s.Kind == StepDelete && s.Write {
			gone[idString(s.Key["id"])] = true
		}
	}
	for i := range p.Steps {
		s := &p.Steps[i]
		if s.Kind != StepDelete || !s.Write || s.Current["kind"] != kindFolder {
			continue
		}
		id := idString(s.Key["id"])
		in := map[string]seen{}
		f.walkUnder(ctx, id, in)
		for x := range in {
			if x != id && !gone[x] {
				keepStep(s, FlagInsertedThenChanged, "Added by the agent. It stays, because something else is in it.", false)
				break
			}
		}
	}
	// Branches, HEAD and the staged files describe one state.
	busy := map[string]bool{}
	for _, s := range p.Steps {
		if git, _, ok := cutGit(idString(s.Key["id"])); ok && !s.Write && s.Resolution == "" && (s.Kind == StepConflict || len(s.Flags) > 0) {
			busy[git] = true
		}
	}
	for i := range p.Steps {
		s := &p.Steps[i]
		if git, _, ok := cutGit(idString(s.Key["id"])); ok && busy[git] && s.Write && s.Resolution == "" {
			keepStep(s, FlagChangedOutside, "Somebody used Git here after the agent, so Git's branches and staged files stay as they are.", false)
		}
	}
}

// LookAtPlaces looks at the recorded folders and at the recorded storage that
// was not looked at for a while.
func (l *Local) LookAtPlaces(ctx context.Context) map[string]error {
	bad := l.LookAtFolders(ctx)
	all, err := l.Stores(ctx)
	if err != nil {
		return map[string]error{"": err}
	}
	seen, err := l.checkups(ctx)
	if err != nil {
		return map[string]error{"": err}
	}
	for _, s := range all {
		if s.Kind != StoreBucket || l.now().Sub(seen[CleanupStore+"\x00"+s.Name].CheckedAt) < BucketEvery {
			continue
		}
		c, err := l.StoreCapture(ctx, s.Name)
		if err == nil {
			var conn StoreConnector
			if conn, err = c.Src.Connector(nil); err == nil {
				_, err = c.Snapshot(ctx, conn, nil)
			}
		}
		if err != nil {
			bad[s.Name] = err
		}
	}
	return bad
}

// BucketEvery is how often recorded storage is listed for changes.
const BucketEvery = 5 * time.Minute

// InFolder reports whether a path is a folder or inside it.
func InFolder(path, folder string) bool {
	_, ok := within(realFolder(path), folder)
	return ok
}

// ClaimChanges puts the changes that nobody's session holds, since a moment
// and for the objects that match, under one name. They can then be undone
// together like the work of one session. It returns how many there are.
func (l *Local) ClaimChanges(ctx context.Context, source string, since time.Time, session string, match func(object, id string) bool) (int, error) {
	if session == "" {
		return 0, errors.New("changes can only be put together under a name")
	}
	rows, err := l.db.QueryContext(ctx, `SELECT id, object, object_id FROM rewind_store_changes WHERE source=? AND (session_id IS NULL OR session_id='') AND committed_at>=?`,
		source, since.UTC().Format(timeFormat))
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var n int64
		var object, id string
		if err := rows.Scan(&n, &object, &id); err != nil {
			rows.Close()
			return 0, err
		}
		if match == nil || match(object, id) {
			ids = append(ids, n)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, n := range ids {
		if _, err := l.db.ExecContext(ctx, `UPDATE rewind_store_changes SET session_id=? WHERE id=?`, session, n); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// RecordedFolder finds the recorded folder that holds a path, and the path
// inside it.
func (l *Local) RecordedFolder(ctx context.Context, p string) (StoreSource, string, bool, error) {
	all, err := l.Stores(ctx)
	if err != nil {
		return StoreSource{}, "", false, err
	}
	p = realFolder(p)
	var best StoreSource
	var inside string
	found := false
	for _, s := range all {
		if s.Kind != StoreFiles || s.URL == "" {
			continue
		}
		if rel, ok := within(p, s.URL); ok && (!found || len(s.URL) > len(best.URL)) {
			best, inside, found = s, rel, true
		}
	}
	return best, inside, found, nil
}
