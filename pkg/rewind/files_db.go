// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Databases in a recorded folder. A SQLite database is a file, but other
// people save in it as well, and what they saved last can still be in the
// -wal file beside it. An older copy of the whole file would take their rows
// away or break the database. So a folder recovery never changes a database
// that is there; its rows are recovered through its own change history. Only
// a database that is gone is put back, together with the files beside it.

// liteSides are the names of the files that SQLite keeps beside a database.
var liteSides = []string{"-wal", "-journal", "-shm"}

const (
	liteHead    = "SQLite format 3\x00"
	liteJournal = "\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"
)

func isLiteFile(head string) bool { return strings.HasPrefix(head, liteHead) }

func isLiteSide(head string) bool {
	return strings.HasPrefix(head, "\x37\x7f\x06\x82") || strings.HasPrefix(head, "\x37\x7f\x06\x83") || strings.HasPrefix(head, liteJournal)
}

// cutSide splits the name of a file beside a database.
func cutSide(id string) (main, side string) {
	for _, s := range liteSides {
		if m, ok := strings.CutSuffix(id, s); ok && m != "" && !strings.HasSuffix(m, "/") {
			return m, s
		}
	}
	return id, ""
}

func headOf(r io.Reader) string {
	b := make([]byte, len(liteHead))
	n, _ := io.ReadFull(r, b)
	return string(b[:n])
}

// headAt is how a file begins; "" when it is no file, or cannot be read.
func (f *Folder) headAt(id string) string {
	p, err := f.path(id)
	if err != nil {
		return ""
	}
	if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	fh, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer fh.Close()
	return headOf(fh)
}

func (f *Folder) there(id string) bool {
	p, err := f.path(id)
	if err != nil {
		return false
	}
	_, err = os.Lstat(p)
	return err == nil
}

// liveDatabase reports whether a path is a database that is there now, or a
// file beside one, and which database that is.
func (f *Folder) liveDatabase(id string) (string, bool) {
	live := func(id string) bool {
		if isLiteFile(f.headAt(id)) {
			return true
		}
		// An encrypted database has no header of its own, but its log has.
		return f.there(id) && (isLiteSide(f.headAt(id+"-wal")) || isLiteSide(f.headAt(id+"-journal")))
	}
	if live(id) {
		return id, true
	}
	if main, side := cutSide(id); side != "" && live(main) {
		return main, true
	}
	return "", false
}

// mayReplace refuses to write over a database, or a file beside one.
func (f *Folder) mayReplace(id string) error {
	if !f.there(id) {
		return nil
	}
	if main, live := f.liveDatabase(id); live {
		return &refusedErr{filepath.Base(filepath.FromSlash(main)) + " is a database that other people may have saved in, so the file stays as it is"}
	}
	return nil
}

// recordedAs is the name under which a file is recorded as a database.
func (c *StoreCapture) recordedAs(ctx context.Context, path string) string {
	st, err := os.Stat(path)
	all, _ := c.l.Sources(ctx)
	for _, s := range all {
		if s.Engine != SQLite {
			continue
		}
		at, perr := sqlitePath(s.DSN)
		if perr != nil {
			continue
		}
		if err != nil {
			if foldPath(at) == foldPath(path) {
				return s.Name
			}
		} else if o, err := os.Stat(at); err == nil && os.SameFile(st, o) {
			return s.Name
		}
	}
	return ""
}

// leftDatabase says why a database is not part of a plan, and how to undo
// what the agent did in it.
func (c *StoreCapture) leftDatabase(ctx context.Context, f *Folder, main string, made bool, sessions []string) string {
	p, err := f.path(main)
	if err != nil {
		p = main
	}
	if made {
		return fmt.Sprintf("%s was added by the agent. It is a database, and other people may have saved in it since, so it stays. Remove it yourself if nobody needs it.", main)
	}
	why := main + " is a database, so this recovery leaves the file as it is: an older copy would also take away what other people saved in it. "
	if name := c.recordedAs(ctx, p); name != "" {
		return why + "The agent's rows are recovered as a database: " + rowsCommand(sessions, name)
	}
	return why + fmt.Sprintf("It is not recorded as a database, so Kestiro cannot undo single rows in it. To record it from now on: kestiro recover capture --sqlite %s", quoteWord(p))
}

func rowsCommand(sessions []string, source string) string {
	var ids []string
	for _, x := range sessions {
		base, _, _ := cutStep(x)
		ids = append(ids, base)
	}
	return fmt.Sprintf("kestiro recover preview %s --source %s", strings.Join(uniqSorted(ids), " "), quoteWord(source))
}

// askOriginal is how a person asks for the copy from before the agent.
func askOriginal(sessions []string, main string) string {
	choose := "--choose " + quoteWord(ObjectFiles+"/"+main+"="+string(ResolveOriginal))
	if len(sessions) != 1 {
		return choose
	}
	base, step, one := cutStep(sessions[0])
	if one {
		base += " --call " + step
	}
	return "kestiro undo --session " + base + " " + choose
}

func quoteWord(s string) string {
	if strings.ContainsAny(s, " \t'&|<>$;()") {
		return `"` + s + `"`
	}
	return s
}

// keptHead is how a file began that a row describes; "" without a copy.
func (f *Folder) keptHead(r Row, n int) string {
	s := seenFrom(r)
	if s.Kind != kindFile || s.Content == "" {
		return ""
	}
	fh, err := f.l.openCopy(s.Content)
	if err != nil {
		return ""
	}
	defer fh.Close()
	b := make([]byte, n)
	n, _ = io.ReadFull(fh, b)
	return string(b[:n])
}

func (f *Folder) headBefore(r Row) string { return f.keptHead(r, len(liteHead)) }

// liteNumber is the number of a file that is a database, else "".
func liteNumber(fh *os.File) string {
	b := make([]byte, len(liteHead))
	if n, _ := fh.ReadAt(b, 0); !isLiteFile(string(b[:n])) {
		return ""
	}
	return fileNumber(fh)
}

// ended reports whether a change took away the file that stood there: it was
// deleted, or a new one with the same name took its place.
func (f *Folder) ended(ch Change) bool {
	was, now := seenFrom(ch.Before), seenFrom(ch.After)
	if ch.Before == nil || was.Kind != kindFile || was.Size == 0 {
		return false
	}
	if ch.After == nil || now.Kind != kindFile || now.Size == 0 {
		return true
	}
	if was.Number != "" && now.Number != "" && was.Number != now.Number {
		return true
	}
	// Another database can be written into the same file, for example with cp.
	// SQLite counts the changes of a database in its bytes 24 to 27, and this
	// number never goes down.
	a, b := f.keptHead(ch.Before, 28), f.keptHead(ch.After, 28)
	if len(a) < 28 || len(b) < 28 {
		return false
	}
	return isLiteFile(a) != isLiteFile(b) || isLiteFile(a) && b[24:] < a[24:]
}

// liteMoment is a database and the files beside it, as they were together
// right before the change number at.
type liteMoment struct {
	at    int64
	files map[string]Row
	first bool // the first one that was taken away
	// own: the agent made this one itself, and somebody else saved in it.
	own bool
	// late: others saved in it after the agent's first change, so it is not
	// the state from before the agent but the last one before it was gone.
	late bool
}

// liteMoments are the states of a database that the sessions took away, and
// that hold what somebody else saved. With begin it is only the state from
// before the first change, whether or not the database was taken away.
func (c *StoreCapture) liteMoments(ctx context.Context, f *Folder, main string, rowsBy map[string]*storeRow, begin bool, ours func(Change) bool, undone map[string]bool) ([]liteMoment, error) {
	names := []string{main, main + "-journal", main + "-wal"}
	var low int64
	var ends []int64
	for _, n := range names {
		r := rowsBy[ObjectFiles+"/"+n]
		if r == nil {
			continue
		}
		for _, ch := range r.session {
			if low == 0 || ch.ID < low {
				low = ch.ID
			}
			if n == main && f.ended(ch) {
				ends = append(ends, ch.ID)
			}
		}
	}
	if low == 0 || len(ends) == 0 && !begin {
		return nil, nil
	}
	hist := map[string][]Change{}
	for _, n := range names {
		all, err := c.Changes(ctx, StoreChangeFilter{Object: ObjectFiles, ID: n, AfterID: low - 1})
		if err != nil {
			return nil, err
		}
		hist[n] = slices.DeleteFunc(all, func(ch Change) bool { return undone[strings.TrimSuffix(ch.SessionID, "-undo")] })
	}
	others := func(from, to int64) bool {
		for _, all := range hist {
			for _, ch := range all {
				if ch.ID > from && ch.ID < to && !ours(ch) {
					return true
				}
			}
		}
		return false
	}
	// One look notes the database before the files beside it, so all of them
	// are read as they were before the same look.
	at := func(m liteMoment) (liteMoment, error) {
		m.files = map[string]Row{}
		for _, n := range names {
			if i := slices.IndexFunc(hist[n], func(ch Change) bool { return ch.ID >= m.at }); i >= 0 {
				m.files[n] = hist[n][i].Before
				continue
			}
			row, _, _, err := c.l.indexedFile(ctx, c.l.db, c.Src.Name, n)
			if err != nil {
				return m, err
			}
			m.files[n] = row
		}
		return m, nil
	}
	var want []liteMoment
	if begin {
		want = []liteMoment{{at: low, first: true}}
	} else {
		for i, e := range ends {
			if i == 0 {
				m := liteMoment{at: low, first: true}
				if others(low, e) {
					m.at, m.late = e, true
				}
				want = append(want, m)
			} else if others(ends[i-1], e) {
				want = append(want, liteMoment{at: e, late: true})
			}
		}
	}
	var out []liteMoment
	for _, m := range want {
		m, err := at(m)
		if err != nil {
			return nil, err
		}
		if seenFrom(m.files[main]).Kind == kindFile {
			before, err := at(liteMoment{at: low})
			if err != nil {
				return nil, err
			}
			m.own = !m.first || before.files[main] == nil
			out = append(out, m)
		}
	}
	return out, nil
}

// noCopy says why one of the files of a moment cannot be put back.
func (f *Folder) noCopy(ctx context.Context, m liteMoment) (string, error) {
	for _, n := range sortedKeys(m.files) {
		if m.files[n] == nil {
			continue
		}
		if why, err := f.Kept(ctx, ObjectFiles, n, m.files[n]); err != nil || why != "" {
			return why, err
		}
	}
	return "", nil
}

// besideName is a name for the old copy of a database that nothing has.
func (f *Folder) besideName(main string, p *Plan) string {
	dir, base := path.Split(main)
	ext := path.Ext(base)
	if ext == base {
		ext = ""
	}
	taken := func(id string) bool {
		return f.there(id) || slices.ContainsFunc(p.Steps, func(s Step) bool { return strings.EqualFold(idString(s.Key["id"]), id) })
	}
	for n := 1; ; n++ {
		id := dir + strings.TrimSuffix(base, ext) + "-before-agent"
		if n > 1 {
			id += fmt.Sprintf("-%d", n)
		}
		id += ext
		if !taken(id) && !slices.ContainsFunc(liteSides, func(x string) bool { return taken(id + x) }) {
			return id
		}
	}
}

// putBeside adds an old copy of a database to a plan, under a name of its
// own. It returns that name, which is "" when a person chose to leave the
// copy out, or why it cannot come back.
func (c *StoreCapture) putBeside(ctx context.Context, f *Folder, p *Plan, main string, m liteMoment, rowsBy map[string]*storeRow, res map[string]Resolution) (name, why string, err error) {
	if why, err := f.noCopy(ctx, m); err != nil || why != "" {
		return "", why, err
	}
	name = f.besideName(main, p)
	// A database and its log come back together or not at all.
	skip := slices.ContainsFunc(append([]string{name}, sidesOf(name)...), func(id string) bool { return res[ObjectFiles+"/"+id] == ResolveSkip })
	var ids []int64
	for _, n := range append([]string{main}, sidesOf(main)...) {
		if r := rowsBy[ObjectFiles+"/"+n]; r != nil {
			for _, ch := range r.session {
				ids = appendUnique(ids, ch.ID)
			}
		}
	}
	for _, n := range append([]string{main}, sidesOf(main)...) {
		row := m.files[n]
		if seenFrom(row).Kind != kindFile {
			continue
		}
		id := name + strings.TrimPrefix(n, main)
		st := Step{Table: ObjectFiles, Ref: ObjectFiles + "/" + id, Key: Row{"id": id}, Kind: StepReinsert, Write: true,
			Set: writable(row), Original: row, Result: row, Changes: ids,
			Note: "An earlier copy of " + n + ". It comes back under a new name, because the file with the old name stays as it is."}
		if skip {
			st.Resolution = ResolveSkip
			keepStep(&st, "", "Not put back because you chose to skip it.", false)
		}
		p.Steps = append(p.Steps, st)
		p.Impact.Tables[ObjectFiles]++
	}
	if skip {
		name = ""
	}
	return name, "", nil
}

func sidesOf(main string) []string {
	var out []string
	for _, x := range liteSides {
		out = append(out, main+x)
	}
	return out
}

// aim makes a step put back another state than the one it was planned with.
func aim(s *Step, row Row) {
	s.Original = row
	if row == nil {
		keepStep(s, "", "The database did not have this file.", false)
		return
	}
	if s.Current == nil {
		s.Kind, s.Write, s.Set, s.Result = StepReinsert, true, writable(row), row
		s.Note = "Deleted by the agent; it will be put back as it was right before that."
		return
	}
	set, result := Row{}, s.Current.Clone()
	for _, k := range changedFields(stripVolatile(row), stripVolatile(s.Current)) {
		if storeFieldUse(StoreFiles, ObjectFiles, k, s.Current) == fieldWritable {
			set[k], result[k] = row[k], row[k]
		}
	}
	if len(set) == 0 {
		keepStep(s, "", "Already as it was right before the agent deleted the database; nothing to write.", false)
		return
	}
	s.Kind, s.Write, s.Set, s.Result, s.Fields = StepRestore, true, set, result, nil
	s.Note = "Put back as it was right before the agent deleted the database."
}

// settleDatabases changes a finished plan for databases. One that is gone
// comes back with the files beside it, as they were at one moment, or not at
// all. One that is there stays as it is; when the agent deleted the one that
// had its name before, that one comes back beside it under another name.
func (c *StoreCapture) settleDatabases(ctx context.Context, f *Folder, p *Plan, rowsBy map[string]*storeRow, left map[string]bool,
	res map[string]Resolution, ours func(Change) bool, undone map[string]bool) error {
	beside := map[string][]liteMoment{}
	asked := map[string]bool{} // not taken away, but a person wants the old copy
	for _, main := range sortedKeys(left) {
		choice := res[ObjectFiles+"/"+main]
		if choice != "" && choice != ResolveOriginal {
			continue
		}
		ms, err := c.liteMoments(ctx, f, main, rowsBy, false, ours, undone)
		if err != nil {
			return err
		}
		if choice == ResolveOriginal {
			asked[main] = len(ms) == 0
			if ms, err = c.liteMoments(ctx, f, main, rowsBy, true, ours, undone); err != nil {
				return err
			}
		}
		beside[main] = ms
	}
	byID := map[string]*Step{}
	for i := range p.Steps {
		byID[idString(p.Steps[i].Key["id"])] = &p.Steps[i]
	}
	var mains []string
	for i := range p.Steps {
		s := &p.Steps[i]
		id := idString(s.Key["id"])
		main, side := cutSide(id)
		if !s.Write {
			// The agent made it and deleted it. Somebody else may have used it.
			if r := rowsBy[s.Ref]; r != nil && side == "" && s.Original == nil && s.Current == nil && s.Resolution == "" &&
				slices.ContainsFunc(r.session, func(ch Change) bool { return f.ended(ch) && isLiteFile(f.headBefore(ch.Before)) }) {
				mains = append(mains, id)
			}
			continue
		}
		switch m := byID[main]; {
		case side != "" && m != nil && m.Original == nil && !f.there(main):
			// The agent's own database, and it is gone.
		case side != "" && (isLiteSide(f.headBefore(s.Original)) || isLiteSide(f.headBefore(s.Current))):
			mains = append(mains, main)
		case seenFrom(s.Original).Size%512 == 0 && isLiteFile(f.headBefore(s.Original)):
			mains = append(mains, id)
		}
	}
	for _, main := range uniqSorted(mains) {
		names := append([]string{main}, sidesOf(main)...)
		first, late, own := int64(0), false, false
		m := byID[main]
		if m != nil && m.Resolution == "" {
			ms, err := c.liteMoments(ctx, f, main, rowsBy, false, ours, undone)
			if err != nil {
				return err
			}
			if len(ms) > 0 && ms[0].first {
				why := ""
				if ms[0].late {
					if why, err = f.noCopy(ctx, ms[0]); err != nil {
						return err
					}
				}
				if late = ms[0].late && why == ""; late {
					first = ms[0].at
					for n, row := range ms[0].files {
						if s := byID[n]; s != nil && s.Resolution == "" {
							aim(s, row)
						}
					}
				} else if why != "" {
					p.Warnings = append(p.Warnings, main+": somebody else saved in it between the agent's actions. What they saved is not in the copy that comes back: "+why)
				}
				own, ms = ms[0].own, ms[1:]
			}
			beside[main] = ms
		}
		if m != nil && !m.Write && m.Original == nil {
			continue // the agent's own database, and nobody else used it
		}
		fits, err := c.fitsTogether(ctx, f, names, first, byID, ours)
		if err != nil {
			return err
		}
		if fits {
			if late {
				p.Warnings = append(p.Warnings, c.lateNotes(ctx, f, main, p.Sessions, "it comes back", own)...)
			}
			p.Warnings = append(p.Warnings, main+" is a database and comes back from a copy of its files. If a program was saving in it when the copy was made, the copy can be damaged, so check the database before you use it.")
			// SQLite makes this file again.
			if s := byID[main+"-shm"]; s != nil && s.Write {
				keepStep(s, "", "The database makes this file again when it is opened.", false)
			}
			continue
		}
		for _, n := range names {
			if s := byID[n]; s != nil && s.Write {
				keepStep(s, FlagNoCopy, "It is not put back, because it does not fit the other files of the database "+main+".", false)
			}
		}
		p.CannotUndo = append(p.CannotUndo, main+" is a database that is gone or was overwritten. It is not put back, because the files beside it (-wal, -journal, -shm) changed since, are missing, or were left out, and an older database under them would be damaged. Restore it from a backup.")
	}
	for _, main := range sortedKeys(beside) {
		if err := c.settleBeside(ctx, f, p, main, beside[main], rowsBy, left, res, asked[main]); err != nil {
			return err
		}
	}
	for _, main := range sortedKeys(left) {
		if len(beside[main]) > 0 && !asked[main] {
			continue
		}
		p.CannotUndo = append(p.CannotUndo, c.leftDatabase(ctx, f, main, left[main], p.Sessions))
		if !left[main] && res[ObjectFiles+"/"+main] == "" {
			ms, err := c.liteMoments(ctx, f, main, rowsBy, true, ours, undone)
			if err != nil {
				return err
			}
			if len(ms) > 0 {
				if why, err := f.Kept(ctx, ObjectFiles, main, ms[0].files[main]); err != nil {
					return err
				} else if why == "" {
					p.Warnings = append(p.Warnings, main+": to get the copy from before the agent as a second file beside it, run: "+askOriginal(p.Sessions, main))
				}
			}
		}
	}
	// The numbers of files have done their work.
	for i := range p.Steps {
		s := &p.Steps[i]
		s.Original, s.Current, s.Result = withoutNumber(s.Original), withoutNumber(s.Current), withoutNumber(s.Result)
	}
	return nil
}

func withoutNumber(r Row) Row {
	if _, ok := r["file_number"]; !ok {
		return r
	}
	r = r.Clone()
	delete(r, "file_number")
	return r
}

// lateNotes say that a copy is not from before the agent, why, and what a
// person can do about it. own is a database that the agent made.
func (c *StoreCapture) lateNotes(ctx context.Context, f *Folder, main string, sessions []string, comes string, own bool) []string {
	out := []string{main + ": somebody else saved in it between the agent's actions, so " + comes +
		" as it was right before the agent deleted or replaced it. What the agent changed in it until then is still in it."}
	if at, err := f.path(main); err == nil && !f.there(main) {
		if name := c.recordedAs(ctx, at); name != "" {
			out = append(out, main+": the agent's rows can be recovered after this, with: "+rowsCommand(sessions, name))
		}
	}
	if !own {
		out = append(out, main+": to get the copy from before the agent instead, run: "+askOriginal(sessions, main))
	}
	return out
}

// settleBeside puts old copies of a database beside the one that has its
// name now, or beside the one that this plan puts back, and says so.
func (c *StoreCapture) settleBeside(ctx context.Context, f *Folder, p *Plan, main string, ms []liteMoment, rowsBy map[string]*storeRow, left map[string]bool, res map[string]Resolution, asked bool) error {
	_, live := left[main]
	for _, m := range ms {
		name, why, err := c.putBeside(ctx, f, p, main, m, rowsBy, res)
		if err != nil {
			return err
		}
		if name == "" && why == "" {
			continue
		}
		what := "The copy from before the agent"
		if m.own {
			what = "Another copy, of a database that the agent made and somebody else saved in,"
		}
		if why != "" {
			p.CannotUndo = append(p.CannotUndo, fmt.Sprintf("%s: %s cannot come back: %s", main, what, why))
			continue
		}
		say := main + ": "
		if live {
			say += "this database stays as it is, because other people may have saved in it. "
		}
		say += fmt.Sprintf("%s comes back beside it as %s. Compare the two. If the old one has to take its place, stop the programs that use them and rename the files yourself.", what, name)
		p.Warnings = append(p.Warnings, say)
		if m.late && !m.own {
			p.Warnings = append(p.Warnings, c.lateNotes(ctx, f, main, p.Sessions, name+" is the copy", false)...)
		}
	}
	if at, err := f.path(main); err == nil && live && len(ms) > 0 && !asked {
		if name := c.recordedAs(ctx, at); name != "" {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s: the change history of %s was in the old file, so the agent's rows cannot be recovered one by one in the new one. To record the new one: kestiro recover capture --name %s", main, name, quoteWord(name)))
		}
	}
	return nil
}

// fitsTogether reports whether a plan brings a database and the files beside
// it back as they were at one moment.
func (c *StoreCapture) fitsTogether(ctx context.Context, f *Folder, names []string, first int64, byID map[string]*Step, ours func(Change) bool) (bool, error) {
	if s := byID[names[0]]; s == nil || !s.Write || s.Kind == StepDelete {
		return false, nil
	}
	// The moment is right before the first of these changes, if no other
	// one is given.
	given := first > 0
	for _, n := range names {
		if given {
			break
		}
		if s := byID[n]; s != nil && len(s.Changes) > 0 && !strings.HasSuffix(n, "-shm") {
			if at := slices.Min(s.Changes); first == 0 || at < first {
				first = at
			}
		}
	}
	undone, err := c.undoneRecoveries(ctx)
	if err != nil {
		return false, err
	}
	for i, n := range names {
		if strings.HasSuffix(n, "-shm") && !f.there(n) {
			continue // it holds nothing that is needed
		}
		all, err := c.Changes(ctx, StoreChangeFilter{Object: ObjectFiles, ID: n, AfterID: first - 1})
		if err != nil {
			return false, err
		}
		all = slices.DeleteFunc(all, func(ch Change) bool { return undone[strings.TrimSuffix(ch.SessionID, "-undo")] })
		s := byID[n]
		switch {
		case len(all) == 0 && f.there(n):
			if _, _, known, err := c.l.indexedFile(ctx, c.l.db, c.Src.Name, n); err != nil || !known {
				return false, err // nobody looked at it before
			}
		case len(all) == 0:
		case !ours(all[0]) || i > 0 && f.there(n) || s == nil || !s.Write && s.Original != nil:
			return false, nil
		}
	}
	return true, nil
}

// inUse lists the databases that a recovery put back and that somebody opened
// since: there are files beside them which the recovery did not write.
func (f *Folder) inUse(steps []BatchStep) []string {
	wrote := map[string]bool{}
	for _, s := range steps {
		wrote[s.ID] = true
	}
	var out []string
	for _, s := range steps {
		if main, live := f.liveDatabase(s.ID); s.Op != BatchCreate || !live || main != s.ID {
			continue
		}
		for _, x := range liteSides {
			if !wrote[s.ID+x] && f.there(s.ID+x) {
				out = append(out, s.Object+"/"+s.ID)
			}
		}
	}
	return uniqSorted(out)
}

// mayRemove refuses to remove a database. The one exception is a copy that a
// recovery put back and that nobody has opened.
func (f *Folder) mayRemove(ctx context.Context, id string) error {
	main, live := f.liveDatabase(id)
	if !live || removalFrom(ctx) != removeAgents && !f.there(main+"-shm") {
		return nil
	}
	return f.mayReplace(id)
}

// withSides adds the files beside a database to the files an action names.
func (f *Folder) withSides(named []string) []string {
	out := slices.Clone(named)
	for _, id := range named {
		if id == "" {
			continue
		}
		for _, x := range liteSides {
			if f.there(id+x) && !slices.Contains(out, id+x) {
				out = append(out, id+x)
			}
		}
	}
	return out
}

// restoreOrder sorts what is put back: the files beside a database before the
// database, so that nobody opens it without its log.
func restoreOrder(id string) string {
	if main, side := cutSide(id); side != "" {
		return main + "\x00" + side
	}
	return id + "\x01"
}
