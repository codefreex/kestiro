// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// rcvPlace is the database that `recover capture` works on.
type rcvPlace struct {
	src rewind.Source
	// was is what the name stood for before; nil when the name is new.
	was *rewind.Source
	// moved: the name now leads to another database than before.
	moved bool
}

// rcvPick decides which database is meant and under which name it is
// recorded. src has no engine when only a name was given. A name that is in
// use for another database is never taken over without --move.
func rcvPick(ctx context.Context, local *rewind.Local, src rewind.Source, name string, stop, move bool) (*rcvPlace, error) {
	all, err := local.Sources(ctx)
	if err != nil {
		return nil, err
	}
	byName := func(n string) *rewind.Source {
		if i := slices.IndexFunc(all, func(s rewind.Source) bool { return s.Name == n }); i >= 0 {
			return &all[i]
		}
		return nil
	}
	const main = "main"
	if src.Engine == "" {
		if move {
			return nil, core.Usage("--move needs the new place of %s: give --sqlite, --postgres or --mysql as well", name)
		}
		have := byName(name)
		if have == nil {
			return nil, core.Usage("no captured database is named %q; give --postgres, --mysql or --sqlite", name)
		}
		p := &rcvPlace{src: *have, was: have}
		if have.Engine == rewind.SQLite {
			if p.src.DSN, err = rewind.SQLiteFile(have.DSN); err != nil {
				return nil, core.Usage("%w. %s", err, have.MoveHint())
			}
			if n := rcvOtherName(p.src, *have, all); n != "" {
				return nil, core.Usage("%s is recorded under the name %s. Nothing was changed. %s", p.src.DSN, n, have.MoveHint())
			}
		}
		return p, nil
	}
	if src.Engine == rewind.SQLite {
		if src.DSN, err = rewind.SQLiteFile(src.DSN); err != nil {
			return nil, err
		}
	}
	src.Name = name
	if name == "" {
		src.Name = main
		if m := byName(main); m == nil || !m.SameDatabase(src) {
			// A database that is recorded already keeps its name.
			for _, s := range all {
				if s.SameDatabase(src) {
					src.Name = s.Name
					break
				}
			}
		}
	}
	p := &rcvPlace{src: src, was: byName(src.Name)}
	if p.was == nil {
		if move {
			return nil, core.Usage("nothing is recorded under the name %s yet, so there is nothing to move; leave out --move", src.Name)
		}
		return p, nil
	}
	p.src.Env = p.was.Env
	other := rcvOtherName(src, *p.was, all)
	if other == "" && p.was.SameDatabase(src) {
		return p, nil
	}
	p.moved = true
	switch {
	case other != "" && !move:
		return nil, core.Usage("%s is recorded under the name %s. Nothing was changed. %s", src.DSN, other, p.was.MoveHint())
	case move:
		return p, nil
	case stop && name == "":
		p.src.Name, p.was, p.moved = rcvFreeName(src, all), nil, false
		return p, nil
	}
	return nil, rcvNameTaken(src, *p.was, all)
}

// rcvOtherName is the name under which src is recorded already, when was only
// seems to be the same file because its path was saved without its folder.
func rcvOtherName(src, was rewind.Source, all []rewind.Source) string {
	if !was.RelativePath() {
		return ""
	}
	for _, s := range all {
		if s.Name != was.Name && !s.RelativePath() && s.SameDatabase(src) {
			return s.Name
		}
	}
	return ""
}

// rcvNameTaken refuses to point a name at another database.
func rcvNameTaken(src, was rewind.Source, all []rewind.Source) error {
	old, gone := was.Display, ""
	if was.Engine == rewind.SQLite {
		if _, err := rewind.SQLiteFile(was.DSN); err != nil {
			gone = " (that file is not there now)"
		}
	}
	return core.Usage(`the name %s already stands for another database: %s%s. Nothing was changed.
  To record %s as well, give it a name of its own: add --name %s
  If the database %s was moved or renamed and this is its new place: add --name %s --move`,
		was.Name, old, gone, src.Shown(), rcvFreeName(src, all), was.Name, rcvWord(was.Name))
}

var rcvNotName = regexp.MustCompile(`[^\p{L}\p{N}_.-]+`)

// rcvFreeName makes a name that is not in use from the file or the database.
func rcvFreeName(src rewind.Source, all []rewind.Source) string {
	base := ""
	if src.Engine == rewind.SQLite {
		base = strings.TrimSuffix(filepath.Base(src.DSN), filepath.Ext(src.DSN))
	} else if src.Shown() != src.Engine.Label() { // the parts are clear
		_, base, _ = src.Address()
	}
	if base = strings.Trim(rcvNotName.ReplaceAllString(base, "-"), "-."); base == "" {
		base = "second"
	}
	name := base
	for n := 2; slices.ContainsFunc(all, func(s rewind.Source) bool { return s.Name == name }); n++ {
		name = fmt.Sprintf("%s-%d", base, n)
	}
	return name
}

// rcvWord quotes a name for a command line when it needs that.
func rcvWord(s string) string {
	if rcvNotName.MatchString(s) {
		return `"` + s + `"`
	}
	return s
}

// rcvNotSetUp says what to do about a database without change history.
func rcvNotSetUp(s rewind.Source) string {
	if s.RelativePath() {
		if path, err := rewind.SQLiteFile(s.DSN); err == nil {
			return fmt.Sprintf("%s has no change history. %s", path, s.MoveHint())
		}
	}
	return "Change history is not set up; run kestiro recover capture --name " + rcvWord(s.Name)
}

// rcvWriteErr explains why a database file could not be changed.
func rcvWriteErr(src rewind.Source, err error) error {
	if err == nil || src.Engine != rewind.SQLite {
		return err
	}
	if m := err.Error(); strings.Contains(m, "readonly database") || strings.Contains(m, "unable to open database file") {
		return core.Usage("Kestiro cannot write to %s: the file or its folder is read-only for you. To record changes, Kestiro has to write into the database. Nothing was changed", src.DSN)
	}
	return err
}
