// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

var errOutside = errors.New("it is behind a link that leads outside the project")

// inside is a project folder in which no link leads outside: every reader of
// this package opens files through it. A file in a project can name any path,
// and what that path leads to is shown in findings and asked for in public
// registries.
type inside struct {
	fs.FS
	dirs  map[string]place                  // folders after their links
	types map[string]map[string]fs.FileMode // the entries of a folder, for a file system that cannot follow a link
}

type place struct {
	at  string
	err error
}

func newInside(fsys fs.FS) *inside {
	if p, ok := fsys.(*inside); ok {
		return p
	}
	return &inside{FS: fsys, dirs: map[string]place{}, types: map[string]map[string]fs.FileMode{}}
}

// Open implements fs.FS.
func (p *inside) Open(name string) (fs.File, error) {
	to, err := p.follow(name)
	if err != nil {
		return nil, err
	}
	return p.FS.Open(to)
}

// Stat implements fs.StatFS.
func (p *inside) Stat(name string) (fs.FileInfo, error) {
	to, err := p.follow(name)
	if err != nil {
		return nil, err
	}
	return fs.Stat(p.FS, to)
}

// follow gives the path without links that a path ends at.
func (p *inside) follow(name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return name, nil
	}
	dir, err := p.folder(path.Dir(name))
	if err != nil {
		return "", err
	}
	return p.walk(dir, []string{path.Base(name)})
}

func (p *inside) folder(name string) (string, error) {
	if name == "." {
		return name, nil
	}
	to, ok := p.dirs[name]
	if !ok {
		if to.at, to.err = p.folder(path.Dir(name)); to.err == nil {
			to.at, to.err = p.walk(to.at, []string{path.Base(name)})
		}
		p.dirs[name] = to
	}
	return to.at, to.err
}

// walk goes down from a folder without links, one name after the other.
func (p *inside) walk(at string, names []string) (string, error) {
	for links := 0; len(names) > 0; {
		next := path.Join(at, names[0])
		names = names[1:]
		link, err := p.linked(next)
		if err != nil {
			return "", err
		}
		if !link {
			at = next
			continue
		}
		if links++; links > 40 {
			return "", errOutside // in a circle
		}
		to, err := p.target(next)
		if err != nil {
			return "", err
		}
		at, names = ".", append(strings.Split(to, "/"), names...)
	}
	return at, nil
}

// linked reports whether a path is a link, or a folder of Windows that stands
// for another one.
func (p *inside) linked(name string) (bool, error) {
	const other = fs.ModeSymlink | fs.ModeIrregular
	if l, ok := p.FS.(fs.ReadLinkFS); ok {
		st, err := l.Lstat(name)
		if err != nil {
			return false, err
		}
		if st.Mode()&other == fs.ModeIrregular {
			if _, err := l.ReadLink(name); err != nil {
				return false, nil // for example a file that a cloud drive keeps
			}
		}
		return st.Mode()&other != 0, nil
	}
	dir := path.Dir(name)
	types, ok := p.types[dir]
	if !ok {
		if ents, err := fs.ReadDir(p.FS, dir); err == nil {
			types = map[string]fs.FileMode{}
			for _, e := range ents {
				types[strings.ToLower(e.Name())] |= e.Type() // some disks take capital letters as the same
			}
		}
		p.types[dir] = types
	}
	mode, ok := types[strings.ToLower(path.Base(name))]
	if !ok && types != nil && name != "." {
		return false, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return mode&other != 0, nil // a file system that lists nothing has no links either
}

// target gives the path in the project that a link leads to.
func (p *inside) target(name string) (string, error) {
	to, err := fs.ReadLink(p.FS, name)
	if err != nil {
		return "", errOutside // or nobody can tell
	}
	if filepath.IsAbs(to) {
		return p.absolute(to)
	}
	rel := filepath.ToSlash(to)
	in := path.Join(path.Dir(name), rel)
	if strings.HasPrefix(rel, "/") || filepath.VolumeName(to) != "" || !fs.ValidPath(in) {
		return "", errOutside
	}
	return in, nil
}

// absolute finds an absolute path in the project: package managers on Windows
// link the folders of node_modules this way.
func (p *inside) absolute(to string) (string, error) {
	top, err := fs.Stat(p.FS, ".")
	if err != nil || strings.HasPrefix(filepath.VolumeName(to), `\\`) { // a path in the network is not even looked at
		return "", errOutside
	}
	rel := ""
	for dir := filepath.Clean(to); ; dir = filepath.Dir(dir) {
		if st, err := os.Stat(dir); err == nil && os.SameFile(top, st) {
			return path.Join(".", rel), nil
		}
		if filepath.Dir(dir) == dir {
			return "", errOutside
		}
		rel = path.Join(filepath.Base(dir), rel)
	}
}
