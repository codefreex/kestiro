// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/scan/access"
)

// OpenFile is a file as it is in an editor, saved or not.
type OpenFile struct {
	// Path is relative to the project, with forward slashes. The file need
	// not exist on disk.
	Path string
	Text []byte
	// Quick leaves out what has to follow data through the whole project:
	// the access checks do not run, and data is only followed into the files
	// that this one imports.
	Quick bool
}

// ReadsProject reports whether what is found in a file can depend on code in
// any other file, so that Quick can leave something out.
func ReadsProject(name string) bool { return LangOf(name) != LangNone || access.Wants(name) }

// foldNames is true where a file name in another case is the same file.
const foldNames = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// overlay is a project on disk in which the text of one file comes from an
// editor. Without files on disk it holds only that file.
type overlay struct {
	disk fs.FS // nil when there is only the open file
	name string
	text []byte
}

func newOverlay(disk fs.FS, o *OpenFile) *overlay {
	v := &overlay{disk: disk, name: path.Clean(o.Path), text: o.Text}
	if disk != nil && foldNames {
		v.name = nameOnDisk(disk, v.name)
	}
	return v
}

// nameOnDisk spells a path the way the disk does, so that an editor that was
// told main.PY replaces main.py.
func nameOnDisk(disk fs.FS, name string) string {
	dir := "."
	parts := strings.Split(name, "/")
	for i, p := range parts {
		ents, err := fs.ReadDir(disk, dir)
		if err != nil {
			break
		}
		for _, e := range ents {
			if e.Name() == p {
				parts[i] = p
				break
			}
			if strings.EqualFold(e.Name(), p) {
				parts[i] = e.Name()
			}
		}
		dir = path.Join(dir, parts[i])
	}
	return strings.Join(parts, "/")
}

// below returns the part of the open file's path that comes after dir.
func (v *overlay) below(dir string) (string, bool) {
	if dir == "." {
		return v.name, true
	}
	return strings.CutPrefix(v.name, dir+"/")
}

func (v *overlay) onDisk(name string) (fs.File, error) {
	if v.disk == nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return v.disk.Open(name)
}

// Open implements fs.FS.
func (v *overlay) Open(name string) (fs.File, error) {
	if name == v.name {
		return &openText{Reader: bytes.NewReader(v.text), info: openInfo{name: path.Base(name), size: int64(len(v.text))}}, nil
	}
	f, err := v.onDisk(name)
	if v.newFolder(name, err) {
		return &openText{Reader: bytes.NewReader(nil), info: openInfo{name: path.Base(name), dir: true}}, nil
	}
	return f, err
}

// newFolder reports whether name is a folder that only the open file is in.
func (v *overlay) newFolder(name string, err error) bool {
	_, ok := v.below(name)
	return ok && errors.Is(err, fs.ErrNotExist) && (v.disk == nil || name != ".")
}

// ReadDir implements fs.ReadDirFS.
func (v *overlay) ReadDir(dir string) ([]fs.DirEntry, error) {
	var ents []fs.DirEntry
	var err error = &fs.PathError{Op: "open", Path: dir, Err: fs.ErrNotExist}
	if v.disk != nil {
		ents, err = fs.ReadDir(v.disk, dir)
	}
	rest, ok := v.below(dir)
	if !ok || err != nil && !v.newFolder(dir, err) {
		return ents, err
	}
	name, _, folder := strings.Cut(rest, "/")
	own := fs.FileInfoToDirEntry(openInfo{name: name, size: int64(len(v.text)), dir: folder})
	i, found := slices.BinarySearchFunc(ents, name, func(e fs.DirEntry, n string) int { return strings.Compare(e.Name(), n) })
	switch {
	case !found:
		ents = slices.Insert(ents, i, own)
	case ents[i].Type().IsRegular() && !folder:
		ents[i] = own // a link stays a link, which a scan does not follow
	}
	return ents, nil
}

type openInfo struct {
	name string
	size int64
	dir  bool
}

func (i openInfo) Name() string       { return i.name }
func (i openInfo) Size() int64        { return i.size }
func (i openInfo) ModTime() time.Time { return time.Time{} }
func (i openInfo) IsDir() bool        { return i.dir }
func (i openInfo) Sys() any           { return nil }
func (i openInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir | 0o700
	}
	return 0o600
}

type openText struct {
	*bytes.Reader
	info openInfo
}

func (f *openText) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *openText) Close() error               { return nil }
