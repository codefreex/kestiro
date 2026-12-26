// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"time"
)

func tarDir(tw *tar.Writer, name string, uid int) error {
	return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: 0o755, Uid: uid, Gid: uid, ModTime: time.Now()})
}

func tarFile(tw *tar.Writer, name string, data []byte, uid int, mode int64) error {
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Uid: uid, Gid: uid, Size: int64(len(data)), ModTime: time.Now()}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// installedDirs hold packages installed on this computer, for this computer's
// system. The container gets its own.
var installedDirs = map[string]bool{"node_modules": true, ".venv": true, "venv": true, "__pycache__": true, ".kestiro": true}

// tarProject writes the project under work/, owned by the container user.
// Links are kept only when they stay inside the project; devices, sockets and
// pipes are skipped. sent receives every file and link written, relative to
// the project.
func tarProject(tw *tar.Writer, src string, sent *[]string) error {
	abs, err := filepath.Abs(src)
	if err != nil {
		return fmt.Errorf("resolve project folder: %w", err)
	}
	root, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("resolve project folder: %w", err)
	}
	if err := tarDir(tw, "work", guestNobody); err != nil {
		return err
	}
	note := func(rel string) {
		if sent != nil {
			*sent = append(*sent, filepath.ToSlash(rel))
		}
	}
	return filepath.WalkDir(root, func(p string, e fs.DirEntry, werr error) error {
		if werr != nil {
			return fmt.Errorf("read %s: %w", p, werr)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		name := path.Join("work", filepath.ToSlash(rel))
		if installedDirs[e.Name()] && !e.Type().IsRegular() {
			if e.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		switch t := e.Type(); {
		case t.IsDir():
			return tarDir(tw, name, guestNobody)
		case t&fs.ModeSymlink != 0:
			link, ok := insideLink(root, p)
			if !ok {
				return nil
			}
			note(rel)
			return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: link, Mode: 0o777, Uid: guestNobody, Gid: guestNobody})
		case t.IsRegular():
			note(rel)
			return tarProjectFile(tw, p, name)
		}
		return nil
	})
}

func insideLink(root, p string) (string, bool) {
	link, err := os.Readlink(p)
	if err != nil {
		return "", false
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil || !within(root, real) {
		return "", false
	}
	// The project's folder has another name where the link is going. One that
	// leaves the folder and comes back by its name would lead nowhere there.
	dir, err := filepath.Rel(root, filepath.Dir(p))
	if err != nil {
		return "", false
	}
	if filepath.IsAbs(link) || !within(".", filepath.Join(dir, link)) {
		if link, err = filepath.Rel(filepath.Dir(p), real); err != nil {
			return "", false
		}
	}
	return filepath.ToSlash(link), true
}

func tarProjectFile(tw *tar.Writer, p, name string) error {
	f, err := os.Open(p)
	if err != nil {
		return fmt.Errorf("open %s: %w", p, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("read %s: %w", p, err)
	}
	mode := int64(0o644)
	if st.Mode().Perm()&0o111 != 0 {
		mode = 0o755
	}
	size, body := st.Size(), io.Reader(f)
	if runtime.GOOS == "windows" && size < 1<<20 {
		b, err := io.ReadAll(f)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		var script bool
		if b, script = unixScript(b); script {
			mode = 0o755
		}
		size, body = int64(len(b)), bytes.NewReader(b)
	}
	h := &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Uid: guestNobody, Gid: guestNobody, Size: size, ModTime: st.ModTime()}
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	n, err := io.Copy(tw, io.LimitReader(body, size))
	if err != nil {
		return fmt.Errorf("copy %s: %w", p, err)
	}
	if n != size {
		return fmt.Errorf("copy %s: the file changed while it was read", p)
	}
	return nil
}

// unixScript recognizes a script by its first line. Windows has no execute
// bit, and Git may have changed a script's line ends there, after which it
// cannot start on Linux.
func unixScript(b []byte) ([]byte, bool) {
	if !bytes.HasPrefix(b, []byte("#!")) {
		return b, false
	}
	if i := bytes.IndexByte(b, '\n'); i > 0 && b[i-1] == '\r' {
		b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	}
	return b, true
}
