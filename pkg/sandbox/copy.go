// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// copyTree copies the folder src into dst (which must not exist yet or be
// empty). Regular files and folders are copied; symbolic links are recreated
// only when they point inside src (so the copy cannot reach host files
// through a link); devices, sockets and pipes are skipped.
func copyTree(src, dst string) error {
	src, err := filepath.Abs(src)
	if err != nil {
		return fmt.Errorf("resolve project folder: %w", err)
	}
	info, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("read project folder: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("project folder %s is not a folder", src)
	}
	realSrc, err := filepath.EvalSymlinks(src)
	if err != nil {
		return fmt.Errorf("resolve project folder: %w", err)
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return fmt.Errorf("create copy folder: %w", err)
	}
	// Walk the resolved folder: WalkDir does not descend into a root that is
	// itself a symbolic link, which would silently produce an empty copy.
	return filepath.WalkDir(realSrc, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return fmt.Errorf("read %s: %w", p, werr)
		}
		rel, err := filepath.Rel(realSrc, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		switch t := d.Type(); {
		case t.IsDir():
			return os.MkdirAll(target, 0o700)
		case t&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return nil
			}
			resolved := link
			if !filepath.IsAbs(resolved) {
				resolved = filepath.Join(filepath.Dir(p), link)
			}
			real, err := filepath.EvalSymlinks(resolved)
			if err != nil || !within(realSrc, real) {
				return nil // dangling or points outside the project: drop it
			}
			if filepath.IsAbs(link) {
				// Rewrite to a relative link so it stays inside the copy.
				r, err := filepath.Rel(realSrc, real)
				if err != nil {
					return nil
				}
				relFromDir, err := filepath.Rel(filepath.Dir(rel), r)
				if err != nil {
					return nil
				}
				link = relFromDir
			}
			_ = os.Symlink(link, target) // unprivileged Windows cannot create links; skip
			return nil
		case t.IsRegular():
			fi, err := d.Info()
			if err != nil {
				return err
			}
			return copyFile(p, target, fi.Mode().Perm())
		default:
			return nil // device, socket, pipe
		}
	})
}

func within(root, p string) bool {
	r, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return r == "." || (r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)))
}

func copyFile(src, dst string, perm fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()
	// Keep the execute bits (test scripts), drop group/other access.
	mode := perm&0o700 | 0o600
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("copy %s: %w", src, err)
	}
	return out.Close()
}
