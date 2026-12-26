// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// Git's commits never change once they are written, so what an agent does to
// branches comes back from the few small files that say where they point.
// Only when the .git folder itself is removed are the commits needed too.
// They are kept as second names of the same files, which take no room.

func gitCopies(source string) (string, error) {
	dir, err := copiesDir()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(source))
	return filepath.Join(filepath.Dir(dir), "git", hex.EncodeToString(h[:8])), nil
}

// maxGitCopy bounds what is copied when second names are not possible,
// because the folder is on another disk.
const maxGitCopy = 1 << 30

// keepGit makes sure that a removed .git folder can come back whole.
func (f *Folder) keepGit() {
	to, err := gitCopies(f.name)
	if err != nil || f.root == "" {
		return
	}
	left := int64(maxGitCopy)
	for _, git := range f.gitFolders() {
		from := filepath.Join(f.root, filepath.FromSlash(git))
		_ = filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(from, p)
			if err != nil {
				return nil
			}
			slash := filepath.ToSlash(rel)
			if gitKept(slash) || strings.HasSuffix(slash, ".lock") {
				return nil
			}
			st, err := d.Info()
			if err != nil {
				return nil
			}
			commit := strings.HasPrefix(slash, "objects/")
			dst := filepath.Join(to, filepath.FromSlash(git), rel)
			if old, err := os.Stat(dst); err == nil && commit && old.Size() == st.Size() {
				return nil
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return nil
			}
			if commit && os.Link(p, dst) == nil {
				return nil
			}
			if left -= st.Size(); left > 0 {
				_ = copyFile(p, dst, st.Mode().Perm())
			}
			return nil
		})
	}
}

// gitFolders are the .git folders in the root and one level below it.
func (f *Folder) gitFolders() []string {
	var out []string
	add := func(rel string) {
		if st, err := os.Lstat(filepath.Join(f.root, filepath.FromSlash(rel))); err == nil && st.IsDir() {
			out = append(out, rel)
		}
	}
	add(".git")
	list, _ := os.ReadDir(f.root)
	for _, d := range list {
		if d.IsDir() && !rebuilt[d.Name()] && d.Name() != ".git" {
			add(d.Name() + "/.git")
		}
	}
	return out
}

// returnGit puts back what keepGit kept, when the folder's commits are gone.
func (f *Folder) returnGit(git string) error {
	at, err := f.path(git)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(at, "objects")); err == nil {
		return nil
	}
	from, err := gitCopies(f.name)
	if err != nil {
		return err
	}
	from = filepath.Join(from, filepath.FromSlash(git))
	if _, err := os.Stat(filepath.Join(from, "objects")); err != nil {
		return &refusedErr{"Git's commits were removed too and no copy of them is kept"}
	}
	return filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(at, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if _, err := os.Lstat(dst); err == nil {
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		return copyFile(p, dst, st.Mode().Perm())
	})
}

func copyFile(from, to string, mode os.FileMode) error {
	in, err := os.Open(from)
	if err != nil {
		return plainPath(err)
	}
	defer in.Close()
	if st, err := os.Lstat(to); err == nil && st.Mode().Perm()&0o200 == 0 {
		_ = os.Chmod(to, 0o600)
	}
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode|0o200)
	if err != nil {
		return plainPath(err)
	}
	_, err = out.ReadFrom(in)
	if e := out.Close(); err == nil {
		err = e
	}
	if err == nil && mode&0o200 == 0 {
		err = os.Chmod(to, mode)
	}
	return err
}
