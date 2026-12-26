// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build unix

package harden

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// keepOwner gives the new copy of a file the owner and the security label of
// the file it replaces. A new file belongs to whoever runs Kestiro.
func keepOwner(old, copy string) error {
	fi, err := os.Stat(old)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && (int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid()) {
		if err := os.Chown(copy, int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
	}
	return keepLabel(old, copy)
}

// Owner returns the numeric owner and group of a file.
func (OSSystem) Owner(p string) (uid, gid int, err error) {
	fi, err := os.Stat(p)
	if err != nil {
		return 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("this file system has no owners")
	}
	return int(st.Uid), int(st.Gid), nil
}

// SetMode sets the owner, group and permissions of a file. The owner goes
// first: a change of owner drops the setuid bit.
func (OSSystem) SetMode(p string, mode fs.FileMode, uid, gid int) error {
	if err := os.Chown(p, uid, gid); err != nil {
		return err
	}
	return os.Chmod(p, mode)
}

// checkPrivateFile refuses a file that is a link, is writable by other
// accounts, or (when running as root) is not owned by root. Undo restores
// these files into system configuration, so they must not be forgeable.
func checkPrivateFile(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("read %s: %w", p, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", p)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by other accounts", p)
	}
	if os.Geteuid() == 0 {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			return fmt.Errorf("%s is not owned by root", p)
		}
	}
	return nil
}
