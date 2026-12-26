// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !unix

package harden

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// keepOwner: a file that replaces another one in the same folder gets the
// folder's rights, as the one before did.
func keepOwner(string, string) error { return nil }

var errNoOwners = errors.New("file owners and permission bits are not used on this system")

// Owner is for systems with numeric owners.
func (OSSystem) Owner(string) (uid, gid int, err error) { return 0, 0, errNoOwners }

// SetMode is for systems with permission bits.
func (OSSystem) SetMode(string, fs.FileMode, int, int) error { return errNoOwners }

// checkPrivateFile refuses a file that is a link or not a regular file.
// Windows keeps these files private with the rights of the user's folder.
func checkPrivateFile(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("read %s: %w", p, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", p)
	}
	return nil
}
