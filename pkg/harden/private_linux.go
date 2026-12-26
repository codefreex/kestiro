// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// keepLabel copies the SELinux label of a file. A system without SELinux has
// none.
func keepLabel(from, to string) error {
	const name = "security.selinux"
	buf := make([]byte, 512)
	n, err := unix.Getxattr(from, name, buf)
	if err != nil || n == 0 {
		return nil // no label, or a file system without labels
	}
	if err := unix.Setxattr(to, name, buf[:n], 0); err != nil && !errors.Is(err, unix.ENOTSUP) {
		return err
	}
	return nil
}

// WriteKernel sets a value under /proc/sys.
func (OSSystem) WriteKernel(key, value string) error {
	f, err := os.OpenFile(kernelPath(key), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value + "\n")
	return errors.Join(err, f.Close())
}
