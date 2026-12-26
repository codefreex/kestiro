// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !linux

package sandbox

import (
	"context"
	"errors"
	"os"
)

// Virtual machines run on Linux only. These let the rest of the runner be
// built, and its plans be tested, everywhere.

var errNeedsLinux = errors.New("virtual machines need Linux")

func lockFile(_ context.Context, path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	return func() { f.Close() }, nil
}

func privateDir(dir string) error { return os.MkdirAll(dir, 0o700) }

func freeSpace(string) (int64, bool) { return 0, false }

func startGuard(string, string) (func(), error) { return nil, errNeedsLinux }
