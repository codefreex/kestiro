// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !windows

package update

import "os"

// removeRunning deletes the program. Unix allows this while it runs.
func removeRunning(exe string) error { return os.Remove(exe) }

// RemoveFromUserPath does nothing here: the Linux and macOS installer never
// changes shell settings.
func RemoveFromUserPath(string) (bool, error) { return false, nil }
