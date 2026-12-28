// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !windows && !linux && !darwin

package rewind

import "os"

// fileNumber is not known on this system.
func fileNumber(*os.File) string { return "" }
