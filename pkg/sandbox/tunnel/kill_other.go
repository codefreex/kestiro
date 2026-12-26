// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !linux

package tunnel

// killOthers does nothing: the helper only ever runs inside Linux containers.
func killOthers() {}
