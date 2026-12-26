// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build unix && !linux

package harden

func keepLabel(string, string) error { return nil }
