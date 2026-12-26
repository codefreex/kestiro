// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !linux

// Package group ends every process of a control group, which only Linux has.
package group

// Kill does nothing here.
func Kill(string) {}
