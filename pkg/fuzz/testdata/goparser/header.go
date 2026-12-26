// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package kvparse is a test fixture for Kestiro's fuzzing tests. Its
// bounds check is wrong on purpose: a count larger than the data that
// follows makes ParseHeader panic.
package kvparse

// ParseHeader reads "KV", a one-byte count and that many value bytes.
func ParseHeader(b []byte) []byte {
	if len(b) < 3 || b[0] != 'K' || b[1] != 'V' {
		return nil
	}
	n := int(b[2])
	last := b[2+n] // the last value byte; out of range when the count is too large
	_ = last
	return b[3 : 3+n]
}
