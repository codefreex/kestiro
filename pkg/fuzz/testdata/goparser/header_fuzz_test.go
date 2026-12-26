// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package kvparse

import "testing"

func FuzzParseHeader(f *testing.F) {
	f.Add([]byte("KV\x01a"))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseHeader(b)
	})
}
