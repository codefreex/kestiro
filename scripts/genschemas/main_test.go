// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestREQ_CLI003_UnreadCommandIsRefused: a command whose output cannot be read
// from the source stops the generator. It never gets the schema of a command
// that prints only a short answer.
func TestREQ_CLI003_UnreadCommandIsRefused(t *testing.T) {
	const name = "rollout servers"
	saved := documents[name]
	delete(documents, name)
	defer func() { documents[name] = saved }()

	_, err := Generate(filepath.Join("..", ".."))
	if err == nil || !strings.Contains(err.Error(), "kestiro "+name+": it hands its work to run") {
		t.Fatalf("Generate = %v", err)
	}
	if n := strings.Count(err.Error(), "\n  "); n != 1 {
		t.Errorf("%d commands were refused, want 1: %v", n, err)
	}
}
