// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCancelKeepsHitsFoundSoFar(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("password = 'not-a-real-secret-but-long-enough'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := Run(ctx, Options{Root: dir, Kinds: []Kind{KindSecrets}, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.Partial {
		t.Fatalf("want a partial result, got %+v %v", res, err)
	}
}
