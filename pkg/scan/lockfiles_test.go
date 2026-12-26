// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/scan"
)

// TestREQ_DET005_RealLockFiles reads lock files of real projects, one per
// folder. Nothing is looked up.
func TestREQ_DET005_RealLockFiles(t *testing.T) {
	dir := os.Getenv("KESTIRO_TEST_LOCKS")
	if dir == "" {
		t.Skip("set KESTIRO_TEST_LOCKS to a folder with one project per folder")
	}
	projects, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(projects) == 0 {
		t.Fatal("no projects found")
	}
	for _, p := range projects {
		t.Run(filepath.Base(p), func(t *testing.T) {
			res, err := scan.Run(context.Background(), scan.Options{Root: p, Kinds: []scan.Kind{scan.KindDeps}, Offline: true, CacheDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			for i, k := range res.Packages {
				if i%max(len(res.Packages)/3, 1) == 0 {
					t.Logf("  %s %s %s dev=%v line %d", k.Ecosystem, k.Name, k.Version, k.Dev, k.Line)
				}
			}
			t.Logf("%d packages, notes %q", len(res.Packages), res.Notes)
			if len(res.Packages) < 5 {
				t.Error("too few packages")
			}
		})
	}
}
