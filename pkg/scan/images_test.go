// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/artifact"
)

// TestREQ_DET018_RealImages scans saved container images against the public
// advisory lists. It needs the network and a folder with the tar files.
func TestREQ_DET018_RealImages(t *testing.T) {
	dir := os.Getenv("KESTIRO_TEST_IMAGES")
	if dir == "" {
		t.Skip("set KESTIRO_TEST_IMAGES to a folder with images from docker save")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.tar"))
	if len(files) == 0 {
		t.Fatal("no images found")
	}
	cache := t.TempDir()
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			start := time.Now()
			rep, err := artifact.Extract(context.Background(), f, filepath.Join(t.TempDir(), "x"), artifact.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			res, err := scan.Run(context.Background(), scan.Options{Root: rep.Dir, Kinds: []scan.Kind{scan.KindDeps}, CacheDir: cache})
			if err != nil {
				t.Fatal(err)
			}
			system := 0
			for _, p := range res.Packages {
				if strings.Contains(string(p.Ecosystem), ":") || p.Ecosystem == "Wolfi" || p.Ecosystem == "Chainguard" {
					system++
				}
			}
			outdated := 0
			for _, h := range res.Hits {
				if h.RuleID == "deps.system-package-outdated" {
					if outdated++; outdated <= 3 {
						t.Logf("  [%s] %s | %s", h.Severity, h.Title, h.Remediation)
					}
				} else {
					t.Logf("  [%s] %s", h.Severity, h.Title)
				}
			}
			t.Logf("%s, %d layers: %d packages, %d with a fix, %.0fs, notes %q", rep.Type, rep.Layers, system, outdated, time.Since(start).Seconds(), res.Notes)
			if system == 0 {
				t.Error("no system packages were found")
			}
		})
	}
}
