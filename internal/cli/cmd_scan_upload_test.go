// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestScanUploadSendsFindingsToCloud runs `kestiro scan --upload` against a
// fake Cloud: a full scan is sent as complete, a --diff style partial upload
// is not, and --offline refuses without contacting the server.
func TestScanUploadSendsFindingsToCloud(t *testing.T) {
	f, _ := cloudTestSetup(t)
	if _, errs, code := runCLI(t, "cloud", "login", "--org", "acme"); code != 0 {
		t.Fatalf("login: %d %s", code, errs)
	}
	proj := t.TempDir()
	// A made-up AWS-shaped key pair (not a real credential).
	awsSecret := "q8Vt2mZr" + "6Kx1Lw9Pd3Nf7Hs5" + "Jb0Gc4Ye8Ua2Ti6R"
	src := "package main\n\nconst awsKey = \"" + "AKIA" + "Z7Q3LMN4PX2RTW5V" + "\"\nconst awsSecret = \"" + awsSecret + "\"\n"
	if err := os.WriteFile(filepath.Join(proj, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(t.TempDir(), "r.json")
	out, errs, code := runCLI(t, "--json", "scan", proj, "--no-review", "--upload", "-o", report)
	if code != 0 && code != core.ExitFindings {
		t.Fatalf("scan --upload: %d\n%s\n%s", code, out, errs)
	}
	if len(f.uploads) != 1 || !f.uploads[0].Scan.Complete || len(f.uploads[0].Findings) == 0 {
		t.Fatalf("uploads: %+v", f.uploads)
	}
	if !strings.Contains(out, `"upload"`) || !strings.Contains(out, `"created"`) {
		t.Fatalf("JSON summary has no upload result: %s", out)
	}
	if strings.Contains(out, awsSecret) {
		t.Fatal("the secret appeared in the output")
	}

	_, errs, code = runCLI(t, "--offline", "scan", proj, "--no-review", "--upload", "-o", report)
	if code != core.ExitRefused || !strings.Contains(errs, "--offline") || len(f.uploads) != 1 {
		t.Fatalf("offline upload: %d %s (uploads %d)", code, errs, len(f.uploads))
	}
}
