// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/verify"
)

// TestSafeRelRefusesWindowsTricks: names Windows rewrites into .git, drive
// letters and alternate data streams are refused, plain paths are kept.
func TestSafeRelRefusesWindowsTricks(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"pkg/a_test.go", "pkg/a_test.go", true},
		{`pkg\b_test.go`, "pkg/b_test.go", filepath.Separator == '\\'},
		{".git./hooks/pre-commit", "", false},
		{".GIT/config", "", false},
		{"src/x.go:stream", "", false},
		{"c:x.go", "", false},
		{"dir /x.go", "", false},
		{"a/../b", "", false},
		{"/etc/passwd", "", false},
		{".kestiro/project.yaml", "", false},
	}
	for _, tc := range cases {
		got, err := verify.SafeRel(tc.in)
		if tc.ok != (err == nil) || (tc.ok && got != tc.want) {
			t.Errorf("SafeRel(%q) = %q, %v; want ok=%v %q", tc.in, got, err, tc.ok, tc.want)
		}
	}
}

// symlinkOrSkip makes a symbolic link or skips the test where the system
// does not allow it (Windows without developer mode).
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links are not available here: %v", err)
	}
}

// TestSafeJoinRefusesLinks: a link committed to a project can never carry
// a proof test (or any write) outside the workspace.
func TestSafeJoinRefusesLinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "pkg"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := verify.SafeJoin(root, "pkg/new/x_test.go"); err != nil || got != filepath.Join(root, "pkg", "new", "x_test.go") {
		t.Fatalf("plain path: %q %v", got, err)
	}
	symlinkOrSkip(t, outside, filepath.Join(root, "escape"))
	for _, p := range []string{"escape/x_test.go", "escape"} {
		if _, err := verify.SafeJoin(root, p); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Errorf("SafeJoin(%q) = %v, want a refusal", p, err)
		}
	}
	pt := &verify.ProofTest{Path: "escape/evil_test.go", Content: "x"}
	if err := verify.WriteTest(root, pt); err == nil {
		t.Fatal("WriteTest followed a link")
	}
	if _, err := os.Stat(filepath.Join(outside, "evil_test.go")); err == nil {
		t.Fatal("a file was written outside the workspace")
	}
	nonce := "0123456789abcdef"
	answer := `{"path": "escape/p_test.go", "command": ["go", "test", "./"], "content": "KESTIRO_PROOF: ` + nonce + `"}`
	if _, err := verify.ParseProofTest(answer, nonce, root); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("ParseProofTest accepted a path through a link: %v", err)
	}
}

// TestFindingOutsideProjectIsNeverRead: an imported finding that points
// outside the project (../) is not read, sent to a model or to a provider.
func TestFindingOutsideProjectIsNeverRead(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "project")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\naws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEYQ\n// marker-outside-text\n"
	if err := os.WriteFile(filepath.Join(parent, "creds.env"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &findings.Finding{ID: "KST-1", Title: "leak", Kind: "secrets"}
	f.Location = core.Location{File: "../creds.env", StartLine: 1}
	if _, ok := verify.SecretAt(root, f); ok {
		t.Fatal("SecretAt read a file outside the project")
	}
	f.Location.StartLine = 3
	if ctx := verify.CodeContext(root, f, 10000); strings.Contains(ctx, "marker-outside-text") {
		t.Fatalf("CodeContext sent a file outside the project:\n%s", ctx)
	}
}

// TestSecretAtPairsNearestAWSKey: in a file with two AWS keys, each key ID
// is paired with the secret next to it, not the first one in the file.
func TestSecretAtPairsNearestAWSKey(t *testing.T) {
	root := t.TempDir()
	id1, sec1 := "AKIA"+strings.Repeat("B", 16), strings.Repeat("a", 40)
	id2, sec2 := "AKIA"+strings.Repeat("C", 16), strings.Repeat("b", 40)
	content := "[dev]\naws_access_key_id=" + id1 + "\naws_secret_access_key=" + sec1 + "\n\n[prod]\naws_access_key_id=" + id2 + "\naws_secret_access_key=" + sec2 + "\n"
	if err := os.WriteFile(filepath.Join(root, "credentials"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		line     int
		id, want string
	}{{2, id1, sec1}, {6, id2, sec2}, {7, id2, sec2}}
	for _, tc := range cases {
		f := &findings.Finding{}
		f.Location = core.Location{File: "credentials", StartLine: tc.line}
		c, ok := verify.SecretAt(root, f)
		if !ok || c.ID != tc.id || c.Value != tc.want {
			t.Errorf("line %d: got %s / %s (ok %v)", tc.line, c.ID, rotateMask(c.Value), ok)
		}
	}
}

func rotateMask(v string) string {
	if len(v) > 4 {
		return "..." + v[len(v)-4:]
	}
	return v
}
