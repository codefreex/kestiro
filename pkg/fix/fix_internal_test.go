// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/verify"
)

// signedProof writes a proof bundle like kestiro verify does.
func signedProof(t *testing.T, s *evidence.Signer) string {
	t.Helper()
	dir := t.TempDir()
	res := map[string]any{"test": map[string]any{"path": "greet_proof_test.go", "command": []string{"go", "test", "./"},
		"marker": verify.MarkerPrefix + "0123456789abcdef", "file": "proof-greet_proof_test.go"}}
	b, _ := json.Marshal(res)
	if err := os.WriteFile(filepath.Join(dir, "result.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proof-greet_proof_test.go"), []byte("package shop\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", Kind: "finding-proof"}, s); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestReusedProofTestMustBeSigned: the test from a proof is committed to
// the fix branch, so it is only reused when the proof's signature checks
// out with a trusted key.
func TestReusedProofTestMustBeSigned(t *testing.T) {
	s, _ := evidence.NewSigner()
	other, _ := evidence.NewSigner()
	trusted := []ed25519.PublicKey{s.Pub}
	f := &findings.Finding{ID: "KST-1", Label: core.LabelVerified}

	f.EvidenceRef = signedProof(t, s)
	if pt := proofTestFrom(f, trusted); pt == nil || pt.Path != "greet_proof_test.go" {
		t.Fatalf("a valid proof was not reused: %+v", pt)
	}
	if pt := proofTestFrom(f, []ed25519.PublicKey{other.Pub}); pt != nil {
		t.Fatal("a proof signed by an unknown key was reused")
	}
	if err := os.WriteFile(filepath.Join(f.EvidenceRef, "proof-greet_proof_test.go"), []byte("package shop\n// changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pt := proofTestFrom(f, trusted); pt != nil {
		t.Fatal("a proof changed after signing was reused")
	}
}

// TestPRTitleCutsOnCharacters: a long title is shortened without breaking a
// multi-byte character.
func TestPRTitleCutsOnCharacters(t *testing.T) {
	f := &findings.Finding{ID: "KST-7", Title: strings.Repeat("é", 120) + "\nsecond line"}
	got := PRTitle(f)
	if !utf8.ValidString(got) || !strings.HasPrefix(got, "[Kestiro] Fix KST-7: ") || !strings.HasSuffix(got, "...") || strings.Contains(got, "\n") {
		t.Fatalf("title %q", got)
	}
}

// The places of a change that a test can go through: not its imports and
// comments, and the one next to the finding first.
func TestMovedTo(t *testing.T) {
	diff := "@@ -2,0 +3,2 @@ a\n+x\n+y\n@@ -5 +7,3 @@\n-o\n+p\n+q\n+r\n@@ -8,2 +12,0 @@\n-u\n-v\n"
	for line, want := range map[int][2]int{1: {1, 1}, 2: {2, 2}, 3: {5, 5}, 5: {7, 9}, 6: {10, 10}, 8: {12, 11}, 10: {12, 12}} {
		if from, to := movedTo(diff, line); from != want[0] || to != want[1] {
			t.Errorf("line %d: %d to %d, want %v", line, from, to, want)
		}
	}
}

func TestChangedAt(t *testing.T) {
	diff := `diff --git a/a.go b/a.go
--- a/a.go
+++ b/a.go
@@ -2,0 +3,2 @@ package a
+	"html"
+	x "example.com/y/z"
@@ -9 +11 @@ func A() {
-	return s
+	return html.EscapeString(s)
@@ -20,2 +22,0 @@ func B() {
-	log.Print(s)
-	more()
diff --git a/b.py b/b.py
--- a/b.py
+++ b/b.py
@@ -0,0 +1 @@
+from html import escape
@@ -4 +5,3 @@ def b(s):
-    return s
+
+    # never as it came
+    return escape(s)
diff --git a/c.js b/c.js
--- a/c.js
+++ b/c.js
@@ -1,0 +2 @@
+const esc = require('escape-html')
`
	got := changedAt(diff, core.Location{File: "a.go", StartLine: 9})
	want := []core.Location{{File: "a.go", StartLine: 11}, {File: "a.go", StartLine: 23}, {File: "b.py", StartLine: 7}}
	if !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
}

// TestAfterFunction is the change that a model wrote on 24 December 2026 for a
// Node server. It begins with a function that the test had no reason to call.
func TestAfterFunction(t *testing.T) {
	diff := `diff --git a/src/server.js b/src/server.js
--- a/src/server.js
+++ b/src/server.js
@@ -2 +2,2 @@ const http = require("node:http");
-const { exec } = require("node:child_process");
+const fs = require("node:fs");
+const path = require("node:path");
@@ -16,3 +17,8 @@ function createServer(root) {
-      return exec(command, (err, stdout) => {
-        res.statusCode = err ? 404 : 200;
-        res.end(err ? "not found" : stdout.trim().split(" ")[0]);
+      const notFound = () => {
+        res.statusCode = 404;
+        res.end("not found");
+      };
+
+      // No shell here.
+      if (!name) {
+        return notFound();
@@ -30 +36 @@ function other() {
+      other();
`
	at := changedAt(diff, core.Location{File: "src/server.js", StartLine: 16})
	if len(at) != 2 || at[0].StartLine != 17 {
		t.Fatalf("%+v", at)
	}
	if next, ok := afterFunction(diff, at[0]); !ok || next != (core.Location{File: "src/server.js", StartLine: 23}) {
		t.Fatalf("%+v %v", next, ok)
	}
	if next, ok := afterFunction(diff, core.Location{File: "src/server.js", StartLine: 23}); ok {
		t.Fatalf("a line of another part of the change: %+v", next)
	}
	for _, s := range []string{"None.", "none", "N/A", "", " - ", "Nothing found", "None known in the diff."} {
		if got := plainList([]string{s}); got != nil {
			t.Errorf("%q was kept: %q", s, got)
		}
	}
	for _, s := range []string{"None of the uploads over 2 GB work.", "No name with an accent works.", "Names with spaces."} {
		if got := plainList([]string{s}); len(got) != 1 || got[0] != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}
