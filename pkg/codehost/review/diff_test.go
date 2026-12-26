// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package review

import (
	"reflect"
	"strings"
	"testing"
)

const sampleDiff = "diff --git a/app/db.py b/app/db.py\r\n" +
	"index 1111111..2222222 100644\r\n" +
	"--- a/app/db.py\r\n" +
	"+++ b/app/db.py\r\n" +
	"@@ -1,4 +1,5 @@\r\n" +
	" import sqlite3\r\n" +
	"-def find(id):\r\n" +
	"+def find(user_id):\r\n" +
	"+    q = \"SELECT * FROM users WHERE id = \" + user_id\r\n" +
	"     conn = sqlite3.connect('x')\r\n" +
	"\r\n" +
	"@@ -10,3 +11,3 @@ def other():\r\n" +
	" a = 1\r\n" +
	"-b = 2\r\n" +
	"+b = 3\r\n" +
	" c = 4\r\n" +
	"\\ No newline at end of file\r\n" +
	"diff --git a/old.txt b/old.txt\n" +
	"deleted file mode 100644\n" +
	"--- a/old.txt\n" +
	"+++ /dev/null\n" +
	"@@ -1,2 +0,0 @@\n" +
	"-gone\n" +
	"-+++ b/fake.txt\n" +
	"diff --git a/new file.go b/new file.go\n" +
	"new file mode 100644\n" +
	"--- /dev/null\n" +
	"+++ \"b/new file.go\"\t2026-01-01 00:00:00\n" +
	"@@ -0,0 +1,2 @@\n" +
	"+package x\n" +
	"++++ not a header\n"

func TestReviewParseUnifiedDiff(t *testing.T) {
	ch, err := ParseUnifiedDiff(strings.NewReader(sampleDiff))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ch.Files(), []string{"app/db.py", "new file.go"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("files %v, want %v", got, want)
	}
	if got, want := ch.AddedLines("app/db.py"), []int{2, 3, 12}; !reflect.DeepEqual(got, want) {
		t.Fatalf("added %v, want %v", got, want)
	}
	for _, n := range []int{1, 4, 5, 11, 13} {
		if !ch.OnRightSide("app/db.py", n) || ch.Added("app/db.py", n) {
			t.Errorf("line %d should be context on the right side", n)
		}
	}
	if ch.OnRightSide("app/db.py", 6) {
		t.Error("line 6 is not in the diff")
	}
	if got := ch.AddedLines("new file.go"); !reflect.DeepEqual(got, []int{1, 2}) {
		t.Fatalf("new file added %v", got)
	}
	if ch.HasFile("old.txt") || ch.HasFile("fake.txt") {
		t.Fatal("deleted file or a removed line that looks like a header became a file")
	}
}

func TestReviewFromPRFiles(t *testing.T) {
	ch := FromPRFiles([]PRFile{
		{Filename: "src/a.js", Status: "modified", Patch: "@@ -3,2 +3,3 @@ function f() {\n const a = 1;\n+eval(input);\n const b = 2;"},
		{Filename: "img.png", Status: "added"},
		{Filename: "gone.js", Status: "removed", Patch: "@@ -1 +0,0 @@\n-x"},
		{Filename: "renamed.js", PreviousFilename: "old.js", Status: "renamed", Patch: "@@ -1 +1 @@\n-a\n+b"},
	})
	if got := ch.AddedLines("src/a.js"); !reflect.DeepEqual(got, []int{4}) {
		t.Fatalf("added %v", got)
	}
	if !ch.OnRightSide("src/a.js", 3) || !ch.OnRightSide("src/a.js", 5) {
		t.Fatal("context lines missing")
	}
	if !ch.HasFile("img.png") || ch.AddedLines("img.png") != nil {
		t.Fatal("file without a patch should be known with no lines")
	}
	if ch.HasFile("gone.js") {
		t.Fatal("removed file kept")
	}
	if !ch.Added("renamed.js", 1) || ch.HasFile("old.js") {
		t.Fatal("rename should use the new name")
	}
}

func TestReviewResolvePath(t *testing.T) {
	ch := FromPRFiles([]PRFile{
		{Filename: "services/api/app.py", Patch: "@@ -0,0 +1 @@\n+x"},
		{Filename: "a/util.py", Patch: "@@ -0,0 +1 @@\n+x"},
		{Filename: "b/util.py", Patch: "@@ -0,0 +1 @@\n+x"},
	})
	tests := map[string]string{
		"services/api/app.py": "services/api/app.py",
		"app.py":              "services/api/app.py", // SARIF written for a sub-folder
		"/home/runner/work/x/services/api/app.py": "services/api/app.py", // absolute path
		"util.py":    "", // ambiguous
		"missing.py": "",
	}
	for in, want := range tests {
		if got := ch.resolve(in); got != want {
			t.Errorf("resolve(%q) = %q, want %q", in, got, want)
		}
	}
}
