// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestParseShapes reads the shapes of every language and compares the tree
// with the one written down beside it. ACCESS_WRITE=1 writes the trees again;
// read the difference before keeping it.
func TestParseShapes(t *testing.T) {
	names, _ := filepath.Glob("testdata/parse/shapes.*")
	n := 0
	for _, name := range names {
		if strings.HasSuffix(name, ".tree") {
			continue
		}
		n++
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f := parseFile(filepath.Base(name), strings.ReplaceAll(string(b), "\r\n", "\n"))
		if f == nil {
			t.Errorf("%s: not read", name)
			continue
		}
		got := dump(f)
		if os.Getenv("ACCESS_WRITE") != "" {
			if err := os.WriteFile(name+".tree", []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(name + ".tree")
		if err != nil {
			t.Fatal(err)
		}
		if w := strings.ReplaceAll(string(want), "\r\n", "\n"); got != w {
			t.Errorf("%s: the tree changed:\n%s", name, got)
		}
	}
	if n != 9 {
		t.Errorf("read %d files, want 9", n)
	}
}

// Text that is cut off, or that is no code at all, must neither stop the scan
// nor take its time or memory: a project may hold any file.
func TestParseBrokenText(t *testing.T) {
	names, _ := filepath.Glob("testdata/parse/shapes.*")
	odd := []string{strings.Repeat("(", 5000), strings.Repeat("{[", 5000), strings.Repeat("a.", 5000), strings.Repeat("`${", 2000), "\x00\xff\xfe", strings.Repeat("if x:\n ", 2000),
		strings.Repeat("<a>", 3000), strings.Repeat("!", 20000), strings.Repeat("a+", 20000), strings.Repeat("not ", 5000), strings.Repeat("a=>", 5000), strings.Repeat("a?b:", 5000), strings.Repeat("a=", 9000),
		strings.Repeat("function(){", 4000), strings.Repeat("a<", 5000), strings.Repeat("\"#{", 3000), strings.Repeat("@a(", 3000)}
	for _, name := range names {
		if strings.HasSuffix(name, ".tree") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		ext := filepath.Ext(name)
		done := make(chan struct{})
		go func() {
			defer close(done)
			text := string(b)
			for i := 0; i <= len(text); i += 7 {
				Analyze(context.Background(), []Input{{Path: "a" + ext, Text: text[:i]}, {Path: "b" + ext, Text: text[i:]}}, Options{})
			}
			for _, o := range odd {
				Analyze(context.Background(), []Input{{Path: "a" + ext, Text: o}}, Options{})
			}
		}()
		select {
		case <-done:
		case <-time.After(60 * time.Second):
			t.Fatalf("%s: still reading after a minute", name)
		}
	}
}
