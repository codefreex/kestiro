// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/verify"
)

// TestREQ_FIX002_CopiedLineNumbersDoNotLoseAPatch: models copy the line
// numbers they are shown. The text without them must still be in the file once.
func TestREQ_FIX002_CopiedLineNumbersDoNotLoseAPatch(t *testing.T) {
	const file = "def a():\n    x = 1\n    return x\n\n\ndef b():\n    x = 1\n    return 2\n"
	for _, c := range []struct{ name, search, replace, want string }{
		{"one line", ">     3      return x", ">     3      return x + 1", "def a():\n    x = 1\n    return x + 1\n\n\ndef b():\n    x = 1\n    return 2\n"},
		{"several, the new ones without", "      1  def a():\n>     2      x = 1", "def a():\n    x = 5", "def a():\n    x = 5\n    return x\n\n\ndef b():\n    x = 1\n    return 2\n"},
		{"only the number", "8      return 2", "8      return 3", "def a():\n    x = 1\n    return x\n\n\ndef b():\n    x = 1\n    return 3\n"},
		{"line breaks as two characters", `    x = 1\n    return x`, `    x = 1\n    return \"x\"`, "def a():\n    x = 1\n    return \"x\"\n\n\ndef b():\n    x = 1\n    return 2\n"},
		{"the same in two places", `\n    x = 1\n`, `\n    x = 7\n`, ""},
		{"only the old text so", `    x = 1\n    return x`, "    x = 1\n    return 'a\\n'", "def a():\n    x = 1\n    return 'a\\n'\n\n\ndef b():\n    x = 1\n    return 2\n"},
		{"in two places", ">     2      x = 1", ">     2      x = 7", ""},
		{"not in the file", ">     2      y = 1", ">     2      y = 7", ""},
		{"half of it", ">     2      x = 1\nreturn x", "x = 7", ""},
		{"a wrong line after it", "def a():\n    x = 1\n    return x\n\ndef c():", "def a():\n    return 1\n\ndef c():", "def a():\n    return 1\n\n\ndef b():\n    x = 1\n    return 2\n"},
		{"a wrong line before it", "def c():\n    x = 1\n    return 2", "def c():\n    x = 9\n    return 2", "def a():\n    x = 1\n    return x\n\n\ndef b():\n    x = 9\n    return 2\n"},
		{"a wrong line, and little else", "def c():\n    return 2", "def c():\n    return 3", ""},
		{"a wrong line, the rest in two places", "def c():\n    x = 1\n    return", "def c():\n    x = 1\n    yield", ""},
		{"a wrong line that is changed", "def c():\n    x = 1\n    return 2", "def d():\n    x = 9\n    return 2", ""},
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, "a.py")
		if err := os.WriteFile(p, []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ApplyEdits(dir, []Edit{{Path: "a.py", Search: c.search, Replace: c.replace}}, nil)
		got, _ := os.ReadFile(p)
		if c.want == "" && (err == nil || string(got) != file) || c.want != "" && (err != nil || string(got) != c.want) {
			t.Errorf("%s: %v\n%s", c.name, err, got)
		}
	}
}

// TestREQ_FIX002_TheModelSeesTheLinesOfTheFile: what is between the marks can
// be copied into a patch as it is, whatever the lines look like.
func TestREQ_FIX002_TheModelSeesTheLinesOfTheFile(t *testing.T) {
	src := "def a(c):\n\n    q = 'x' + c\n  12  odd = 1\n> quoted\n```\n\treturn q\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &findings.Finding{Location: core.Location{File: "a.py", StartLine: 3}}
	shown := verify.CodeContext(dir, f, 30000)
	got := plainCode(shown)
	if !strings.Contains(got, "```\n"+src) || !strings.Contains(got, "The flagged code in it:\n```\n    q = 'x' + c\n```\n") {
		t.Errorf("%s", got)
	}
	head, _, _ := strings.Cut(shown, "\n")
	if tail := shown[strings.Index(shown, "\nThe flagged code is inside"):]; !strings.HasPrefix(got, head+"\n") || !strings.HasSuffix(got, tail) {
		t.Errorf("what stands around it was lost:\n%s", got)
	}
	if s := "(the file a.py could not be read)\n"; plainCode(s) != s || plainCode("") != "" {
		t.Error("a text without code was changed")
	}
}

func TestShapesAreJSON(t *testing.T) {
	for _, s := range []json.RawMessage{rootCauseShape, candidateShape, reviewShape} {
		if !json.Valid(s) {
			t.Errorf("not JSON: %s", s)
		}
	}
}
