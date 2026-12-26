// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package agenttools

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/autonomy"
)

func TestReadFileStaysInScope(t *testing.T) {
	root := t.TempDir()
	for rel, body := range map[string]string{
		"app/a.py":    "line1\nline2\nTOKEN = \"" + "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789" + "\"\nline4\n",
		"other/b.py":  "x\n",
		"../outside":  "nope",
		"app/big.txt": strings.Repeat("y\n", 500),
	} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		_ = os.WriteFile(p, []byte(body), 0o600)
	}
	rf := readFile{}
	ctx := context.Background()
	res, err := rf.Run(ctx, Call{Root: root, Paths: []string{"app"}, Args: map[string]any{"path": "app/a.py", "start": float64(2), "end": float64(3)}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Output, "ghp_abcdef") || !strings.Contains(res.Output, "[REDACTED:") {
		t.Errorf("output not redacted: %s", res.Output)
	}
	if len(res.Citations) != 1 || res.Citations[0].LineStart != 2 || res.Citations[0].LineEnd != 3 {
		t.Errorf("citation = %+v", res.Citations)
	}
	for _, p := range []string{"other/b.py", "../outside", "/etc/passwd"} {
		if _, err := rf.Run(ctx, Call{Root: root, Paths: []string{"app"}, Args: map[string]any{"path": p}}); !errors.Is(err, ErrBadArgs) {
			t.Errorf("%s: %v", p, err)
		}
	}
	res, err = rf.Run(ctx, Call{Root: root, Args: map[string]any{"path": "app/big.txt"}})
	if err != nil || res.Citations[0].LineEnd != readFileMaxLines {
		t.Errorf("cap: %v %+v", err, res.Citations)
	}
}

func TestBuiltinActionsAndRegistry(t *testing.T) {
	tools := Builtin(Deps{})
	r := NewRegistry(tools...)
	if _, ok := r.Get("read_file"); !ok {
		t.Fatal("read_file missing")
	}
	if _, ok := r.Get("scan"); ok {
		t.Error("scan should need a scanner")
	}
	if spec := (fixTool{}).Spec(); spec.Action != autonomy.ActOpenFixPR || spec.Undo == "" {
		t.Errorf("propose_fix spec = %+v", spec)
	}
	for _, s := range []Spec{codeSearch{}.Spec(), readFile{}.Spec(), findingsQuery{}.Spec(), findingShow{}.Spec(), scanTool{}.Spec(), verifyTool{}.Spec()} {
		if sp, _ := autonomy.Spec(s.Action); !sp.ReadOnly {
			t.Errorf("%s should be read-only", s.Name)
		}
	}
}

func TestArgHelpers(t *testing.T) {
	a := map[string]any{"s": " x ", "n": float64(3), "l": []any{"a", " b ", ""}, "c": "p, q"}
	if Str(a, "s") != "x" || Int(a, "n") != 3 || strings.Join(Strs(a, "l"), "|") != "a|b" || strings.Join(Strs(a, "c"), "|") != "p|q" {
		t.Fatal("arg helpers")
	}
}
