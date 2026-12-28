// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestREQ_DET020_OnlyFollowedInputIsTraced: a line that matches a pattern is
// not traced, neither when a request is named near it in a language the
// engine does not follow there, nor for an argument that only a caller could
// fill (--library).
func TestREQ_DET020_OnlyFollowedInputIsTraced(t *testing.T) {
	run := func(o Options, files map[string]string) []Hit {
		t.Helper()
		fs := fstest.MapFS{}
		for p, s := range files {
			fs[p] = &fstest.MapFile{Data: []byte(s)}
		}
		o.FS, o.Kinds = fs, []Kind{KindCode, KindFrontend}
		res, err := Run(context.Background(), o)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Hits) == 0 {
			t.Fatal("nothing was found")
		}
		return res.Hits
	}
	count := func(hs []Hit) (n int) {
		for _, h := range hs {
			if h.Traced {
				n++
			}
			if in := h.Input(); in.Traced != h.Traced {
				t.Errorf("%s: lost on the way to the store", h.RuleID)
			}
		}
		return n
	}
	if hs := run(Options{}, map[string]string{"a.py": "import flask\nfrom flask import request\n\n@flask.route('/a')\ndef a():\n    q = request.args.get('q')\n    cur.execute(\"SELECT * FROM t WHERE a = '\" + q + \"'\")\n"}); count(hs) != 1 {
		t.Errorf("a followed request: %+v", hs)
	}
	for name, files := range map[string]map[string]string{
		"no caller":  {"a.py": "def find(cur, q):\n    cur.execute(\"SELECT * FROM t WHERE a = '\" + q + \"'\")\n"},
		"a template": {"a.vue": "<script>\nconst q = location.hash\ndocument.body.innerHTML = q\n</script>\n"},
	} {
		if hs := run(Options{}, files); count(hs) != 0 {
			t.Errorf("%s: %+v", name, hs)
		}
	}
	lib := map[string]string{"Store.java": "public class Store {\n  public void find(String id) throws Exception {\n    Statement st = conn.createStatement();\n    st.executeQuery(\"SELECT * FROM t WHERE id = '\" + id + \"'\");\n  }\n}\n"}
	if hs := run(Options{Library: true}, lib); count(hs) != 0 {
		t.Errorf("the argument of a library: %+v", hs)
	}
}

// TestREQ_DET020_DedupeKeepsTheTrace: when two checks report one line, the
// result that stays knows that input was followed to it.
func TestREQ_DET020_DedupeKeepsTheTrace(t *testing.T) {
	traced := Hit{File: "a.py", Line: 3, CWE: "CWE-89", Kind: KindCode, Severity: core.SevHigh, Traced: true, DataFlow: []string{"a.py:1 q", "a.py:3"}}
	worse := Hit{File: "a.py", Line: 3, CWE: "CWE-89", Kind: KindCode, Severity: core.SevCritical}
	for _, hs := range [][]Hit{{traced, worse}, {worse, traced}} {
		if out := dedupe(hs); len(out) != 1 || out[0].Severity != core.SevCritical || !out[0].Traced || len(out[0].DataFlow) != 2 {
			t.Errorf("%+v", out)
		}
	}
}

// A scan of changed files follows input through the rest of the project, but
// does not report ways that no changed file is part of.
func TestREQ_DET020_PartialScanReportsOnlyWaysThroughTheChange(t *testing.T) {
	files := map[string]string{
		"Web.java":   "import org.springframework.web.bind.annotation.*;\n@RestController\npublic class Web {\n  @GetMapping(\"/u\")\n  public String u(@RequestParam String id) throws Exception { return new Store().find(id); }\n}\n",
		"Store.java": "public class Store {\n  public String find(String id) throws Exception {\n    conn.createStatement().executeQuery(\"SELECT * FROM t WHERE id = '\" + id + \"'\");\n    return \"\";\n  }\n}\n",
		"Note.java":  "public class Note {\n  int n;\n}\n",
	}
	fs := fstest.MapFS{}
	for p, s := range files {
		fs[p] = &fstest.MapFile{Data: []byte(s)}
	}
	all, err := ListFiles(context.Background(), fs)
	if err != nil {
		t.Fatal(err)
	}
	for changed, want := range map[string]int{"Web.java": 1, "Store.java": 1, "Note.java": 0} {
		res, err := Run(context.Background(), Options{FS: fs, Kinds: []Kind{KindCode}, Files: []string{changed}, Rest: all, Changed: []string{changed}})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, h := range res.Hits {
			if h.Traced && h.File == "Store.java" {
				n++
			}
		}
		if n != want || want == 0 && len(res.Hits) > 0 {
			t.Errorf("%s changed: %+v", changed, res.Hits)
		}
	}
}
