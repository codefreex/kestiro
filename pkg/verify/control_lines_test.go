// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestStopBeforeGoesWhereItRuns(t *testing.T) {
	js := "{" + jsStop + "}"
	stop := strings.NewReplacer("@py", stops[".py"], "@php", stops[".php"], "@rb", stops[".rb"], "@java", stops[".java"], "@static", declared[".java"], "@var", declared[".go"])
	for _, tc := range []struct {
		name, file, text string
		line             int
		want             string // "" when nothing is changed
		at               int
		moved            bool
		form             stopForm
	}{
		{"Python", "a.py", "def f():\n    x = 1\n    return x\n", 3, "def f():\n    x = 1\n    @py\n    return x\n", 3, false, atLine},
		{"after a comment", "a.py", "def f():\n    # note\n\n    return 1\n", 2, "def f():\n    # note\n\n    @py\n    return 1\n", 4, false, atLine},
		{"in a Python text", "a.py", "def f(n):\n    q = f\"\"\"\n      SELECT {n}\n    \"\"\"\n", 3, "def f(n):\n    @py\n    q = f\"\"\"\n      SELECT {n}\n    \"\"\"\n", 3, true, atLine},
		{"after a Python text", "a.py", "\"\"\"About.\n\"\"\"\nx = 1\n", 3, "\"\"\"About.\n\"\"\"\n@py\nx = 1\n", 3, false, atLine},
		{"a JavaScript template", "a.js", "const f = n => `\n  <p>${n}</p>\n`\n", 2, "const f = n => `\n  $" + js + "\n  <p>${n}</p>\n`\n", 2, false, atLine},
		{"between tags", "a.tsx", "return (\n  <div>\n    <p>{x}</p>\n  </div>)\n", 3, "return (\n  <div>\n    " + js + "\n    <p>{x}</p>\n  </div>)\n", 3, false, atLine},
		{"PHP code", "a.php", "<?php\necho $x;\n", 2, "<?php\n@php\necho $x;\n", 2, false, atLine},
		{"PHP between HTML", "a.php", "<?php $x = 1; ?>\n<p><?= $x ?></p>\n", 2, "<?php $x = 1; ?>\n<?php @php ?>\n<p><?= $x ?></p>\n", 2, false, atLine},
		{"a Ruby text", "a.rb", "def f(n)\n  q = <<~SQL\n    SELECT #{n}\n  SQL\nend\n", 3, "def f(n)\n  @rb\n  q = <<~SQL\n    SELECT #{n}\n  SQL\nend\n", 3, true, atLine},
		{"after a Ruby text", "a.rb", "q = <<~SQL\n  SELECT 1\nSQL\nrun(q)\n", 4, "q = <<~SQL\n  SELECT 1\nSQL\n@rb\nrun(q)\n", 4, false, atLine},
		{"Go", "a.go", "package a\n\nfunc f() int {\n\treturn 1\n}\n", 4, "package a\n\nfunc f() int {\n\tkestiroStop()\n\treturn 1\n}\n", 4, false, atLine},
		{"a Go function", "a.go", "package a\n\nfunc f(\n\tn int,\n) int {\n\treturn n\n}\n", 3, "package a\n\nfunc f(\n\tn int,\n) int {\n\tkestiroStop()\n\treturn n\n}\n", 3, false, atLine},
		{"a Go function's argument", "a.go", "package a\n\nfunc f(\n\tn int,\n) int {\n\treturn n\n}\n", 4, "package a\n\nfunc f(\n\tn int,\n) int {\n\tkestiroStop()\n\treturn n\n}\n", 4, false, atLine},
		{"a Go function on one line", "a.go", "package a\n\nfunc f() int { return 1 }\n", 3, "package a\n\nfunc f() int {\n\tkestiroStop()\n return 1 }\n", 3, false, atLine},
		{"a Go route", "a.go", "package a\n\nfunc f() {\n\tr.GET(\"/x\", func(c *C) {\n\t\tc.Do()\n\t})\n}\n", 4, "package a\n\nfunc f() {\n\tr.GET(\"/x\", func(c *C) {\n\t\tkestiroStop()\n\t\tc.Do()\n\t})\n}\n", 4, false, atLine},
		{"a Python function", "a.py", "def f(a, b={'x': 1}):\n    return a\n", 1, "def f(a, b={'x': 1}):\n    @py\n    return a\n", 1, false, atLine},
		{"a Python function on one line", "a.py", "def f(a): return a\n", 1, "def f(a): @py; return a\n", 1, false, atLine},
		{"a Python route", "a.py", "@app.route(\n  '/x')\n@login\ndef f():\n    return 1\n", 1, "@app.route(\n  '/x')\n@login\ndef f():\n    @py\n    return 1\n", 1, false, atLine},
		{"a JavaScript function", "a.js", "function f({ a, b }) {\n  g()\n}\n", 1, "function f({ a, b }) {\n\t" + js + "\n  g()\n}\n", 1, false, atLine},
		{"a JavaScript short function", "a.js", "const f = n => '<p>' + n\n", 1, "const f = n => " + jsStop + " + '<p>' + n\n", 1, false, atLine},
		{"a JavaScript route", "a.js", "app.get('/x', (req, res) => {\n  g()\n})\n", 1, "app.get('/x', (req, res) => {\n\t" + js + "\n  g()\n})\n", 1, false, atLine},
		{"a JavaScript call with a function", "a.js", "db.get('SELECT ' + n, (e, row) => {\n  g()\n})\n", 1, js + "\ndb.get('SELECT ' + n, (e, row) => {\n  g()\n})\n", 1, false, atLine},
		{"a JavaScript call", "a.js", "send(x)\n{ y }\n", 1, js + "\nsend(x)\n{ y }\n", 1, false, atLine},
		{"a Java method", "A.java", "class A {\n  @GetMapping(\"/x\")\n  public String f(@RequestParam String n)\n      throws E {\n    return n;\n  }\n}\n", 2, "class A {\n  @GetMapping(\"/x\")\n  public String f(@RequestParam String n)\n      throws E {\n      \t@java\n    return n;\n  }\n}\n", 2, false, atLine},
		{"a Java constructor", "A.java", "class A {\n  A(int n) {\n    super(n);\n  }\n}\n", 2, "class A {\n  A(int n) {\n    super(n);\n    \t@java\n  }\n}\n", 2, false, atLine},
		{"a Java call", "A.java", "class A { void f() {\n  run(1);\n} }\n", 2, "class A { void f() {\n  @java\n  run(1);\n} }\n", 2, false, atLine},
		{"a Java variable", "A.java", "class A { void f() {\n  Runnable r = new Runnable() {\n    public void run() {}\n  };\n} }\n", 2, "class A { void f() {\n  @java\n  Runnable r = new Runnable() {\n    public void run() {}\n  };\n} }\n", 2, false, atLine},
		{"a PHP function", "a.php", "<?php\nfunction f($a)\n{\n  echo $a;\n}\n", 2, "<?php\nfunction f($a)\n{\n\t@php\n  echo $a;\n}\n", 2, false, atLine},
		{"a Ruby method", "a.rb", "def f(a)\n  g(a)\nend\n", 1, "def f(a)\n  @rb\n  g(a)\nend\n", 1, false, atLine},
		{"a statement on several lines", "a.py", "def f(db, n):\n    return db.run(\n        \"a\" + n,\n        1)\n", 3, "def f(db, n):\n    @py\n    return db.run(\n        \"a\" + n,\n        1)\n", 3, true, atStatement},
		{"a statement on one line", "a.py", "def f(n):\n    g(n)\n", 2, "", 0, false, atStatement},
		{"a Go field", "a.go", "package a\n\nvar c = &tls.Config{\n\tInsecureSkipVerify: true,\n}\n", 4, "package a\n\n@var\nvar c = &tls.Config{\n\tInsecureSkipVerify: true,\n}\n", 4, true, atDeclaration},
		{"a Go constant", "a.go", "package a\n\nconst c = 1\n", 3, "", 0, false, atDeclaration},
		{"a Java field", "A.java", "class A {\n  static String k =\n    \"x\";\n}\n", 3, "class A {\n  @static\n  static String k =\n    \"x\";\n}\n", 3, true, atDeclaration},
		{"a template file", "a.erb", "<p><%= x %></p>\n", 1, "", 0, false, atLine},
		{"only comments", "a.py", "# a\n# b\n", 1, "", 0, false, atLine},
		{"outside the file", "a.py", "x = 1\n", 500, "", 0, false, atLine},
		{"no line", "a.py", "x = 1\n", 0, "", 0, false, atLine},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			full := filepath.Join(dir, tc.file)
			if err := os.WriteFile(full, []byte(tc.text), 0o600); err != nil {
				t.Fatal(err)
			}
			tc.want = stop.Replace(tc.want)
			c, moved, restore := stopBefore(dir, core.Location{File: tc.file, StartLine: tc.line}, tc.form)
			got, _ := os.ReadFile(full)
			if tc.want == "" {
				if c != nil || string(got) != tc.text {
					t.Fatalf("%+v %q", c, got)
				}
				return
			}
			if c == nil || string(got) != tc.want || c.Line != tc.at || moved != tc.moved {
				t.Fatalf("%+v moved %v\ngot  %q\nwant %q", c, moved, got, tc.want)
			}
			restore()
			if got, _ := os.ReadFile(full); string(got) != tc.text {
				t.Fatalf("not put back: %q", got)
			}
			if left, _ := os.ReadDir(dir); len(left) != 1 {
				t.Fatalf("files left behind: %v", left)
			}
		})
	}
	if c, _, _ := stopBefore(t.TempDir(), core.Location{File: "../a.py", StartLine: 1}, atLine); c != nil {
		t.Fatal("a path outside the copy was used")
	}
	for _, tc := range []struct {
		name, ext, text string
		at, want        int
	}{
		{"one line", ".js", "f(x)\ng(y)", 2, 2},
		{"in a call", ".js", "f(x)\ndb.query(\n  'a' + y,\n  z)", 3, 2},
		{"in an object in a call", ".js", "res.cookie('a', b, {\n  secure: false,\n  path: '/',\n})", 3, 1},
		{"in a function in a call", ".js", "app.get('/', (req, res) => {\n  a()\n  res.send(req.query.x)\n})", 3, 3},
		{"a chain", ".js", "const a = b\n  .c({\n    d: 1,\n  })\n  .e(x)", 5, 1},
		{"after an equals sign", ".java", "int a = 1;\nString q =\n  \"x\" + y;", 3, 2},
		{"after a finished statement", ".java", "f(a,\n  b);\ng(c);", 3, 3},
		{"else if", ".js", "if (a) {\n  b()\n} else if (c(x)) {\n  d()\n}", 3, 1},
		{"a Go literal", ".go", "func f() {\n\ts := &http.Server{\n\t\tAddr: a,\n\t\tHandler: h,\n\t}\n}", 4, 2},
		{"a Go block", ".go", "func f() {\n\tif x {\n\t\tg()\n\t}\n}", 3, 3},
		{"a Python dict", ".py", "a = {\n  'b': c,\n  'd': e,\n}", 3, 1},
		{"a Python block", ".py", "if a:\n  b()", 2, 2},
		{"brackets in a text", ".py", "print('(')\nf(x)", 2, 2},
	} {
		if got := statementStart(tc.ext, strings.Split(tc.text, "\n"), tc.at-1) + 1; got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
	for out, want := range map[string]bool{"exit status 97\nFAIL": true, "Process Exit Code: 97": true, "finished with non-zero exit value 97": true,
		"(exit status: 97)": true, "aborted. Reason: Test host process crashed": true, "exit status 1\n97 passed": false, "expected 97 rows": false} {
		if stoppedThere.MatchString(out) != want {
			t.Errorf("%q: want %v", out, want)
		}
	}
}
