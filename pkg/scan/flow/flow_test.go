// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

func run(files ...string) map[string]Finding {
	var in []Input
	for i := 0; i+1 < len(files); i += 2 {
		in = append(in, Input{Path: files[i], Text: files[i+1]})
	}
	out := map[string]Finding{}
	for _, f := range Analyze(context.Background(), in, Options{}).Findings {
		out[fmt.Sprintf("%s:%d:%d", f.File, f.Line, f.Sink)] = f
	}
	return out
}

func sinks(m map[string]Finding) Sink {
	var s Sink
	for _, f := range m {
		s |= f.Sink
	}
	return s
}

const servlet = "import javax.servlet.http.*;\nclass T {\n void go(HttpServletRequest request, HttpServletResponse response) throws Exception {\n  String p = request.getParameter(\"p\");\n"

func TestJava(t *testing.T) {
	sql := "  st.executeQuery(\"select \" + b);\n"
	decl := "  Statement st = c.createStatement();\n"
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"direct", "  String b = p;\n" + decl + sql, SQL},
		{"overwritten", "  String b = p;\n  b = \"x\";\n" + decl + sql, 0},
		{"known branch", "  final int PAGE = 20; String b = \"name\";\n  if (PAGE % 7 == 0) { b = p; }\n" + decl + sql, 0},
		{"unknown branch", "  String b = \"ok\";\n  if (n() > 30) b = p;\n" + decl + sql, SQL},
		{"queue order", "  Deque<String> q = new ArrayDeque<>();\n  q.addFirst(p); q.addFirst(\"id\");\n  String b = q.pollFirst();\n" + decl + sql, 0},
		{"queue order tainted", "  Deque<String> q = new ArrayDeque<>();\n  q.addFirst(p); q.addFirst(\"id\");\n  q.pollFirst();\n  String b = q.pollFirst();\n" + decl + sql, SQL},
		{"loop", "  String b = \"\";\n  for (int i = 0; i < k(); i++) { b += p; }\n" + decl + sql, SQL},
		{"switch falls through", "  String b = \"\"; int level = 2;\n  switch (level) { case 1: b = \"low\"; break; case 2: case 3: b = p; break; default: b = \"high\"; }\n" + decl + sql, SQL},
		{"switch other arm", "  String b = \"\"; int level = 1;\n  switch (level) { case 1: b = \"low\"; break; case 2: b = p; break; }\n" + decl + sql, 0},
		{"number", "  int b = Integer.parseInt(p);\n" + decl + sql, 0},
		{"html escape is not sql escape", "  String b = HtmlUtils.htmlEscape(p);\n" + decl + sql, SQL},
		{"allowlist", "  String b = p;\n  if (!java.util.Arrays.asList(\"a\", \"b\").contains(b)) { return; }\n" + decl + sql, 0},
		{"pattern check", "  String b = p;\n  if (!b.matches(\"[a-zA-Z0-9]+\")) throw new Exception();\n" + decl + sql, 0},
		{"loose pattern check", "  String b = p;\n  if (!b.matches(\".+\")) throw new Exception();\n" + decl + sql, SQL},
		{"xss", "  response.getWriter().println(\"<b>\" + p);\n", XSS},
		{"xss escaped", "  response.getWriter().println(\"<b>\" + HtmlUtils.htmlEscape(p));\n", 0},
		{"json response", "  response.setContentType(\"application/json\");\n  response.getWriter().println(p);\n", 0},
		{"path", "  File f = new File(base, p);\n  new FileInputStream(f);\n", Path},
		{"path checked", "  File f = new File(base, p);\n  if (!f.getCanonicalPath().startsWith(base.getCanonicalPath())) throw new Exception();\n  new FileInputStream(f);\n", 0},
		{"path base name", "  new FileInputStream(new File(base, FilenameUtils.getName(p)));\n", 0},
		{"ssrf fixed host", "  new java.net.URL(\"https://api.example.com/\" + p).openStream();\n", 0},
		{"ssrf", "  new java.net.URL(p).openStream();\n", SSRF},
		{"lambda", "  java.util.List<String> l = new java.util.ArrayList<>(); l.add(p);\n  l.forEach(x -> Runtime.getRuntime().exec(x));\n", Command},
		{"ternary", "  boolean debug = false;\n  String b = debug ? p : \"id\";\n" + decl + sql, 0},
		{"builder", "  StringBuilder s = new StringBuilder(\"a\"); s.append(p);\n  String b = s.toString();\n" + decl + sql, SQL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := run("T.java", servlet+tc.body+" }\n int n() { return System.identityHashCode(this); }\n int k() { return n(); }\n}\n")
			if sinks(got) != tc.want {
				t.Fatalf("sinks %b, want %b: %v", sinks(got), tc.want, got)
			}
		})
	}
}

func TestJavaAcrossFiles(t *testing.T) {
	got := run("W.java", servlet+"  new Repo(\"t\").find(p);\n }\n}\n",
		"Repo.java", "class Repo {\n private final String table;\n Repo(String t) { this.table = t; }\n void find(String id) throws Exception {\n  Connection c = open();\n  c.prepareStatement(\"select * from \" + table + \" where id=\" + id);\n }\n}\n")
	f, ok := got[fmt.Sprintf("Repo.java:6:%d", SQL)]
	if !ok || f.SourceFile != "W.java" || f.SourceLine != 4 {
		t.Fatalf("got %v", got)
	}
}

func TestArchiveEntryNames(t *testing.T) {
	src := "class Z { void x(ZipInputStream in, File dir) throws Exception {\n  ZipEntry e;\n  while ((e = in.getNextEntry()) != null) {\n    File f = new File(dir, e.getName());\n%s    new FileOutputStream(f);\n  }\n} }\n"
	if got := run("Z.java", fmt.Sprintf(src, "")); sinks(got) != Path {
		t.Fatalf("archive entry path not found: %v", got)
	}
	if got := run("Z.java", fmt.Sprintf(src, "    if (!f.toPath().normalize().startsWith(dir.toPath())) throw new Exception();\n")); sinks(got) != 0 {
		t.Fatalf("checked path reported: %v", got)
	}
}

// In library mode the arguments of public methods are untrusted, but only
// once they are joined into something: opening the file a caller names is
// what a method may be for.
func TestLibraryMode(t *testing.T) {
	src := `public class Store {
 private final File root; private String prefix;
 public Store(File root, String prefix) { this.root = root; this.prefix = prefix; }
 public byte[] read(String name) throws Exception { File f = new File(root, name); return new FileInputStream(f).readAllBytes(); }
 public byte[] open(String path) throws Exception { return new FileInputStream(path).readAllBytes(); }
 public void list() throws Exception { Runtime.getRuntime().exec("ls " + prefix); }
 void hidden(String name) throws Exception { new FileInputStream(new File(root, name)); }
 public int size(String name) throws Exception { File f = new File(root, name); if (!f.getCanonicalPath().startsWith(root.getCanonicalPath())) return 0; return (int) f.length(); }
}
`
	in := []Input{{Path: "Store.java", Text: src}}
	if got := Analyze(context.Background(), in, Options{}).Findings; len(got) != 0 {
		t.Fatalf("default mode reported %v", got)
	}
	var lines []string
	for _, f := range Analyze(context.Background(), in, Options{Library: true}).Findings {
		if !f.Param {
			t.Errorf("not marked as a caller's argument: %+v", f)
		}
		lines = append(lines, fmt.Sprintf("%d:%d", f.Line, f.Sink))
	}
	if want := fmt.Sprintf("4:%d 6:%d", Path, Command); strings.Join(lines, " ") != want {
		t.Fatalf("got %v, want %s", lines, want)
	}
}

const handler = "import flask\nfrom flask import request\n@app.route('/x', methods=['POST'])\ndef x():\n    p = request.form.get('p')\n"

func TestPython(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"direct", "    cur.execute('select ' + p)\n    return 'ok'\n", SQL},
		{"parameters", "    cur.execute('select ?', (p,))\n    return 'ok'\n", 0},
		{"f-string", "    cur.execute(f\"select {p!r:>10}\")\n    return 'ok'\n", SQL},
		{"nested quotes", "    cur.execute(f'select {', '.join([p])}')\n    return 'ok'\n", SQL},
		{"dict entry", "    order = {'column': 'price', 'label': p}\n    cur.execute('select * from t order by ' + order['column'])\n    return 'ok'\n", 0},
		{"slice", "    row = ['id', p]\n    cur.execute('select ' + ''.join(row[:1]) + 'v1.2'[1:])\n    return 'ok'\n", 0},
		{"slice with input", "    row = ['id', p]\n    cur.execute('select ' + ''.join(row[-1:]))\n    return 'ok'\n", SQL},
		{"slice unknown bound", "    row = ['id', p]\n    cur.execute('select ' + ''.join(row[:size()]))\n    return 'ok'\n", SQL},
		{"shell", "    import subprocess\n    subprocess.run('ls ' + p, shell=True)\n    return 'ok'\n", Command},
		{"no shell", "    import subprocess\n    subprocess.run(['ls', p])\n    return 'ok'\n", 0},
		{"sh -c", "    import subprocess\n    subprocess.run(['sh', '-c', p])\n    return 'ok'\n", Command},
		{"returned html", "    return '<b>' + p\n", XSS},
		{"returned json", "    return {'p': p}\n", 0},
		{"escaped", "    import html\n    return '<b>' + html.escape(p)\n", 0},
		{"early return", "    if p not in ('a', 'b'):\n        return 'no'\n    exec(p)\n    return 'ok'\n", 0},
		{"match", "    kind = 3\n    match kind:\n        case 1:\n            rule = p\n        case _:\n            rule = 'total > 0'\n    eval(rule)\n    return 'ok'\n", 0},
		{"comprehension", "    b = ' '.join([w for w in p.split() if w])\n    eval(b)\n    return 'ok'\n", Code},
		{"yaml safe", "    import yaml\n    yaml.load(p, Loader=yaml.SafeLoader)\n    return 'ok'\n", 0},
		{"yaml unsafe", "    import yaml\n    yaml.load(p, Loader=yaml.Loader)\n    return 'ok'\n", Deserialize},
		{"fixed route path", "    open('/data/' + request.path)\n    return 'ok'\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := run("app.py", handler+tc.body); sinks(got) != tc.want {
				t.Fatalf("sinks %b, want %b: %v", sinks(got), tc.want, got)
			}
		})
	}
}

// Broken or hostile input must neither crash nor run for long.
func TestHostileInput(t *testing.T) {
	deep := strings.Repeat("(", 20000)
	var many strings.Builder
	many.WriteString(servlet)
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&many, "  if (f(%d)) p += \"x\"; else p = p + p;\n", i)
	}
	many.WriteString(" }\n}\n")
	cases := map[string]string{
		"a.java": servlet + "  int x = " + deep + ";\n }\n}\n", "b.java": "class A { void f( { \"unterminated", "c.java": many.String(),
		"d.java": "class A extends A { void f(HttpServletRequest request) { f(request); } }", "e.java": "/* open", "f.java": "class X {" + strings.Repeat("{", 5000),
		"a.py": handler + "    x = " + deep + "\n", "b.py": "def f(\n", "c.py": "f'{" + strings.Repeat("{", 3000), "d.py": "x = '''open", "e.py": "class A(A):\n def f(self): return self.f()\n",
		"f.py": strings.Repeat("if x:\n ", 300), "g.py": "\\",
		"g.java": servlet + "  String s = p" + strings.Repeat(" + p", 200000) + ";\n }\n}\n", "h.java": servlet + "  p" + strings.Repeat(".x()", 200000) + ";\n }\n}\n",
		"h.py": handler + "    x = p" + strings.Repeat(" + p", 200000) + "\n", "i.py": handler + "    p" + strings.Repeat(".x()", 200000) + "\n",
		// Interfaces that extend each other, as short names in two packages can.
		"i.java": "interface A extends B { void f(); }\ninterface B extends A, C { void f(); }\ninterface C extends B {}\n" + strings.Replace(servlet, "class T {", "class T {\n A a;", 1) + "  a.missing(p, 1);\n a.f();\n }\n}\n",
	}
	names := make([]string, 0, len(cases))
	for n := range cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		start := time.Now()
		run(n, cases[n])
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s took %s", n, d)
		}
	}
}

func FuzzAnalyze(f *testing.F) {
	f.Add(servlet+" }\n}\n", false)
	f.Add(handler+"    return p\n", true)
	f.Fuzz(func(t *testing.T, src string, py bool) {
		n := "a.java"
		if py {
			n = "a.py"
		}
		run(n, src)
	})
}
