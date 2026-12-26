// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/codefreex/kestiro/pkg/scan/flow"
)

// Every kind of data-flow result must have a rule in both languages, or the
// scan would lose it.
func TestFlowSinksHaveRules(t *testing.T) {
	for sink, slug := range flowSlug {
		for _, lang := range []Lang{LangJava, LangPython} {
			if sink == flow.XXE && lang == LangJava {
				continue // Java's XML rules are line patterns
			}
			if RuleByID("code."+slug+"."+string(lang)) == nil {
				t.Errorf("no rule code.%s.%s", slug, lang)
			}
		}
	}
}

func flowScan(t *testing.T, files map[string]string) map[string]Hit {
	t.Helper()
	fs := fstest.MapFS{}
	for p, s := range files {
		fs[p] = &fstest.MapFile{Data: []byte(s)}
	}
	res, err := Run(context.Background(), Options{FS: fs, Kinds: []Kind{KindCode}})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Hit{}
	for _, h := range res.Hits {
		out[h.RuleID+"@"+h.File+":"+itoa(h.Line)] = h
	}
	return out
}

// The data-flow engine names the file and line the input came from, and its
// answer replaces the line pattern where it followed the whole function.
func TestFlowReplacesPatterns(t *testing.T) {
	hits := flowScan(t, map[string]string{
		"src/main/java/a/Web.java": `package a;
public class Web extends HttpServlet {
  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String id = Params.read(request);
    Statement st = db.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = " + id);
  }
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String id = request.getParameter("id");
    java.util.Map<String, String> row = new java.util.HashMap<>();
    row.put("status", "open");
    row.put("title", id);
    Statement st = db.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = " + row.get("status"));
  }
}
`,
		"src/main/java/a/Params.java": `package a;
public class Params {
  static String read(HttpServletRequest r) { return r.getParameter("id"); }
}
`})
	h, ok := hits["code.sql-injection.java@src/main/java/a/Web.java:6"]
	if !ok {
		t.Fatalf("cross-file flow not found: %v", hits)
	}
	if len(h.DataFlow) == 0 || !strings.HasPrefix(h.DataFlow[0], "src/main/java/a/Params.java:3") {
		t.Fatalf("data flow %v", h.DataFlow)
	}
	if !strings.Contains(h.Description, "from src/main/java/a/Params.java:3 (request.getParameter())") {
		t.Fatalf("description does not name the source: %s", h.Description)
	}
	for k := range hits {
		if strings.HasPrefix(k, "code.sql-injection.java") && strings.HasSuffix(k, ":14") {
			t.Fatalf("the constant map entry was reported: %s", k)
		}
	}
}

// Where the engine did not follow a function, the patterns still report.
func TestFlowKeepsPatternsElsewhere(t *testing.T) {
	hits := flowScan(t, map[string]string{"src/main/java/a/Dao.java": `package a;
public class Dao {
  public void load(String id) throws Exception {
    Statement st = db.createStatement();
    st.executeQuery("SELECT * FROM t WHERE id = " + id);
  }
}
`})
	if _, ok := hits["code.sql-injection.java@src/main/java/a/Dao.java:5"]; !ok {
		t.Fatalf("pattern hit lost: %v", hits)
	}
}

// A very large project is read in parts that keep whole folders together.
func TestFlowParts(t *testing.T) {
	defer func(n int64) { maxFlowBytes = n }(maxFlowBytes)
	maxFlowBytes = 100
	var fs []File
	for _, m := range []string{"a", "b", "c"} {
		for i := 0; i < 3; i++ {
			fs = append(fs, File{Rel: m + "/src/F" + itoa(i) + ".java", Lang: LangJava, Size: 30})
		}
	}
	parts := flowParts(fs)
	if len(parts) != 3 {
		t.Fatalf("%d parts", len(parts))
	}
	for _, p := range parts {
		if len(p) != 3 || p[0].Rel[0] != p[2].Rel[0] {
			t.Fatalf("a folder was split: %v", p)
		}
	}
}
