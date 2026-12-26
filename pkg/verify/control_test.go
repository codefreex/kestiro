// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

const twoFlaws = `package shop

import "io"

// Hello and Bye write a page.
func Hello(w io.Writer, name string) {
	io.WriteString(w, "<p>Hello "+name+"</p>")
}

func Bye(w io.Writer, name string) {
	io.WriteString(w, "<p>Bye "+name+"</p>")
}
`

func pageTest(fn, nonce string) string {
	return verifytest.JSON(map[string]any{"path": "kestiro_" + strings.ToLower(fn) + "_test.go", "language": "go",
		"command": []string{"go", "test", "-count=1", "-run", "TestKestiro" + fn, "."},
		"content": "package shop\n\nimport (\n\t\"strings\"\n\t\"testing\"\n)\n\nfunc TestKestiro" + fn + "(t *testing.T) {\n\tvar b strings.Builder\n\t" +
			fn + "(&b, \"<script>\")\n\tif strings.Contains(b.String(), \"<script>\") {\n\t\tt.Fatal(\"KESTIRO_PROOF:\" + \"" + nonce + "\")\n\t}\n}\n"})
}

// TestREQ_DET020_ATestOfAnotherFlawConfirmsNothing: the project has two real
// flaws. A test that shows the first one does not confirm the second.
func TestREQ_DET020_ATestOfAnotherFlawConfirmsNothing(t *testing.T) {
	run := func(t *testing.T, second string) (*verify.Result, []verifytest.ModelCall, string, []sandbox.Spec) {
		e := setup(t, map[string]string{"go.mod": "module example.com/shop\n\ngo 1.22\n", "page.go": twoFlaws})
		in := xss()
		in.Location = core.Location{File: "page.go", StartLine: 11} // the flaw in Bye
		id := e.add(t, in)
		var calls []verifytest.ModelCall
		m := verifytest.NewModel(t, func(c verifytest.ModelCall) string {
			calls = append(calls, c)
			if len(calls) == 1 {
				return pageTest("Hello", verifytest.Nonce(c.User))
			}
			return pageTest(second, verifytest.Nonce(c.User))
		})
		o := e.opts(t, verifytest.Router(t, m, "claude-test", m, "gpt-test"))
		o.Attempts = 2
		res, err := verify.Run(context.Background(), o, id)
		if err != nil {
			t.Fatal(err)
		}
		src, err := os.ReadFile(filepath.Join(e.root, "page.go"))
		if err != nil {
			t.Fatal(err)
		}
		return res, calls, string(src), e.runner.Runs
	}
	t.Run("only the other flaw", func(t *testing.T) {
		res, calls, src, runs := run(t, "Hello")
		if res.Outcome != verify.Inconclusive || res.Label != core.LabelLikely || res.Proof != "" {
			t.Fatalf("a proof of another flaw was accepted: %+v", res)
		}
		if !strings.Contains(res.Reason, "the test never gets to line 11 of page.go, so it shows something else") {
			t.Fatalf("reason: %s", res.Reason)
		}
		if len(calls) != 2 || !strings.Contains(calls[1].User, "does not prove the finding") {
			t.Fatalf("the model was not told why (%d calls)", len(calls))
		}
		if len(runs) != 4 || runs[1].Timeout < time.Minute || runs[1].Timeout >= 10*time.Minute {
			t.Fatalf("%d runs; the second one may take %s", len(runs), runs[1].Timeout)
		}
		if src != twoFlaws {
			t.Fatal("the user's own file was changed")
		}
	})
	t.Run("then the right one", func(t *testing.T) {
		res, _, _, _ := run(t, "Bye")
		if res.Outcome != verify.Reproduced || res.Label != core.LabelVerified || !strings.HasSuffix(res.Reason, "; it goes through line 11 of page.go") {
			t.Fatalf("%+v", res)
		}
		b, err := os.ReadFile(filepath.Join(res.Proof, "result.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Control *verify.Control `json:"control"`
		}
		if err := json.Unmarshal(b, &doc); err != nil || doc.Control == nil || doc.Control.StillShown || !doc.Control.Reached || doc.Control.Line != 11 || doc.Control.RunID == "" {
			t.Fatalf("the signed proof does not hold the second run: %v %s", err, b)
		}
	})
}

// TestREQ_DET020_WhatTheSecondRunDecides: only a second run that shows that the
// test goes through the reported line makes a finding Confirmed. One that says
// nothing leaves it Likely.
func TestREQ_DET020_WhatTheSecondRunDecides(t *testing.T) {
	const page = `package shop

import (
	"fmt"
	"html/template"
	"io"
	"os"
	"os/exec"
	"strings"
)

const hello = "<p>Hello %s</p>"

func Hello(w io.Writer, name string) {
	fmt.Fprintf(
		w,
		hello,
		name)
}

func Read(s string) byte {
	return s[len(s)-1]
}

func Child() (string, error) {
	c := exec.Command(os.Args[0], "-test.run=TestChild")
	c.Env = append(os.Environ(), "CHILD=1")
	out, _ := c.CombinedOutput() // the exit code of the program is lost here
	return string(out), nil
}

func Tpl(w io.Writer, name string) {
	b, _ := os.ReadFile("page.tmpl")
	t := template.Must(template.New("p").Parse(strings.TrimSpace(string(b))))
	_ = t.Execute(w, template.HTML(name))
}
`
	line := func(text string) int {
		return strings.Count(page[:strings.Index(page, text)], "\n") + 1
	}
	show := func(set string) string {
		return "func TestKestiro(t *testing.T) {\n\tvar b strings.Builder\n\t" + set + "\n\tif strings.Contains(b.String(), \"<script>\") {\n\t\tt.Fatal(\"KESTIRO_PROOF:\" + \"@\")\n\t}\n}\n"
	}
	callsHello := show(`Hello(&b, "<script>")`)
	for _, tc := range []struct {
		name, file string
		line       int
		test       string
		want       verify.Outcome
		reason     string
	}{
		{"a line in a call over several lines", "page.go", line("\t\tname)"), callsHello, verify.Reproduced, fmt.Sprintf("; it goes through lines %d to %d of page.go", line("fmt.Fprintf"), line("\t\tname)"))},
		{"the first line of a function", "page.go", line("func Hello"), callsHello, verify.Reproduced, fmt.Sprintf("; it goes through the function on line %d of page.go", line("func Hello"))},
		{"the first line of another function", "page.go", line("func Read"), callsHello, verify.Inconclusive, fmt.Sprintf("the test never gets to the function on line %d of page.go, so it shows something else", line("func Read"))},
		{"a constant", "page.go", line("const hello"), callsHello, verify.Inconclusive, fmt.Sprintf("failed and showed a flaw, but a second run could not show whether the test goes through line %d of page.go", line("const hello"))},
		{"a line that is not there", "page.go", 900, callsHello, verify.Inconclusive, "there is no code on line 900 of page.go"},
		{"a program that the test starts", "page.go", line("\tfmt.Fprintf"),
			"func TestChild(t *testing.T) {\n\tif os.Getenv(\"CHILD\") == \"1\" {\n\t\tHello(os.Stdout, \"<script>\")\n\t}\n}\n\n" + show(`s, _ := Child(); b.WriteString(s)`), verify.Reproduced, fmt.Sprintf("; it goes through line %d of page.go", line("fmt.Fprintf"))},
		{"a program that ends early", "page.go", line("\treturn s[len"),
			"func TestChild(t *testing.T) {\n\tif os.Getenv(\"CHILD\") == \"1\" {\n\t\tRead(\"\")\n\t\tos.Stdout.WriteString(\"alive\")\n\t}\n}\n\n" + show(`if s, _ := Child(); !strings.Contains(s, "alive") { b.WriteString("<script>") }`), verify.Inconclusive, fmt.Sprintf("the test fails in the same way when the program ends at line %d of page.go", line("return s[len"))},
		{"a template", "page.tmpl", 1, show(`Tpl(&b, "<script>")`), verify.Reproduced, "; for this kind of file Kestiro cannot check that it goes through line 1 of page.tmpl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t, map[string]string{"go.mod": "module example.com/shop\n\ngo 1.22\n", "page.go": page, "page.tmpl": "<p>{{.}}</p>\n"})
			in := xss()
			in.Location = core.Location{File: tc.file, StartLine: tc.line}
			id := e.add(t, in)
			calls := 0
			m := verifytest.NewModel(t, func(c verifytest.ModelCall) string {
				calls++
				return verifytest.JSON(map[string]any{"path": "kestiro_test.go", "language": "go", "command": []string{"go", "test", "-count=1", "-run", "TestKestiro", "."},
					"content": "package shop\n\nimport (\n\t\"os\"\n\t\"strings\"\n\t\"testing\"\n)\n\nvar _ = os.Args\n\n" + strings.ReplaceAll(tc.test, "@", verifytest.Nonce(c.User))})
			})
			o := e.opts(t, verifytest.Router(t, m, "claude-test", m, "gpt-test"))
			o.Attempts = 1
			res, err := verify.Run(context.Background(), o, id)
			if err != nil {
				t.Fatal(err)
			}
			label := core.LabelLikely
			if tc.want == verify.Reproduced {
				label = core.LabelVerified
			}
			if res.Outcome != tc.want || res.Label != label || !strings.Contains(res.Reason, tc.reason) || calls != 1 {
				t.Fatalf("%d model calls, want %s %q\n%+v", calls, tc.want, tc.reason, res)
			}
			if b, _ := os.ReadFile(filepath.Join(e.root, "page.go")); string(b) != page {
				t.Fatal("the user's own file was changed")
			}
		})
	}
}
