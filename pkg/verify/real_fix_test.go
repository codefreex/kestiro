// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// realFix is how the sample flaw of a language is repaired: the line with
// "<p>Hello" gets a new text, and extra are other edits it needs.
type realFix struct {
	old, new string
	extra    [][2]string
	comment  string
	build    string // the project's build, when it is another command than its tests
}

func realFixOf(p realProject) realFix {
	lang, _, _ := strings.Cut(p.name, "-")
	switch lang {
	case "javascript", "typescript":
		return realFix{old: "'<p>Hello ' + name", new: "'<p>Hello ' + name.replace(/</g, '&lt;')", comment: "//"}
	case "python":
		return realFix{old: "'<p>Hello ' + name", new: "'<p>Hello ' + name.replace('<', '&lt;')", comment: "#", build: "python -m compileall -q ."}
	case "java":
		return realFix{old: `"<p>Hello " + name`, new: `"<p>Hello " + name.replace("<", "&lt;")`, comment: "//", build: "mvn -B -ntp -o compile"}
	case "kotlin":
		return realFix{old: `"<p>Hello " + name`, new: `"<p>Hello " + name.replace("<", "&lt;")`, comment: "//"}
	case "csharp":
		return realFix{old: `"<p>Hello " + name`, new: `"<p>Hello " + name.Replace("<", "&lt;")`, comment: "//"}
	case "go":
		return realFix{old: `"<p>Hello " + name`, new: `"<p>Hello " + html.EscapeString(name)`, extra: [][2]string{{"package cobra\n", "package cobra\n\nimport \"html\"\n"}}, comment: "//", build: "go build ./..."}
	case "php":
		return realFix{old: "'<p>Hello ' . $name", new: "'<p>Hello ' . htmlspecialchars($name)", comment: "//"}
	case "ruby":
		return realFix{old: "<p>Hello #{name}", new: "<p>Hello #{name.gsub('<', '&lt;')}", comment: "#"}
	case "rust":
		return realFix{old: `"<p>Hello {}</p>", name`, new: `"<p>Hello {}</p>", name.replace('<', "&lt;")`, comment: "//", build: "cargo build --offline"}
	case "c":
		return realFix{old: `"<p>Hello %s</p>", name`, new: `"<p>Hello %s</p>", strchr(name, '<') ? "" : name`, extra: [][2]string{{"#include <stdio.h>\n", "#include <stdio.h>\n#include <string.h>\n"}}, comment: "//"}
	case "cpp":
		return realFix{old: `"<p>Hello " + name`, new: `"<p>Hello " + (name.find('<') == std::string::npos ? name : std::string())`, comment: "//"}
	}
	return realFix{}
}

var candidateNo = regexp.MustCompile(`This is candidate (\d) of 4`)

// TestREQ_FIX002_RealFixesInEveryLanguage repairs a flaw in a real
// open-source project per language: the test first, four patches, the
// project's own build and tests for each, the ranking and the branch.
//
// It needs Docker and the internet, and runs only when KESTIRO_REAL_FIXES is
// set ("all" or a pattern). The patches come from a scripted local model
// server: no real model is used.
func TestREQ_FIX002_RealFixesInEveryLanguage(t *testing.T) {
	want := os.Getenv("KESTIRO_REAL_FIXES")
	if want == "" {
		t.Skip("set KESTIRO_REAL_FIXES=all to run this against real projects (needs Docker and the internet)")
	}
	if want == "all" {
		want = "."
	}
	re := regexp.MustCompile(want)
	ctx := context.Background()
	for _, p := range realProjects {
		if !re.MatchString(p.name) {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			rf := realFixOf(p)
			root := fetchProject(t, p)
			writeInto(t, root, p.flawFile, p.flaw)
			t.Setenv("KESTIRO_HOME", t.TempDir())
			git := func(args ...string) string {
				t.Helper()
				out, err := exec.Command("git", append([]string{"-C", root, "-c", "user.name=Sample", "-c", "user.email=sample@example.com"}, args...)...).CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v %s", args, err, out)
				}
				return string(out)
			}
			git("init", "-q", "-b", "main")
			git("add", "-A", "-f")
			git("commit", "-qm", "import")

			line := func(text string) (n int, whole string) {
				for i, l := range strings.Split(p.flaw, "\n") {
					if strings.Contains(l, text) {
						return i + 1, l
					}
				}
				t.Fatalf("the sample flaw has no line with %s", text)
				return 0, ""
			}
			at, hello := line("<p>Hello")
			_, bye := line("<p>Bye")
			indent := hello[:len(hello)-len(strings.TrimLeft(hello, " \t"))]
			good := strings.Replace(hello, rf.old, rf.new, 1)
			if good == hello {
				t.Fatalf("no repair for %q", hello)
			}
			edits := func(old, repl string, extra bool) []map[string]string {
				es := []map[string]string{{"path": p.flawFile, "search": old, "replace": repl}}
				if extra {
					for _, x := range rf.extra {
						es = append(es, map[string]string{"path": p.flawFile, "search": x[0], "replace": x[1]})
					}
				}
				return es
			}
			note := indent + rf.comment + " "
			patches := map[string]string{
				"1": verifytest.JSON(map[string]any{"summary": "Escape the name and explain it.", "edits": edits(hello, note+"The name comes from a visitor.\n"+note+"It must not start a tag.\n"+good, true)}),
				"2": verifytest.JSON(map[string]any{"summary": "Escape the name.", "edits": edits(hello, good, true)}),
				"3": verifytest.JSON(map[string]any{"summary": "A patch that does not even build.", "edits": edits(hello, indent+"this is ( not a program", false)}),
				"4": verifytest.JSON(map[string]any{"summary": "Escape the name in the other function.", "edits": edits(bye, strings.Replace(bye, strings.Replace(rf.old, "Hello", "Bye", 1), strings.Replace(rf.new, "Hello", "Bye", 1), 1), true)}),
			}
			writer := verifytest.NewModel(t, func(c verifytest.ModelCall) string {
				if strings.Contains(c.System, "verification engineer") {
					if _, out, again := strings.Cut(c.User, "\nOutput:\n"); again {
						t.Errorf("the test was not accepted the first time:\n%s", out)
					}
					body := strings.ReplaceAll(strings.ReplaceAll(p.proof, "P1", "KESTIRO_PROOF:"), "P2", verifytest.Nonce(c.User))
					return verifytest.JSON(map[string]any{"path": p.proofFile, "language": p.name, "command": p.command, "content": body})
				}
				if m := candidateNo.FindStringSubmatch(c.User); m != nil {
					return patches[m[1]]
				}
				return verifytest.JSON(map[string]any{"root_cause": "The name is put into the page as it came.", "exploit": "A name with a script runs in the page.", "approach": "Escape it."})
			})
			reviewer := verifytest.NewModel(t, func(c verifytest.ModelCall) string {
				return verifytest.JSON(map[string]any{"score": 0.9, "verdict": "approve", "correctness": "ok", "security": "ok", "side_effects": "none"})
			})

			db, err := store.Open(ctx, ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			signer, _ := evidence.NewSigner()
			st := findings.New(db, findings.Options{Trusted: []ed25519.PublicKey{signer.Pub}})
			proj, err := st.EnsureProject(ctx, root, p.name)
			if err != nil {
				t.Fatal(err)
			}
			in := findings.Input{}
			in.Kind, in.RuleID, in.CWE, in.Title = "code", "code/xss-concat", "CWE-79", "User input placed in HTML without escaping"
			in.Severity, in.Label = core.SevHigh, core.LabelLikely
			in.Location = core.Location{File: p.flawFile, StartLine: at}
			ing, err := st.Ingest(ctx, proj.ID, "", []findings.Input{in}, findings.IngestOptions{})
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			res, err := fix.Run(ctx, fix.Options{Store: st, ProjectID: proj.ID, Root: root, Models: verifytest.Router(t, writer, "claude-test", reviewer, "gpt-test"),
				Candidates: 4, TestCmd: p.ownTests, BuildCmd: rf.build, Sandbox: &verify.Sandbox{Preference: os.Getenv("KESTIRO_REAL_SANDBOX"), DB: db}, Signer: signer,
				EvidenceDir: t.TempDir(), TempDir: t.TempDir(), NoPR: true, Log: func(s string) { t.Log(s) }}, ing.IDs[0])
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range res.Candidates {
				t.Logf("CANDIDATE %d | rank %d | +%d -%d | build %s | tests %v | regression %s | proof gone %s | %s | %s", c.N, c.Rank, c.Added, c.Deleted, yn(c.BuildPassed), c.TestsPassed,
					yn(c.RegressionPassed), yn(c.ProofGone), c.Summary, c.Discarded)
			}
			if res.Outcome != fix.OutcomeReady || res.Winner != 2 || res.NoTests || len(res.Notes) > 0 {
				b, _ := json.MarshalIndent(res, "", " ")
				logs := ""
				for _, c := range res.Candidates {
					logs += "\n--- " + strconv.Itoa(c.N) + "\n" + c.TestLog
				}
				t.Fatalf("%s%s", b, logs)
			}
			by := map[int]*fix.Candidate{}
			for _, c := range res.Candidates {
				by[c.N] = c
			}
			for n, ok := range map[int]bool{1: true, 2: true, 3: false, 4: false} {
				if c := by[n]; c == nil || (c.Discarded == "") != ok || ok && (c.RegressionPassed == nil || !*c.RegressionPassed || c.ProofGone == nil || !*c.ProofGone) {
					t.Errorf("candidate %d: %+v", n, c)
				}
			}
			if by[2].Rank != 1 || by[1].Rank != 2 || by[2].DiffSize() >= by[1].DiffSize() {
				t.Errorf("the smaller of two good patches must win: %d and %d lines, ranks %d and %d", by[2].DiffSize(), by[1].DiffSize(), by[2].Rank, by[1].Rank)
			}
			if !res.Regression.FailedBefore || res.Regression.GoesThrough != "line "+strconv.Itoa(at)+" of "+p.flawFile {
				t.Errorf("regression test %+v", res.Regression)
			}
			if !strings.Contains(git("show", res.Branch+":"+p.flawFile), rf.new) || strings.TrimSpace(git("rev-parse", "--abbrev-ref", "HEAD")) != "main" {
				t.Error("the branch does not have the fix, or the project was changed")
			}
			if rep := evidence.Verify(res.Proof, []ed25519.PublicKey{signer.Pub}); rep.Result != evidence.Valid {
				t.Errorf("evidence: %v", rep.Result)
			}
			t.Logf("FIX %s %s %s | tests %q, build %q | %s | winner %d of 4 on %s in %.0fs | signed evidence valid", p.name, orSample(p.repo), p.ref, res.TestCmd, res.BuildCmd,
				res.Text, res.Winner, res.Branch, time.Since(start).Seconds())
		})
	}
}

func yn(b *bool) string {
	switch {
	case b == nil:
		return "not run"
	case *b:
		return "yes"
	}
	return "no"
}
