// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// foLangs is one route per language that puts a part of the request into a
// query, and its twin that passes the value apart from the query.
var foLangs = []struct{ lang, file, bad, good string }{
	{"JavaScript", "server.js",
		"const express = require('express')\nconst app = express()\napp.get('/u', (req, res) => {\n  const id = req.query.id\n  db.query(\"SELECT * FROM users WHERE id = '\" + id + \"'\", (e, r) => res.json(r))\n})\n",
		"const express = require('express')\nconst app = express()\napp.get('/u', (req, res) => {\n  const id = req.query.id\n  db.query('SELECT * FROM users WHERE id = ?', [id], (e, r) => res.json(r))\n})\n"},
	{"TypeScript", "server.ts",
		"import express, { Request, Response } from 'express'\nconst app = express()\napp.get('/u', async (req: Request, res: Response) => {\n  const id = req.query.id as string\n  const r = await pool.query(`SELECT * FROM users WHERE id = '${id}'`)\n  res.json(r.rows)\n})\n",
		"import express, { Request, Response } from 'express'\nconst app = express()\napp.get('/u', async (req: Request, res: Response) => {\n  const id = req.query.id as string\n  const r = await pool.query('SELECT * FROM users WHERE id = $1', [id])\n  res.json(r.rows)\n})\n"},
	{"Python", "app.py",
		"from flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/u')\ndef u():\n    uid = request.args.get('id')\n    cursor.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n    return str(cursor.fetchall())\n",
		"from flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/u')\ndef u():\n    uid = request.args.get('id')\n    cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))\n    return 'ok'\n"},
	{"PHP", "u.php",
		"<?php\n$id = $_GET['id'];\n$r = mysqli_query($db, \"SELECT * FROM users WHERE id = '$id'\");\n",
		"<?php\n$id = $_GET['id'];\n$st = $pdo->prepare('SELECT * FROM users WHERE id = ?');\n$st->execute([$id]);\n"},
	{"Java", "UserController.java",
		"import org.springframework.web.bind.annotation.*;\n@RestController\npublic class UserController {\n  private Connection conn;\n  @GetMapping(\"/u\")\n  public String u(@RequestParam String id) throws Exception {\n    Statement st = conn.createStatement();\n    st.executeQuery(\"SELECT * FROM users WHERE id = '\" + id + \"'\");\n    return \"ok\";\n  }\n}\n",
		"import org.springframework.web.bind.annotation.*;\n@RestController\npublic class UserController {\n  private Connection conn;\n  @GetMapping(\"/u\")\n  public String u(@RequestParam String id) throws Exception {\n    PreparedStatement st = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\");\n    st.setString(1, id);\n    st.executeQuery();\n    return \"ok\";\n  }\n}\n"},
	{"C#", "UserController.cs",
		"using Microsoft.AspNetCore.Mvc;\nusing Microsoft.Data.SqlClient;\n[ApiController]\npublic class UserController : ControllerBase {\n  private readonly SqlConnection _c;\n  [HttpGet(\"/u\")]\n  public IActionResult U([FromQuery] string id) {\n    var cmd = new SqlCommand(\"SELECT * FROM users WHERE id = '\" + id + \"'\", _c);\n    cmd.ExecuteReader();\n    return Ok();\n  }\n}\n",
		"using Microsoft.AspNetCore.Mvc;\nusing Microsoft.Data.SqlClient;\n[ApiController]\npublic class UserController : ControllerBase {\n  private readonly SqlConnection _c;\n  [HttpGet(\"/u\")]\n  public IActionResult U([FromQuery] string id) {\n    var cmd = new SqlCommand(\"SELECT * FROM users WHERE id = @id\", _c);\n    cmd.Parameters.AddWithValue(\"@id\", id);\n    cmd.ExecuteReader();\n    return Ok();\n  }\n}\n"},
	{"Go", "user.go",
		"package shop\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nvar db *sql.DB\n\nfunc user(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\trows, _ := db.Query(\"SELECT * FROM users WHERE id = '\" + id + \"'\")\n\tdefer rows.Close()\n}\n",
		"package shop\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nvar db *sql.DB\n\nfunc user(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get(\"id\")\n\trows, _ := db.Query(\"SELECT * FROM users WHERE id = $1\", id)\n\tdefer rows.Close()\n}\n"},
	{"Ruby", "app/controllers/users_controller.rb",
		"class UsersController < ApplicationController\n  def show\n    id = params[:id]\n    @u = ActiveRecord::Base.connection.execute(\"SELECT * FROM users WHERE id = '#{id}'\")\n  end\nend\n",
		"class UsersController < ApplicationController\n  def show\n    id = params[:id]\n    @u = User.where('id = ?', id).first\n  end\nend\n"},
	{"Kotlin", "UserController.kt",
		"@RestController\nclass UserController(val jdbc: JdbcTemplate) {\n  @GetMapping(\"/u\")\n  fun u(@RequestParam id: String) = jdbc.queryForList(\"SELECT * FROM users WHERE id = '$id'\")\n}\n",
		"@RestController\nclass UserController(val jdbc: JdbcTemplate) {\n  @GetMapping(\"/u\")\n  fun u(@RequestParam id: String) = jdbc.queryForList(\"SELECT * FROM users WHERE id = ?\", id)\n}\n"},
}

type foResult struct {
	Severity    string `json:"severity"`
	Unconfirmed bool   `json:"unconfirmed"`
	Counted     int    `json:"counted"`
	NotCounted  int    `json:"not_counted"`
	Why         string `json:"why"`
}

func foJSON(t *testing.T, out string) foResult {
	t.Helper()
	var v struct {
		FailOn *foResult `json:"fail_on"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || v.FailOn == nil {
		t.Fatalf("no fail_on in the JSON (%v):\n%s", err, out)
	}
	return *v.FailOn
}

// foPattern is a file whose flaw only a pattern sees: nothing calls the
// function, so no input is known to reach the query.
const foPattern = "def find(cur, uid):\n    cur.execute(\"SELECT * FROM users WHERE id = '\" + uid + \"'\")\n"

// TestREQ_DET020_FailOnCountsTracedInjection: without a model an injection
// that a request reaches fails the scan in every language, on the first scan
// and on the next one, and keeps its label.
func TestREQ_DET020_FailOnCountsTracedInjection(t *testing.T) {
	for _, l := range foLangs {
		t.Run(l.lang, func(t *testing.T) {
			scnEnv(t)
			dir := t.TempDir()
			scnWrite(t, dir, l.file, l.bad)
			rep := filepath.Join(t.TempDir(), "r.json")
			for _, scan := range []string{"first", "second"} {
				_, errOut, code := scnRun(t, "scan", dir, "--only", "code", "--format", "json", "-o", rep, "--fail-on", "critical")
				if code != core.ExitFindings || !strings.Contains(errOut, "at or above critical") {
					t.Fatalf("%s scan: exit %d %s\n%s", scan, code, errOut, read(t, rep))
				}
			}
			var doc struct {
				Findings []findings.Finding `json:"findings"`
			}
			if err := json.Unmarshal([]byte(read(t, rep)), &doc); err != nil {
				t.Fatal(err)
			}
			traced := 0
			for _, f := range doc.Findings {
				if f.Traced {
					traced++
					if f.Label != core.LabelLead || len(f.DataFlow) < 2 {
						t.Errorf("label %s, steps %+v", f.Label, f.DataFlow)
					}
				}
			}
			if traced == 0 {
				t.Error("no finding says that input was followed")
			}

			safe := t.TempDir()
			scnWrite(t, safe, l.file, l.good)
			if _, errOut, code := scnRun(t, "scan", safe, "--only", "code", "-o", rep, "--fail-on", "critical"); code != 0 {
				t.Errorf("the safe twin: exit %d %s", code, errOut)
			}
		})
	}
}

// TestREQ_DET020_FailOnSaysWhatDidNotCount: a pattern match alone does not
// fail the scan, but the scan says so on the error channel and in the JSON,
// and --fail-on-unconfirmed counts it.
func TestREQ_DET020_FailOnSaysWhatDidNotCount(t *testing.T) {
	scnEnv(t)
	dir := t.TempDir()
	scnWrite(t, dir, "store.py", foPattern)
	rep := filepath.Join(t.TempDir(), "r.md")
	t.Setenv("GITHUB_ACTIONS", "")

	out, errOut, code := scnRun(t, "scan", dir, "--format", "sarif", "--fail-on", "medium")
	if code != 0 || strings.Count(errOut, "did not count for --fail-on") != 1 || !strings.Contains(errOut, "1 open finding at or above medium") {
		t.Fatalf("exit %d\n%s", code, errOut)
	}
	if !json.Valid([]byte(out)) {
		t.Errorf("the report on standard output is damaged:\n%s", out)
	}
	for _, args := range [][]string{{"--json", "scan", dir}, {"--json", "scan", dir, "-o", rep}} {
		out, _, code = scnRun(t, append(args, "--fail-on", "medium")...)
		if r := foJSON(t, out); code != 0 || r.Severity != "medium" || r.Counted != 0 || r.NotCounted != 1 || !strings.Contains(r.Why, "Unconfirmed") {
			t.Errorf("%v: exit %d %+v", args, code, r)
		}
	}
	out, errOut, code = scnRun(t, "--json", "scan", dir, "-o", rep, "--fail-on", "medium", "--fail-on-unconfirmed")
	if r := foJSON(t, out); code != core.ExitFindings || !r.Unconfirmed || r.Counted != 1 || r.NotCounted != 0 || r.Why != "" || strings.Contains(errOut, "did not count") {
		t.Errorf("--fail-on-unconfirmed: exit %d %+v %s", code, r, errOut)
	}
	if _, _, code = scnRun(t, "scan", dir, "-o", rep, "--fail-on-unconfirmed"); code != core.ExitUsage {
		t.Errorf("--fail-on-unconfirmed alone: exit %d", code)
	}
	// Without --fail-on nothing is said and nothing fails.
	if out, errOut, code = scnRun(t, "--json", "scan", dir, "-o", rep); code != 0 || strings.Contains(out+errOut, "fail_on") || strings.Contains(errOut, "did not count") {
		t.Errorf("no --fail-on: exit %d %s %s", code, out, errOut)
	}
	// In a GitHub job the line also shows on the page of the run.
	t.Setenv("GITHUB_ACTIONS", "true")
	if _, errOut, _ = scnRun(t, "scan", dir, "-o", rep, "--fail-on", "medium"); !strings.Contains(errOut, "::warning title=Kestiro::1 open finding") {
		t.Errorf("GitHub: %s", errOut)
	}
}

// TestREQ_DET020_FailOnLeavesOutWhatAPersonDecided: a traced finding that is
// accepted, fixed or not reproduced does not count, also with
// --fail-on-unconfirmed.
func TestREQ_DET020_FailOnLeavesOutWhatAPersonDecided(t *testing.T) {
	for _, s := range []core.FindingStatus{core.StatusAccepted, core.StatusNotReproduced, core.StatusFixed} {
		f := findings.Finding{Traced: true}
		f.Severity, f.Label, f.Status = core.SevCritical, core.LabelLead, s
		if r := findings.CheckFailOn([]findings.Finding{f}, core.SevHigh, true); r.Counted+r.NotCounted != 0 {
			t.Errorf("%s: %+v", s, r)
		}
	}

	scnEnv(t)
	dir := t.TempDir()
	scnWrite(t, dir, "app.py", foLangs[2].bad)
	rep := filepath.Join(t.TempDir(), "r.md")
	if _, errOut, code := scnRun(t, "scan", dir, "--only", "code", "-o", rep, "--fail-on", "low"); code != core.ExitFindings {
		t.Fatalf("exit %d %s", code, errOut)
	}
	out, _, _ := scnRun(t, "--json", "findings", "list", "--project", dir)
	ids := foIDs(t, out)
	if len(ids) == 0 {
		t.Fatalf("no findings:\n%s", out)
	}
	for _, change := range [][]string{
		{"--status", "not-reproduced", "--reason", "the test did not trigger it"},
		{"--status", "accepted", "--reason", "only reachable from the office", "--approver", "Ana Ruiz", "--expires", "30d"},
	} {
		for _, id := range ids {
			if _, errOut, code := scnRun(t, append([]string{"findings", "update", id, "--project", dir}, change...)...); code != 0 {
				t.Fatalf("update %s: %d %s", id, code, errOut)
			}
		}
		if _, errOut, code := scnRun(t, "scan", dir, "--only", "code", "-o", rep, "--fail-on", "low", "--fail-on-unconfirmed"); code != 0 || strings.Contains(errOut, "did not count") {
			t.Errorf("%v: exit %d %s", change, code, errOut)
		}
	}
}

func foIDs(t *testing.T, out string) []string {
	t.Helper()
	var ids []string
	for _, part := range strings.Split(out, `"id": "KST-`)[1:] {
		ids = append(ids, "KST-"+part[:strings.Index(part, `"`)])
	}
	return ids
}

// TestREQ_DET020_FailOnDiffFollowsInputAcrossFiles: a change that opens the
// way for input fails --diff, whether the route or the query changed.
func TestREQ_DET020_FailOnDiffFollowsInputAcrossFiles(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	route := "import org.springframework.web.bind.annotation.*;\n@RestController\npublic class Users {\n  private UserStore store = new UserStore();\n  @GetMapping(\"/u\")\n  public String u(@RequestParam String id) throws Exception {\n    return store.find(ID);\n  }\n}\n"
	query := "public class UserStore {\n  private Connection conn;\n  public String find(String id) throws Exception {\n    Statement st = conn.createStatement();\n    st.executeQuery(\"SELECT * FROM users WHERE id = \" + ID);\n    return \"ok\";\n  }\n}\n"
	openR, closedR := strings.Replace(route, "ID)", "id)", 1), strings.Replace(route, "ID)", "\"7\")", 1)
	openQ, closedQ := strings.Replace(query, "ID)", "id)", 1), strings.Replace(query, "ID)", "Integer.parseInt(id))", 1)
	for name, c := range map[string]struct{ route, query, file, change string }{
		"the query changed": {openR, closedQ, "UserStore.java", openQ},
		"the route changed": {closedR, openQ, "Users.java", openR},
	} {
		t.Run(name, func(t *testing.T) {
			scnEnv(t)
			dir := t.TempDir()
			git := func(args ...string) {
				t.Helper()
				cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
				cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v %s", args, err, out)
				}
			}
			scnWrite(t, dir, "Users.java", c.route)
			scnWrite(t, dir, "UserStore.java", c.query)
			scnWrite(t, dir, "Other.java", strings.ReplaceAll(foLangs[4].bad, "UserController", "Other"))
			git("init", "-q")
			git("add", ".")
			git("commit", "-qm", "base")
			scnWrite(t, dir, c.file, c.change)
			rep := filepath.Join(t.TempDir(), "r.json")
			for _, scan := range []string{"first", "second"} {
				_, errOut, code := scnRun(t, "scan", dir, "--only", "code", "--diff", "HEAD", "--format", "json", "-o", rep, "--fail-on", "critical")
				if code != core.ExitFindings {
					t.Fatalf("%s scan: exit %d %s\n%s", scan, code, errOut, read(t, rep))
				}
			}
			if b := read(t, rep); strings.Contains(b, "Other.java") {
				t.Errorf("a file that did not change is reported:\n%s", b)
			}
		})
	}
}

// TestREQ_DET020_LargeFilesAreNamed: a file that is too large to follow input
// through is named, and the scan does not claim that nothing reaches the line.
func TestREQ_DET020_LargeFilesAreNamed(t *testing.T) {
	scnEnv(t)
	dir := t.TempDir()
	scnWrite(t, dir, "app.py", foLangs[2].bad+strings.Repeat("# a comment that makes the file long\n", 32000))
	_, errOut, code := scnRun(t, "scan", dir, "--only", "code", "--fail-on", "critical")
	if code != 0 || !strings.Contains(errOut, "too large") || !strings.Contains(errOut, "app.py") || strings.Contains(errOut, "no untrusted input") {
		t.Errorf("exit %d %s", code, errOut)
	}
}

// foRepo is a git repository with one commit of the files.
func foRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	for name, text := range files {
		scnWrite(t, dir, name, text)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"commit", "-qm", "base"}} {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	return dir
}

// TestREQ_DET012_FailOnDiffFollowsAgentTools: --diff follows the arguments of
// agent tools between changed and unchanged files, as it does for requests.
func TestREQ_DET012_FailOnDiffFollowsAgentTools(t *testing.T) {
	server := func(name, arg string) string {
		return "from mcp.server.fastmcp import FastMCP\nfrom " + name + " import run\n\nmcp = FastMCP('x')\n\n@mcp.tool()\ndef ping(host: str) -> str:\n    return run(" + arg + ")\n"
	}
	closed := "import subprocess\n\ndef run(host):\n    return subprocess.run(['ping', host]).stdout\n"
	open := "import subprocess\n\ndef run(host):\n    return subprocess.run('ping ' + host, shell=True).stdout\n"
	for name, c := range map[string]struct{ server, runner, file, change string }{
		"the helper changed": {server("runner", "host"), closed, "runner.py", open},
		"the tool changed":   {server("runner", "'localhost'"), open, "server.py", server("runner", "host")},
	} {
		t.Run(name, func(t *testing.T) {
			scnEnv(t)
			dir := foRepo(t, map[string]string{"server.py": c.server, "runner.py": c.runner, "other.py": server("other_runner", "host"), "other_runner.py": open})
			scnWrite(t, dir, c.file, c.change)
			rep := filepath.Join(t.TempDir(), "r.json")
			_, errOut, code := scnRun(t, "scan", dir, "--only", "mcp", "--diff", "HEAD", "--format", "json", "-o", rep, "--fail-on", "high")
			b := read(t, rep)
			if code != core.ExitFindings || !strings.Contains(b, "mcp.tool-runs-command") {
				t.Errorf("exit %d %s\n%s", code, errOut, b)
			}
			if strings.Contains(b, "other_runner.py") {
				t.Errorf("a file that did not change is reported:\n%s", b)
			}
		})
	}
}

// TestREQ_DET020_FailOnAfterAnImport: a finding that another scanner reported
// first, with a lower severity, does not hide what Kestiro found there.
func TestREQ_DET020_FailOnAfterAnImport(t *testing.T) {
	scnEnv(t)
	dir := t.TempDir()
	scnWrite(t, dir, "app.py", foLangs[2].bad)
	sarif := filepath.Join(t.TempDir(), "other.sarif")
	if err := os.WriteFile(sarif, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"other","rules":[{"id":"sql","properties":{"tags":["external/cwe/cwe-89"]}}]}},
		"results":[{"ruleId":"sql","level":"note","message":{"text":"query"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app.py"},"region":{"startLine":7}}}]}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := filepath.Join(t.TempDir(), "r.json")
	for _, round := range []string{"first", "second"} { // a build that imports before each scan
		if out, errOut, code := scnRun(t, "findings", "import", sarif, "--project", dir); code != 0 {
			t.Fatalf("import: %d %s %s", code, out, errOut)
		}
		_, errOut, code := scnRun(t, "scan", dir, "--only", "code", "--format", "json", "-o", rep, "--fail-on", "critical")
		if code != core.ExitFindings {
			t.Errorf("%s round: exit %d %s\n%s", round, code, errOut, read(t, rep))
		}
		out, _, _ := scnRun(t, "--json", "findings", "list", "--project", dir)
		if ids := foIDs(t, out); len(ids) != 1 {
			t.Errorf("%s round: one flaw is stored as %v", round, ids)
		}
	}
}

// foBroken stands for an advisory check that ends with an internal error.
type foBroken struct{}

func (foBroken) Lookup(context.Context, []deps.Package) (map[string][]deps.Advisory, deps.Stats, error) {
	panic("broken")
}

// TestREQ_DET020_FailOnIsNotCleanWhenChecksDidNotRun: with --fail-on a scan
// whose advisory lists did not answer, or whose checks crashed, ends as partly
// done and says what is missing. --offline is a choice and not a failure.
func TestREQ_DET020_FailOnIsNotCleanWhenChecksDidNotRun(t *testing.T) {
	gone := httptest.NewServer(nil)
	gone.Close()
	lock := `{"name":"a","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15"}}}`
	setup := func(t *testing.T, src deps.Source) (string, string) {
		scnEnv(t)
		t.Setenv("GITHUB_ACTIONS", "")
		scanAdvisories = src
		t.Cleanup(func() { scanAdvisories = nil })
		dir := t.TempDir()
		scnWrite(t, dir, "package-lock.json", lock)
		return dir, filepath.Join(t.TempDir(), "r.json")
	}

	t.Run("the lists do not answer", func(t *testing.T) {
		dir, rep := setup(t, &deps.OSV{BaseURL: gone.URL})
		out, errOut, code := scnRun(t, "--json", "scan", dir, "--only", "deps", "-o", rep, "--fail-on", "low")
		if code != core.ExitPartial || !strings.Contains(errOut, "1 package could not be looked up") {
			t.Errorf("exit %d %s", code, errOut)
		}
		if !strings.Contains(out, `"not_run"`) || !strings.Contains(read(t, rep), `"not_run"`) {
			t.Errorf("the JSON does not say it:\n%s", out)
		}
		if strings.Contains(errOut, "--resume") {
			t.Errorf("continuing the scan does not help here: %s", errOut)
		}
		if _, errOut, code = scnRun(t, "scan", dir, "--only", "deps", "-o", rep); code != 0 {
			t.Errorf("without --fail-on: exit %d %s", code, errOut)
		}
		if out, errOut, code = scnRun(t, "--offline", "--json", "scan", dir, "--only", "deps", "-o", rep, "--fail-on", "low"); code != 0 || strings.Contains(out, "not_run") {
			t.Errorf("--offline: exit %d %s", code, errOut)
		}
		t.Setenv("GITHUB_ACTIONS", "true")
		if _, errOut, _ = scnRun(t, "scan", dir, "--only", "deps", "-o", rep, "--fail-on", "low"); !strings.Contains(errOut, "::warning title=Kestiro::Not everything was checked") {
			t.Errorf("GitHub: %s", errOut)
		}
	})
	t.Run("findings are still named", func(t *testing.T) {
		dir, rep := setup(t, &deps.OSV{BaseURL: gone.URL})
		scnWrite(t, dir, "app.py", foLangs[2].bad)
		if _, errOut, code := scnRun(t, "scan", dir, "--only", "deps,code", "-o", rep, "--fail-on", "critical"); code != core.ExitPartial || !strings.Contains(errOut, "1 open finding at or above critical") {
			t.Errorf("exit %d %s", code, errOut)
		}
	})
	t.Run("the model did not answer", func(t *testing.T) {
		scnEnv(t)
		scnModelConfig(t, os.Getenv("KESTIRO_HOME"), gone.URL)
		dir, rep := t.TempDir(), filepath.Join(t.TempDir(), "r.json")
		scnWrite(t, dir, "store.py", foPattern)
		_, errOut, code := scnRun(t, "scan", dir, "--only", "code", "--verify=false", "-o", rep, "--fail-on", "critical")
		if code != core.ExitPartial || !strings.Contains(errOut, "the model review did not run") {
			t.Errorf("exit %d %s", code, errOut)
		}
		if _, errOut, code = scnRun(t, "scan", dir, "--only", "code", "--no-review", "-o", rep, "--fail-on", "critical"); code != 0 {
			t.Errorf("--no-review: exit %d %s", code, errOut)
		}
	})
	t.Run("a group of checks crashed", func(t *testing.T) {
		dir, rep := setup(t, foBroken{})
		_, errOut, code := scnRun(t, "scan", dir, "--only", "deps", "-o", rep, "--fail-on", "low")
		if code != core.ExitPartial || !strings.Contains(errOut, "the dependencies checks stopped") {
			t.Errorf("exit %d %s", code, errOut)
		}
		if out, _, _ := scnRun(t, "--json", "scan", dir, "--only", "deps", "-o", rep); !strings.Contains(out, `"status": "partial"`) {
			t.Errorf("the scan is stored as complete:\n%s", out)
		}
	})
}

// foSite is a WordPress project with n plugins, and lists that answer every
// question but those whose path begins with down.
func foSite(t *testing.T, n int, down string) string {
	t.Helper()
	scnEnv(t)
	t.Setenv("GITHUB_ACTIONS", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down != "" && strings.HasPrefix(r.URL.Path, down) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, "{}")
	}))
	scanAdvisories, scanSites = deps.Static{}, &deps.CMSLists{NVD: srv.URL, WordPress: srv.URL, Window: time.Millisecond}
	t.Cleanup(func() { srv.Close(); scanAdvisories, scanSites = nil, nil })
	dir := t.TempDir()
	for i := range n {
		scnWrite(t, dir, fmt.Sprintf("wp-content/plugins/part-%d/part-%d.php", i, i), fmt.Sprintf("<?php\n/*\n * Plugin Name: Part %d\n * Version: 1.0\n */\n", i))
	}
	return dir
}

// TestREQ_DET020_OwnLimitIsNoFailure: a large WordPress project can pass
// --fail-on on a machine that keeps nothing between scans. What our own limit
// left out is said, and the scan does not count as complete.
func TestREQ_DET020_OwnLimitIsNoFailure(t *testing.T) {
	dir := foSite(t, 45, "")
	rep := filepath.Join(t.TempDir(), "r.json")
	for _, round := range []string{"first", "second"} {
		out, errOut, code := scnRun(t, "--json", "scan", dir, "--only", "deps", "--format", "json", "-o", rep, "--fail-on", "low")
		if code != 0 || strings.Contains(out, "not_run") {
			t.Errorf("%s scan: exit %d %s\n%s", round, code, errOut, out)
		}
		if !strings.Contains(errOut, "5 plugins or modules were left for the next scan") || !strings.Contains(out, "NVD_API_KEY") || !strings.Contains(read(t, rep), "5 plugins or modules were left for the next scan") {
			t.Errorf("%s scan does not say what is missing: %s\n%s", round, errOut, out)
		}
	}
	out, _, _ := scnRun(t, "scan", dir, "--only", "deps", "-o", rep)
	if !strings.Contains(out, "5 left for the next scan") || strings.Contains(out, "could not be looked up") {
		t.Errorf("the summary:\n%s", out)
	}
	t.Setenv("GITHUB_ACTIONS", "true")
	if _, errOut, _ := scnRun(t, "scan", dir, "--only", "deps", "-o", rep, "--fail-on", "low"); !strings.Contains(errOut, "::warning title=Kestiro::5 plugins or modules were left") {
		t.Errorf("GitHub: %s", errOut)
	}
	scanSites.(*deps.CMSLists).NVDKey = "test-key"
	if out, errOut, code := scnRun(t, "--json", "scan", dir, "--only", "deps", "-o", rep, "--fail-on", "low"); code != 0 || strings.Contains(out+errOut, "next scan") {
		t.Errorf("with a key: exit %d %s\n%s", code, errOut, out)
	}

	// A list that does not answer is a failure, whatever the limit is.
	for _, down := range []string{"/rest/json/cves", "/plugins/info/"} {
		dir := foSite(t, 45, down)
		if _, errOut, code := scnRun(t, "scan", dir, "--only", "deps", "-o", rep, "--fail-on", "low"); code != core.ExitPartial || !strings.Contains(errOut, "45 packages could not be looked up") {
			t.Errorf("%s is down: exit %d %s", down, code, errOut)
		}
	}
}

// TestREQ_DET006_SBOMCheckIsNotCleanWithoutTheList: sbom check follows the
// same rule as the scan when the advisory list does not answer.
func TestREQ_DET006_SBOMCheckIsNotCleanWithoutTheList(t *testing.T) {
	scnEnv(t)
	gone := httptest.NewServer(nil)
	gone.Close()
	scanAdvisories = &deps.OSV{BaseURL: gone.URL}
	t.Cleanup(func() { scanAdvisories = nil })
	dir := t.TempDir()
	lock := `{"name":"a","lockfileVersion":3,"packages":{"":{"dependencies":{"%[1]s":"1.0.0"}},"node_modules/%[1]s":{"version":"1.0.0","license":"MIT"}}}`
	scnWrite(t, dir, "package-lock.json", fmt.Sprintf(lock, "lodash"))
	for _, args := range [][]string{{"--fail-on", "low"}, nil} {
		out, errOut, code := scnRun(t, append([]string{"sbom", "check", dir}, args...)...)
		if code != core.ExitPartial || !strings.Contains(errOut, "1 package could not be looked up") || strings.Contains(out, "No problems found.") {
			t.Errorf("%v: exit %d %s\n%s", args, code, errOut, out)
		}
	}
	if _, errOut, code := scnRun(t, "sbom", "check", dir, "--fail-on", "none"); code != 0 {
		t.Errorf("--fail-on none: exit %d %s", code, errOut)
	}
	if _, errOut, code := scnRun(t, "--offline", "sbom", "check", dir, "--fail-on", "low"); code != 0 {
		t.Errorf("--offline: exit %d %s", code, errOut)
	}
	scnWrite(t, dir, "package-lock.json", fmt.Sprintf(lock, "crossenv"))
	if _, errOut, code := scnRun(t, "sbom", "check", dir, "--fail-on", "medium"); code != core.ExitPartial || !strings.Contains(errOut, "at or above medium") {
		t.Errorf("a problem is still named: exit %d %s", code, errOut)
	}
	// A version that is not written down does not get better by another run.
	scanAdvisories = deps.Static{}
	open := t.TempDir()
	scnWrite(t, open, "package.json", `{"name":"shop","license":"MIT","dependencies":{"express":"^4.18.0"}}`)
	if _, errOut, code := scnRun(t, "sbom", "check", open, "--fail-on", "low"); code != 0 {
		t.Errorf("no exact version: exit %d %s", code, errOut)
	}
}
