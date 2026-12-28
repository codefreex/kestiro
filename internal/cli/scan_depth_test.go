// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/rotate"
)

func writeProject(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestREQ_DET035_ReachCommand: kestiro reach says what a leaked token opens,
// lists its requests, keeps the answer, and never shows the token.
func TestREQ_DET035_ReachCommand(t *testing.T) {
	tok := "ghp_" + strings.Repeat("o", 32) + "0ld1"
	c := vfyCLISetup(t, map[string]string{"config/settings.yml": "github_token: " + tok + "\n"})
	lab, hits := rotGitHubLab(t, tok)
	old := vfyRotateOptions
	vfyRotateOptions = func() rotate.Options { return rotate.Options{Endpoints: rotate.Endpoints{GitHub: lab.URL}} }
	t.Cleanup(func() { vfyRotateOptions = old })
	key, code := findings.Input{}, findings.Input{}
	key.Kind, key.RuleID, key.Title, key.Severity, key.Label = "secrets", "secrets/github-token", "GitHub token in settings", core.SevCritical, core.LabelLikely
	key.Location = core.Location{File: "config/settings.yml", StartLine: 1}
	code.Kind, code.RuleID, code.Title, code.Severity, code.Label = "code", "code.sql", "SQL", core.SevHigh, core.LabelLikely
	code.Location = core.Location{File: "config/settings.yml", StartLine: 1}
	ids := c.seed(t, key, code)

	if _, errOut, exit := c.run(t, "reach", ids[1]); exit != core.ExitUsage || !strings.Contains(errOut, "not a leaked key") {
		t.Fatalf("not a key: exit %d %s", exit, errOut)
	}
	if _, errOut, exit := c.run(t, "reach", ids[0], "--last"); exit != core.ExitUsage || !strings.Contains(errOut, "nobody asked yet") {
		t.Fatalf("no answer yet: exit %d %s", exit, errOut)
	}
	if _, errOut, exit := c.run(t, "reach", ids[0], "--offline"); exit != core.ExitUsage || len(*hits) != 0 {
		t.Fatalf("offline: exit %d, requests %v, %s", exit, *hits, errOut)
	}
	out, errOut, exit := c.run(t, "reach", ids[0])
	if exit != 0 || !strings.Contains(out, "The key works") || !strings.Contains(out, "octo") || !strings.Contains(out, "all of them only reading") {
		t.Fatalf("reach: exit %d\n%s\n%s", exit, out, errOut)
	}
	if strings.Contains(out+errOut, strings.Repeat("o", 32)) {
		t.Fatal("the token was printed")
	}
	n := len(*hits)
	again, _, exit := c.run(t, "reach", ids[0], "--last")
	if exit != 0 || again != out || len(*hits) != n {
		t.Fatalf("--last: exit %d, %d new requests\n%s", exit, len(*hits)-n, again)
	}
}

// TestREQ_CMP004_ImpactCommand: no amount of money without the customer's
// own numbers, one with them, and none again after they are removed.
func TestREQ_CMP004_ImpactCommand(t *testing.T) {
	project := fndSetup(t)
	writeProject(t, project, map[string]string{"app.py": "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/u')\ndef u():\n    return str(sqlite3.connect('x').execute(\"SELECT * FROM users WHERE id = '\" + request.args['id'] + \"'\").fetchall())\n"})
	if _, errOut, exit := fndRun(t, project, "scan", "--only", "code", "--no-review", "--verify=false", "--offline"); exit != 0 && exit != core.ExitFindings {
		t.Fatalf("scan: exit %d %s", exit, errOut)
	}
	money := func() string {
		t.Helper()
		out, errOut, exit := fndRun(t, project, "findings", "list", "--json")
		if exit != 0 {
			t.Fatalf("list: %d %s", exit, errOut)
		}
		return out
	}
	if strings.Contains(money(), "EUR") {
		t.Fatal("an amount without numbers")
	}
	if out, _, exit := fndRun(t, project, "impact"); exit != 0 || !strings.Contains(out, "No numbers are entered") {
		t.Fatalf("empty: %d %s", exit, out)
	}
	if _, errOut, exit := fndRun(t, project, "impact", "--records", "20000", "--cost-per-record", "12.5"); exit == 0 {
		t.Fatalf("amounts without a currency were taken: %s", errOut)
	}
	out, errOut, exit := fndRun(t, project, "impact", "--currency", "EUR", "--records", "20000", "--cost-per-record", "12.5", "--serious-loss", "100000")
	if exit != 0 || !strings.Contains(out, "brought up to date") {
		t.Fatalf("set: %d %s %s", exit, out, errOut)
	}
	if l := money(); !strings.Contains(l, "250000") && !strings.Contains(l, "250,000") {
		t.Fatalf("20000 records at 12.50 EUR are not worked out: %.1500s", l)
	}
	if _, errOut, exit = fndRun(t, project, "impact", "--clear"); exit != 0 {
		t.Fatal(errOut)
	}
	if strings.Contains(money(), "250000") {
		t.Fatal("the amount stayed after the numbers were removed")
	}
}

// TestREQ_CMP003_ProfileCommand: a profile written with the command decides
// what a scan checks, and gives the same plan each time.
func TestREQ_CMP003_ProfileCommand(t *testing.T) {
	project := fndSetup(t)
	writeProject(t, project, map[string]string{"Dockerfile": "FROM alpine:3.20\nUSER root\nADD https://example.net/x.tar.gz /x\n", "deploy.py": "import os, sys\nos.system('deploy ' + sys.argv[1])\n"})
	out, errOut, exit := fndRun(t, project, "profile", "new", "infra", "--from", "quick", "--checks", "config,ci", "--description", "Only infrastructure files")
	if exit != 0 || !strings.Contains(out, ".kestiro/profiles/infra") {
		t.Fatalf("new: %d %s %s", exit, out, errOut)
	}
	if _, _, exit = fndRun(t, project, "profile", "new", "infra"); exit != core.ExitUsage {
		t.Fatalf("overwritten without --force: %d", exit)
	}
	first, _, _ := fndRun(t, project, "profile", "show", "infra", "--json")
	second, _, _ := fndRun(t, project, "profile", "show", "infra", "--json")
	if first == "" || first != second {
		t.Fatalf("two plans:\n%s\n%s", first, second)
	}
	out, errOut, exit = fndRun(t, project, "scan", "--profile", "infra", "--offline", "--json")
	if exit != 0 && exit != core.ExitFindings {
		t.Fatalf("scan: %d %s", exit, errOut)
	}
	var res struct {
		Findings []struct {
			Kind string `json:"kind"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.Findings) == 0 {
		t.Fatalf("%v %.400s", err, out)
	}
	for _, f := range res.Findings {
		if f.Kind != "config" && f.Kind != "ci" {
			t.Errorf("a %s finding with a profile for config and ci", f.Kind)
		}
	}
	if _, errOut, exit = fndRun(t, project, "scan", "--profile", "nothing-like-it"); exit != core.ExitUsage {
		t.Fatalf("unknown profile: %d %s", exit, errOut)
	}
}

// TestREQ_CMP017_HuntCommand: a call named in a report is found in the other
// projects of this computer, and later scans keep looking for it.
func TestREQ_CMP017_HuntCommand(t *testing.T) {
	one := fndSetup(t)
	two := t.TempDir()
	writeProject(t, one, map[string]string{"a.py": "import shop\nshop.unsafe_price(1)\n"})
	writeProject(t, two, map[string]string{"lib/b.py": "import shop\n\ndef f(x):\n    return shop.unsafe_price(x)\n", "lib/c.py": "# shop.unsafe_price(x) is explained here\n"})
	for _, p := range []string{one, two} {
		if _, errOut, exit := fndRun(t, p, "scan", "--only", "config", "--offline"); exit != 0 && exit != core.ExitFindings {
			t.Fatalf("scan: %d %s", exit, errOut)
		}
	}
	out, errOut, exit := fndRun(t, one, "hunt", "--call", "shop.unsafe_price", "--in", "python", "--title", "Price is not checked", "--cwe", "CWE-20", "--severity", "high")
	if exit != 0 || !strings.Contains(out, "a.py:2") || !strings.Contains(out, "lib/b.py:4") || strings.Contains(out, "lib/c.py") || !strings.Contains(out, "unconfirmed") {
		t.Fatalf("hunt: %d\n%s\n%s", exit, out, errOut)
	}
	writeProject(t, two, map[string]string{"lib/d.py": "import shop\nshop.unsafe_price(3)\n"})
	if out, errOut, exit = fndRun(t, two, "scan", "--only", "code", "--no-review", "--verify=false", "--offline", "--json"); !strings.Contains(out, "lib/d.py") {
		t.Fatalf("a later scan does not run the search: %d %s\n%.600s", exit, errOut, out)
	}
	if out, _, _ = fndRun(t, one, "hunt", "list"); !strings.Contains(out, "Price is not checked") {
		t.Fatalf("list: %s", out)
	}
	if _, _, exit = fndRun(t, one, "hunt"); exit != core.ExitUsage {
		t.Fatalf("hunt for nothing: %d", exit)
	}
}

// TestREQ_CMP003_ProfileInCI: the job that kestiro ci init writes scans with
// the chosen profile, and a name that is no profile is refused.
func TestREQ_CMP003_ProfileInCI(t *testing.T) {
	dir := gitRepo(t, "git@github.com:acme/shop.git", "main")
	for _, p := range []string{"github", "gitlab", "bitbucket"} {
		out, errText, code := runCLI(t, "ci", "init", "--project", dir, "--provider", p, "--profile", "pull-request", "--print")
		if code != 0 || !strings.Contains(out, "kestiro scan --format sarif --fail-on high --profile pull-request > kestiro.sarif") {
			t.Errorf("%s: exit %d %s\n%s", p, code, errText, out)
		}
	}
	// Unconfirmed findings fail the job only when that was asked for.
	for _, p := range []string{"github", "gitlab", "bitbucket"} {
		out, errText, code := runCLI(t, "ci", "init", "--project", dir, "--provider", p, "--fail-on", "critical", "--fail-on-unconfirmed", "--print")
		if code != 0 || !strings.Contains(out, "kestiro scan --format sarif --fail-on critical --fail-on-unconfirmed > kestiro.sarif") {
			t.Errorf("%s: exit %d %s\n%s", p, code, errText, out)
		}
	}
	if _, errText, code := runCLI(t, "ci", "init", "--project", dir, "--provider", "github", "--profile", "nope", "--print"); code == 0 || !strings.Contains(errText, "kestiro profile list") {
		t.Errorf("exit %d %s", code, errText)
	}
}
