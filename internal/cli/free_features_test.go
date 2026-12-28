// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/store"
)

// planCheck matches the names a licence or plan check would have.
var planCheck = regexp.MustCompile(`(?i)^(\w*(licen[cs]e(key|file|valid|check|required)|entitle\w*|paywall|paidplan|planrequired|requireplan|upgraderequired|trialexpired|subscription(active|required))\w*|(check|verify|require|has|load|parse)(licen[cs]e|plan|entitlement)\w*)$`)

// otherMeaning names the few functions that sound like one and are not, each
// in its one file.
var otherMeaning = map[string]string{
	"licenseFileIn": "pkg/sbom/license.go", // the licence of a dependency
	"checkPlan":     "pkg/rewind/plan.go",  // the plan of an undo
	"checkPlanOnce": "pkg/rewind/plan.go",
}

func planChecks(t *testing.T, name string, src any) (hits []string) {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if strings.HasPrefix(p, "github.com/codefreex/") && !strings.HasPrefix(p, "github.com/codefreex/kestiro/") {
			hits = append(hits, "import "+p)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && planCheck.MatchString(id.Name) {
			hits = append(hits, id.Name)
		}
		return true
	})
	return hits
}

// TestREQ_GAP003_FreeFeaturesStayFree reads the published list: every feature
// on it exists, none of its code checks a plan or a licence, and none of it
// uses code of the paid product.
func TestREQ_GAP003_FreeFeaturesStayFree(t *testing.T) {
	root := filepath.Join("..", "..")
	b, err := os.ReadFile(filepath.Join(root, "FREE-FEATURES.md"))
	if err != nil {
		t.Fatal(err)
	}
	// Taking a feature off the list is a promise broken: these stay on it.
	promised := []string{"pkg/scan", "pkg/verify", "pkg/fix", "pkg/guard", "pkg/hooks", "pkg/gateway", "pkg/dbproxy", "pkg/approvals", "pkg/rewind", "pkg/evidence", "pkg/router", "pkg/update", "internal/api"}
	listed, features := map[string]bool{}, 0
	for _, line := range strings.Split(string(b), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 4 || !strings.Contains(cells[2], "`") {
			continue
		}
		features++
		for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(cells[2], -1) {
			listed[m[1]] = true
		}
	}
	if features < 11 {
		t.Fatalf("only %d features are listed", features)
	}
	for _, p := range promised {
		if !listed[p] {
			t.Errorf("%s was taken off the free list", p)
		}
	}
	dirs := []string{filepath.Join(root, "internal"), filepath.Join(root, "cmd")}
	for d := range listed {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(d))); err != nil {
			t.Errorf("%s is on the list but not in the program", d)
		}
		if strings.HasPrefix(d, "pkg/") {
			dirs = append(dirs, filepath.Join(root, filepath.FromSlash(d)))
		}
	}
	files := 0
	for _, d := range dirs {
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() && (e.Name() == "node_modules" || e.Name() == "testdata") {
				if e != nil && e.IsDir() {
					return filepath.SkipDir
				}
				return err
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			files++
			for _, h := range planChecks(t, p, nil) {
				if !strings.HasSuffix(filepath.ToSlash(p), otherMeaning[h]) || otherMeaning[h] == "" {
					t.Errorf("%s checks a plan or a licence: %s", p, h)
				}
			}
			return nil
		})
	}
	if files < 200 {
		t.Errorf("only %d files were read", files)
	}
	// The check itself finds what it is meant to find.
	for _, src := range []string{"func f() { if !licenceValid() { return } }", "func f() { checkPlan(1) }", "var _ = c.Entitlements", "import _ \"github.com/codefreex/kestiro-cloud/internal/plans\""} {
		if len(planChecks(t, "x.go", "package x\n"+src)) == 0 {
			t.Errorf("not found: %s", src)
		}
	}
}

// TestREQ_GAP003_OpenSourceProgramStandsAlone: the program builds from cli/
// alone and nothing it is made of comes from cloud/ or admin/.
func TestREQ_GAP003_OpenSourceProgramStandsAlone(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", "./cmd/...", "./pkg/...", "./internal/...")
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=readonly")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("cli/ does not stand on its own: %v\n%s", err, stderr.String())
	}
	for _, p := range strings.Fields(string(out)) {
		if strings.HasPrefix(p, "github.com/codefreex/") && p != "github.com/codefreex/kestiro" && !strings.HasPrefix(p, "github.com/codefreex/kestiro/") {
			t.Errorf("the open-source program uses %s", p)
		}
	}
}

// TestProductionUseIsFree: neither the note nor the published page says that
// using the program in production is owed for, limited or not allowed. The
// Apache License 2.0 allows every use.
func TestProductionUseIsFree(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	var errOut bytes.Buffer
	captureProductionNotice(&App{Err: &errOut, Out: &bytes.Buffer{}}, "", "shop", false)
	page, err := os.ReadFile(filepath.Join("..", "..", "FREE-FEATURES.md"))
	if err != nil {
		t.Fatal(err)
	}
	bad := regexp.MustCompile(`(?i)\b(needs?|requires?|buy|must|only for|limited to|meant for|asked to|not allowed|evaluation|trial|enforce\w*|self-hosted licen[cs]e|one test system|your own work|already have a plan)\b`)
	for name, text := range map[string]string{"the note": errOut.String(), "FREE-FEATURES.md": string(page[bytes.Index(page, []byte("## What a plan is for")):])} {
		words := strings.Join(strings.Fields(text), " ")
		if m := bad.FindString(words); m != "" {
			t.Errorf("%s says %q:\n%s", name, m, text)
		}
		if !strings.Contains(words, "free for") || !strings.Contains(strings.ToLower(words), "no plan is required") {
			t.Errorf("%s does not say that this use is free:\n%s", name, text)
		}
	}
	if n := strings.Count(errOut.String(), "\n"); n > 3 {
		t.Errorf("the note has %d lines", n)
	}
}

// TestREQ_GAP035_ProductionPrintsANoteAndStillEnforces: a production agent
// without a plan gets the note, and Guard decides exactly as it does without
// it, or with an organization.
func TestREQ_GAP035_ProductionPrintsANoteAndStillEnforces(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	note := func(f func(*App)) string {
		var errOut bytes.Buffer
		f(&App{Err: &errOut, Out: &bytes.Buffer{}})
		return errOut.String()
	}
	for env, want := range map[string]bool{"production": true, "Prod": true, "live": true, "staging": false, "lab": false, "": false} {
		if got := note(func(a *App) { productionNotice(a, env, "the agent billing-bot") }); (got != "") != want {
			t.Errorf("%q: %q", env, got)
		} else if want && (!strings.Contains(got, "billing-bot") || !strings.Contains(got, "protection is fully on")) {
			t.Errorf("%q: %s", env, got)
		}
	}
	if got := note(func(a *App) { captureProductionNotice(a, "", "shop", false) }); !strings.Contains(got, "--env staging") {
		t.Errorf("a database on a server: %q", got)
	}
	if got := note(func(a *App) { captureProductionNotice(a, "", "app", true) }); got != "" {
		t.Errorf("a local file: %q", got)
	}

	// The gateway: the note comes from the agents that can use it.
	ctx := context.Background()
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tokens := gateway.NewTokenStore(db)
	if _, _, err := tokens.Create(ctx, "test-bot", "", "staging", "", "test"); err != nil {
		t.Fatal(err)
	}
	if got := note(func(a *App) { gatewayProductionNotice(ctx, a, db) }); got != "" {
		t.Errorf("a test agent: %q", got)
	}
	if _, _, err := tokens.Create(ctx, "billing-bot", "", "production", "", "test"); err != nil {
		t.Fatal(err)
	}
	if got := note(func(a *App) { gatewayProductionNotice(ctx, a, db) }); !strings.Contains(got, "billing-bot") {
		t.Errorf("a production agent: %q", got)
	}

	// The same call of a production agent, without a plan and with one.
	policyFile := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policyFile, []byte(`version: 1
mode: enforce
rules:
  - id: no-refunds
    when: { tool: stripe.create_refund }
    then: deny
`), 0o600); err != nil {
		t.Fatal(err)
	}
	decide := func() string {
		out, errOut, code := runCLI(t, "guard", "policy", "test", "--tool", "stripe.create_refund", "--agent", "billing-bot", "--args", `{"amount": 9000}`, "--file", policyFile, "--json")
		var v map[string]any
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("guard policy test: %d %s %s", code, out, errOut)
		}
		return fmt.Sprintf("%v %v %v %d", v["action"], v["rule_id"], v["enforced"], code)
	}
	without := decide()
	if err := (&cloudclient.Profile{Server: "https://kestiro.corp.example", OrgID: "org_1", MachineOrgID: "org_1"}).Save(home); err != nil {
		t.Fatal(err)
	}
	if got := note(func(a *App) { productionNotice(a, "production", "the agent billing-bot") }); got != "" {
		t.Errorf("an organization still gets the note: %q", got)
	}
	if with := decide(); with != without || !strings.Contains(without, "deny") {
		t.Errorf("without an organization %s, with one %s", without, with)
	}
}
