// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/rotate"
	"github.com/codefreex/kestiro/pkg/store"
)

// rotGitHubLab is a GitHub stand-in that knows which tokens are live.
func rotGitHubLab(t *testing.T, live ...string) (*httptest.Server, *[]string) {
	var mu sync.Mutex
	alive := map[string]bool{}
	for _, l := range live {
		alive[l] = true
	}
	var hits []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		hits = append(hits, r.URL.Path)
		switch r.URL.Path {
		case "/user":
			if alive[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
				io.WriteString(w, `{"login":"octo"}`)
				return
			}
			w.WriteHeader(401)
		case "/credentials/revoke":
			var in struct{ Credentials []string }
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &in)
			for _, c := range in.Credentials {
				alive[c] = false
			}
			w.WriteHeader(202)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(s.Close)
	return s, &hits
}

// TestREQ_FIX017_RotateCommandNeedsApproval: kestiro rotate makes no change
// without a person's approval; a dry run sends nothing; with an approved
// request the token is replaced in the app's .env, the old one is revoked,
// GitHub rejects it and the finding is marked fixed.
func TestREQ_FIX017_RotateCommandNeedsApproval(t *testing.T) {
	oldTok := "ghp_" + strings.Repeat("o", 32) + "0ld1"
	newTok := "ghp_" + strings.Repeat("n", 32) + "n3w1"
	c := vfyCLISetup(t, map[string]string{"config/settings.yml": "github_token: " + oldTok + "\n", ".gitignore": ".env\n"})
	envFile := filepath.Join(c.project, ".env")
	if err := os.WriteFile(envFile, []byte("GITHUB_TOKEN="+oldTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lab, hits := rotGitHubLab(t, oldTok, newTok)
	old := vfyRotateOptions
	vfyRotateOptions = func() rotate.Options { return rotate.Options{Endpoints: rotate.Endpoints{GitHub: lab.URL}} }
	t.Cleanup(func() { vfyRotateOptions = old })
	in := findings.Input{}
	in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "secrets", "secrets/github-token", "GitHub token in settings", core.SevCritical, core.LabelLikely
	in.Location = core.Location{File: "config/settings.yml", StartLine: 1}
	ids := c.seed(t, in)
	t.Setenv("NEW_GITHUB_TOKEN", newTok)

	// Dry run: plan only, no request to GitHub.
	out, errOut, code := c.run(t, "rotate", ids[0], "--dry-run", "--store", "file:.env", "--new-from-env", "NEW_GITHUB_TOKEN")
	if code != 0 || !strings.Contains(out, "Plan only") || len(*hits) != 0 {
		t.Fatalf("dry run: exit %d hits %v\n%s\n%s", code, *hits, out, errOut)
	}
	// Writing the replacement into a committed file is refused.
	_, errOut, code = c.run(t, "rotate", ids[0], "--store", "file:config/settings.yml", "--new-from-env", "NEW_GITHUB_TOKEN")
	if code != core.ExitRefused || !strings.Contains(errOut, "committed to Git") {
		t.Fatalf("tracked store: exit %d %s", code, errOut)
	}
	// --approve outside an interactive terminal is refused.
	oldI := grdInteractive
	grdInteractive = func() bool { return false }
	t.Cleanup(func() { grdInteractive = oldI })
	_, errOut, code = c.run(t, "rotate", ids[0], "--store", "file:.env", "--new-from-env", "NEW_GITHUB_TOKEN", "--approve")
	if code != core.ExitRefused || !strings.Contains(errOut, "interactive terminal") {
		t.Fatalf("approve in agent: exit %d %s", code, errOut)
	}
	// Without approval: a request is made and nothing changes.
	out, _, code = c.run(t, "rotate", ids[0], "--store", "file:.env", "--new-from-env", "NEW_GITHUB_TOKEN")
	if code != core.ExitRefused || !strings.Contains(out, "Waiting for approval") {
		t.Fatalf("no approval: exit %d\n%s", code, out)
	}
	m := regexp.MustCompile(`approve (\S+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no request id in:\n%s", out)
	}
	if b, _ := os.ReadFile(envFile); !strings.Contains(string(b), oldTok) {
		t.Fatal(".env changed without approval")
	}
	for _, h := range *hits {
		if h == "/credentials/revoke" {
			t.Fatal("revoked without approval")
		}
	}
	// A person approves; the command runs with the approval.
	db, err := store.OpenDefault(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	approvalstest.Approve(t, approvals.New(db, approvals.Options{}), m[1], "ana")
	db.Close()
	out, errOut, code = c.run(t, "rotate", ids[0], "--store", "file:.env", "--new-from-env", "NEW_GITHUB_TOKEN", "--approval", m[1])
	if code != 0 {
		t.Fatalf("approved run: exit %d\n%s\n%s", code, out, errOut)
	}
	t.Log("\n" + out)
	if !strings.Contains(out, "Rotated") || !strings.Contains(out, "Approved by: ana") {
		t.Fatalf("output:\n%s", out)
	}
	if b, _ := os.ReadFile(envFile); string(b) != "GITHUB_TOKEN="+newTok+"\n" {
		t.Fatalf(".env = %q", b)
	}
	if strings.Contains(out+errOut, strings.Repeat("o", 32)) || strings.Contains(out+errOut, strings.Repeat("n", 32)) {
		t.Fatal("a token was printed")
	}
	show, _, _ := fndRun(t, c.project, "findings", "show", ids[0])
	if !strings.Contains(show, "Fixed") {
		t.Errorf("finding not fixed:\n%s", show)
	}
	// The approval cannot be used twice.
	_, _, code = c.run(t, "rotate", ids[0], "--store", "file:.env", "--new-from-env", "NEW_GITHUB_TOKEN", "--approval", m[1])
	if code != core.ExitRefused && code != core.ExitUsage {
		t.Fatalf("reused approval: exit %d", code)
	}
}

func TestRotateCommandRejectsNonSecrets(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	ids := c.seed(t, vfyXSS())
	if _, _, code := c.run(t, "rotate", ids[0], "--dry-run"); code != core.ExitUsage {
		t.Fatalf("exit %d", code)
	}
}
