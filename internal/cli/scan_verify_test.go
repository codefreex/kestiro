// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// svFiles is the Go shop plus a handler with a flaw the scanner finds.
func svFiles() map[string]string {
	f := vfyShopFiles()
	f["users.go"] = "package shop\n\nimport (\n\t\"database/sql\"\n\t\"fmt\"\n\t\"net/http\"\n)\n\n" +
		"func user(db *sql.DB, r *http.Request) (*sql.Rows, error) {\n\tid := r.URL.Query().Get(\"id\")\n" +
		"\treturn db.Query(fmt.Sprintf(\"SELECT * FROM users WHERE id = %s\", id))\n}\n"
	return f
}

func svSummary(t *testing.T, out string) (s struct {
	ScanID  string `json:"scan_id"`
	Status  string `json:"status"`
	Summary struct {
		Confirmed int `json:"confirmed"`
	} `json:"summary"`
	Verify *verify.AutoResult `json:"verify"`
}) {
	t.Helper()
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return s
}

func svProofs(m *verifytest.Model) int {
	n := 0
	for _, c := range m.Calls() {
		if strings.Contains(c.System, "verification engineer") {
			n++
		}
	}
	return n
}

// TestREQ_DET020_ScanConfirmsSeriousFindings: kestiro scan reproduces the
// serious findings by itself and shows them as Confirmed with a signed proof.
// The next scan does not pay for that again, and --verify=false skips it.
func TestREQ_DET020_ScanConfirmsSeriousFindings(t *testing.T) {
	c := vfyCLISetup(t, svFiles())
	rep := filepath.Join(t.TempDir(), "r.md")
	out, errOut, code := c.run(t, "--json", "scan", "--only", "code", "-o", rep, "--verify=false")
	if s := svSummary(t, out); code != 0 || s.Verify != nil || s.Summary.Confirmed != 0 || svProofs(c.fixer) != 0 {
		t.Fatalf("--verify=false: %d\n%s\n%s", code, out, errOut)
	}
	out, errOut, code = c.run(t, "--json", "scan", "--only", "code", "--format", "md", "-o", rep)
	s := svSummary(t, out)
	if code != 0 || s.Status != "complete" || s.Verify == nil || s.Verify.Confirmed != 1 || s.Summary.Confirmed != 1 || s.Verify.Stopped != "" {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	if it := s.Verify.Items[0]; it.Label != core.LabelVerified || it.Proof == "" {
		t.Fatalf("%+v", it)
	}
	if b, _ := os.ReadFile(rep); !strings.Contains(string(b), "Confirmed (proof attached):** 1") {
		t.Fatal("the report does not show the new label")
	}
	n := svProofs(c.fixer)
	out, _, code = c.run(t, "--json", "scan", "--only", "code", "--format", "md", "-o", rep)
	if s := svSummary(t, out); code != 0 || len(s.Verify.Items) != 0 || svProofs(c.fixer) != n {
		t.Fatalf("paid again: %d\n%s", code, out)
	}
}

type svNoDocker struct{ *verifytest.LocalRunner }

func (svNoDocker) Available(context.Context) error { return errors.New("Docker is not running") }

// TestREQ_DET020_ScanWithoutDockerOrModelStillFinishes: the scan is complete,
// exits 0 and says what to do next.
func TestREQ_DET020_ScanWithoutDockerOrModelStillFinishes(t *testing.T) {
	c := vfyCLISetup(t, svFiles())
	vfySandboxRunners = func() []sandbox.Runner { return []sandbox.Runner{svNoDocker{c.runner}} }
	_, errOut, code := c.run(t, "scan", "--only", "code")
	if code != 0 || !strings.Contains(errOut, "Not reproduced yet: KST-1") || !strings.Contains(errOut, "Start Docker") || !strings.Contains(errOut, "kestiro scan --resume scn_") {
		t.Fatalf("%d\n%s", code, errOut)
	}
	if svProofs(c.fixer) != 0 {
		t.Fatal("a model was paid although nothing could run")
	}
	if err := os.WriteFile(c.cfg, []byte("keys:\n  backend: file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, errOut, code = c.run(t, "scan", "--only", "code")
	if code != 0 || !strings.Contains(errOut, "kestiro models connect") {
		t.Fatalf("%d\n%s", code, errOut)
	}
}

// svStops presses Ctrl+C when run number n starts.
type svStops struct {
	*verifytest.LocalRunner
	n    *int
	at   int
	stop func()
}

func (r svStops) Run(ctx context.Context, s sandbox.Spec) (sandbox.Result, error) {
	if *r.n++; *r.n == r.at {
		r.stop()
		return sandbox.Result{}, context.Canceled
	}
	return r.LocalRunner.Run(ctx, s)
}

// TestREQ_INT009_VerifyCommandResumes: Ctrl+C during the first of two checks;
// kestiro verify --resume finishes both and pays the model once for each.
func TestREQ_INT009_VerifyCommandResumes(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	second := vfyXSS()
	second.RuleID, second.CWE, second.Location.StartLine, second.Title = "code/other", "CWE-116", 4, "Second"
	ids := c.seed(t, vfyXSS(), second)
	if ids[0] == ids[1] {
		t.Fatal("the two findings were merged")
	}
	ctx, stop := context.WithCancel(context.Background())
	n := 0
	vfySandboxRunners = func() []sandbox.Runner {
		return []sandbox.Runner{svStops{LocalRunner: c.runner, n: &n, at: 1, stop: stop}}
	}
	out, errOut, code := svRunCtx(ctx, t, c, "verify", ids[0], ids[1])
	if code != core.ExitPartial || !strings.Contains(errOut, "kestiro verify --resume") {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	out, errOut, code = c.run(t, "verify", "--resume")
	if code != 0 || !strings.Contains(out, ids[0]+"  Confirmed") || !strings.Contains(out, ids[1]+"  Confirmed") {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	if got := svProofs(c.fixer) + svProofs(c.checker); got != 2 {
		t.Fatalf("the model was paid %d times for 2 findings", got)
	}
	if out, _, code := c.run(t, "verify", "--resume"); code != 0 || !strings.Contains(out, "Nothing to continue") {
		t.Fatalf("%d %s", code, out)
	}
}

// TestREQ_INT009_ScanResumeContinuesReproducing: Ctrl+C while a scan
// reproduces its findings; --resume picks up the finding that was running.
func TestREQ_INT009_ScanResumeContinuesReproducing(t *testing.T) {
	c := vfyCLISetup(t, svFiles())
	ctx, stop := context.WithCancel(context.Background())
	n := 0
	vfySandboxRunners = func() []sandbox.Runner {
		return []sandbox.Runner{svStops{LocalRunner: c.runner, n: &n, at: 1, stop: stop}}
	}
	rep := filepath.Join(t.TempDir(), "r.md")
	out, errOut, code := svRunCtx(ctx, t, c, "--json", "scan", "--only", "code", "--format", "md", "-o", rep)
	s := svSummary(t, out)
	if code != core.ExitPartial || s.Verify == nil || s.Verify.Stopped != verify.StoppedInterrupted || len(s.Verify.Left) != 1 {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	out, errOut, code = c.run(t, "--json", "scan", "--only", "code", "-o", rep, "--resume", s.ScanID)
	if s = svSummary(t, out); code != 0 || s.Verify.Confirmed != 1 {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	if got := svProofs(c.fixer) + svProofs(c.checker); got != 1 {
		t.Fatalf("the model was paid %d times", got)
	}
}

// svRunCtx is run with a context the test can cancel.
func svRunCtx(ctx context.Context, t *testing.T, c *vfyCLI, args ...string) (string, string, int) {
	t.Helper()
	var out, errb strings.Builder
	app := &App{Out: &out, Err: &errb}
	root := Root(app)
	root.SetArgs(append([]string{"--project", c.project, "--config", c.cfg}, args...))
	root.SetOut(&out)
	root.SetErr(&errb)
	root.SetIn(strings.NewReader(""))
	err := root.ExecuteContext(ctx)
	app.Close()
	if err != nil {
		errb.WriteString(err.Error()) // the program prints it last
	}
	return out.String(), errb.String(), core.CodeOf(err)
}

// TestVerifyCheckSettingsAndRegistries: the commands that the error messages
// of kestiro verify point to.
func TestVerifyCheckSettingsAndRegistries(t *testing.T) {
	c := vfyCLISetup(t, vfyShopFiles())
	out, errOut, code := c.run(t, "verify", "check")
	if code != 0 || !strings.Contains(out, "Tests:     passed") || !strings.Contains(out, "network off") {
		t.Fatalf("check: %d\n%s\n%s", code, out, errOut)
	}
	if out, _, code = c.run(t, "verify", "check", "--", "go", "test", "-run", "TestNoSuch", "./missing"); code != core.ExitPartial || !strings.Contains(out, "failed") {
		t.Fatalf("failing tests: %d\n%s", code, out)
	}
	if out, _, code = c.run(t, "verify", "settings", "--system-package", "libpq-dev", "--memory", "4096", "--install-minutes", "60"); code != 0 || !strings.Contains(out, "libpq-dev") || !strings.Contains(out, "4096 MB") {
		t.Fatalf("settings: %d\n%s", code, out)
	}
	if out, _, _ = c.run(t, "verify", "settings"); !strings.Contains(out, "60 minutes") {
		t.Fatalf("settings were not kept:\n%s", out)
	}
	if _, _, code = c.run(t, "verify", "settings", "--system-package", "x; rm -rf /"); code != core.ExitUsage {
		t.Fatalf("a bad package name: %d", code)
	}
	if _, _, code = c.run(t, "verify", "settings", "--image", "bad image;"); code != core.ExitUsage {
		t.Fatalf("a bad image name: %d", code)
	}
	if _, errOut, code = c.run(t, "verify"); code != core.ExitUsage || !strings.Contains(errOut, "kestiro findings list") {
		t.Fatalf("no finding named: %d %s", code, errOut)
	}
	if out, _, _ = c.run(t, "verify", "settings", "--clear"); strings.Contains(out, "libpq-dev") {
		t.Fatalf("not cleared:\n%s", out)
	}
	if out, _, code = c.run(t, "verify", "registry", "add", "npm.corp.example", "--private", "--token-env", "CORP_TOKEN"); code != 0 || !strings.Contains(out, "$CORP_TOKEN") {
		t.Fatalf("registry add: %d\n%s", code, out)
	}
	if _, _, code = c.run(t, "verify", "registry", "add", "https://user:secret@x.example/"); code != core.ExitUsage {
		t.Fatalf("a password in the address: %d", code)
	}
	if out, _, code = c.run(t, "verify", "registry", "remove", "npm.corp.example"); code != 0 || !strings.Contains(out, "Removed") {
		t.Fatalf("registry remove: %d\n%s", code, out)
	}
	if out, _, _ = c.run(t, "verify", "registry", "list"); !strings.Contains(out, "No registries added") {
		t.Fatalf("registry list:\n%s", out)
	}
}

// TestScanSaysHowToContinueBeforeItStarts: after a power cut nobody can.
func TestScanSaysHowToContinueBeforeItStarts(t *testing.T) {
	c := vfyCLISetup(t, svFiles())
	var before string
	var errb strings.Builder
	vfySandboxRunners = func() []sandbox.Runner { return []sandbox.Runner{svFirst{c.runner, func() { before = errb.String() }}} }
	app := &App{Out: &strings.Builder{}, Err: &errb}
	root := Root(app)
	root.SetArgs([]string{"--project", c.project, "--config", c.cfg, "scan", "--only", "code", "--format", "md", "-o", filepath.Join(t.TempDir(), "r.md")})
	err := root.ExecuteContext(context.Background())
	app.Close()
	if err != nil || !strings.Contains(before, "If this is interrupted, continue with kestiro scan --resume scn_") {
		t.Fatalf("%v\nbefore the first test ran: %q\n%s", err, before, errb.String())
	}
}

type svFirst struct {
	*verifytest.LocalRunner
	started func()
}

func (r svFirst) Run(ctx context.Context, s sandbox.Spec) (sandbox.Result, error) {
	r.started()
	return r.LocalRunner.Run(ctx, s)
}
