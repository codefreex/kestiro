// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/update"
	"github.com/codefreex/kestiro/pkg/usage"
)

// relRun runs one command like main does, usage data included.
func relRun(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errb bytes.Buffer
	app := &App{Out: &out, Err: &errb}
	root := Root(app)
	root.SetOut(&out)
	root.SetErr(&errb)
	root.SetArgs(args)
	started := time.Now()
	cmd, err := root.ExecuteC()
	app.Close()
	RecordUsage(app, cmd, core.CodeOf(err), time.Since(started))
	if err != nil {
		errb.WriteString(err.Error())
	}
	return out.String(), errb.String(), core.CodeOf(err)
}

// relSetup gives a private home folder with two coding agents, a Kestiro
// folder, an installed program file and an in-memory keychain.
func relSetup(t *testing.T) (home, exe string) {
	t.Helper()
	keyring.MockInit()
	home = t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(k, home)
	}
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("KESTIRO_HOME", filepath.Join(home, ".kestiro"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv(usage.EnvDoNotTrack, "")
	t.Chdir(home)
	bin := filepath.Join(home, "bin")
	// Work that an earlier test left running may still look for Docker, and
	// Docker Desktop then writes its log into this home folder.
	t.Setenv("PATH", bin)
	exe = filepath.Join(bin, update.BinaryName(runtime.GOOS))
	for p, body := range map[string]string{
		filepath.Join(home, ".claude", "settings.json"): "{\n  \"model\": \"opus\",\n\t\"permissions\": {\"allow\": [ \"Bash(ls)\" ]}\n}",
		filepath.Join(home, ".cursor", "mcp.json"):      "{\"mcpServers\":{}}\r\n",
		exe: "program",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old, oldHook := uninstallExe, mcpHookExe
	uninstallExe = func() (string, error) { return exe, nil }
	mcpHookExe = uninstallExe
	t.Cleanup(func() { uninstallExe, mcpHookExe = old, oldHook })
	return home, exe
}

func snapshot(t *testing.T, root string, skip ...string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		for _, s := range skip {
			if rel == s {
				return filepath.SkipDir
			}
		}
		if !d.IsDir() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			got[filepath.ToSlash(rel)] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestREQ_GAP054_UninstallRestoresAgentSettingsByteForByte(t *testing.T) {
	home, exe := relSetup(t)
	before := snapshot(t, home, ".kestiro", "bin")
	if _, errs, code := relRun(t, "guard", "hooks", "install", "--yes"); code != 0 {
		t.Fatalf("install hooks: %d %s", code, errs)
	}
	settings := filepath.Join(home, ".claude", "settings.json")
	if b, _ := os.ReadFile(settings); !strings.Contains(string(b), "guard hook") {
		t.Fatalf("the hook was not installed: %s", b)
	}

	out, errs, code := relRun(t, "uninstall", "--dry-run", "--json")
	var rep uninstallReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != 0 || !rep.DryRun {
		t.Fatalf("dry run: %d %v %s %s", code, err, out, errs)
	}
	if b, _ := os.ReadFile(settings); !strings.Contains(string(b), "guard hook") {
		t.Fatal("--dry-run removed the hook")
	}
	if _, err := os.Stat(exe); err != nil {
		t.Fatal("--dry-run removed the program")
	}

	// Without a yes nothing happens.
	if _, _, code := relRun(t, "uninstall"); code != core.ExitRefused {
		t.Fatalf("uninstall without a yes: exit %d", code)
	}
	if out, errs, code = relRun(t, "uninstall", "--yes"); code != 0 {
		t.Fatalf("uninstall: %d %s %s", code, out, errs)
	}
	after := snapshot(t, home, ".kestiro", "bin")
	for p, want := range before {
		if after[p] != want {
			t.Errorf("%s is not as it was:\n%q\nwant\n%q", p, after[p], want)
		}
		delete(after, p)
	}
	for p := range after {
		t.Errorf("left behind: %s", p)
	}
	if _, err := os.Stat(exe); !os.IsNotExist(err) {
		t.Error("the program is still there")
	}
	if _, err := os.Stat(filepath.Join(home, ".kestiro")); err != nil {
		t.Error("the data was deleted without --delete-data")
	}
	if !strings.Contains(out, "--delete-data") {
		t.Errorf("the person is not told how to delete the data:\n%s", out)
	}
}

func TestREQ_GAP054_DeleteDataRemovesKeysAndFolder(t *testing.T) {
	home, _ := relSetup(t)
	if err := keyring.Set("kestiro", "openrouter", "test-value"); err != nil {
		t.Fatal(err)
	}
	if _, errs, code := relRun(t, "findings", "list"); code != 0 { // makes the database
		t.Fatalf("findings list: %s", errs)
	}
	out, errs, code := relRun(t, "uninstall", "--delete-data", "--yes")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(home, ".kestiro")); !os.IsNotExist(err) {
		t.Error("the Kestiro folder is still there")
	}
	if _, err := keyring.Get("kestiro", "openrouter"); err != keyring.ErrNotFound {
		t.Errorf("the stored key is still there: %v", err)
	}
}

func TestDeleteDataRefusesAFolderThatIsNotKestiros(t *testing.T) {
	home, _ := relSetup(t)
	other := filepath.Join(home, "documents")
	_ = os.MkdirAll(other, 0o755)
	_ = os.WriteFile(filepath.Join(other, "thesis.docx"), []byte("x"), 0o644)
	t.Setenv("KESTIRO_HOME", other)
	if _, _, code := relRun(t, "uninstall", "--delete-data", "--keep-program", "--yes"); code == 0 {
		t.Error("deleting a folder with other files was reported as done")
	}
	if _, err := os.Stat(filepath.Join(other, "thesis.docx")); err != nil {
		t.Fatal("someone's document was deleted")
	}
}

func TestREQ_CLI004_UsageDataIsOffUntilAPersonTurnsItOn(t *testing.T) {
	relSetup(t)
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, string(b))
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	t.Setenv(usage.EnvURL, srv.URL)

	secret := "super-secret-project"
	for _, args := range [][]string{{"version"}, {"findings", "list"}, {"schema", secret}, {"usage-data"}} {
		relRun(t, args...)
	}
	if len(got) != 0 {
		t.Fatalf("sent while off: %v", got)
	}
	out, _, _ := relRun(t, "usage-data", "show", "--json")
	var st usageStatus
	if err := json.Unmarshal([]byte(out), &st); err != nil || st.On || st.Example == nil || st.WouldSend != nil {
		t.Fatalf("status while off: %s", out)
	}

	// `config set telemetry on` is the same switch and says what is sent.
	out, errs, code := relRun(t, "config", "set", "telemetry", "on")
	if code != 0 || !strings.Contains(out, `"install_id"`) || !strings.Contains(out, "Never sent") {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if len(got) != 0 {
		t.Fatalf("sent on the day it was turned on: %v", got)
	}
	// A day later.
	home, _ := os.UserHomeDir()
	p := filepath.Join(home, ".kestiro", "usage-data.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	_ = json.Unmarshal(b, &state)
	state["last_try"] = time.Now().Add(-25 * time.Hour)
	b, _ = json.Marshal(state)
	_ = os.WriteFile(p, b, 0o600)
	relRun(t, "schema", secret)
	if len(got) != 1 || !strings.Contains(got[0], `"command":"schema"`) || strings.Contains(got[0], secret) {
		t.Fatalf("after turning it on: %v", got)
	}
	relRun(t, "version")
	out, _, _ = relRun(t, "usage-data", "show", "--json")
	if err := json.Unmarshal([]byte(out), &st); err != nil || !st.On || len(st.WouldSend.Events) != 1 || st.WouldSend.Events[0].Command != "version" {
		t.Fatalf("status while on: %s", out)
	}
	relRun(t, "version", "--offline")
	relRun(t, "usage-data", "off")
	relRun(t, "version")
	if len(got) != 1 {
		t.Fatalf("sent after turning it off or offline: %v", got[1:])
	}
}

func TestREQ_CLI006_NoUpdateNeverContactsTheServer(t *testing.T) {
	relSetup(t)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; http.NotFound(w, r) }))
	defer srv.Close()
	t.Setenv("KESTIRO_UPDATE_URL", srv.URL)
	for _, args := range [][]string{{"update", "--check", "--no-update"}, {"update", "--no-update", "--yes"}, {"update", "--check", "--offline"}} {
		relRun(t, args...)
	}
	if hits != 0 {
		t.Fatalf("%d requests were made", hits)
	}
}

// TestUninstallKeepsAPathFolderWithOtherPrograms: a person may have put
// kestiro next to their own tools; those must stay in PATH.
func TestUninstallKeepsAPathFolderWithOtherPrograms(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "kestiro-removed-12.exe"), nil, 0o644)
	if holdsOtherFiles(dir) || holdsOtherFiles(filepath.Join(dir, "gone")) {
		t.Error("a folder with only Kestiro's files stays in PATH")
	}
	_ = os.WriteFile(filepath.Join(dir, "terraform.exe"), nil, 0o644)
	if !holdsOtherFiles(dir) {
		t.Error("a folder with other programs would be taken out of PATH")
	}
}
