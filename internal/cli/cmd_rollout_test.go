// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rollout"
)

// The commands on a real folder with releases; the server answers the way the
// release that is live says.
func TestREQ_FIX011_RolloutCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the servers of this command run Linux")
	}
	t.Setenv("KESTIRO_HOME", t.TempDir())
	shop, dist := t.TempDir(), t.TempDir()
	put := func(dir, mode string) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "mode"), []byte(mode), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(shop, "releases", "v1"), "fine v1")
	if err := os.Symlink("releases/v1", filepath.Join(shop, "current")); err != nil {
		t.Fatal(err)
	}
	live := func() string {
		b, _ := os.ReadFile(filepath.Join(shop, "current", "mode"))
		return string(b)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if strings.HasPrefix(live(), "bad") {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	roll := func(args ...string) (string, string, int) {
		return scnRun(t, append([]string{"rollout", "servers", "--server", "local", "--folder", shop, "--from", dist, "--url", srv.URL, "--hold", "5s"}, args...)...)
	}
	last := func(out string) rollout.Record {
		var r rollout.Record
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return r
	}

	put(dist, "fine v2")
	if _, errOut, code := roll(); code != core.ExitUsage || !strings.Contains(errOut, "Nothing was changed") || live() != "fine v1" {
		t.Fatalf("without --yes: exit %d, %s live, %s", code, live(), errOut)
	}
	if _, errOut, code := scnRun(t, "guard", "kill", "--all", "--reason", "test"); code != 0 {
		t.Fatal(code, errOut)
	}
	if _, errOut, code := roll("--yes"); code != core.ExitRefused || !strings.Contains(errOut, "Stop agents") || live() != "fine v1" {
		t.Fatalf("while everything is stopped: exit %d, %s live, %s", code, live(), errOut)
	}
	t.Setenv("KESTIRO_HOME", t.TempDir()) // only a person at a terminal can lift a stop
	out, errOut, code := roll("--yes", "--release", "v2", "--json")
	if code != 0 || live() != "fine v2" {
		t.Fatalf("exit %d, %s live, %s", code, live(), errOut)
	}
	good := last(out)
	if good.Status != rollout.StatusDone || good.Old != "v1" || good.New != "v2" {
		t.Fatalf("%+v", good)
	}

	put(dist, "bad v3")
	out, errOut, code = roll("--yes", "--release", "v3", "--json")
	if r := last(out); code != core.ExitFindings || live() != "fine v2" || r.Status != rollout.StatusTakenBack || !strings.Contains(errOut, "500") {
		t.Fatalf("exit %d, %s live, %+v %s", code, live(), r, errOut)
	}
	if out, _, code := scnRun(t, "rollout", "list"); code != 0 || strings.Count(out, "rol_") != 2 {
		t.Errorf("exit %d: %s", code, out)
	}
	if out, _, code := scnRun(t, "rollout", "show", good.ID); code != 0 || !strings.Contains(out, "The new version is live") {
		t.Errorf("exit %d: %s", code, out)
	}
	if _, errOut, code := scnRun(t, "rollout", "undo", good.ID); code != core.ExitUsage || live() != "fine v2" {
		t.Errorf("undo without --yes: exit %d, %s", code, errOut)
	}
	if _, errOut, code := scnRun(t, "rollout", "undo", good.ID, "--yes"); code != 0 || live() != "fine v1" {
		t.Errorf("undo: exit %d, %s live, %s", code, live(), errOut)
	}
	if _, errOut, code := scnRun(t, "rollout", "undo", good.ID, "--yes"); code != core.ExitUsage || !strings.Contains(errOut, "already taken back") {
		t.Errorf("undo again: exit %d, %s", code, errOut)
	}
}

// Stop agents, pressed anywhere, reaches a rollout that is already running.
func TestREQ_FIX011_StopReachesARunningRollout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the servers of this command run Linux")
	}
	t.Setenv("KESTIRO_HOME", t.TempDir())
	shop, dist := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(shop, "releases", "v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("releases/v1", filepath.Join(shop, "current")); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	type result struct {
		errOut string
		code   int
	}
	done := make(chan result, 1)
	go func() {
		_, errOut, code := scnRun(t, "rollout", "servers", "--server", "local", "--folder", shop, "--from", dist, "--release", "v2", "--url", srv.URL, "--hold", "60s", "--yes")
		done <- result{errOut, code}
	}()
	live := func() string { l, _ := os.Readlink(filepath.Join(shop, "current")); return filepath.Base(l) }
	for i := 0; live() != "v2"; i++ {
		select {
		case r := <-done:
			t.Fatalf("it ended early: %+v", r)
		case <-time.After(50 * time.Millisecond):
		}
		if i > 400 {
			t.Fatal("the new version never went live")
		}
	}
	if _, errOut, code := scnRun(t, "guard", "kill", "--all", "--reason", "test"); code != 0 {
		t.Fatal(code, errOut)
	}
	pressed := time.Now()
	select {
	case r := <-done:
		if took := time.Since(pressed); took > time.Second || r.code != core.ExitRefused || !strings.Contains(r.errOut, "Stop agents") || live() != "v2" {
			t.Fatalf("after %s: %+v, %s live", took, r, live())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the rollout went on after Stop agents")
	}
}

func TestRolloutCommandMistakes(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	for _, k := range []string{"VERCEL_TOKEN", "HEROKU_API_KEY", "RENDER_API_KEY", "NETLIFY_AUTH_TOKEN", "CLOUDFLARE_API_TOKEN"} {
		t.Setenv(k, "")
	}
	for _, x := range []struct {
		want string
		args []string
	}{
		{"VERCEL_TOKEN", []string{"vercel", "shop", "--deployment", "dpl_1"}},
		{"HEROKU_API_KEY", []string{"heroku", "shop", "--slug", "s"}},
		{"{host}", []string{"servers", "--server", "a", "--server", "b", "--folder", "/srv/x", "--from", ".", "--url", "http://a"}},
		{"--url", []string{"servers", "--server", "a", "--folder", "/srv/x", "--from", ".", "--url", "a:80"}},
		{"--image", []string{"kubernetes", "web"}},
		{"steps", []string{"kubernetes", "web", "--image", "a:1", "--steps", "50,10"}},
	} {
		_, errOut, code := scnRun(t, append([]string{"rollout"}, append(x.args, "--yes")...)...)
		if code != core.ExitUsage || !strings.Contains(errOut, x.want) {
			t.Errorf("%v: exit %d, %s", x.args, code, errOut)
		}
	}
}
