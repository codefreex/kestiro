// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuf is a buffer that a running command writes and the test reads.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// startCommand runs a command until the test ends.
func startCommand(t *testing.T, project string, args ...string) *syncBuf {
	t.Helper()
	out := &syncBuf{}
	app := &App{Out: out, Err: out}
	root := Root(app)
	root.SetArgs(append([]string{"--project", project}, args...))
	root.SetOut(out)
	root.SetErr(out)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		err := root.ExecuteContext(ctx)
		app.Close() // before done, or the database is still open when the folder goes
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil && ctx.Err() == nil {
				t.Errorf("%v: %v", args, err)
			}
		case <-time.After(20 * time.Second):
			t.Errorf("%v did not stop", args)
		}
		if t.Failed() {
			t.Logf("%v printed:\n%s", args, out)
		}
	})
	return out
}

func eventually(t *testing.T, what string, ok func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > 20*time.Second {
			t.Fatalf("%s did not happen", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return time.Since(start)
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

// TestREQ_MON003_IRD003_CommandsDriveARunningApp goes the customer's way:
// connect an app, run the receiver, start the app with the library, attack
// it, and switch modes and Stop agents while it runs.
func TestREQ_MON003_IRD003_CommandsDriveARunningApp(t *testing.T) {
	sdk, _ := filepath.Abs("../../../sdks/node")
	if _, err := os.Stat(sdk); err != nil {
		t.Skip("the libraries are not next to this module")
	}
	if exec.Command("node", "--version").Run() != nil {
		t.Skip("Node.js is not installed")
	}
	project := grdSetupProject(t)
	run := func(args ...string) string {
		t.Helper()
		out, errOut, code := fndRun(t, project, args...)
		if code != 0 {
			t.Fatalf("%v: %d %s %s", args, code, out, errOut)
		}
		return out
	}
	recv := freePort(t)
	var added struct {
		Env map[string]string `json:"env"`
	}
	if err := json.Unmarshal([]byte(run("runtime", "apps", "add", "shop", "--language", "node", "--receiver-url", "http://127.0.0.1:"+recv, "--json")), &added); err != nil {
		t.Fatal(err)
	}
	rec := startCommand(t, project, "runtime", "receiver", "--listen", "127.0.0.1:"+recv)
	eventually(t, "the receiver", func() bool { return strings.Contains(rec.String(), "can reach Kestiro") })

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("fine"), 0o600)
	os.WriteFile(filepath.Join(dir, "app.js"), []byte(`
const http = require('http'), fs = require('fs'), path = require('path');
http.createServer((q, s) => {
  const f = new URL(q.url, 'http://x').searchParams.get('f');
  let b; try { b = fs.readFileSync(path.join(__dirname, f)); } catch (e) { if (e.code !== 'ENOENT') throw e; s.statusCode = 404; }
  s.end(b);
}).listen(process.env.PORT, '127.0.0.1');`), 0o600)
	port := freePort(t)
	var appOut syncBuf
	c := exec.Command("node", "--require", filepath.Join(sdk, "register.js"), filepath.Join(dir, "app.js"))
	c.Env = append(os.Environ(), "PORT="+port)
	for k, v := range added.Env {
		c.Env = append(c.Env, k+"="+v)
	}
	c.Stdout, c.Stderr = &appOut, &appOut
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		c.Process.Kill()
		c.Wait()
		if t.Failed() {
			t.Log(appOut.String())
		}
	}()
	get := func(f, agent string) int {
		r, _ := http.NewRequest("GET", "http://127.0.0.1:"+port+"/read?f="+f, nil)
		if agent != "" {
			r.Header.Set("X-Kestiro-Agent-Id", agent)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			return 0
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res.StatusCode
	}
	const attack = "../../../../../../../../etc/hosts-kestiro"
	eventually(t, "the app", func() bool { return get("ok.txt", "") == 200 })
	eventually(t, "the first settings", func() bool {
		return strings.Contains(run("runtime", "apps", "--json"), `"running": true`) || strings.Contains(run("runtime", "apps", "--json"), `"running":true`)
	})
	if s := get(attack, ""); s != 404 {
		t.Fatalf("watch-only answered %d", s)
	}
	eventually(t, "the recorded attack on screen", func() bool { return strings.Contains(rec.String(), "/read") })

	// One kind of call on one route.
	run("runtime", "mode", "block", "--call", "file", "--route", "/read")
	if d := eventually(t, "the block", func() bool { return get(attack, "") == 403 }); d > 3*time.Second {
		t.Fatalf("the change took %s", d)
	}
	if get("ok.txt", "") != 200 {
		t.Fatal("a normal request was refused")
	}
	// Less protection needs a person: a program without a terminal is refused.
	refused := func(args ...string) {
		t.Helper()
		if _, errOut, code := fndRun(t, project, args...); code == 0 || !strings.Contains(errOut, "a person has to confirm it") {
			t.Fatalf("%v: %d %s", args, code, errOut)
		}
	}
	refused("runtime", "mode", "--clear", "--call", "file", "--route", "/read")
	refused("runtime", "mode", "monitor", "--call", "file", "--route", "/read")
	refused("runtime", "layers", "set", "app", "--when-away", "monitor")
	refused("runtime", "layers", "set", "packages", "monitor")
	if get(attack, "") != 403 {
		t.Fatal("a refused change took effect")
	}
	person := func(args ...string) {
		t.Helper()
		old := grdInteractive
		grdInteractive = func() bool { return true }
		defer func() { grdInteractive = old }()
		run(args...)
	}
	typePassphrase(t)
	person("runtime", "mode", "--clear", "--call", "file", "--route", "/read")
	eventually(t, "watch-only again", func() bool { return get(attack, "") == 404 })
	// The whole layer, then only this app.
	run("runtime", "layers", "set", "app", "block")
	eventually(t, "the layer's block mode", func() bool { return get(attack, "") == 403 })
	refused("runtime", "apps", "mode", "shop", "monitor")
	person("runtime", "apps", "mode", "shop", "monitor")
	eventually(t, "the app's own mode", func() bool { return get(attack, "") == 404 })
	if out := run("runtime", "layers"); !strings.Contains(out, "shop") || !strings.Contains(out, "Block") {
		t.Fatalf("layers:\n%s", out)
	}
	// The same for one block rule.
	var rule struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(run("runtime", "rules", "add", "--route", "/old", "--attack", "sqli", "--json")), &rule); err != nil || rule.ID == "" {
		t.Fatalf("rule: %v %+v", err, rule)
	}
	refused("runtime", "rules", "mode", rule.ID, "monitor")
	refused("runtime", "rules", "remove", rule.ID)
	person("runtime", "rules", "mode", rule.ID, "monitor")
	run("runtime", "rules", "remove", rule.ID) // it only watched
	// Stop agents, from another process's point of view.
	run("guard", "kill", "--agent", "agt_9", "--reason", "test")
	if d := eventually(t, "the agent to stop", func() bool { return get("ok.txt", "agt_9") == 403 }); d > time.Second {
		t.Fatalf("stopping took %s", d)
	}
	if get("ok.txt", "") != 200 {
		t.Fatal("people must go on working")
	}
	if out := run("runtime", "apps", "remove", "shop"); !strings.Contains(out, "Disconnected") {
		t.Fatal(out)
	}
	if get("ok.txt", "") != 200 {
		t.Fatal("a disconnected app must go on running")
	}
}

func grdSetupProject(t *testing.T) string {
	t.Helper()
	t.Setenv("KESTIRO_HOME", t.TempDir())
	return t.TempDir()
}

// TestREQ_MON006_CommandsTakeInLiveLogs sends live traffic logs both ways a
// customer can: over the network and from a growing file.
func TestREQ_MON006_CommandsTakeInLiveLogs(t *testing.T) {
	project := grdSetupProject(t)
	out, errOut, code := fndRun(t, project, "runtime", "logs", "connect", "web", "--json")
	if code != 0 {
		t.Fatal(errOut)
	}
	var made struct{ Key string }
	if err := json.Unmarshal([]byte(out), &made); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	rec := startCommand(t, project, "runtime", "receiver", "--listen", "127.0.0.1:"+port)
	eventually(t, "the receiver", func() bool { return strings.Contains(rec.String(), "can reach Kestiro") })
	lines := func(ip string) string {
		var b strings.Builder
		for i := range 12 {
			fmt.Fprintf(&b, "%s - - [%s] \"POST /login HTTP/1.1\" 401 12 \"-\" \"python-requests/2\"\n", ip, time.Now().Add(time.Duration(i)*time.Second).Format("02/Jan/2006:15:04:05 -0700"))
		}
		return b.String()
	}
	r, _ := http.NewRequest("POST", "http://127.0.0.1:"+port+"/v1/lines", strings.NewReader(lines("198.51.100.60")))
	r.Header.Set("X-Kestiro-Key", made.Key)
	res, err := http.DefaultClient.Do(r)
	if err != nil || res.StatusCode != 200 {
		t.Fatal(res, err)
	}
	res.Body.Close()
	eventually(t, "the detection from the network", func() bool { return strings.Contains(rec.String(), "198.51.100.60") })

	path := filepath.Join(t.TempDir(), "access.log")
	os.WriteFile(path, nil, 0o600)
	fol := startCommand(t, project, "runtime", "logs", path, "--follow")
	eventually(t, "the follower", func() bool { return strings.Contains(fol.String(), "Watching") })
	time.Sleep(500 * time.Millisecond)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(lines("198.51.100.61"))
	f.Close()
	eventually(t, "the detection from the file", func() bool { return strings.Contains(fol.String(), "198.51.100.61") })

	if _, errOut, code := fndRun(t, project, "runtime", "receiver", "--listen", "0.0.0.0:0"); code != 2 || !strings.Contains(errOut, "TLS") {
		t.Fatalf("plain HTTP for other computers: %d %s", code, errOut)
	}
}
