// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Regression tests for problems found in review.

// TestRunReportsBrokenConfigWithPlaceholder: when the configs for
// {mcp_config} cannot be merged, Run must fail with the reason instead of
// returning no error and never starting the agent.
func TestRunReportsBrokenConfigWithPlaceholder(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{})
	dir := t.TempDir()
	bad := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(bad, []byte(`{"mcpServers": {`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), RunOptions{Gateway: env.gw, Identity: Identity{Agent: "claude-code"}, Exe: "kestiro",
		Configs: []string{bad}, Command: []string{filepath.Join(dir, "agent"), "--mcp-config", MCPConfigPlaceholder},
		JournalDir: filepath.Join(dir, "run"), Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard})
	if err == nil {
		t.Fatalf("Run returned no error for a config it could not merge (exit code %d)", res.ExitCode)
	}
	if !strings.Contains(err.Error(), "routed MCP config") || !strings.Contains(err.Error(), "broken.json") {
		t.Fatalf("error does not say what failed: %v", err)
	}
}

// TestStoreAuthCacheStaysBounded: made-up secrets must not grow the
// answer cache without limit (anyone who can reach the gateway can send
// them).
func TestStoreAuthCacheStaysBounded(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{})
	a := &StoreAuth{Tokens: NewTokenStore(env.db), CacheFor: time.Hour}
	ctx := context.Background()
	for i := 0; i < maxAuthCache*2+10; i++ {
		if _, ok := a.Authenticate(ctx, fmt.Sprintf("kgt_made_up_%d", i)); ok {
			t.Fatal("made-up secret accepted")
		}
	}
	a.mu.Lock()
	n := len(a.cache)
	a.mu.Unlock()
	if n > maxAuthCache {
		t.Fatalf("cache holds %d answers, limit %d", n, maxAuthCache)
	}
	// Real tokens still work after the cache was cleared.
	_, secret, err := NewTokenStore(env.db).Create(ctx, "bot", "", "", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := a.Authenticate(ctx, secret); !ok || id.Agent != "bot" {
		t.Fatalf("real token refused: %+v %v", id, ok)
	}
}

// TestStdioProxyOwnRequestIDsUnguessable: the ids of the proxy's own
// requests to the server carry a random part, so an agent request with an
// id like "kestiro-1" gets its own answer and cannot take one meant for
// the proxy.
func TestStdioProxyOwnRequestIDsUnguessable(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{})
	f := &fakeServer{}
	f.setTools(defaultTools()...)
	a1, _, p1 := startProxy(t, env.gw, bot, "docs", f)
	a1.initialize()
	a1.request("tools/list", nil)
	a2, _, p2 := startProxy(t, env.gw, bot, "docs2", f)
	a2.initialize()
	a2.request("tools/list", nil)
	if p1.idPrefix == p2.idPrefix || len(p1.idPrefix) <= len("kestiro-") {
		t.Fatalf("request ids are guessable: %q %q", p1.idPrefix, p2.idPrefix)
	}
	if _, err := a1.w.Write([]byte(`{"jsonrpc":"2.0","id":"kestiro-1","method":"ping"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-a1.other:
		if string(m.ID) != `"kestiro-1"` || m.Error != nil {
			t.Fatalf("agent request answered with %+v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the agent's own request got no answer")
	}
}

// TestStdioProxySpawnRefusedAfterShutdown: once Run waits for its
// goroutines no new one is added (WaitGroup.Add must not race Wait).
func TestStdioProxySpawnRefusedAfterShutdown(t *testing.T) {
	p := &StdioProxy{}
	ran := make(chan struct{})
	if !p.spawn(func() { close(ran) }) {
		t.Fatal("spawn refused before shutdown")
	}
	<-ran
	p.stopSpawning()
	if p.spawn(func() { t.Error("ran after shutdown") }) {
		t.Fatal("spawn accepted after shutdown")
	}
	p.wg.Wait()
}

// TestJournalSwapWritesThroughSymlink: a config that is a symbolic link
// (dotfiles) keeps the link; the target file is swapped and restored.
func TestJournalSwapWritesThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "dotfiles", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := []byte(`{"mcpServers":{"a":{"command":"a"}}}`)
	if err := os.WriteFile(target, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "mcp.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links are not available here: %v", err)
	}
	j := &Journal{Dir: filepath.Join(dir, "run")}
	e, err := j.Swap(link, []byte(`{"mcpServers":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced by a file: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != `{"mcpServers":{}}` {
		t.Fatalf("target file not swapped: %s", b)
	}
	if _, err := j.Restore(e); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link was replaced by a file on restore")
	}
	if b, _ := os.ReadFile(target); string(b) != string(orig) {
		t.Fatalf("target file not restored: %s", b)
	}
}
