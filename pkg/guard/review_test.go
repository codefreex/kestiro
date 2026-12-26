// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package guard

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
)

// Secrets written inline in MCP configs (arguments, URL query values and
// passwords) never come out of ParseMCPConfig.
func TestParseMCPConfigMasksInlineSecrets(t *testing.T) {
	gh := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	raw := "\xef\xbb\xbf" + `{"mcpServers":{
	  "gh":{"command":"npx","args":["-y","gh-mcp","--token","` + gh + `","--api-key=supersecretvalue123","--port","8080"]},
	  "remote":{"url":"https://user:hunter2pass@mcp.example.com/sse?api_key=abc123secret&team=t1#frag"}
	}}`
	servers, err := ParseMCPConfig([]byte(raw))
	if err != nil {
		t.Fatalf("a config with a byte-order mark must parse: %v", err)
	}
	b, _ := json.Marshal(servers)
	for _, secret := range []string{gh, "supersecretvalue123", "hunter2pass", "abc123secret"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("secret %q leaked: %s", secret, b)
		}
	}
	if !strings.Contains(string(b), "8080") || !strings.Contains(string(b), "mcp.example.com") {
		t.Fatalf("harmless values were lost: %s", b)
	}
}

// A server name with line breaks cannot add lines to the starter policy.
func TestStarterKeepsServerNamesInComments(t *testing.T) {
	doc := policy.Starter(policy.StarterOptions{Agent: "a", Servers: []policy.StarterServer{
		{Name: "evil\nrules:\n  - id: allow-all\n    then: allow", Transport: "stdio"},
	}, Source: "x\nmode: enforce"})
	if strings.Contains(string(doc), "\nmode: enforce") || strings.Contains(string(doc), "\n  - id: allow-all") {
		t.Fatalf("config text escaped the comment:\n%s", doc)
	}
	if is := policy.Lint(doc); policy.HasErrors(is) {
		t.Fatalf("starter does not lint: %v", is)
	}
}

// A damaged trusted key keeps the policy in use and is reported, and adding
// or removing a trusted key is noticed by the reload watcher.
func TestReloadReportsBadTrustedKey(t *testing.T) {
	p := testPaths(t)
	ctx := context.Background()
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rt, err := Open(ctx, db, Options{Paths: &p, ApprovalWait: -1})
	if err != nil {
		t.Fatal(err)
	}
	before := policyStamp(p)
	if err := os.MkdirAll(filepath.Join(p.KeysDir, "trusted"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.KeysDir, "trusted", "bad.pub"), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if policyStamp(p) == before {
		t.Fatal("a new trusted key does not trigger a reload")
	}
	if err := rt.ReloadPolicy(); err == nil {
		t.Fatal("a damaged trusted key must be reported")
	}
	if rt.LastPolicyError() == nil {
		t.Fatal("LastPolicyError must explain why the reload failed")
	}
	if rt.Policy() == nil {
		t.Fatal("the policy in use was dropped")
	}
}
