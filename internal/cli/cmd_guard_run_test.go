// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/store"
)

func TestGrgAgentOf(t *testing.T) {
	tests := map[string]string{
		"claude": "claude-code", `C:\Users\me\AppData\Roaming\npm\claude.cmd`: "claude-code", "/usr/local/bin/gemini": "gemini-cli",
		"cursor-agent": "cursor", "code.exe": "vscode", "opencode": "opencode", "python": "",
	}
	for in, want := range tests {
		if got := grgAgentOf(in); got != want {
			t.Errorf("grgAgentOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGrgRewriteDBURL(t *testing.T) {
	tests := []struct {
		raw, upstream, want string
		ok                  bool
	}{
		{"postgres://app:pw@db.internal:5432/shop?sslmode=require", "db.internal:5432", "postgres://app:pw@127.0.0.1:41000/shop?sslmode=prefer", true},
		{"postgres://app@db.internal:5432/shop?application_name=bot&sslmode=verify-full", "db.internal:5432", "postgres://app@127.0.0.1:41000/shop?application_name=bot&sslmode=prefer", true},
		{"postgres://app@db.internal:5432/shop?sslmode=disable", "db.internal:5432", "postgres://app@127.0.0.1:41000/shop?sslmode=disable", true},
		{"postgresql://app@DB.internal/shop", "db.internal:5432", "postgresql://app@127.0.0.1:41000/shop", true},
		{"postgres://app@other:5432/shop", "db.internal:5432", "postgres://app@other:5432/shop", false},
		{"mysql://app@db.internal:5432/shop", "db.internal:5432", "mysql://app@db.internal:5432/shop", false},
		{"host=db.internal port=5432", "db.internal:5432", "host=db.internal port=5432", false},
	}
	for _, tt := range tests {
		got, ok := grgRewriteDBURL(tt.raw, tt.upstream, "127.0.0.1:41000")
		if got != tt.want || ok != tt.ok {
			t.Errorf("grgRewriteDBURL(%q) = %q %v, want %q %v", tt.raw, got, ok, tt.want, tt.ok)
		}
	}
}

// TestGrgLocalSSLMode: modes that insist on encryption become prefer for
// the hop to the database proxy (it may decline encryption there).
func TestGrgLocalSSLMode(t *testing.T) {
	for in, want := range map[string]string{"require": "prefer", "verify-full": "prefer", "VERIFY-CA": "prefer", "prefer": "prefer", "disable": "disable", "": ""} {
		got, _ := grgLocalSSLMode(in)
		if got != want {
			t.Errorf("grgLocalSSLMode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGrgHeadersAndKV(t *testing.T) {
	t.Setenv("KST_TEST_AUTH", "Bearer sk_test_123")
	h, err := grgHeaders([]string{"stripe:Authorization=env:KST_TEST_AUTH", "stripe:Stripe-Version=2024-06-20"})
	if err != nil {
		t.Fatal(err)
	}
	if h["stripe"].Get("Authorization") != "Bearer sk_test_123" || h["stripe"].Get("Stripe-Version") != "2024-06-20" {
		t.Fatalf("headers: %v", h)
	}
	bad := []string{"no-colon", "stripe:=x", "stripe:Authorization=env:KST_TEST_MISSING"}
	for _, b := range bad {
		if _, err := grgHeaders([]string{b}); core.CodeOf(err) != core.ExitUsage {
			t.Errorf("grgHeaders(%q): %v", b, err)
		}
	}
	if k, v, err := grgKV("docs=https://x.example/mcp", "--mcp"); err != nil || k != "docs" || v != "https://x.example/mcp" {
		t.Fatalf("grgKV: %q %q %v", k, v, err)
	}
	for _, b := range []string{"docs", "=x", "bad name=x"} {
		if _, _, err := grgKV(b, "--mcp"); core.CodeOf(err) != core.ExitUsage {
			t.Errorf("grgKV(%q): %v", b, err)
		}
	}
}

func TestGuardGatewayCommandsUsageErrors(t *testing.T) {
	grdSetup(t)
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"run without a command", []string{"guard", "run"}, "say which agent"},
		{"proxy without a name", []string{"guard", "proxy", "--", "npx", "server"}, "--name"},
		{"proxy without a command", []string{"guard", "proxy", "--name", "x"}, "MCP server"},
		{"gateway on the network without TLS", []string{"guard", "gateway", "--listen", "0.0.0.0:0"}, "--tls-cert"},
		{"gateway bad upstream", []string{"guard", "gateway", "--mcp", "docs=ftp://x"}, "not an http(s) address"},
		{"gateway header for unknown upstream", []string{"guard", "gateway", "--upstream-header", "x:A=b"}, "not given with --mcp"},
		{"db-proxy without upstream", []string{"guard", "db-proxy", "--agent", "a"}, "--upstream"},
		{"db-proxy without agent", []string{"guard", "db-proxy", "--upstream", "db:5432"}, "--agent"},
		{"db-proxy bad encryption", []string{"guard", "db-proxy", "--upstream", "db:5432", "--agent", "a", "--upstream-tls", "maybe"}, "encryption setting"},
		{"tokens create without agent", []string{"guard", "tokens", "create"}, "--agent"},
		{"tokens create that has ended", []string{"guard", "tokens", "create", "--agent", "a", "--expires", "2020-01-31"}, "later than now"},
		{"tokens create without an end", []string{"guard", "tokens", "create", "--agent", "a", "--expires", ""}, "--expires"},
		{"tokens create with an odd end", []string{"guard", "tokens", "create", "--agent", "a", "--expires", "never"}, "--expires"},
		{"tokens revoke unknown", []string{"guard", "tokens", "revoke", "tok_nope"}, "no access token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, errOut, code := grdRun(t, tt.args...)
			if code != core.ExitUsage || !strings.Contains(errOut, tt.want) {
				t.Fatalf("exit %d, stderr %q; want exit 2 mentioning %q", code, errOut, tt.want)
			}
		})
	}
}

func TestGuardTokensCLI(t *testing.T) {
	grdSetup(t)
	out, errOut, code := grdRun(t, "--json", "guard", "tokens", "create", "--agent", "billing-bot", "--team", "finance")
	if code != 0 {
		t.Fatalf("create: %d %s", code, errOut)
	}
	var created struct {
		Token  struct{ ID, Agent string } `json:"token"`
		Secret string                     `json:"secret"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil || !strings.HasPrefix(created.Secret, "kgt_") || created.Token.Agent != "billing-bot" {
		t.Fatalf("create output %s (%v)", out, err)
	}
	out, _, code = grdRun(t, "guard", "tokens")
	if code != 0 || !strings.Contains(out, created.Token.ID) || !strings.Contains(out, "Active") || strings.Contains(out, created.Secret) {
		t.Fatalf("list: %s", out)
	}
	if out, _, code := grdRun(t, "guard", "tokens", "revoke", created.Token.ID); code != 0 || !strings.Contains(out, "Revoked") {
		t.Fatalf("revoke: %d %s", code, out)
	}
	if out, _, _ := grdRun(t, "guard", "tokens", "list"); !strings.Contains(out, "Revoked") {
		t.Fatalf("list after revoke: %s", out)
	}
}

// The list shows when each token ends, and says so before it does.
func TestREQ_GRD018_TokensCLIShowsTheEnd(t *testing.T) {
	grdSetup(t)
	end := time.Now().Add(30 * 24 * time.Hour).Format("2006-01-02")
	out, errOut, code := grdRun(t, "guard", "tokens", "create", "--agent", "month-bot")
	if code != 0 || !strings.Contains(out, end) {
		t.Fatalf("create: %d %s %s; want the end %s", code, out, errOut, end)
	}
	if out, _, _ := grdRun(t, "guard", "tokens"); !strings.Contains(out, "ENDS") || !strings.Contains(out, end) || strings.Contains(out, "Ends soon") {
		t.Fatalf("list: %s", out)
	}
	if out, errOut, code := grdRun(t, "guard", "tokens", "create", "--agent", "week-bot", "--expires", "3d"); code != 0 {
		t.Fatalf("create: %d %s %s", code, out, errOut)
	}
	db, err := store.OpenDefault(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO guard_gateway_tokens(id,hash,agent,created_by,created_at) VALUES('tok_old','x','old-bot','alice','2026-01-01T00:00:00.000000000Z')`,
		`INSERT INTO guard_gateway_tokens(id,hash,agent,created_by,created_at,expires_at) VALUES('tok_done','y','done-bot','alice','2026-01-01T00:00:00.000000000Z','2026-01-31T00:00:00.000000000Z')`,
	} {
		if _, err := db.ExecContext(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	out, _, _ = grdRun(t, "guard", "tokens")
	for agent, want := range map[string]string{"month-bot": "Active", "week-bot": "Ends soon", "old-bot": "No end", "done-bot": "Ended"} {
		if !regexp.MustCompile(agent + ` .*` + want).MatchString(out) {
			t.Errorf("%s: no %q in\n%s", agent, want, out)
		}
	}
	if !strings.Contains(out, "week-bot") || !strings.Contains(out, "create a new one") {
		t.Errorf("no warning in\n%s", out)
	}
}

func TestGuardRunRestoreWithNothingToDo(t *testing.T) {
	grdSetup(t)
	out, errOut, code := grdRun(t, "guard", "run", "--restore")
	if code != 0 || !strings.Contains(out, "Nothing to put back") {
		t.Fatalf("restore: %d %s %s", code, out, errOut)
	}
}

// The agent is the system shell: it copies the routed MCP config aside and
// exits with code 3, which guard run passes on.
func TestREQ_GRD001_GuardRunCLIRoutesConfigAndPassesExitCode(t *testing.T) {
	cfg := grdSetup(t)
	orig, _ := os.ReadFile(cfg)
	seen := filepath.Join(t.TempDir(), "seen.json")
	var agent []string
	if runtime.GOOS == "windows" {
		agent = []string{"cmd", "/c", "copy /y " + cfg + " " + seen + " >nul & exit 3"}
	} else {
		agent = []string{"sh", "-c", "cp '" + cfg + "' '" + seen + "'; exit 3"}
	}
	args := append([]string{"guard", "run", "--agent", "billing-bot", "--config", cfg, "--"}, agent...)
	_, errOut, code := grdRun(t, args...)
	if code != 3 {
		t.Fatalf("exit %d, want the agent's 3; stderr: %s", code, errOut)
	}
	if !strings.Contains(errOut, "Guard is watching billing-bot: 2 MCP servers routed") {
		t.Fatalf("start message: %s", errOut)
	}
	if strings.Contains(errOut, "sk_live_") {
		t.Fatal("a secret from the config was printed")
	}
	routed, err := os.ReadFile(seen)
	if err != nil {
		t.Fatalf("the agent did not run: %v (%s)", err, errOut)
	}
	if !strings.Contains(string(routed), `"proxy"`) || !strings.Contains(string(routed), "/run/") || strings.Contains(string(routed), "docs.example") {
		t.Fatalf("the agent saw an unrouted config: %s", routed)
	}
	after, _ := os.ReadFile(cfg)
	if string(after) != string(orig) {
		t.Fatalf("config not restored:\n%s", after)
	}
	p, _ := guard.DefaultPaths()
	entries, _ := os.ReadDir(filepath.Join(p.Dir, "run"))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") && e.Name() != "journal.json" {
			t.Errorf("left behind in the run folder: %s", e.Name())
		}
	}
}
