// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dbproxy"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Guard gateway commands (08 A1, A2, A4, A6; GRD-001, GRD-017, CON-003):
//
//	kestiro guard run      start an agent with its MCP servers routed through Guard
//	kestiro guard proxy    the stdio MCP proxy that routed configs start
//	kestiro guard gateway  the HTTP gateway for remote agents and SDKs
//	kestiro guard tokens   agent access tokens for the gateway
//	kestiro guard db-proxy the PostgreSQL proxy
func init() {
	RegisterGuardSubcommand(newGuardRunCmd)
	RegisterGuardSubcommand(newGuardProxyCmd)
	RegisterGuardSubcommand(newGuardGatewayCmd)
	RegisterGuardSubcommand(newGuardTokensCmd)
	RegisterGuardSubcommand(newGuardDBProxyCmd)
}

// ---------------------------------------------------------------------------
// Shared helpers (prefixed grg).

// grgOpen opens Guard and a gateway for this process and starts the
// policy watcher and the kill switch follower until life ends.
func grgOpen(ctx, life context.Context, app *App, wait time.Duration, logf func(string, ...any)) (*guard.Runtime, *gateway.Gateway, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, nil, err
	}
	p, err := grdPaths()
	if err != nil {
		return nil, nil, err
	}
	check, err := grgResultCheck(ctx, app, logf)
	if err != nil {
		return nil, nil, err
	}
	rt, err := guard.Open(ctx, db, guard.Options{Paths: &p, ApprovalWait: -1, ResultCheck: check})
	if err != nil {
		return nil, nil, fmt.Errorf("start Guard: %w", err)
	}
	gw := gateway.New(rt, gateway.Options{ApprovalWait: wait, Logf: logf})
	go rt.Watch(life)
	go gw.Run(life)
	return rt, gw, nil
}

// grgLogger writes operational messages to w with secrets masked.
func grgLogger(w io.Writer) func(string, ...any) {
	return func(format string, args ...any) {
		fmt.Fprintln(w, "kestiro guard: "+redact.String(fmt.Sprintf(format, args...)))
	}
}

func grgIdentity(agent, team, env, source string) (gateway.Identity, error) {
	agent = strings.TrimSpace(agent)
	if agent == "" {
		return gateway.Identity{}, core.Usage("say which agent this is with --agent <name>")
	}
	if !grgNameRe.MatchString(agent) {
		return gateway.Identity{}, core.Usage("the agent name %q may use letters, digits, dots, dashes and underscores only", agent)
	}
	return gateway.Identity{Agent: agent, Team: strings.TrimSpace(team), Env: strings.TrimSpace(env), Source: source}, nil
}

var grgNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// grgAgentIDs maps an agent program's name to the agent whose configs
// guard run routes.
var grgAgentIDs = map[string]string{
	"claude": "claude-code", "claude-code": "claude-code", "cursor": "cursor", "cursor-agent": "cursor",
	"codex": "codex", "opencode": "opencode", "copilot": "copilot-cli", "gemini": "gemini-cli",
	"code": "vscode", "code-insiders": "vscode", "windsurf": "windsurf",
}

// grgAgentOf returns the agent id for a command, or "".
func grgAgentOf(command string) string {
	// Settings written on Windows are also read on Linux (WSL, shared homes).
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(command, `\`, "/")))
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		base = strings.TrimSuffix(base, ext)
	}
	return grgAgentIDs[base]
}

// grgDiscoverConfigs finds the JSON MCP config files of an agent, with
// notes about files guard run cannot route.
func grgDiscoverConfigs(id, project string) ([]string, []string, error) {
	inv, err := agents.Discover(agents.Options{Project: project, Agents: []string{id}})
	if err != nil {
		return nil, nil, fmt.Errorf("look for %s settings: %w", agents.Name(id), err)
	}
	withServers := map[string]bool{}
	for _, s := range inv.Servers {
		withServers[filepath.Clean(s.ConfigPath)] = true
	}
	var files, notes []string
	seen := map[string]bool{}
	for _, f := range inv.Files {
		if !f.Exists || (f.Kind != agents.KindMCP && f.Kind != agents.KindSettings) {
			continue
		}
		p := filepath.Clean(f.Path)
		if seen[p] || !withServers[p] {
			continue
		}
		seen[p] = true
		if f.Format != "json" && f.Format != "jsonc" {
			notes = append(notes, fmt.Sprintf("%s keeps MCP servers in %s, which guard run cannot change. Start each server through Kestiro instead: kestiro guard proxy --name <server> -- <command>", p, strings.ToUpper(f.Format)))
			continue
		}
		files = append(files, p)
	}
	sort.Strings(files)
	return files, notes, nil
}

// grgKV parses name=value.
func grgKV(s, what string) (string, string, error) {
	k, v, ok := strings.Cut(s, "=")
	k = strings.TrimSpace(k)
	if !ok || k == "" || strings.TrimSpace(v) == "" {
		return "", "", core.Usage("%s %q must look like name=value", what, s)
	}
	if !grgNameRe.MatchString(k) {
		return "", "", core.Usage("the name %q in %s may use letters, digits, dots, dashes and underscores only", k, what)
	}
	return k, strings.TrimSpace(v), nil
}

// grgUpstreamURL checks an upstream address given on the command line.
func grgUpstreamURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, core.Usage("%q is not an http(s) address", raw)
	}
	return u, nil
}

// grgHeaders parses --upstream-header name:Header=value. A value of
// env:NAME is read from that environment variable, so secrets stay out of
// shell history.
func grgHeaders(specs []string) (map[string]http.Header, error) {
	out := map[string]http.Header{}
	for _, s := range specs {
		name, rest, ok := strings.Cut(s, ":")
		if !ok {
			return nil, core.Usage("--upstream-header %q must look like name:Header=value", s)
		}
		hk, hv, ok := strings.Cut(rest, "=")
		hk = strings.TrimSpace(hk)
		if !ok || hk == "" || name == "" {
			return nil, core.Usage("--upstream-header %q must look like name:Header=value", s)
		}
		if env, isEnv := strings.CutPrefix(hv, "env:"); isEnv {
			hv = os.Getenv(env)
			if hv == "" {
				return nil, core.Usage("the environment variable %s for --upstream-header is empty", env)
			}
		}
		if out[name] == nil {
			out[name] = http.Header{}
		}
		out[name].Add(hk, hv)
	}
	return out, nil
}

func grgTLS(cert, key string) (*tls.Config, error) {
	if cert == "" && key == "" {
		return nil, nil
	}
	if cert == "" || key == "" {
		return nil, core.Usage("give both --tls-cert and --tls-key")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, core.Usage("load the TLS certificate: %v", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}, nil
}

// grgArgsAfterDash returns the command after "--", or all args when there
// is no "--".
func grgCommand(cmd *cobra.Command, args []string, what string) ([]string, error) {
	if i := cmd.ArgsLenAtDash(); i >= 0 {
		args = args[i:]
	}
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return nil, core.Usage("say which %s to start after --, for example: %s", what, cmd.Example)
	}
	return args, nil
}

// grgLocalSSLMode is the sslmode for the hop to the database proxy on this
// machine. The proxy declines encryption there while its own connection to
// the server is encrypted (pass-through SCRAM sign-in needs that), so modes
// that insist on encryption become prefer. It reports false when mode can
// stay as it is.
func grgLocalSSLMode(mode string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "require", "verify-ca", "verify-full":
		return "prefer", true
	}
	return mode, false
}

// grgRewriteDBURL points a postgres:// URL at the proxy when it names the
// upstream server.
func grgRewriteDBURL(raw, upstream, proxyAddr string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return raw, false
	}
	uh, up, _ := net.SplitHostPort(upstream)
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "5432"
	}
	if !strings.EqualFold(host, uh) || port != up {
		return raw, false
	}
	u.Host = proxyAddr
	q := u.Query()
	if m, change := grgLocalSSLMode(q.Get("sslmode")); change {
		q.Set("sslmode", m)
		u.RawQuery = q.Encode()
	}
	return u.String(), true
}

// ---------------------------------------------------------------------------
// kestiro guard run

func newGuardRunCmd(app *App) *cobra.Command {
	var agent, team, env, pg, pgTLS, my, myTLS, storeName string
	var configs []string
	var restore bool
	var wait time.Duration
	cmd := &cobra.Command{
		Use:   "run [flags] -- <agent command>",
		Short: "Start an agent with every tool call checked and recorded by Guard",
		Long: `Starts your agent with its MCP servers routed through Guard. Every tool call is checked against your
policy, can wait for a person's approval, and is recorded in a session you can verify and replay.

Kestiro finds the agent's MCP settings (Claude Code, Cursor, Gemini CLI, VS Code, Windsurf, opencode, Copilot
CLI), routes each server for the length of the run and puts the files back exactly as they were when the
agent exits. Name other files with --config. For agents that take a settings file, write {mcp_config} in
an argument and Kestiro passes one routed file instead of changing yours.

Programs that use the Kestiro SDKs find the gateway through KESTIRO_GUARD_URL and KESTIRO_GUARD_TOKEN. With
--postgres, database access goes through Guard too (PGHOST, PGPORT and a matching DATABASE_URL point at it;
an sslmode that insists on encryption becomes prefer for that hop on this machine). With --mysql, the same
is done for MySQL and MariaDB (MYSQL_HOST, MYSQL_TCP_PORT and a matching DATABASE_URL).

If a run is cut off, the next run puts the files back, or run: kestiro guard run --restore`,
		Example: `kestiro guard run -- claude
  kestiro guard run --agent billing-bot --postgres db.internal:5432 -- python agent.py
  kestiro guard run --agent billing-bot --mysql db.internal:3306 -- php artisan agent:work
  kestiro guard run -- claude --mcp-config {mcp_config} --strict-mcp-config`,
		Args: func(cmd *cobra.Command, args []string) error { return nil },
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			p, err := grdPaths()
			if err != nil {
				return err
			}
			journalDir := filepath.Join(p.Dir, "run")
			if restore {
				if err := os.MkdirAll(journalDir, 0o700); err != nil {
					return err
				}
				rec, err := (&gateway.Journal{Dir: journalDir}).RecoverStale()
				if err != nil {
					return fmt.Errorf("put back MCP settings: %w", err)
				}
				if rec == nil {
					rec = []gateway.RestoreResult{}
				}
				return app.Print(rec, func(w io.Writer) {
					if len(rec) == 0 {
						fmt.Fprintln(w, "Nothing to put back: no MCP settings are routed by an earlier run.")
						return
					}
					grgPrintRestored(w, rec)
				})
			}
			command, err := grgCommand(cmd, args, "agent")
			if err != nil {
				return err
			}
			id := grgAgentOf(command[0])
			if agent == "" {
				agent = id
				if agent == "" {
					agent = strings.TrimSuffix(strings.ToLower(filepath.Base(command[0])), ".exe")
				}
			}
			ident, err := grgIdentity(agent, team, env, "run")
			if err != nil {
				return err
			}
			productionNotice(app, env, "the agent "+agent)
			var notes []string
			files := make([]string, 0, len(configs))
			for _, c := range configs {
				files = append(files, absOr(expandHome(c)))
			}
			if len(files) == 0 && id != "" {
				found, n, err := grgDiscoverConfigs(id, app.Project())
				if err != nil {
					return err
				}
				files, notes = found, n
			}
			exe, err := os.Executable()
			if err != nil {
				return fmt.Errorf("find the kestiro program: %w", err)
			}
			life := context.WithoutCancel(ctx)
			lctx, stop := context.WithCancel(life)
			defer stop()
			logf := grgLogger(app.Err)
			rt, gw, err := grgOpen(ctx, lctx, app, wait, logf)
			if err != nil {
				return err
			}
			if err := startRecoveryUpkeep(lctx, rt.DB, logf); err != nil {
				return err
			}
			var extraEnv []string
			if pg != "" {
				mode, err := dbproxy.ParseTLSMode(pgTLS)
				if err != nil {
					return core.Usage("%v", err)
				}
				keep, err := grgKeeper(ctx, rt.DB, pg)
				if err != nil {
					return err
				}
				defer keep.Close()
				links := dbproxy.NewTxnStore(rt.DB)
				px, err := dbproxy.New(dbproxy.Options{Upstream: pg, UpstreamTLS: mode, History: keep, Backend: gw.Derive(dbproxy.Layer),
					Identity: ident, Logf: logf, OnTxn: func(l dbproxy.TxnLink) {
						if err := links.Record(context.Background(), l); err != nil {
							logf("%v", err)
						}
					}})
				if err != nil {
					return core.Usage("%v", err)
				}
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return fmt.Errorf("start the database proxy: %w", err)
				}
				go func() { _ = px.Serve(lctx, ln) }()
				defer px.Close()
				addr := ln.Addr().String()
				_, port, _ := net.SplitHostPort(addr)
				extraEnv = append(extraEnv, "PGHOST=127.0.0.1", "PGPORT="+port, "KESTIRO_POSTGRES_PROXY="+addr)
				if m, change := grgLocalSSLMode(os.Getenv("PGSSLMODE")); change {
					extraEnv = append(extraEnv, "PGSSLMODE="+m)
				}
				for _, k := range []string{"DATABASE_URL", "POSTGRES_URL", "POSTGRESQL_URL"} {
					if v := os.Getenv(k); v != "" {
						if nv, ok := grgRewriteDBURL(v, pg, addr); ok {
							extraEnv = append(extraEnv, k+"="+nv)
						} else {
							notes = append(notes, fmt.Sprintf("%s points at another server, so it was left alone.", k))
						}
					}
				}
			}
			if my != "" {
				mode, err := dbproxy.ParseTLSMode(myTLS)
				if err != nil {
					return core.Usage("%v", err)
				}
				keep, err := grgKeeper(ctx, rt.DB, my)
				if err != nil {
					return err
				}
				defer keep.Close()
				links := dbproxy.NewTxnStore(rt.DB)
				px, err := dbproxy.New(dbproxy.Options{Engine: dbproxy.EngineMySQL, Upstream: my, UpstreamTLS: mode, Recovery: keep, History: keep,
					Backend: gw.Derive(dbproxy.Layer), Identity: ident, Logf: logf, OnTxn: func(l dbproxy.TxnLink) {
						if err := links.Record(context.Background(), l); err != nil {
							logf("%v", err)
						}
					}})
				if err != nil {
					return core.Usage("%v", err)
				}
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return fmt.Errorf("start the database proxy: %w", err)
				}
				go func() { _ = px.Serve(lctx, ln) }()
				defer px.Close()
				e, n := grgMySQLEnv(os.Getenv, my, ln.Addr().String())
				extraEnv, notes = append(extraEnv, e...), append(notes, n...)
			}
			if storeName != "" {
				e, err := grgStoreProxy(lctx, app, storeName, gw, ident, logf)
				if err != nil {
					return err
				}
				extraEnv, notes = append(extraEnv, e...), append(notes, grgStoreNote(storeName, e))
			}
			res, err := gateway.Run(ctx, gateway.RunOptions{Gateway: gw, Identity: ident, Exe: exe, Configs: files,
				Command: command, Dir: app.Project(), Env: extraEnv, JournalDir: journalDir, Logf: logf,
				Stdin: cmd.InOrStdin(), Stdout: cmd.OutOrStdout(), Stderr: app.Err,
				Started: func(info gateway.RunInfo) {
					if app.JSON {
						return
					}
					grgPrintStart(app.Err, ident, info, notes, pg+my)
				}})
			gw.EndSessions(context.Background())
			if err != nil {
				if len(res.Restored) > 0 && !app.JSON {
					grgPrintRestored(app.Err, res.Restored)
				}
				return err
			}
			if app.JSON {
				if err := app.Print(res, nil); err != nil {
					return err
				}
			} else {
				for _, r := range res.Restored {
					if !r.Exact {
						grgPrintRestored(app.Err, res.Restored)
						break
					}
				}
				fmt.Fprintf(app.Err, "Guard: the session is recorded. Check it with: kestiro guard sessions verify %s\n", res.SessionID)
			}
			if res.ExitCode != 0 {
				return &core.ExitError{Code: res.ExitCode, Err: fmt.Errorf("the agent exited with code %d", res.ExitCode)}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.SetInterspersed(false)
	f.StringVar(&agent, "agent", "", "name the agent in policies and sessions (default: from the command)")
	f.StringVar(&team, "team", "", "the agent's team, for team policies and team stops")
	f.StringVar(&env, "env", "", "where the agent runs: lab, staging or production")
	f.StringArrayVar(&configs, "config", nil, "MCP settings file to route (repeatable; default: the agent's own)")
	f.StringVar(&pg, "postgres", "", "also guard a PostgreSQL server (host:port)")
	f.StringVar(&pgTLS, "postgres-tls", "prefer", "encryption to the PostgreSQL server: disable, prefer, require or verify-full")
	f.StringVar(&my, "mysql", "", "also guard a MySQL or MariaDB server (host:port)")
	f.StringVar(&myTLS, "mysql-tls", "prefer", "encryption to the MySQL or MariaDB server: disable, prefer, require or verify-full")
	f.StringVar(&storeName, "store", "", "also guard a WooCommerce or Shopify store saved with kestiro recover store add")
	f.BoolVar(&restore, "restore", false, "put back MCP settings left routed by a run that was cut off, then exit")
	f.DurationVar(&wait, "approval-wait", gateway.DefaultApprovalWait, "how long a held call waits for approval before the agent is told to retry")
	return cmd
}

func grgPrintStart(w io.Writer, id gateway.Identity, info gateway.RunInfo, notes []string, pg string) {
	routed, skipped := 0, 0
	for _, r := range info.Routes {
		if r.Routed {
			routed++
		} else if r.Server != "" {
			skipped++
		}
	}
	if len(info.Recovered) > 0 {
		grgPrintRestored(w, info.Recovered)
	}
	fmt.Fprintf(w, "Guard is watching %s: %s routed", id.Agent, grdCount(routed, "MCP server"))
	if pg != "" {
		fmt.Fprint(w, ", database access checked")
	}
	fmt.Fprintln(w, ".")
	for _, r := range info.Routes {
		if !r.Routed && r.Server != "" && r.Note != "" {
			fmt.Fprintf(w, "  %s: %s\n", r.Server, r.Note)
		}
	}
	for _, n := range notes {
		fmt.Fprintf(w, "  Note: %s\n", n)
	}
	if routed == 0 && skipped == 0 && len(info.Routes) == 0 {
		fmt.Fprintln(w, "  No MCP servers found to route. Programs using the Kestiro SDKs are still checked.")
	}
	fmt.Fprintf(w, "  Session %s. Stop the agent at any time with: kestiro guard kill --agent %s\n", info.SessionID, id.Agent)
}

func grgPrintRestored(w io.Writer, rs []gateway.RestoreResult) {
	for _, r := range rs {
		switch {
		case r.Problem != "":
			fmt.Fprintf(w, "Could not put back %s: %s\n", r.Path, r.Problem)
		case r.Merged:
			fmt.Fprintf(w, "Put back the routed servers in %s and kept the changes made during the run (copy of the file as it was: %s).\n", r.Path, r.KeptCopy)
		default:
			fmt.Fprintf(w, "Put back %s.\n", r.Path)
		}
	}
}

// ---------------------------------------------------------------------------
// kestiro guard proxy

func newGuardProxyCmd(app *App) *cobra.Command {
	var name, agent, team, env string
	var wait time.Duration
	cmd := &cobra.Command{
		Use:   "proxy --name <server> -- <server command>",
		Short: "Run a stdio MCP server with every tool call checked by Guard",
		Long: `Starts a stdio MCP server and relays its messages. tools/list is checked for changed or look-alike tools,
tools/call goes through your policy (and may wait for approval), and results with injected instructions are
held back. Everything else passes through unchanged.

guard run writes this command into the agent's MCP settings for you. You can also use it directly as a
server's command. Inside guard run it reports to the run's gateway; on its own it uses this machine's Guard.`,
		Example: `kestiro guard proxy --name github -- npx -y @modelcontextprotocol/server-github`,
		Args:    func(cmd *cobra.Command, args []string) error { return nil },
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(name) == "" {
				return core.Usage("say which server this is with --name <server>")
			}
			command, err := grgCommand(cmd, args, "MCP server")
			if err != nil {
				return err
			}
			// The agent owns Ctrl+C; the proxy ends when the agent closes
			// the pipe.
			life := context.WithoutCancel(cmd.Context())
			lctx, stop := context.WithCancel(life)
			defer stop()
			logf := grgLogger(app.Err)
			var backend gateway.Backend
			if u, tok := os.Getenv(gateway.EnvURL), os.Getenv(gateway.EnvToken); u != "" && tok != "" {
				c := &gateway.Client{BaseURL: u, Token: tok}
				defer c.Close()
				backend = c
				if agent == "" {
					agent = os.Getenv(gateway.EnvAgent)
				}
			}
			if agent == "" {
				agent = os.Getenv(gateway.EnvAgent)
			}
			if agent == "" {
				agent = "local-agent"
			}
			ident, err := grgIdentity(agent, team, env, "proxy")
			if err != nil {
				return err
			}
			if backend == nil {
				_, gw, err := grgOpen(cmd.Context(), lctx, app, wait, logf)
				if err != nil {
					return err
				}
				defer gw.EndSessions(context.Background())
				backend = gw
			}
			srv, err := gateway.StartServer(lctx, command[0], command[1:], nil, "", app.Err)
			if err != nil {
				return fmt.Errorf("start the MCP server %s: %w", name, err)
			}
			defer srv.Close()
			p := &gateway.StdioProxy{Name: name, Backend: backend, Identity: ident, SessionID: os.Getenv(gateway.EnvSession),
				In: cmd.InOrStdin(), Out: cmd.OutOrStdout(), Server: srv, Logf: logf}
			if err := p.Run(lctx); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.SetInterspersed(false)
	f.StringVar(&name, "name", "", "the server's name, as the agent's settings call it")
	f.StringVar(&agent, "agent", "", "name the agent in policies and sessions (default: from guard run, else local-agent)")
	f.StringVar(&team, "team", "", "the agent's team")
	f.StringVar(&env, "env", "", "where the agent runs: lab, staging or production")
	f.DurationVar(&wait, "approval-wait", gateway.DefaultApprovalWait, "how long a held call waits for approval")
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro guard gateway

func newGuardGatewayCmd(app *App) *cobra.Command {
	var listen, cert, key string
	var mcps, https, headers []string
	var wait time.Duration
	cmd := &cobra.Command{
		Use:   "gateway",
		Short: "Serve the Guard gateway for remote agents and the Kestiro SDKs",
		Long: `Serves Guard over HTTP. Each agent signs in with its own access token (kestiro guard tokens create),
sent as a bearer token or in the Kestiro-Agent-Token header.

  POST /v1/decide              ask before a tool call runs (used by the Kestiro SDKs)
  POST /v1/calls/{id}/result   hand back the tool's result
  /mcp/<name>                  a Streamable HTTP MCP server given with --mcp
  /http/<name>/<path>          a plain HTTP API given with --http; each request is a checked tool call
  GET /v1/events               stop and resume notices for the agent

Upstream credentials given with --upstream-header stay in the gateway, so agents never see them. Addresses
other than this machine need --tls-cert and --tls-key.`,
		Example: `kestiro guard gateway --mcp docs=https://mcp.example.com/mcp
  kestiro guard gateway --listen 0.0.0.0:7410 --tls-cert gw.pem --tls-key gw.key \
    --http stripe=https://api.stripe.com --upstream-header stripe:Authorization=env:STRIPE_AUTH`,
		Args: grgNoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			tlsCfg, err := grgTLS(cert, key)
			if err != nil {
				return err
			}
			if !gateway.IsLoopback(listen) && tlsCfg == nil {
				return core.Usage("%s accepts connections from other machines; give --tls-cert and --tls-key so access tokens are not sent in the clear", listen)
			}
			hdrs, err := grgHeaders(headers)
			if err != nil {
				return err
			}
			mcpUp := map[string]*gateway.MCPUpstream{}
			for _, s := range mcps {
				n, v, err := grgKV(s, "--mcp")
				if err != nil {
					return err
				}
				u, err := grgUpstreamURL(v)
				if err != nil {
					return err
				}
				mcpUp[n] = &gateway.MCPUpstream{Name: n, URL: u, Header: hdrs[n]}
			}
			httpUp := map[string]*gateway.HTTPUpstream{}
			for _, s := range https {
				n, v, err := grgKV(s, "--http")
				if err != nil {
					return err
				}
				u, err := grgUpstreamURL(v)
				if err != nil {
					return err
				}
				if _, dup := mcpUp[n]; dup {
					return core.Usage("the name %s is used by both --mcp and --http", n)
				}
				httpUp[n] = &gateway.HTTPUpstream{Name: n, URL: u, Header: hdrs[n]}
			}
			for n := range hdrs {
				if mcpUp[n] == nil && httpUp[n] == nil {
					return core.Usage("--upstream-header names %s, which is not given with --mcp or --http", n)
				}
			}
			ctx := cmd.Context()
			lctx, stop := context.WithCancel(ctx)
			defer stop()
			logf := grgLogger(app.Err)
			rt, gw, err := grgOpen(ctx, lctx, app, wait, logf)
			if err != nil {
				return err
			}
			defer gw.EndSessions(context.Background())
			if err := startRecoveryUpkeep(lctx, rt.DB, logf); err != nil {
				return err
			}
			gatewayProductionNotice(ctx, app, rt.DB)
			srv := &gateway.Server{GW: gw, Auth: &gateway.StoreAuth{Tokens: gateway.NewTokenStore(rt.DB), Logf: logf}, MCP: mcpUp, HTTP: httpUp, Logf: logf}
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return fmt.Errorf("listen on %s: %w", listen, err)
			}
			scheme := "http"
			if tlsCfg != nil {
				ln = tls.NewListener(ln, tlsCfg)
				scheme = "https"
			}
			hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
			go func() {
				<-ctx.Done()
				sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = hs.Shutdown(sctx)
			}()
			base := scheme + "://" + ln.Addr().String()
			info := map[string]any{"url": base, "mcp": grgSortedKeys(mcpUp), "http": grgSortedKeys(httpUp)}
			_ = app.Print(info, func(w io.Writer) {
				fmt.Fprintf(w, "Guard gateway on %s (press Ctrl+C to stop)\n", base)
				fmt.Fprintf(w, "  Decide endpoint for SDKs: %s/v1/decide\n", base)
				for _, n := range grgSortedKeys(mcpUp) {
					fmt.Fprintf(w, "  MCP server %s: %s/mcp/%s\n", n, base, n)
				}
				for _, n := range grgSortedKeys(httpUp) {
					fmt.Fprintf(w, "  HTTP API %s: %s/http/%s/...\n", n, base, n)
				}
				fmt.Fprintln(w, "  Agents sign in with a token from: kestiro guard tokens create --agent <name>")
			})
			if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&listen, "listen", "127.0.0.1:7410", "address to listen on")
	f.StringArrayVar(&mcps, "mcp", nil, "Streamable HTTP MCP server to serve, name=url (repeatable)")
	f.StringArrayVar(&https, "http", nil, "plain HTTP API to serve, name=url (repeatable)")
	f.StringArrayVar(&headers, "upstream-header", nil, "header sent upstream, name:Header=value or name:Header=env:VAR (repeatable)")
	f.StringVar(&cert, "tls-cert", "", "TLS certificate file (needed for addresses other than this machine)")
	f.StringVar(&key, "tls-key", "", "TLS key file")
	f.DurationVar(&wait, "approval-wait", gateway.DefaultApprovalWait, "how long a held call waits for approval")
	return cmd
}

func grgSortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func grgNoArgs(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return core.Usage("%s takes no arguments (got %q)", cmd.CommandPath(), strings.Join(args, " "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// kestiro guard tokens

func newGuardTokensCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tokens",
		Short: "Create, list and revoke agent access tokens for the gateway",
		Long: `Each agent that reaches Guard over the network (the gateway, the database proxy or an SDK on another
machine) signs in with its own access token. The token names the agent, so policies, stops and sessions
apply to it. Kestiro keeps only a fingerprint of each token: copy it when it is shown.

A token works for 30 days, unless you choose another end with --expires. In its last week the list and the
gateway's log say that it ends soon. Tokens made by older versions of Kestiro have no end.`,
		Args: grgNoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return grgTokensList(cmd, app) },
	}
	var agent, team, env, label, expires string
	create := &cobra.Command{
		Use:   "create --agent <name>",
		Short: "Create an access token for an agent",
		Example: `  kestiro guard tokens create --agent billing-bot
  kestiro guard tokens create --agent night-job --expires 7d`,
		Args: grgNoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := grgIdentity(agent, team, env, "gateway"); err != nil {
				return err
			}
			ends, err := fndParseExpiry(expires, time.Now())
			if err != nil {
				return err
			}
			if !ends.After(time.Now()) {
				return core.Usage("--expires must be later than now: a period (30d, 6w) or a date (2027-01-31)")
			}
			productionNotice(app, env, "the agent "+agent)
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			t, secret, err := gateway.NewTokenStore(db).CreateUntil(cmd.Context(), agent, team, env, label, grdActor(), ends)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"token": t, "secret": secret}, func(w io.Writer) {
				fmt.Fprintf(w, "Access token for %s (shown once, copy it now):\n\n  %s\n\n", t.Agent, secret)
				fmt.Fprintf(w, "It works until %s.\n", grdTime(*t.ExpiresAt))
				fmt.Fprintf(w, "Token id %s. Revoke it with: kestiro guard tokens revoke %s\n", t.ID, t.ID)
			})
		},
	}
	create.Flags().StringVar(&agent, "agent", "", "the agent the token speaks for")
	create.Flags().StringVar(&team, "team", "", "the agent's team")
	create.Flags().StringVar(&env, "env", "", "where the agent runs: lab, staging or production")
	create.Flags().StringVar(&label, "label", "", "a note to tell tokens apart")
	create.Flags().StringVar(&expires, "expires", "30d", "when the token stops working: a period (30d, 6w) or a date (2027-01-31)")
	list := &cobra.Command{
		Use:   "list",
		Short: "List access tokens",
		Args:  grgNoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return grgTokensList(cmd, app) },
	}
	revoke := &cobra.Command{
		Use:   "revoke <token id>",
		Short: "Revoke an access token (it stops working within seconds)",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return core.Usage("say which token to revoke: kestiro guard tokens revoke <token id>")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			t, err := gateway.NewTokenStore(db).Revoke(cmd.Context(), args[0])
			if errors.Is(err, gateway.ErrTokenNotFound) {
				return core.Usage("there is no access token %s. List them with: kestiro guard tokens", args[0])
			}
			if err != nil {
				return err
			}
			return app.Print(t, func(w io.Writer) { fmt.Fprintf(w, "Revoked the access token %s of %s.\n", t.ID, t.Agent) })
		},
	}
	cmd.AddCommand(create, list, revoke)
	return cmd
}

func grgTokensList(cmd *cobra.Command, app *App) error {
	db, err := app.DB(cmd.Context())
	if err != nil {
		return err
	}
	ts, err := gateway.NewTokenStore(db).List(cmd.Context())
	if err != nil {
		return err
	}
	if ts == nil {
		ts = []gateway.Token{}
	}
	return app.Print(ts, func(w io.Writer) {
		if len(ts) == 0 {
			fmt.Fprintln(w, "No access tokens yet. Create one with: kestiro guard tokens create --agent <name>")
			return
		}
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tAGENT\tTEAM\tCREATED\tENDS\tLAST USED\tSTATUS")
		now, soon := time.Now(), false
		for _, t := range ts {
			used, status, ends := "-", "Active", "No end"
			if t.ExpiresAt != nil {
				ends = grdTime(*t.ExpiresAt)
			}
			if t.LastUsedAt != nil {
				used = grdTime(*t.LastUsedAt)
			}
			switch {
			case t.RevokedAt != nil:
				status = "Revoked " + grdTime(*t.RevokedAt)
			case t.Ended(now):
				status = "Ended"
			case t.EndsSoon(now):
				status, soon = "Ends soon", true
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.ID, t.Agent, orDash(t.Team), grdTime(t.CreatedAt), ends, used, status)
		}
		tw.Flush()
		if soon {
			fmt.Fprintln(w, "\nA token ends within a week. Before that, create a new one for its agent: kestiro guard tokens create --agent <name>")
		}
	})
}

// ---------------------------------------------------------------------------
// kestiro guard db-proxy

func newGuardDBProxyCmd(app *App) *cobra.Command {
	var engine, upstream, listen, agent, team, env, upTLS, name, cert, key string
	var tokens, noEstimate bool
	var wait, idle time.Duration
	cmd := &cobra.Command{
		Use:   "db-proxy --upstream <host:port> --agent <name>",
		Short: "Guard an agent's PostgreSQL, MySQL or MariaDB access",
		Long: `Runs a database proxy. Point the agent's database settings at it instead of the real server.
Use --engine mysql for MySQL and MariaDB.

Every statement is checked by Guard and recorded in the agent's session. Statements that change every row of
a table (UPDATE or DELETE without WHERE, or with one that is always true) and schema changes (CREATE, ALTER,
DROP, TRUNCATE, GRANT) wait for a person's approval. Policies can match sql.op and sql.rows_estimate, the
database planner's estimate of the rows an UPDATE or DELETE touches. It can be far too low for a table that
was filled a moment ago. When the planner cannot tell, the statement counts as over every limit on rows.

Statements wait for approval while your policy enforces. While it only watches (kestiro guard status says which), they
run and Kestiro records what it would have held.

Each transaction is tagged with the agent's session, so change history can tell the agent's changes from
people's. The agent gets a new session when it comes back after a pause (--session-idle) and after a recovery,
so one incident can be undone without undoing all the work before it. An approved DROP, ALTER or TRUNCATE saves the tables first, so it can be undone; this needs change
history on that database (kestiro recover capture). Stopping the agent rolls back its open transactions; a hard stop closes its
connections. Sign-in passes through to the server, so Kestiro never needs the database password.

PostgreSQL: because sign-in passes through, SCRAM sign-in cannot work with both hops encrypted. While the connection to
the server is encrypted, the proxy accepts clients without encryption unless you give --tls-cert (then set
channel_binding=disable in the client's connection settings). Use sslmode=prefer or disable for the proxy.

MySQL and MariaDB: MariaDB clients from version 11.4 check the server's certificate by default. For the hop to
the proxy, give --tls-cert, or start the client with --ssl-verify-server-cert=0.

With --tokens, each connection can name its agent with kestiro_token=<access token> in its connection
settings (a connection attribute for MySQL) instead of --agent.`,
		Example: `  kestiro guard db-proxy --upstream db.internal:5432 --agent billing-bot
  psql "host=127.0.0.1 port=6432 dbname=shop user=app"
  kestiro guard db-proxy --engine mysql --upstream db.internal:3306 --agent billing-bot
  mysql -h 127.0.0.1 -P 3307 -u app -p shop`,
		Args: grgNoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(upstream) == "" {
				return core.Usage("say which database server to guard with --upstream host:port")
			}
			mode, err := dbproxy.ParseTLSMode(upTLS)
			if err != nil {
				return core.Usage("%v", err)
			}
			eng, err := grgEngine(engine)
			if err != nil {
				return err
			}
			if listen == "" {
				listen = grgListenAddr(eng)
			}
			var ident gateway.Identity
			if agent != "" || !tokens {
				if ident, err = grgIdentity(agent, team, env, "db"); err != nil {
					return err
				}
			}
			clientTLS, err := grgTLS(cert, key)
			if err != nil {
				return err
			}
			if !gateway.IsLoopback(listen) && clientTLS == nil {
				return core.Usage("%s accepts connections from other machines; give --tls-cert and --tls-key", listen)
			}
			ctx := cmd.Context()
			lctx, stop := context.WithCancel(ctx)
			defer stop()
			logf := grgLogger(app.Err)
			rt, gw, err := grgOpen(ctx, lctx, app, wait, logf)
			if err != nil {
				return err
			}
			defer gw.EndSessions(context.Background())
			gw.RenewSessions(idle)
			links := dbproxy.NewTxnStore(rt.DB)
			o := dbproxy.Options{Engine: eng, Upstream: upstream, UpstreamTLS: mode, ClientTLS: clientTLS, Backend: gw.Derive(dbproxy.Layer),
				Identity: ident, Name: name, NoEstimate: noEstimate, Logf: logf,
				OnTxn: func(l dbproxy.TxnLink) {
					if err := links.Record(context.Background(), l); err != nil {
						logf("%v", err)
					}
				}}
			if tokens {
				o.Auth = &gateway.StoreAuth{Tokens: gateway.NewTokenStore(rt.DB), Logf: logf}
			}
			if err := startRecoveryUpkeep(lctx, rt.DB, logf); err != nil {
				return err
			}
			keep, err := grgKeeper(ctx, rt.DB, upstream)
			if err != nil {
				return err
			}
			defer keep.Close()
			o.History = keep
			if eng == dbproxy.EngineMySQL {
				o.Recovery = keep
			}
			px, err := dbproxy.New(o)
			if err != nil {
				return core.Usage("%v", err)
			}
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return fmt.Errorf("listen on %s: %w", listen, err)
			}
			host, port, _ := net.SplitHostPort(ln.Addr().String())
			recorded := grgRecorded(ctx, rt.DB, eng, upstream)
			_ = app.Print(map[string]any{"listen": ln.Addr().String(), "upstream": upstream, "agent": ident.Agent, "enforcing": gw.Enforcing(), "change_history": recorded}, func(w io.Writer) {
				who := ident.Agent
				if who == "" {
					who = "the agent named by each connection's token"
				}
				fmt.Fprintf(w, "Guarding %s for %s on %s (press Ctrl+C to stop)\n", upstream, who, ln.Addr())
				fmt.Fprintf(w, "  Connect with: host=%s port=%s\n", host, port)
				if !recorded {
					fmt.Fprintln(w, "  No change history is set up here for a database on this server, so what agents change may not be undoable. Set it up with: kestiro recover capture --name <name> and the database's address.")
				}
				if !gw.Enforcing() {
					fmt.Fprintln(w, "  Watching only: statements are recorded, but none waits for approval, because no signed policy enforces yet. See: kestiro guard policy --help")
				}
			})
			if err := px.Serve(ctx, ln); err != nil {
				return err
			}
			return px.Close()
		},
	}
	f := cmd.Flags()
	f.StringVar(&upstream, "upstream", "", "the real database server, host:port")
	f.StringVar(&engine, "engine", "postgres", "the kind of server: postgres, mysql or mariadb")
	f.StringVar(&listen, "listen", "", "address the agent connects to (default 127.0.0.1:6432, or 127.0.0.1:3307 for MySQL)")
	f.StringVar(&agent, "agent", "", "the agent that uses this address")
	f.StringVar(&team, "team", "", "the agent's team")
	f.StringVar(&env, "env", "", "where the agent runs: lab, staging or production")
	f.StringVar(&name, "name", "", "server name used in policies and sessions (default: the kind of server)")
	f.StringVar(&upTLS, "upstream-tls", "prefer", "encryption to the server: disable, prefer, require or verify-full")
	f.BoolVar(&tokens, "tokens", false, "let connections name their agent with kestiro_token=<access token>")
	f.BoolVar(&noEstimate, "no-estimate", false, "do not ask the planner how many rows UPDATE and DELETE touch")
	f.StringVar(&cert, "tls-cert", "", "certificate offered to clients that ask for encryption (needed for addresses other than this machine)")
	f.StringVar(&key, "tls-key", "", "key for --tls-cert")
	f.DurationVar(&wait, "approval-wait", gateway.DefaultApprovalWait, "how long a held statement waits for approval")
	f.DurationVar(&idle, "session-idle", 30*time.Minute, "start a new session when the agent comes back after a pause this long (0: one session until the proxy stops)")
	return cmd
}
