// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/hooks"
	"github.com/codefreex/kestiro/pkg/mcpaudit"
	"github.com/codefreex/kestiro/pkg/store"
)

// The coding-agent guard lives under `kestiro guard`: `guard hooks ...`
// manages the hooks and `guard hook --agent <name>` is what the agents run.
func init() {
	RegisterGuardSubcommand(func(app *App) *cobra.Command { return hooks.NewHooksCmd(mcpHooksEnv(app)) })
	RegisterGuardSubcommand(func(app *App) *cobra.Command { return hooks.NewHookCmd(mcpHooksEnv(app)) })
}

func mcpHooksEnv(app *App) hooks.Env {
	return hooks.Env{
		Out: app.Out, Err: app.Err,
		JSON:        func() bool { return app.JSON },
		Yes:         func() bool { return app.Yes },
		DB:          func(ctx context.Context) (*store.DB, error) { return app.DB(ctx) },
		Project:     app.Project,
		Actor:       mcpActor,
		Interactive: mcpInteractive,
		Exe:         mcpHookExe,
		Cloud:       func() hooks.Cloud { return cloudHookLink(app) },
		Files:       hookFiles(),
	}
}

// mcpHookExe, when set (tests), is the program hooks run instead of this one.
var mcpHookExe func() (string, error)

var (
	mcpExtraMu sync.Mutex
	mcpExtra   []func(app *App) *cobra.Command
)

// MCPServeCmd builds `kestiro mcp serve` (Kestiro as an MCP server). It is
// nil until the module that serves MCP sets it from an init() function in
// package cli:
//
//	func init() { MCPServeCmd = func(app *App) *cobra.Command { ... } }
//
// newMCPCmd mounts it under `kestiro mcp`; the command's Use should be
// "serve". RegisterMCPSubcommand works the same way for other subcommands.
var MCPServeCmd func(app *App) *cobra.Command

// RegisterMCPSubcommand adds a subcommand under `kestiro mcp`, for example
// `mcp serve` (Kestiro as an MCP server). Call it from an init() function in
// package cli; this file never needs editing for it. A name that is already
// taken (audit, pin, verify-pins) is ignored.
func RegisterMCPSubcommand(build func(app *App) *cobra.Command) {
	mcpExtraMu.Lock()
	defer mcpExtraMu.Unlock()
	mcpExtra = append(mcpExtra, build)
}

// newMCPCmd builds `kestiro mcp` (DET-012, DET-013, GRD-010).
func newMCPCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Audit MCP servers and coding-agent settings, and pin MCP tools",
		Long: `Finds the coding agents on this machine (Claude Code, Cursor, Codex, opencode, GitHub Copilot CLI,
Gemini CLI, VS Code, Windsurf, Claude Desktop), reads their MCP servers, permissions and hooks, and
reports what puts you at risk. Nothing is changed.

Pin a server's tools to approve their current definitions; Guard then blocks any tool whose name,
description or inputs change later.`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newMCPAuditCmd(app), newMCPPinCmd(app), newMCPVerifyPinsCmd(app))
	mcpExtraMu.Lock()
	extra := append([]func(*App) *cobra.Command(nil), mcpExtra...)
	mcpExtraMu.Unlock()
	if MCPServeCmd != nil {
		extra = append([]func(*App) *cobra.Command{MCPServeCmd}, extra...)
	}
	taken := map[string]bool{}
	for _, c := range cmd.Commands() {
		taken[c.Name()] = true
	}
	for _, build := range extra {
		c := build(app)
		if c == nil || taken[c.Name()] {
			continue
		}
		taken[c.Name()] = true
		cmd.AddCommand(c)
	}
	return cmd
}

// ---------------------------------------------------------------------------
// Shared helpers (prefixed mcp).

func mcpActor() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		name := u.Username
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		return name
	}
	for _, k := range []string{"USER", "USERNAME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return "local user"
}

// mcpInteractive is replaced in tests.
var mcpInteractive = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

// mcpDiscoverOptions is replaced in tests (to point at a fake home).
var mcpDiscoverOptions = func(app *App) agents.Options {
	return agents.Options{Project: app.Project()}
}

func mcpDiscover(app *App, only []string) (*agents.Inventory, error) {
	o := mcpDiscoverOptions(app)
	for _, a := range only {
		if !agents.Known(a) {
			return nil, core.Usage("unknown agent %q (known: %s)", a, strings.Join(agents.IDs(), ", "))
		}
	}
	o.Agents = only
	if mcpHookExe != nil {
		exe, err := mcpHookExe()
		if err != nil {
			return nil, err
		}
		o.Exe = exe
	}
	inv, err := agents.Discover(o)
	if err != nil {
		return nil, fmt.Errorf("find coding agents: %w", err)
	}
	return inv, nil
}

type mcpToolFlags struct {
	file    string
	server  string
	agents  []string
	timeout time.Duration
}

func (f *mcpToolFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.file, "tools", "", "read tool lists from a JSON file instead of starting servers")
	cmd.Flags().StringVar(&f.server, "server", "", "server name for a --tools file that lists one server")
	cmd.Flags().StringSliceVar(&f.agents, "agent", nil, "only servers of these agents ("+strings.Join(agents.IDs(), ", ")+")")
	cmd.Flags().DurationVar(&f.timeout, "timeout", 45*time.Second, "how long to wait for each server")
}

// mcpSelect picks servers by name (all enabled servers when names is
// empty), one entry per name.
func mcpSelect(inv *agents.Inventory, names []string) ([]agents.Server, error) {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	seen := map[string]bool{}
	var out []agents.Server
	for _, s := range inv.Servers {
		if seen[s.Name] {
			continue
		}
		if len(want) > 0 && !want[s.Name] {
			continue
		}
		if len(want) == 0 && s.Disabled {
			continue
		}
		seen[s.Name] = true
		out = append(out, s)
	}
	for n := range want {
		if !seen[n] {
			return nil, core.Usage("no MCP server named %q was found (see kestiro mcp audit)", n)
		}
	}
	return out, nil
}

// mcpToolLists gets tool lists from a file or by connecting to servers.
// Starting a stdio server runs a program from an agent's config, so it
// needs a yes from a person (or --yes).
func mcpToolLists(ctx context.Context, app *App, inv *agents.Inventory, names []string, f mcpToolFlags) ([]mcpaudit.ToolList, error) {
	if f.file != "" {
		raw, err := os.ReadFile(f.file)
		if err != nil {
			return nil, core.Usage("read %s: %v", f.file, err)
		}
		lists, err := mcpaudit.ParseToolsFile(raw, f.server)
		if err != nil {
			return nil, core.Usage("%s: %v", f.file, err)
		}
		if len(names) > 0 {
			want := map[string]bool{}
			for _, n := range names {
				want[n] = true
			}
			var keep []mcpaudit.ToolList
			for _, l := range lists {
				if want[l.Server] {
					keep = append(keep, l)
				}
			}
			lists = keep
		}
		return lists, nil
	}
	servers, err := mcpSelect(inv, names)
	if err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		return nil, nil
	}
	var local []agents.Server
	for _, s := range servers {
		if s.Transport != "http" {
			local = append(local, s)
		}
	}
	if len(local) > 0 && !app.Yes {
		if !mcpInteractive() {
			return nil, core.Refused("listing tools starts these MCP servers on this machine: %s. Run again with --yes to allow it, or use --tools <file>", mcpNames(local))
		}
		fmt.Fprintln(app.Err, "To list their tools, Kestiro will start these MCP servers on this machine:")
		for _, s := range local {
			fmt.Fprintf(app.Err, "  %s (%s): %s\n", s.Name, agents.Name(s.Agent), s.Launch())
		}
		fmt.Fprint(app.Err, "Start them? Type yes to continue: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if !strings.EqualFold(strings.TrimSpace(line), "yes") {
			return nil, core.Refused("canceled; no server was started")
		}
	}
	var out []mcpaudit.ToolList
	for _, s := range servers {
		app.Infof("Listing the tools of %s ...", s.Name)
		tools, err := mcpaudit.FetchTools(ctx, s, mcpaudit.FetchOptions{Timeout: f.timeout})
		tl := mcpaudit.ToolList{Server: s.Name, Tools: tools, Source: "live", Agents: []string{s.Agent}}
		if err != nil {
			tl.Error = err.Error()
		}
		out = append(out, tl)
	}
	return out, nil
}

func mcpNames(ss []agents.Server) string {
	var n []string
	for _, s := range ss {
		n = append(n, s.Name)
	}
	return strings.Join(n, ", ")
}

// ---------------------------------------------------------------------------
// kestiro mcp audit

func newMCPAuditCmd(app *App) *cobra.Command {
	var tf mcpToolFlags
	var connect, save, showInfo bool
	var failOn string
	cmd := &cobra.Command{
		Use:   "audit [server...]",
		Short: "Check MCP servers and coding-agent settings for risks",
		Long: `Reads every coding agent's MCP servers, permissions, hooks and instruction files and reports:
packages started without a fixed version, secrets written into configs, remote servers without
encryption or sign-in, servers given the whole disk or home folder, settings that let an agent act
without asking, hooks that run commands by themselves, hidden characters, and (when tool lists are
available) tool descriptions that carry instructions for the model, two servers offering the same
tool name, and tools that changed since you pinned them.

When a server starts from a source file on this computer (Python, JavaScript, TypeScript, Go or C#),
its code is read too: tools that pass the model's text to a shell, a database, a file path, a web
address, code or an object loader, tools that return all environment variables, and servers that are
open to the network without a sign-in. The code is never started for this.

Tool lists come from the last kestiro mcp pin, from --tools <file>, or from --connect, which starts
each server to ask for its tools.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			threshold, err := core.ParseSeverity(failOn)
			if err != nil {
				return core.Usage("--fail-on: %v", err)
			}
			inv, err := mcpDiscover(app, tf.agents)
			if err != nil {
				return err
			}
			opts := mcpaudit.Options{}
			db, dbErr := app.DB(ctx)
			if dbErr == nil {
				if ps, err := pins.NewStore(db).Pins(ctx); err == nil {
					opts.Pins = ps
				}
				if saved, err := mcpaudit.SavedToolLists(ctx, db); err == nil {
					opts.Tools = saved
				}
			}
			if connect || tf.file != "" {
				fresh, err := mcpToolLists(ctx, app, inv, args, tf)
				if err != nil {
					return err
				}
				opts.Tools = mergeLists(opts.Tools, fresh)
				if dbErr == nil {
					if err := mcpaudit.SaveToolLists(ctx, db, fresh, time.Now()); err != nil {
						app.Infof("Could not keep the tool lists for later audits: %v", err)
					}
				}
			}
			if len(args) > 0 {
				inv.Servers = filterServers(inv.Servers, args)
			}
			opts.Code, opts.Notes = mcpServerCode(ctx, inv)
			rep := mcpaudit.Audit(inv, opts)
			var ids []string
			if save {
				if dbErr != nil {
					return dbErr
				}
				ids, err = mcpSave(ctx, app, db, rep)
				if err != nil {
					return err
				}
			}
			view := struct {
				*mcpaudit.Report
				Servers []agents.Server `json:"server_list"`
				IDs     []string        `json:"finding_ids,omitempty"`
			}{rep, inv.Servers, ids}
			if err := app.Print(view, func(w io.Writer) { mcpPrintAudit(w, inv, rep, ids, showInfo) }); err != nil {
				return err
			}
			if n := rep.AtLeast(threshold); n > 0 {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d finding(s) at %s or above", n, threshold)}
			}
			return nil
		},
	}
	tf.add(cmd)
	cmd.Flags().BoolVar(&connect, "connect", false, "start each server (or connect to it) to check its tools")
	cmd.Flags().BoolVar(&save, "save", false, "record the results as findings of this project (numbered KST-n)")
	cmd.Flags().BoolVar(&showInfo, "all", false, "also show informational notes about tool inputs")
	cmd.Flags().StringVar(&failOn, "fail-on", "high", "exit with code 1 when a finding is at or above this severity")
	return cmd
}

func mergeLists(base, fresh []mcpaudit.ToolList) []mcpaudit.ToolList {
	idx := map[string]int{}
	out := append([]mcpaudit.ToolList(nil), base...)
	for i, l := range out {
		idx[l.Server] = i
	}
	for _, l := range fresh {
		if i, ok := idx[l.Server]; ok {
			if l.Error == "" {
				out[i] = l
			} else {
				out[i].Error = l.Error
			}
			continue
		}
		idx[l.Server] = len(out)
		out = append(out, l)
	}
	return out
}

func filterServers(ss []agents.Server, names []string) []agents.Server {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var out []agents.Server
	for _, s := range ss {
		if want[s.Name] {
			out = append(out, s)
		}
	}
	return out
}

// mcpSave records the audit as findings of the current project.
func mcpSave(ctx context.Context, app *App, db *store.DB, rep *mcpaudit.Report) ([]string, error) {
	root := app.Project()
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		return nil, core.Usage("the project folder %s does not exist", root)
	}
	st := findings.New(db, findings.Options{})
	p, err := st.EnsureProject(ctx, root, "")
	if err != nil {
		return nil, err
	}
	scan, err := st.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"mcp", "config"}, Source: "kestiro mcp audit"})
	if err != nil {
		return nil, err
	}
	res, err := st.Ingest(ctx, p.ID, scan.ID, mcpaudit.ToInputs(rep.Findings), findings.IngestOptions{Actor: mcpActor()})
	status := findings.ScanComplete
	if err != nil {
		status = findings.ScanFailed
	}
	if _, ferr := st.FinishScan(ctx, scan.ID, findings.ScanFinish{Status: status, CoveragePct: 100}); ferr != nil && err == nil {
		err = ferr
	}
	if err != nil {
		return nil, err
	}
	return res.IDs, nil
}

func mcpSeverityWord(s core.Severity) string {
	switch s {
	case core.SevCritical:
		return "Critical"
	case core.SevHigh:
		return "High"
	case core.SevMedium:
		return "Medium"
	case core.SevLow:
		return "Low"
	}
	return "Note"
}

func mcpPrintAudit(w io.Writer, inv *agents.Inventory, rep *mcpaudit.Report, ids []string, showInfo bool) {
	var found []string
	for _, a := range inv.Agents {
		if a.Installed {
			found = append(found, fmt.Sprintf("%s (%d MCP server%s)", a.Name, a.Servers, mcpPlural(a.Servers)))
		}
	}
	if len(found) == 0 {
		fmt.Fprintln(w, "No coding agents or MCP configs were found on this machine.")
	} else {
		fmt.Fprintf(w, "Checked: %s.\n", strings.Join(found, ", "))
	}
	if len(rep.OwnChecks) > 0 {
		var names []string
		for _, id := range rep.OwnChecks {
			names = append(names, agents.Name(id))
		}
		fmt.Fprintf(w, "Kestiro's own hooks are in the settings of: %s.\n", strings.Join(names, ", "))
	}
	if rep.ToolsChecked > 0 {
		fmt.Fprintf(w, "Tool definitions checked: %d.\n", rep.ToolsChecked)
	}
	shown, hidden := 0, 0
	for i, f := range rep.Findings {
		if f.Severity == core.SevInfo && !showInfo {
			hidden++
			continue
		}
		shown++
		label := mcpSeverityWord(f.Severity)
		if !f.Confirmed {
			label += ", unconfirmed"
		}
		id := ""
		if i < len(ids) && len(ids) == len(rep.Findings) {
			id = ids[i] + "  "
		}
		fmt.Fprintf(w, "\n%s[%s] %s\n", id, label, f.Title)
		if where := f.Where(); where != "" {
			fmt.Fprintf(w, "  Where: %s\n", where)
		}
		fmt.Fprintf(w, "  Why:   %s\n", f.Detail)
		if f.Evidence != "" {
			fmt.Fprintf(w, "  Seen:  %s\n", f.Evidence)
		}
		fmt.Fprintf(w, "  Fix:   %s\n", f.Fix)
	}
	fmt.Fprintln(w)
	if shown == 0 {
		fmt.Fprintln(w, "No problems found.")
	} else {
		var parts []string
		for _, s := range []core.Severity{core.SevCritical, core.SevHigh, core.SevMedium, core.SevLow} {
			if n := rep.Counts[s]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(mcpSeverityWord(s))))
			}
		}
		fmt.Fprintf(w, "Found: %s.\n", strings.Join(parts, ", "))
	}
	if hidden > 0 {
		fmt.Fprintf(w, "%d note%s about tool inputs not shown (use --all).\n", hidden, mcpPlural(hidden))
	}
	for _, n := range rep.Notes {
		fmt.Fprintln(w, "Note: "+n)
	}
	if len(ids) > 0 {
		fmt.Fprintf(w, "Recorded as findings %s. See them with: kestiro findings\n", mcpRange(ids))
	}
}

func mcpRange(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	s := append([]string(nil), ids...)
	sort.Strings(s)
	if len(s) <= 4 {
		return strings.Join(s, ", ")
	}
	return s[0] + " to " + s[len(s)-1]
}

func mcpPlural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// ---------------------------------------------------------------------------
// kestiro mcp pin

func newMCPPinCmd(app *App) *cobra.Command {
	var tf mcpToolFlags
	var includeFlagged bool
	cmd := &cobra.Command{
		Use:   "pin [server...]",
		Short: "Approve the current tool definitions of MCP servers",
		Long: `Lists each server's tools and records a fingerprint of every tool's name, description and inputs.
From then on Guard blocks any tool whose definition changes, until someone pins it again.
Tools whose descriptions carry instructions for the model or hide characters are not pinned
unless you pass --include-flagged.

Without server names, every enabled server is pinned, but a tool that changed since it was pinned
is left out: name its server (kestiro mcp pin <server>) to accept the change. Listing tools starts
stdio servers on this machine, so Kestiro asks first (or pass --yes).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			inv, err := mcpDiscover(app, tf.agents)
			if err != nil {
				return err
			}
			lists, err := mcpToolLists(ctx, app, inv, args, tf)
			if err != nil {
				return err
			}
			if len(lists) == 0 {
				return core.Usage("no MCP servers to pin (see kestiro mcp audit)")
			}
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			// Naming a server accepts changes to its tools; pinning every
			// server at once never does (see PinOptions.AcceptChanged).
			res, err := mcpaudit.Pin(ctx, db, lists, mcpActor(), mcpaudit.PinOptions{IncludeFlagged: includeFlagged,
				AcceptChanged: len(args) > 0})
			if err != nil {
				return err
			}
			var failed []string
			for _, l := range lists {
				if l.Error != "" {
					failed = append(failed, l.Server+": "+l.Error)
				}
			}
			view := map[string]any{"pinned": res.Pinned, "skipped": res.Skipped, "errors": failed}
			if err := app.Print(view, func(w io.Writer) {
				byServer := map[string]int{}
				for _, p := range res.Pinned {
					byServer[p.Server]++
				}
				names := make([]string, 0, len(byServer))
				for s := range byServer {
					names = append(names, s)
				}
				sort.Strings(names)
				for _, s := range names {
					fmt.Fprintf(w, "Pinned %d tool%s of %s.\n", byServer[s], mcpPlural(byServer[s]), s)
				}
				for _, s := range res.Skipped {
					fmt.Fprintf(w, "Not pinned: %s on %s, because %s.\n", s.Tool, s.Server, s.Reason)
				}
				for _, f := range failed {
					fmt.Fprintf(w, "Could not list tools of %s\n", f)
				}
				if len(res.Pinned) > 0 {
					fmt.Fprintln(w, "Guard now blocks these tools if their definitions change. Check for changes with: kestiro mcp verify-pins")
				}
			}); err != nil {
				return err
			}
			if len(failed) > 0 || len(res.Skipped) > 0 {
				return &core.ExitError{Code: core.ExitPartial, Err: errors.New("some tools were not pinned")}
			}
			return nil
		},
	}
	tf.add(cmd)
	cmd.Flags().BoolVar(&includeFlagged, "include-flagged", false, "also pin tools whose descriptions look like instructions or hide characters")
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro mcp verify-pins

func newMCPVerifyPinsCmd(app *App) *cobra.Command {
	var tf mcpToolFlags
	cmd := &cobra.Command{
		Use:   "verify-pins [server...]",
		Short: "Check that pinned MCP tools have not changed",
		Long: `Lists each server's tools again and compares them with what was pinned. A changed tool may mean the
server was altered after you approved it; Guard blocks such tools until they are pinned again.
Exits with code 1 when a pinned tool changed.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			inv, err := mcpDiscover(app, tf.agents)
			if err != nil {
				return err
			}
			names := args
			if len(names) == 0 && tf.file == "" {
				// Only servers that have pins.
				ps, err := pins.NewStore(db).Pins(ctx)
				if err != nil {
					return err
				}
				set := map[string]bool{}
				for _, p := range ps {
					set[p.Server] = true
				}
				present := map[string]bool{}
				for _, s := range inv.Servers {
					present[s.Name] = true
				}
				for s := range set {
					if present[s] {
						names = append(names, s)
					}
				}
				sort.Strings(names)
				if len(names) == 0 {
					return app.Print(map[string]any{"checks": []any{}}, func(w io.Writer) {
						fmt.Fprintln(w, "No pinned MCP servers were found. Pin them first with: kestiro mcp pin")
					})
				}
			}
			lists, err := mcpToolLists(ctx, app, inv, names, tf)
			if err != nil {
				return err
			}
			res, err := mcpaudit.VerifyPins(ctx, db, lists)
			if err != nil {
				return err
			}
			var failed []string
			for _, l := range lists {
				if l.Error != "" {
					failed = append(failed, l.Server+": "+l.Error)
				}
			}
			view := map[string]any{"result": res, "errors": failed}
			if err := app.Print(view, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "SERVER\tTOOL\tSTATE\tWHAT CHANGED")
				for _, c := range res.Checks {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.Server, c.Tool, c.Status.Label(), strings.Join(c.Changes, ", "))
				}
				tw.Flush()
				for _, f := range failed {
					fmt.Fprintf(w, "Could not list tools of %s\n", f)
				}
				switch {
				case res.Drift():
					fmt.Fprintf(w, "\n%d pinned tool%s changed. Guard blocks them until you review and pin again (kestiro mcp pin <server>).\n", res.Changed, mcpPlural(res.Changed))
				case len(res.Checks) > 0:
					fmt.Fprintln(w, "\nNo pinned tool changed.")
				}
				if res.New > 0 {
					fmt.Fprintf(w, "%d tool%s not approved yet.\n", res.New, mcpPlural(res.New))
				}
			}); err != nil {
				return err
			}
			if res.Drift() {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d pinned tool(s) changed", res.Changed)}
			}
			if len(failed) > 0 {
				return &core.ExitError{Code: core.ExitPartial, Err: errors.New("some servers could not be checked")}
			}
			return nil
		},
	}
	tf.add(cmd)
	return cmd
}
