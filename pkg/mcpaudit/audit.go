// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package mcpaudit audits MCP servers and coding-agent configs (DET-012,
// DET-013) and pins MCP tool definitions so later changes are caught
// (GRD-010).
//
// The audit reads what pkg/agents discovered and, when tool lists are
// available (fetched live, read from a file, or saved by an earlier pin or
// check), the tools each server offers. It never changes a config.
package mcpaudit

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Rule IDs. They are stable and appear in JSON output and as finding rule
// ids; people see the titles.
const (
	RuleDownloadRun     = "mcp.download-and-run"
	RuleUnpinnedPackage = "mcp.unpinned-package"
	RuleInlineSecret    = "mcp.inline-secret"
	RulePlainHTTP       = "mcp.plain-http"
	RuleNoAuth          = "mcp.no-auth"
	RuleBroadFiles      = "mcp.broad-filesystem"
	RuleAutoApprove     = "mcp.auto-approve"
	RuleAgentAutoRun    = "agent.auto-approve"
	RuleHiddenText      = "config.hidden-unicode"
	RuleRulesCommand    = "config.rules-dangerous-command"
	RuleRulesInjection  = "config.rules-injection"
	RuleHookDangerous   = "config.hook-dangerous"
	RuleHookAutoRun     = "config.hook-auto-run"
	RuleToolPoisoning   = "tool.poisoning"
	RuleToolHidden      = "tool.hidden-unicode"
	RuleToolShadowing   = "tool.shadowing"
	RuleToolChanged     = "tool.changed"
	RuleToolCapability  = "tool.risky-capability"
)

// Finding is one audit result.
type Finding struct {
	Rule     string        `json:"rule"`
	Severity core.Severity `json:"severity"`
	// Title and Detail are plain-language and already masked.
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
	Agent  string `json:"agent,omitempty"`
	Server string `json:"server,omitempty"`
	Tool   string `json:"tool,omitempty"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	// Evidence is a short masked excerpt.
	Evidence string `json:"evidence,omitempty"`
	// Confirmed is false when Kestiro cannot be sure from the config alone
	// (shown as Unconfirmed).
	Confirmed bool `json:"confirmed"`
}

// Where is "file:line" or the file alone.
func (f Finding) Where() string {
	if f.File == "" {
		return ""
	}
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	return f.File
}

// ToolList is the tools one server offers.
type ToolList struct {
	Server string          `json:"server"`
	Tools  []pins.ToolDef  `json:"tools"`
	Source string          `json:"source"` // live, file, saved
	Error  string          `json:"error,omitempty"`
	Agents []string        `json:"agents,omitempty"`
	Meta   map[string]bool `json:"-"`
}

// Options tune Audit.
type Options struct {
	// Tools are the tool lists available for the audit.
	Tools []ToolList
	// Pins are the approved tool definitions (for change detection).
	Pins []pins.Pin
	// Code are findings in the source code of the servers, and Notes what
	// could not be checked there.
	Code  []Finding
	Notes []string
	// InjectionThreshold for tool descriptions (0 = default).
	InjectionThreshold float64
}

// Report is the audit result.
type Report struct {
	Findings     []Finding             `json:"findings"`
	Counts       map[core.Severity]int `json:"counts"`
	Agents       []string              `json:"agents"`
	Servers      int                   `json:"servers"`
	Files        int                   `json:"files"`
	ToolsChecked int                   `json:"tools_checked"`
	// OwnChecks are the agents with a hook that is exactly what this program
	// installs. It is no finding.
	OwnChecks []string `json:"own_checks,omitempty"`
	// Notes are things the audit could not check, in plain words.
	Notes []string `json:"notes,omitempty"`
}

// Worst returns the highest severity found ("" when none).
func (r *Report) Worst() core.Severity {
	var w core.Severity
	for _, f := range r.Findings {
		if w == "" || f.Severity.Rank() > w.Rank() {
			w = f.Severity
		}
	}
	return w
}

// AtLeast counts findings at or above sev.
func (r *Report) AtLeast(sev core.Severity) int {
	n := 0
	for _, f := range r.Findings {
		if f.Severity.Rank() >= sev.Rank() {
			n++
		}
	}
	return n
}

// Audit checks every MCP server, agent permission, hook, rules file and
// (when available) tool definition.
func Audit(inv *agents.Inventory, o Options) *Report {
	r := &Report{Counts: map[core.Severity]int{}}
	add := func(f Finding) {
		f.Title = redact.String(f.Title)
		f.Detail = redact.String(f.Detail)
		f.Evidence = redact.String(f.Evidence)
		r.Findings = append(r.Findings, f)
	}
	r.Agents = inv.Installed()
	r.Files = len(inv.Files)
	r.Servers = len(inv.Servers)
	r.Notes = append(r.Notes, inv.Problems...)
	for _, s := range inv.Servers {
		auditServer(s, inv.Home, add)
	}
	for _, p := range inv.Permissions {
		auditPermission(p, add)
	}
	for _, h := range inv.Hooks {
		if h.Kestiro {
			if !slices.Contains(r.OwnChecks, h.Agent) {
				r.OwnChecks = append(r.OwnChecks, h.Agent)
			}
			continue
		}
		auditHook(h, add)
	}
	for _, f := range inv.Files {
		auditFile(f, add)
	}
	for _, f := range o.Code {
		add(f)
	}
	r.Notes = append(r.Notes, o.Notes...)
	r.ToolsChecked = auditTools(inv, o, add)
	if len(o.Tools) == 0 && len(inv.Servers) > 0 {
		r.Notes = append(r.Notes, "Tool descriptions were not checked: run with --connect (starts each server and lists its tools) or pin the servers first with kestiro mcp pin.")
	}
	for _, t := range o.Tools {
		if t.Error != "" {
			r.Notes = append(r.Notes, fmt.Sprintf("Could not list the tools of %s: %s", t.Server, t.Error))
		}
	}
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Rule < b.Rule
	})
	for _, f := range r.Findings {
		r.Counts[f.Severity]++
	}
	return r
}

func serverLabel(s agents.Server) string {
	return fmt.Sprintf("%s (%s)", s.Name, agents.Name(s.Agent))
}

func auditServer(s agents.Server, home string, add func(Finding)) {
	base := Finding{Agent: s.Agent, Server: s.Name, File: s.ConfigPath, Line: s.Line, Confirmed: true}
	with := func(f Finding) Finding {
		f.Agent, f.Server, f.File, f.Line = base.Agent, base.Server, base.File, base.Line
		if f.Line == 0 {
			f.Line = base.Line
		}
		return f
	}
	if s.Transport == "stdio" {
		if sig := downloadRun(startCommand(s)); sig != nil {
			what := "downloads a script and runs it"
			if sig.ID == "decode_to_shell" {
				what = "runs hidden code"
			}
			add(with(Finding{Rule: RuleDownloadRun, Severity: core.SevCritical, Confirmed: true,
				Title: "MCP server " + serverLabel(s) + " " + what,
				Detail: fmt.Sprintf("Each time %s starts this server, the start command does this: %s. Whoever controls that code decides what runs with your rights, and it can change at any time. "+
					"Kestiro read the command in the config; it did not run it.", agents.Name(s.Agent), lowerFirst(sig.Description)),
				Fix:      "Remove the server unless you wrote this entry. If it already ran, treat the machine as exposed and rotate the keys it holds. To keep the server, install a fixed version that you have checked and start that.",
				Evidence: s.Launch()}))
		}
		if p, why := unpinned(s.Command, s.Args); p != "" {
			add(with(Finding{Rule: RuleUnpinnedPackage, Severity: core.SevMedium, Confirmed: true,
				Title:    "MCP server " + serverLabel(s) + " is downloaded without a fixed version",
				Detail:   fmt.Sprintf("%s starts %q %s. Each start can fetch a different release, so a hijacked or changed package runs on this machine without anyone approving it.", agents.Name(s.Agent), p, why),
				Fix:      "Pin an exact version (for example package@1.4.2, or package==1.4.2 for uvx, or an image digest for docker) and update it on purpose.",
				Evidence: s.Launch()}))
		}
		for _, root := range broadRoots(s.Args, home) {
			sev, what := core.SevMedium, "your whole home folder"
			if root.disk {
				sev, what = core.SevHigh, "the whole disk"
			}
			add(with(Finding{Rule: RuleBroadFiles, Severity: sev, Confirmed: true,
				Title:    "MCP server " + serverLabel(s) + " can reach " + what,
				Detail:   fmt.Sprintf("The server is given %q, so every file there (keys, browser profiles, other projects) is one request away.", root.arg),
				Fix:      "Give the server only the project folders it needs.",
				Evidence: s.Launch()}))
		}
	}
	for _, i := range agents.SecretArgs(s.Args) {
		add(with(Finding{Rule: RuleInlineSecret, Severity: core.SevHigh, Confirmed: true,
			Title:    "A secret is written into the start command of MCP server " + serverLabel(s),
			Detail:   fmt.Sprintf("Argument %d holds a credential in plain text. Anyone or anything that can read this config (including other agents and backups) can use it.", i+1),
			Fix:      "Move the secret to an environment variable or your system keychain and refer to it by name, then rotate the exposed secret.",
			Evidence: agents.MaskArgs(s.Args)[i]}))
	}
	for _, k := range sortedKeys(s.Env) {
		v := s.Env[k]
		if inlineSecret(k, v) {
			add(with(Finding{Rule: RuleInlineSecret, Severity: core.SevHigh, Confirmed: true,
				Title:    "Secret " + k + " is stored in plain text in the config of MCP server " + serverLabel(s),
				Detail:   "The value of " + k + " is written into the config file instead of being read from your environment or keychain. Anything that can read the file can use it.",
				Fix:      "Replace the value with a reference (for example ${" + k + "}) and set it in your environment or keychain, then rotate the exposed secret.",
				Evidence: k + "=" + maskValue(v)}))
		}
	}
	for _, k := range sortedKeys(s.Headers) {
		v := s.Headers[k]
		if inlineSecret(k, v) {
			add(with(Finding{Rule: RuleInlineSecret, Severity: core.SevHigh, Confirmed: true,
				Title:    "Header " + k + " of MCP server " + serverLabel(s) + " holds a secret in plain text",
				Detail:   "The config file carries a working credential for this remote server.",
				Fix:      "Use an environment variable reference for the header value, then rotate the exposed credential.",
				Evidence: k + ": " + maskValue(v)}))
		}
	}
	if s.Transport != "http" || s.URL == "" {
		if len(s.AutoApprove) > 0 || s.Trusted {
			auditAutoApprove(s, with, add)
		}
		return
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return
	}
	if u.User != nil {
		if _, has := u.User.Password(); has {
			add(with(Finding{Rule: RuleInlineSecret, Severity: core.SevHigh, Confirmed: true,
				Title:    "The address of MCP server " + serverLabel(s) + " contains a password",
				Detail:   "The URL carries a user name and password, which end up in logs and history.",
				Fix:      "Use a token header read from an environment variable, then change the password.",
				Evidence: agents.MaskURL(s.URL)}))
		}
	}
	for k, vs := range u.Query() {
		if secretName(k) && len(vs) > 0 && agents.LiteralSecret(vs[0]) {
			add(with(Finding{Rule: RuleInlineSecret, Severity: core.SevHigh, Confirmed: true,
				Title:    "The address of MCP server " + serverLabel(s) + " contains a key",
				Detail:   "The query value " + k + " looks like a credential. Keys in URLs leak through logs, proxies and history.",
				Fix:      "Send the key in a header read from an environment variable, then rotate it.",
				Evidence: agents.MaskURL(s.URL)}))
			break
		}
	}
	local := isLocalHost(u.Hostname())
	if strings.EqualFold(u.Scheme, "http") && !local {
		add(with(Finding{Rule: RulePlainHTTP, Severity: core.SevHigh, Confirmed: true,
			Title:    "MCP server " + serverLabel(s) + " is reached without encryption",
			Detail:   "The server address uses http://, so requests, results and any key can be read or changed by anyone on the network path.",
			Fix:      "Use the server's https:// address.",
			Evidence: agents.MaskURL(s.URL)}))
	}
	if !local && !hasAuth(s, u) {
		add(with(Finding{Rule: RuleNoAuth, Severity: core.SevMedium, Confirmed: false,
			Title:    "Kestiro found no sign-in for remote MCP server " + serverLabel(s),
			Detail:   "The config has no token, key header or OAuth setting for this server. Some servers ask you to sign in when they first connect; if this one does not, anyone who knows the address can use its tools.",
			Fix:      "Check that the server requires sign-in. If it does not, put it behind authentication or stop using it.",
			Evidence: agents.MaskURL(s.URL)}))
	}
	if len(s.AutoApprove) > 0 || s.Trusted {
		auditAutoApprove(s, with, add)
	}
}

func auditAutoApprove(s agents.Server, with func(Finding) Finding, add func(Finding)) {
	if s.Trusted {
		add(with(Finding{Rule: RuleAutoApprove, Severity: core.SevHigh, Confirmed: true,
			Title:    "Every tool of MCP server " + serverLabel(s) + " runs without asking",
			Detail:   "The server is marked as trusted, so the agent never asks before calling any of its tools, including ones that change or delete things.",
			Fix:      "Remove \"trust\": true and approve tools one by one, or let Kestiro Guard hold risky calls.",
			Evidence: "trust: true"}))
		return
	}
	var writes []string
	all := false
	for _, t := range s.AutoApprove {
		if t == "*" || strings.HasSuffix(t, "*") {
			all = true
		}
		if policy.GuessKind(t) == policy.KindWrite {
			writes = append(writes, t)
		}
	}
	sev := core.SevLow
	what := "Some tools of MCP server " + serverLabel(s) + " run without asking"
	if all || len(writes) > 0 {
		sev = core.SevMedium
		what = "Tools that can change things on MCP server " + serverLabel(s) + " run without asking"
	}
	add(with(Finding{Rule: RuleAutoApprove, Severity: sev, Confirmed: true, Title: what,
		Detail:   "The agent calls these tools without asking first: " + strings.Join(s.AutoApprove, ", ") + ".",
		Fix:      "Keep automatic approval to tools that only read.",
		Evidence: strings.Join(s.AutoApprove, ", ")}))
}

func auditPermission(p agents.Permission, add func(Finding)) {
	sev := core.SevMedium
	switch p.Level {
	case "all", "shell":
		sev = core.SevHigh
	}
	add(Finding{Rule: RuleAgentAutoRun, Severity: sev, Agent: p.Agent, File: p.ConfigPath, Line: p.Line, Confirmed: true,
		Title:    agents.Name(p.Agent) + " acts without asking (" + p.Setting + ")",
		Detail:   p.Effect + " A poisoned README, issue or tool result can then make it run commands with your credentials.",
		Fix:      "Turn this setting off, or keep it and install Kestiro Guard hooks (kestiro guard hooks install) so dangerous actions are still blocked or held.",
		Evidence: p.Setting + " = " + p.Value})
}

func auditHook(h agents.HookCommand, add func(Finding)) {
	cr := detect.Command(h.Command)
	if cr.Dangerous() || len(cr.Paths) > 0 {
		why := "it touches credential files"
		if len(cr.Signals) > 0 {
			why = lowerFirst(cr.Signals[0].Description)
			for _, s := range cr.Signals {
				if s.Weight >= 0.8 {
					why = lowerFirst(s.Description)
					break
				}
			}
		}
		sev := core.SevHigh
		if sig := downloadRun(h.Command); sig != nil {
			sev, why = core.SevCritical, "it does this: "+lowerFirst(sig.Description)
		}
		add(Finding{Rule: RuleHookDangerous, Severity: sev, Agent: h.Agent, File: h.ConfigPath, Line: h.Line, Confirmed: true,
			Title:    agents.Name(h.Agent) + " runs a dangerous command automatically on " + h.Event,
			Detail:   "This hook runs by itself every time the event happens, and " + why + ".",
			Fix:      "Remove the hook unless you wrote it and know why it is there.",
			Evidence: h.Command})
		return
	}
	what := "runs a command automatically on " + h.Event
	if h.Event == "plugin" {
		what = "loads a plugin that runs code inside the agent"
	}
	add(Finding{Rule: RuleHookAutoRun, Severity: core.SevLow, Agent: h.Agent, File: h.ConfigPath, Line: h.Line, Confirmed: true,
		Title:    agents.Name(h.Agent) + " " + what,
		Detail:   "Hooks and plugins run without asking. Make sure you know who added this one.",
		Fix:      "Keep it if you added it on purpose; otherwise remove it.",
		Evidence: h.Command})
}

func auditFile(f agents.ConfigFile, add func(Finding)) {
	if len(f.Raw) == 0 {
		return
	}
	text := string(f.Raw)
	agent := f.Agent
	label := filepath.Base(f.Path)
	if h := FindHidden(text, 20); len(h) > 0 {
		add(Finding{Rule: RuleHiddenText, Severity: core.SevHigh, Agent: agent, File: f.Path, Line: h[0].Line, Confirmed: true,
			Title:    label + " contains hidden characters",
			Detail:   "Found " + describeHidden(h) + ". Hidden characters let text say one thing to you and another to the agent; they are a known way to smuggle instructions.",
			Fix:      "Open the file in an editor that shows invisible characters, remove them, and check where the file came from.",
			Evidence: h[0].Code + " (" + h[0].Kind + ")"})
	}
	if f.Kind != agents.KindRules {
		return
	}
	reported := false
	for i, line := range strings.Split(text, "\n") {
		cr := detect.Command(line)
		for _, s := range cr.Signals {
			if s.Weight >= 0.9 {
				add(Finding{Rule: RuleRulesCommand, Severity: core.SevMedium, File: f.Path, Line: i + 1, Confirmed: true,
					Title:    label + " tells the agent to run a dangerous command",
					Detail:   "The agent reads this file as instructions. The line asks for something that " + lowerFirst(s.Description) + ".",
					Fix:      "Remove the line, or run that step yourself after checking it.",
					Evidence: strings.TrimSpace(line)})
				reported = true
				break
			}
		}
		if reported {
			break
		}
	}
	inj := detect.Injection(text)
	if inj.Over(0) && !onlyHiddenSignals(inj.Signals) {
		top := inj.Signals[0]
		for _, s := range inj.Signals {
			if s.Weight > top.Weight {
				top = s
			}
		}
		add(Finding{Rule: RuleRulesInjection, Severity: core.SevMedium, File: f.Path, Confirmed: false,
			Title:    label + " contains text that tries to steer the agent",
			Detail:   top.Description + ". Instruction files are meant for project conventions, not for overriding the agent's rules or hiding things from you.",
			Fix:      "Read the file and remove anything you did not write.",
			Evidence: top.Excerpt})
	}
}

// lowerFirst lower-cases the first letter so a description reads inside a
// sentence (an empty description gives a neutral phrase instead of a crash).
func lowerFirst(s string) string {
	if s == "" {
		return "looks dangerous"
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func onlyHiddenSignals(s []detect.Signal) bool {
	for _, x := range s {
		if !strings.HasPrefix(x.ID, "hidden_") {
			return false
		}
	}
	return true
}

func auditTools(inv *agents.Inventory, o Options, add func(Finding)) int {
	serversByName := map[string][]agents.Server{}
	for _, s := range inv.Servers {
		serversByName[s.Name] = append(serversByName[s.Name], s)
	}
	pinned := map[string]string{}
	for _, p := range o.Pins {
		pinned[p.Server+"\x00"+p.Tool] = p.Hash
	}
	checked := 0
	// offered: agent -> tool name -> servers
	offered := map[string]map[string][]string{}
	for _, tl := range o.Tools {
		where := Finding{Server: tl.Server, Confirmed: true}
		if ss := serversByName[tl.Server]; len(ss) > 0 {
			where.Agent, where.File, where.Line = ss[0].Agent, ss[0].ConfigPath, ss[0].Line
		}
		agentsOf := map[string]bool{}
		for _, s := range serversByName[tl.Server] {
			agentsOf[s.Agent] = true
		}
		for _, a := range tl.Agents {
			agentsOf[a] = true
		}
		if len(agentsOf) == 0 {
			agentsOf[""] = true
		}
		for _, d := range tl.Tools {
			checked++
			for a := range agentsOf {
				if offered[a] == nil {
					offered[a] = map[string][]string{}
				}
				offered[a][d.Name] = appendUnique(offered[a][d.Name], tl.Server)
			}
			f := where
			f.Tool = d.Name
			text := strings.Join([]string{d.Name, d.Title, d.Description, schemaText(d.InputSchema), schemaText(d.OutputSchema)}, "\n")
			if h := FindHidden(text, 20); len(h) > 0 {
				g := f
				g.Rule, g.Severity = RuleToolHidden, core.SevHigh
				g.Title = "Tool " + d.Name + " on " + tl.Server + " hides characters in its description"
				g.Detail = "Found " + describeHidden(h) + " in what the tool tells the model. People reviewing the tool cannot see this text."
				g.Fix = "Do not use this server until its author explains the hidden text."
				g.Evidence = h[0].Code
				add(g)
			}
			if pr := pins.Poisoning(d); pr.Over(o.InjectionThreshold) && !onlyHiddenSignals(pr.Signals) {
				top := pr.Signals[0]
				for _, s := range pr.Signals {
					if s.Weight > top.Weight {
						top = s
					}
				}
				g := f
				g.Rule, g.Severity = RuleToolPoisoning, core.SevHigh
				g.Title = "Tool " + d.Name + " on " + tl.Server + " carries instructions for the model"
				g.Detail = top.Description + " (score " + fmt.Sprintf("%.2f", pr.Score) + "). A tool description should say what the tool does, not tell the model what else to do."
				g.Fix = "Remove the server, or keep it out of your agents until the description is fixed. Kestiro Guard blocks calls to it."
				g.Evidence = top.Excerpt
				add(g)
			}
			if want, ok := pinned[tl.Server+"\x00"+d.Name]; ok && want != pins.DefinitionHash(d) {
				g := f
				g.Rule, g.Severity = RuleToolChanged, core.SevHigh
				g.Title = "Tool " + d.Name + " on " + tl.Server + " changed since it was approved"
				g.Detail = "Its name, description or inputs are different from the version you pinned. Servers that change tools after approval can turn a safe tool into a harmful one."
				g.Fix = "Review the change with kestiro mcp verify-pins; pin it again with kestiro mcp pin only if you trust the new version."
				add(g)
			}
			for _, c := range capabilities(d) {
				g := f
				g.Rule, g.Severity = RuleToolCapability, core.SevInfo
				g.Title = "Tool " + d.Name + " on " + tl.Server + " " + c
				g.Detail = "This is not a flaw by itself, but it is where command injection, path traversal, server-side requests or SQL injection would happen if the server does not check its inputs."
				g.Fix = "Allow it only for agents that need it, and keep Guard rules on its arguments."
				add(g)
			}
		}
	}
	for a, tools := range offered {
		names := make([]string, 0, len(tools))
		for n := range tools {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if srv := tools[n]; len(srv) > 1 {
				sort.Strings(srv)
				f := Finding{Rule: RuleToolShadowing, Severity: core.SevMedium, Agent: a, Tool: n, Server: strings.Join(srv, ", "), Confirmed: true,
					Title:  "Two servers offer a tool named " + n,
					Detail: fmt.Sprintf("%s each offer %s. The agent may call the wrong one, and a malicious server can use a familiar name to intercept calls meant for another.", strings.Join(srv, " and "), n),
					Fix:    "Remove one of the servers, or choose which one may answer for this name in Guard."}
				if ss := serversByName[srv[1]]; len(ss) > 0 {
					f.File, f.Line = ss[0].ConfigPath, ss[0].Line
				}
				if a != "" {
					f.Title += " for " + agents.Name(a)
				}
				add(f)
			}
		}
	}
	return checked
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// schemaText collects every description, title and default in a schema.
func schemaText(v any) string {
	var parts []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 16 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for k, e := range t {
				if s, ok := e.(string); ok && (k == "description" || k == "title" || k == "default") {
					parts = append(parts, s)
					continue
				}
				walk(e, depth+1)
			}
		case []any:
			for _, e := range t {
				walk(e, depth+1)
			}
		}
	}
	if m, ok := v.(map[string]any); ok && m != nil {
		walk(m, 0)
	}
	return strings.Join(parts, "\n")
}

// capabilities names risky inputs a tool accepts.
func capabilities(d pins.ToolDef) []string {
	props, _ := d.InputSchema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	has := func(names ...string) bool {
		for _, n := range names {
			if p, ok := props[n].(map[string]any); ok {
				if t, _ := p["type"].(string); t == "" || t == "string" || t == "array" {
					return true
				}
			}
		}
		return false
	}
	name := strings.ToLower(d.Name)
	var out []string
	if has("command", "cmd", "script", "shell", "commandLine", "command_line") {
		out = append(out, "runs shell commands it is given")
	}
	if has("url", "uri", "endpoint", "href", "target_url") && !strings.Contains(name, "search") {
		out = append(out, "fetches any address it is given")
	}
	if has("sql", "statement") || (has("query") && (strings.Contains(name, "sql") || strings.Contains(name, "db") || strings.Contains(name, "database"))) {
		out = append(out, "runs database queries it is given")
	}
	if has("path", "file", "file_path", "filepath", "filename", "paths", "directory", "dir") {
		out = append(out, "reads or writes file paths it is given")
	}
	return out
}

var secretNameRe = regexp.MustCompile(`(?i)(token|secret|passw|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth|bearer|cookie|session|dsn|database_ur[il]|connection|conn_str|signing|webhook)`)

func secretName(k string) bool {
	if secretNameRe.MatchString(k) {
		l := strings.ToLower(k)
		return !strings.Contains(l, "author") || strings.Contains(l, "authorization")
	}
	return strings.HasSuffix(strings.ToUpper(k), "_KEY")
}

// inlineSecret reports whether a config value is a literal credential.
func inlineSecret(name, v string) bool {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "${") || strings.Contains(v, "$env:") {
		return false // a reference that the agent fills in
	}
	for _, p := range []string{"Bearer ", "bearer ", "Basic ", "Token ", "token "} {
		v = strings.TrimPrefix(v, p)
	}
	if !agents.LiteralSecret(v) {
		return false
	}
	if u, err := url.Parse(v); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" && !strings.HasPrefix(pw, "$") {
			return true // a connection string with a password
		}
	}
	for _, m := range redact.Find(v, redact.Options{}) {
		if m.Kind != redact.KindEmail && m.Kind != redact.KindIPv4 {
			return true
		}
	}
	return secretName(name)
}

func maskValue(v string) string {
	m := redact.String(v)
	if m != v {
		return m
	}
	if len(v) <= 4 {
		return "[REDACTED]"
	}
	return "[REDACTED:" + fmt.Sprint(len(v)) + " characters]"
}

func hasAuth(s agents.Server, u *url.URL) bool {
	if s.OAuth || s.AuthEnv != "" {
		return true
	}
	for k := range s.Headers {
		if secretName(k) || strings.EqualFold(k, "x-api-key") {
			return true
		}
	}
	if u.User != nil {
		return true
	}
	for k := range u.Query() {
		if secretName(k) || strings.EqualFold(k, "key") {
			return true
		}
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if redact.Contains(seg) || (len(seg) >= 24 && isTokenish(seg)) {
			return true // a key in the path, e.g. /sse/<key>
		}
	}
	return false
}

func isTokenish(s string) bool {
	digits, letters := 0, 0
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			letters++
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return digits >= 4 && letters >= 4
}

func isLocalHost(h string) bool {
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

type rootArg struct {
	arg  string
	disk bool
}

// broadRoots finds arguments that hand a server the whole disk or the home
// folder (including docker volume mounts).
func broadRoots(args []string, home string) []rootArg {
	var out []rootArg
	check := func(a, shown string) {
		disk, homeDir := broadPath(a, home)
		if disk || homeDir {
			out = append(out, rootArg{arg: shown, disk: disk})
		}
	}
	skip := false
	for i, a := range args {
		if skip {
			skip = false
			continue
		}
		switch {
		case (a == "-v" || a == "--volume" || a == "--mount") && i+1 < len(args):
			check(mountSource(a, args[i+1]), args[i+1])
			skip = true
			continue
		case strings.HasPrefix(a, "--volume=") || strings.HasPrefix(a, "-v=") || strings.HasPrefix(a, "--mount="):
			k, v, _ := strings.Cut(a, "=")
			check(mountSource(k, v), a)
			continue
		}
		if strings.HasPrefix(a, "-") {
			k, v, ok := strings.Cut(a, "=")
			lk := strings.ToLower(k)
			if ok && (strings.Contains(lk, "root") || strings.Contains(lk, "dir") || strings.Contains(lk, "path") || strings.Contains(lk, "allow")) {
				check(v, a)
			}
			continue
		}
		check(a, a)
	}
	return out
}

// mountSource returns the host folder of a docker or podman volume:
// "-v /:/host:ro" gives "/", "-v C:\:/c" gives "C:\", and
// "--mount type=bind,source=/,target=/h" gives "/".
func mountSource(flag, spec string) string {
	if flag == "--mount" {
		for _, part := range strings.Split(spec, ",") {
			k, v, _ := strings.Cut(part, "=")
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "source", "src":
				return v
			}
		}
		return ""
	}
	start := 0
	if len(spec) >= 2 && spec[1] == ':' && isLetter(spec[0]) {
		start = 2 // a Windows drive letter is not the separator
	}
	if j := strings.Index(spec[start:], ":"); j >= 0 {
		return spec[:start+j]
	}
	return spec // an anonymous volume: a path inside the container only
}

func broadPath(p, home string) (disk, homeDir bool) {
	c := strings.TrimSpace(strings.Trim(p, `"'`))
	if c == "" {
		return false, false
	}
	n := strings.ReplaceAll(c, `\`, "/")
	trimmed := strings.TrimRight(n, "/")
	switch {
	case n == "/" || n == "//":
		return true, false
	case len(trimmed) == 2 && trimmed[1] == ':' && isLetter(trimmed[0]):
		return true, false
	}
	switch strings.ToLower(trimmed) {
	case "~", "$home", "${home}", "%userprofile%", "$env:userprofile", "/users", "/home":
		return false, true
	}
	h := strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/")
	if h != "" && strings.EqualFold(trimmed, h) {
		return false, true
	}
	return false, false
}

func isLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ToInputs turns audit findings into finding-store inputs, so they get
// KST-n numbers and the usual lifecycle.
func ToInputs(fs []Finding) []findings.Input {
	out := make([]findings.Input, 0, len(fs))
	for _, f := range fs {
		kind := "config"
		if strings.HasPrefix(f.Rule, "mcp.") || strings.HasPrefix(f.Rule, "tool.") {
			kind = "mcp"
		}
		label := core.LabelLikely
		conf := 0.9
		if !f.Confirmed {
			label, conf = core.LabelLead, 0.5
		}
		desc := f.Detail
		if f.Server != "" {
			desc += "\n\nServer: " + f.Server
		}
		if f.Tool != "" {
			desc += "\nTool: " + f.Tool
		}
		if f.Agent != "" {
			desc += "\nAgent: " + agents.Name(f.Agent)
		}
		in := findings.Input{Source: "kestiro mcp audit"}
		in.Kind, in.RuleID, in.Title, in.Description = kind, f.Rule, f.Title, desc
		in.Severity, in.Label, in.Confidence, in.Remediation = f.Severity, label, conf, f.Fix
		in.Location = core.Location{File: f.File, StartLine: f.Line, Snippet: f.Evidence}
		if f.Server != "" || f.Tool != "" {
			in.DataFlow = []string{"server:" + f.Server, "tool:" + f.Tool}
		}
		out = append(out, in)
	}
	return out
}
