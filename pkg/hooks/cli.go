// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
)

// Env gives the commands what they need from the CLI. Functions are
// called when a command runs, after flags are parsed.
type Env struct {
	Out, Err io.Writer
	// JSON reports whether --json was given.
	JSON func() bool
	// Yes reports whether --yes was given.
	Yes func() bool
	// DB opens the Kestiro database (shared by the process).
	DB func(ctx context.Context) (*store.DB, error)
	// Project is the project folder.
	Project func() string
	// Actor names the person running the command.
	Actor func() string
	// Interactive reports whether a person is at the terminal.
	Interactive func() bool
	// Exe is the kestiro program hooks should run (default os.Executable).
	Exe func() (string, error)
	// Cloud connects hook calls to Kestiro Cloud (nil: never).
	Cloud func() Cloud
	// Files keeps what actions change (nil: nothing is kept).
	Files Files
}

func (e Env) print(v any, human func(w io.Writer)) error {
	if e.JSON != nil && e.JSON() {
		enc := json.NewEncoder(e.Out)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	human(e.Out)
	return nil
}

func (e Env) dir() (Dir, error) {
	h, err := store.Home()
	if err != nil {
		return Dir{}, err
	}
	return Dir{Root: filepath.Join(h, "guard", "hooks")}, nil
}

func (e Env) manager() (*Manager, error) {
	d, err := e.dir()
	if err != nil {
		return nil, err
	}
	exe, err := e.exe()
	if err != nil {
		return nil, err
	}
	project := ""
	if e.Project != nil {
		project = e.Project()
	}
	actor := "local user"
	if e.Actor != nil {
		actor = e.Actor()
	}
	return &Manager{Dir: d, Discovery: agents.Options{Project: project}, Project: project, Exe: exe, Actor: actor}, nil
}

func (e Env) exe() (string, error) {
	if e.Exe != nil {
		return e.Exe()
	}
	p, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("find the kestiro program: %w", err)
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p, nil
}

// confirm asks a person before something that weakens protection. Agents
// running commands for the person have no terminal, so they cannot pass
// this unless --yes is given (and Guard's hook blocks agents from running
// these commands in the first place).
func (e Env) confirm(what string) error {
	if e.Yes != nil && e.Yes() {
		return nil
	}
	if e.Interactive != nil && e.Interactive() {
		fmt.Fprintf(e.Err, "%s Type yes to continue: ", what)
		var answer string
		_, _ = fmt.Fscanln(os.Stdin, &answer)
		if strings.EqualFold(strings.TrimSpace(answer), "yes") {
			return nil
		}
		return core.Refused("cancelled")
	}
	return core.Refused("this lowers protection, so it needs a person at an interactive terminal (or --yes)")
}

// Commands returns `guard hooks` and `guard hook` for the CLI to mount
// under `kestiro guard`.
func Commands(e Env) []*cobra.Command { return []*cobra.Command{NewHooksCmd(e), NewHookCmd(e)} }

// NewHooksCmd builds `kestiro guard hooks`.
func NewHooksCmd(e Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hooks",
		Short: "Guard coding agents: install, check, pause or remove the pre-action hooks",
		Long: `Guard checks what coding agents (Claude Code, Cursor, Gemini CLI, Windsurf, GitHub Copilot CLI,
opencode) are about to do before they do it: shell commands, file reads and writes, web requests and
MCP tool calls. It blocks piping downloads into a shell, destructive commands, pushes to protected
branches and secrets sent over the network, and holds reads of credential files and mass deletes for
your approval. Every decision is recorded in the agent's session.

The hooks start in monitor mode: nothing is blocked, and you can see what would have been with
kestiro guard sessions. Switch to enforcing with: kestiro guard hooks mode enforce`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return runStatus(cmd.Context(), e) },
	}
	cmd.AddCommand(newInstallCmd(e), newUninstallCmd(e), newStatusCmd(e), newPauseCmd(e), newResumeCmd(e),
		newModeCmd(e), newPolicyCmd(e), newAlertsCmd(e))
	return cmd
}

func newInstallCmd(e Env) *cobra.Command {
	var o InstallOptions
	var agentList []string
	var enforce bool
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Add the Guard hook to each coding agent found on this machine",
		Long: `Adds a hook that asks Guard before each action, in the format each agent documents. The original
settings file is backed up first and restored by kestiro guard hooks uninstall. Running it again
changes nothing. Agents without a pre-action hook (Codex, VS Code, Claude Desktop) are listed with
what to do instead.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := e.manager()
			if err != nil {
				return err
			}
			if strings.Contains(filepath.ToSlash(m.Exe), "/go-build") {
				return core.Usage("hooks must run an installed kestiro program, not a temporary build; install kestiro first")
			}
			o.Agents = agentList
			if enforce {
				o.Mode = policy.Enforce
			}
			res, err := m.Install(o)
			if err != nil {
				return core.Usage("%v", err)
			}
			st, _ := LoadState(m.Dir)
			view := map[string]any{"results": res, "mode": st.Mode, "dry_run": o.DryRun}
			err = e.print(view, func(w io.Writer) {
				printResults(w, res)
				if len(res) == 0 {
					fmt.Fprintln(w, "No coding agents were found. Name one with --agent (and --force if it is not installed yet).")
					return
				}
				fmt.Fprintln(w)
				printMode(w, st)
			})
			if err != nil {
				return err
			}
			for _, r := range res {
				if r.Status == StFailed {
					return &core.ExitError{Code: core.ExitPartial, Err: errors.New("some hooks could not be installed")}
				}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&agentList, "agent", nil, "only these agents ("+strings.Join(agents.IDs(), ", ")+")")
	f.BoolVar(&o.ProjectScope, "project-scope", false, "install into this project's agent settings instead of your user settings")
	f.BoolVar(&o.Force, "force", false, "install even for agents that do not look installed")
	f.BoolVar(&enforce, "enforce", false, "enforce the rules at once instead of starting in monitor mode")
	f.StringSliceVar(&o.ProtectedBranches, "protect", nil, "branches agents may not push to (default main, master, trunk, production, prod, release, release/*)")
	f.IntVar(&o.DeleteThreshold, "delete-threshold", 0, fmt.Sprintf("hold commands that delete more files than this (default %d)", DefaultDeleteThreshold))
	f.BoolVar(&o.DryRun, "dry-run", false, "show what would change without writing anything")
	return cmd
}

func newUninstallCmd(e Env) *cobra.Command {
	var agentList []string
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the Guard hooks and restore the agents' original settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := e.confirm("This removes Guard from your coding agents."); err != nil {
				return err
			}
			m, err := e.manager()
			if err != nil {
				return err
			}
			res, err := m.Uninstall(agentList)
			if err != nil {
				return core.Usage("%v", err)
			}
			if err := e.print(map[string]any{"results": res}, func(w io.Writer) {
				if len(res) == 0 {
					fmt.Fprintln(w, "No Guard hooks were installed.")
					return
				}
				printResults(w, res)
			}); err != nil {
				return err
			}
			for _, r := range res {
				if r.Status == StFailed {
					return &core.ExitError{Code: core.ExitPartial, Err: errors.New("some hooks could not be removed")}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&agentList, "agent", nil, "only these agents")
	return cmd
}

func newStatusCmd(e Env) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show which agents are guarded, the mode, and recent problems",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return runStatus(cmd.Context(), e) },
	}
}

func runStatus(ctx context.Context, e Env) error {
	m, err := e.manager()
	if err != nil {
		return err
	}
	var last map[string]time.Time
	if e.DB != nil {
		if db, err := e.DB(ctx); err == nil {
			last, _ = LastCalls(ctx, db)
		}
	}
	rep, err := m.Status(last)
	if err != nil {
		return err
	}
	return e.print(rep, func(w io.Writer) {
		st := &State{Mode: rep.Mode, PausedUntil: rep.PausedUntil}
		printMode(w, st)
		if rep.Paused {
			fmt.Fprintf(w, "Paused until %s. The kill switch still works while paused.\n", rep.PausedUntil.Local().Format("Mon 15:04"))
		}
		fmt.Fprintln(w)
		if len(rep.Agents) == 0 {
			fmt.Fprintln(w, "No coding agents were found on this machine.")
		}
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "AGENT\tGUARDED\tLAST CHECK\tWHERE")
		for _, a := range rep.Agents {
			guarded := "No"
			switch {
			case a.Support == SupportNone:
				guarded = "Not possible"
			case a.Installed && a.Changed:
				guarded = "Yes (settings changed since)"
			case a.Installed:
				guarded = "Yes"
			}
			lastCheck := "never"
			if a.LastCall != nil {
				lastCheck = ago(time.Since(*a.LastCall))
			}
			where := a.Path
			if a.Support == SupportNone {
				where, lastCheck = "-", "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Name, guarded, lastCheck, where)
		}
		tw.Flush()
		for _, a := range rep.Agents {
			if a.Note != "" {
				fmt.Fprintf(w, "\n%s: %s", a.Name, a.Note)
			}
		}
		if len(rep.Agents) > 0 {
			fmt.Fprintln(w)
		}
		if len(rep.Alerts) > 0 {
			fmt.Fprintln(w, "\nRecent problems:")
			for _, a := range rep.Alerts {
				fmt.Fprintf(w, "  %s  %s: %s\n", a.At.Local().Format("Jan 2 15:04"), agents.Name(a.Agent), a.Message)
			}
		}
	})
}

func newPauseCmd(e Env) *cobra.Command {
	var d time.Duration
	var reason string
	cmd := &cobra.Command{
		Use:   "pause",
		Short: "Stop checking for a while (at most 24 hours); it resumes by itself",
		Long:  "Pausing is recorded with your name and reason. The kill switch still stops agents while paused.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := e.confirm(fmt.Sprintf("Guard will not check coding agents for %s.", d)); err != nil {
				return err
			}
			m, err := e.manager()
			if err != nil {
				return err
			}
			st, err := m.Pause(d, reason)
			if err != nil {
				return core.Usage("%v", err)
			}
			return e.print(st, func(w io.Writer) {
				fmt.Fprintf(w, "Paused until %s. Resume early with: kestiro guard hooks resume\n", st.PausedUntil.Local().Format("Mon 15:04"))
			})
		},
	}
	cmd.Flags().DurationVar(&d, "for", time.Hour, "how long to pause, e.g. 30m or 2h")
	cmd.Flags().StringVar(&reason, "reason", "", "why (recorded)")
	return cmd
}

func newResumeCmd(e Env) *cobra.Command {
	return &cobra.Command{
		Use:   "resume",
		Short: "End a pause now",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := e.manager()
			if err != nil {
				return err
			}
			st, err := m.Resume()
			if err != nil {
				return err
			}
			return e.print(st, func(w io.Writer) { fmt.Fprintln(w, "Guard is checking coding agents again.") })
		},
	}
}

func newModeCmd(e Env) *cobra.Command {
	return &cobra.Command{
		Use:   "mode <monitor|enforce>",
		Short: "Switch between monitor (record only) and enforce (block and hold)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mode := policy.Mode(strings.ToLower(args[0]))
			if mode != policy.Monitor && mode != policy.Enforce {
				return core.Usage("the mode is monitor or enforce")
			}
			if mode == policy.Monitor {
				if err := e.confirm("Guard will only record what coding agents do, without blocking anything."); err != nil {
					return err
				}
			}
			m, err := e.manager()
			if err != nil {
				return err
			}
			st, err := m.SetMode(mode)
			if err != nil {
				return core.Usage("%v", err)
			}
			return e.print(st, func(w io.Writer) { printMode(w, st) })
		},
	}
}

func newPolicyCmd(e Env) *cobra.Command {
	return &cobra.Command{
		Use:   "policy",
		Short: "Print the rules the hooks apply",
		Long: `Prints the built-in rules for coding agents. To add stricter rules of your own, write them in
~/.kestiro/guard/hooks.yaml (same language as other Guard policies) and sign it with
kestiro guard policy sign; your rules can only make decisions stricter.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := e.dir()
			if err != nil {
				return err
			}
			st, err := LoadState(d)
			if err != nil {
				return err
			}
			raw := StarterPolicy(st.Mode, st.DeleteThreshold)
			return e.print(map[string]any{"mode": st.Mode, "policy": string(raw), "protected_branches": st.ProtectedBranches}, func(w io.Writer) {
				w.Write(raw)
				fmt.Fprintf(w, "# Protected branches: %s\n", strings.Join(st.ProtectedBranches, ", "))
			})
		},
	}
}

func newAlertsCmd(e Env) *cobra.Command {
	var n int
	cmd := &cobra.Command{
		Use:   "alerts",
		Short: "Show problems the hooks ran into (Guard unavailable, unreadable input)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := e.dir()
			if err != nil {
				return err
			}
			list := RecentAlerts(d, n)
			if list == nil {
				list = []Alert{}
			}
			return e.print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No problems recorded.")
					return
				}
				for _, a := range list {
					outcome := ""
					if a.Outcome != "" {
						outcome = " (" + a.Outcome + ")"
					}
					fmt.Fprintf(w, "%s  %s%s: %s\n", a.At.Local().Format("Jan 2 15:04:05"), agents.Name(a.Agent), outcome, a.Message)
				}
			})
		},
	}
	cmd.Flags().IntVar(&n, "limit", 20, "how many to show")
	return cmd
}

// NewHookCmd builds `kestiro guard hook --agent <name>`, the program each
// coding agent runs before an action. It reads the agent's JSON on stdin
// and answers in that agent's format.
func NewHookCmd(e Env) *cobra.Command {
	var agent string
	var limit int
	cmd := &cobra.Command{
		Use:   "hook",
		Short: "Checks one coding-agent action (run by the agents, not by people)",
		Long: `Coding agents run this before each action, with the action as JSON on standard input. It answers in
the agent's own format. Install it with kestiro guard hooks install rather than by hand.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if agent == "" {
				return core.Usage("--agent is required (%s)", strings.Join(agents.IDs(), ", "))
			}
			// One byte past the limit is read so Run can tell input that
			// was cut off from input that fits.
			in, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), MaxInput+1))
			if err != nil {
				in = nil
			}
			d, err := e.dir()
			if err != nil {
				d = Dir{Root: filepath.Join(os.TempDir(), "kestiro-hooks")}
			}
			home, _ := os.UserHomeDir()
			kh, _ := store.Home()
			r := &Runner{Dir: d, OpenDB: e.DB, Home: home, KestiroHome: kh, Limit: time.Duration(limit) * time.Second, Files: e.Files}
			if e.Cloud != nil {
				r.Cloud = e.Cloud()
			}
			resp, _ := r.Run(cmd.Context(), agent, in)
			if len(resp.Stdout) > 0 {
				_, _ = cmd.OutOrStdout().Write(resp.Stdout)
			}
			if resp.Exit != 0 {
				// The CLI prints the error on stderr, where the agent reads it.
				return &core.ExitError{Code: resp.Exit, Err: errors.New(resp.Stderr)}
			}
			if resp.Stderr != "" {
				fmt.Fprintln(cmd.ErrOrStderr(), resp.Stderr)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&agent, "agent", "", "the agent that is calling ("+strings.Join(agents.IDs(), ", ")+")")
	cmd.Flags().IntVar(&limit, "time", oldHookTimeout, "seconds the agent waits for this answer, as set in its hook settings")
	return cmd
}

func printResults(w io.Writer, res []Result) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	for _, r := range res {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Name, statusLabel(r.Status), r.Message)
	}
	tw.Flush()
}

func statusLabel(s string) string {
	switch s {
	case StInstalled, StUpdated:
		return "Installed"
	case StAlready:
		return "Already installed"
	case StWouldInstall:
		return "Would install"
	case StSkipped:
		return "Skipped"
	case StUnsupported:
		return "Not possible"
	case StFailed:
		return "Failed"
	case StRestored:
		return "Restored"
	case StRemoved:
		return "Removed"
	}
	return s
}

func printMode(w io.Writer, st *State) {
	if st.Mode == policy.Enforce {
		fmt.Fprintln(w, "Mode: Enforcing. Dangerous actions are blocked; credential reads and mass deletes wait for approval.")
		return
	}
	fmt.Fprintln(w, "Mode: Monitor only. Nothing is blocked; Guard records what it would have done (kestiro guard sessions).")
	fmt.Fprintln(w, "Enforce the rules with: kestiro guard hooks mode enforce")
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}
