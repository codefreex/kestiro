// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/memory"
	"github.com/codefreex/kestiro/pkg/store"
)

// newMemoryCmd builds `kestiro memory`: what Kestiro has learned on this
// computer (FIX-013, INT-007).
func newMemoryCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "memory",
		Short: "See and manage what Kestiro has learned from fixes and your decisions",
		Long: `Kestiro remembers two things on this computer:

  Fix memory: how earlier findings were fixed (root cause, a summary of the change
  with secrets removed, and whether the failing test passed afterwards). When a
  similar finding is fixed, the best 3 earlier fixes that passed every check are
  shown to the fixing model as reference. An entry is retired after 5 fixes that
  reused it did not pass every check.

  Remembered decisions: when you mark a finding "not reproduced" or accept its
  risk, the same code flagged by the same rule later gets the same decision, with
  a note in its history saying why and how to undo it.

Memory stays in this project unless you turn on sharing across your projects,
and it is never shared across organizations. Benchmark runs freeze it.`,
		Example: `  kestiro memory list
  kestiro memory show mem_3f2a...
  kestiro memory forget pat_91c0...
  kestiro memory stats --all-projects
  kestiro memory export -o memory.json
  kestiro memory settings --share-across-projects on`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newMemoryListCmd(app), newMemoryShowCmd(app), newMemoryForgetCmd(app), newMemoryRestoreCmd(app),
		newMemoryExportCmd(app), newMemoryStatsCmd(app), newMemorySettingsCmd(app))
	return cmd
}

// memEnv is what memory commands work with.
type memEnv struct {
	mem     *memory.Store
	st      *findings.Store
	project *findings.Project // nil with --all-projects
}

func memOpen(ctx context.Context, app *App, allProjects bool) (*memEnv, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	st, err := fndOpen(ctx, app)
	if err != nil {
		return nil, err
	}
	env := &memEnv{mem: memory.New(db, memory.Options{}), st: st}
	if allProjects {
		return env, nil
	}
	p, err := fndProject(ctx, app, st, false)
	if err != nil {
		if findings.IsNotFound(err) {
			return nil, core.Usage("Kestiro has no project for %s yet; run kestiro scan there first, or use --all-projects", app.Project())
		}
		return nil, fndErr(err)
	}
	env.project = p
	return env, nil
}

func (e *memEnv) projectID() string {
	if e.project == nil {
		return ""
	}
	return e.project.ID
}

// memOrg is the organization the CLI is signed in to, or "" (memory is
// tagged with it and never shared across organizations).
func memOrg() string {
	p := &cloudclient.Profile{}
	if h, err := store.Home(); err == nil {
		if q, err := cloudclient.LoadProfile(h); err == nil {
			p = q
		}
	}
	org, _ := cloudclient.OrgFor(p, nil)
	return org
}

// memTime shows a time in the viewer's own time zone.
func memTime(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

func memDecision(s core.FindingStatus) string {
	if s == core.StatusAccepted {
		return "Risk accepted"
	}
	return "Not reproduced"
}

func memErr(err error) error {
	switch {
	case errors.Is(err, memory.ErrNotFound):
		return core.Usage("there is no memory entry with that ID; list them with kestiro memory list")
	case errors.Is(err, memory.ErrFrozen):
		return core.Refused("%v", err)
	}
	return fndErr(err)
}

func newMemoryListCmd(app *App) *cobra.Command {
	var all, retired bool
	var outcome string
	var limit int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List fix memory entries and remembered decisions for this project",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := memOpen(ctx, app, all)
			if err != nil {
				return err
			}
			f := memory.Filter{ProjectID: env.projectID(), IncludeRetired: retired, Limit: limit}
			switch strings.ToLower(outcome) {
			case "", "all":
			case "success", "passed":
				f.Outcome = memory.OutcomeSuccess
			case "failure", "failed":
				f.Outcome = memory.OutcomeFailure
			default:
				return core.Usage("--outcome must be success or failure")
			}
			entries, err := env.mem.List(ctx, f)
			if err != nil {
				return err
			}
			decisions, err := env.st.Patterns(ctx, env.projectID())
			if err != nil {
				return fndErr(err)
			}
			if !retired {
				kept := decisions[:0]
				for _, d := range decisions {
					if d.Active {
						kept = append(kept, d)
					}
				}
				decisions = kept
			}
			if entries == nil {
				entries = []memory.Entry{}
			}
			if decisions == nil {
				decisions = []findings.Pattern{}
			}
			return app.Print(map[string]any{"fix_memory": entries, "decisions": decisions}, func(w io.Writer) {
				if len(entries) == 0 && len(decisions) == 0 {
					fmt.Fprintln(w, "Nothing remembered yet. Kestiro learns when a fix passes its checks and when you mark a finding not reproduced or accept its risk.")
					return
				}
				if len(entries) > 0 {
					fmt.Fprintln(w, "Fix memory:")
					tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
					fmt.Fprintln(tw, "ID\tFINDING\tWEAKNESS\tLANGUAGE\tOUTCOME\tREUSED (PASSED/FAILED)\tLEARNED")
					for _, e := range entries {
						out := "Passed every check"
						if e.Outcome == memory.OutcomeFailure {
							out = "Did not pass: " + fndTrunc(e.FailedGate, 40)
						}
						if e.Retired() {
							out = "Retired"
						}
						fmt.Fprintf(tw, "%s\t%s %s\t%s\t%s\t%s\t%d/%d\t%s\n", e.ID, e.FindingRef, fndTrunc(e.Summary, 40), memDash(e.CWE), memDash(e.Language),
							out, e.ReuseSuccess, e.ReuseFailure, memTime(e.CreatedAt))
					}
					tw.Flush()
				}
				if len(decisions) > 0 {
					if len(entries) > 0 {
						fmt.Fprintln(w)
					}
					fmt.Fprintln(w, "Remembered decisions:")
					tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
					fmt.Fprintln(tw, "ID\tDECISION\tLEARNED FROM\tRULE\tAPPLIED\tSTATE")
					for _, d := range decisions {
						state := "Active"
						if !d.Active {
							state = "Stopped: " + fndTrunc(d.StoppedReason, 40)
						} else if d.ExpiresAt != nil {
							state = "Active until " + memTime(*d.ExpiresAt)
						}
						fmt.Fprintf(tw, "%s\t%s\t%s %s\t%s\t%d\t%s\n", d.ID, memDecision(d.Decision), d.SourceRef, fndTrunc(d.Title, 40), fndTrunc(d.RuleID, 30), d.Applied, state)
					}
					tw.Flush()
				}
			})
		},
	}
	f := cmd.Flags()
	f.BoolVar(&all, "all-projects", false, "every project on this computer")
	f.BoolVar(&retired, "retired", false, "include retired entries and stopped decisions")
	f.StringVar(&outcome, "outcome", "", "only success or failure entries")
	f.IntVar(&limit, "limit", 0, "show at most this many fix memory entries")
	return cmd
}

func memDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func newMemoryShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "show <id>",
		Short: "Show one fix memory entry (mem_...) or remembered decision (pat_...)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := memOpen(ctx, app, true)
			if err != nil {
				return err
			}
			id := strings.TrimSpace(args[0])
			if strings.HasPrefix(id, findings.PatternPrefix) {
				p, err := env.st.Pattern(ctx, id)
				if err != nil {
					return fndErr(err)
				}
				applied, err := env.st.PatternFindings(ctx, id)
				if err != nil {
					return fndErr(err)
				}
				if applied == nil {
					applied = []string{}
				}
				return app.Print(map[string]any{"decision": p, "findings": applied}, func(w io.Writer) {
					fmt.Fprintf(w, "%s: %s\n", p.ID, memDecision(p.Decision))
					fmt.Fprintf(w, "Learned from %s (%s), decided by %s on %s\n", p.SourceRef, p.Title, p.Actor, memTime(p.CreatedAt))
					fmt.Fprintf(w, "Reason: %s\n", p.Reason)
					if p.Approver != "" {
						fmt.Fprintf(w, "Approved by %s", p.Approver)
						if p.ExpiresAt != nil {
							fmt.Fprintf(w, ", until %s", memTime(*p.ExpiresAt))
						}
						fmt.Fprintln(w)
					}
					fmt.Fprintf(w, "Applies to: the same code flagged by rule %s in this project\n", memDash(p.RuleID))
					if p.Active {
						fmt.Fprintln(w, "State: active")
					} else {
						fmt.Fprintf(w, "State: stopped (%s)\n", p.StoppedReason)
					}
					if len(applied) > 0 {
						fmt.Fprintf(w, "Applied to: %s\n", strings.Join(applied, ", "))
					}
					fmt.Fprintf(w, "\nTo undo: kestiro memory forget %s (re-opens the findings it decided)\n", p.ID)
				})
			}
			e, err := env.mem.Get(ctx, id)
			if err != nil {
				return memErr(err)
			}
			return app.Print(e, func(w io.Writer) {
				fmt.Fprintf(w, "%s: %s %s\n", e.ID, e.FindingRef, e.Summary)
				var facts []string
				for _, kv := range [][2]string{{"Weakness", e.CWE}, {"Language", e.Language}, {"Framework", e.Framework}, {"Untrusted data from", e.SourceKind},
					{"Reaches", e.SinkKind}, {"Rule", e.RuleID}} {
					if kv[1] != "" {
						facts = append(facts, kv[0]+": "+kv[1])
					}
				}
				if len(facts) > 0 {
					fmt.Fprintln(w, strings.Join(facts, ". ")+".")
				}
				switch {
				case e.Outcome == memory.OutcomeSuccess && e.TestPassed:
					fmt.Fprintln(w, "Outcome: passed every check, and the failing test passed after the fix")
				case e.Outcome == memory.OutcomeSuccess:
					fmt.Fprintln(w, "Outcome: passed every check")
				default:
					fmt.Fprintf(w, "Outcome: did not pass (%s); never shown to a model as an example\n", e.FailedGate)
				}
				if e.RootCause != "" {
					fmt.Fprintf(w, "Root cause: %s\n", e.RootCause)
				}
				if e.PatchSummary != "" {
					fmt.Fprintf(w, "Fix: %s\n", e.PatchSummary)
				}
				if e.PatchPattern != "" {
					fmt.Fprintf(w, "Change (secrets removed):\n")
					for _, l := range strings.Split(e.PatchPattern, "\n") {
						fmt.Fprintf(w, "  %s\n", l)
					}
				}
				fmt.Fprintf(w, "Reused: %d passed, %d did not\n", e.ReuseSuccess, e.ReuseFailure)
				if e.Retired() {
					fmt.Fprintf(w, "Retired on %s: %s. Bring it back with kestiro memory restore %s\n", memTime(*e.RetiredAt), e.RetiredReason, e.ID)
				}
				fmt.Fprintf(w, "Learned on %s in repository %s\n", memTime(e.CreatedAt), e.RepoKey)
			})
		},
	}
}

func newMemoryForgetCmd(app *App) *cobra.Command {
	var project bool
	cmd := &cobra.Command{
		Use:   "forget <id> | --all-entries",
		Short: "Forget an entry or a remembered decision, or all fix memory of this project",
		Long: `Forgets one fix memory entry (mem_...) or one remembered decision (pat_...).
Forgetting a decision re-opens the findings it decided that still carry that
decision. --all-entries forgets every fix memory entry learned in this project
(needs --yes); remembered decisions are kept.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if project == (len(args) == 1) {
				return core.Usage("give one ID, or --all-entries")
			}
			env, err := memOpen(ctx, app, !project)
			if err != nil {
				return err
			}
			if project {
				if !app.Yes {
					return core.Usage("this forgets every fix memory entry of %s and cannot be undone; add --yes to go ahead", env.project.Name)
				}
				n, err := env.mem.ForgetProject(ctx, env.project.ID)
				if err != nil {
					return memErr(err)
				}
				return app.Print(map[string]any{"forgotten": n}, func(w io.Writer) {
					fmt.Fprintf(w, "Forgot %d fix memory entries of %s.\n", n, env.project.Name)
				})
			}
			id := strings.TrimSpace(args[0])
			if strings.HasPrefix(id, findings.PatternPrefix) {
				reopened, err := env.st.ForgetPattern(ctx, id, fndActor())
				if err != nil {
					return fndErr(err)
				}
				if reopened == nil {
					reopened = []string{}
				}
				return app.Print(map[string]any{"forgotten": id, "reopened": reopened}, func(w io.Writer) {
					fmt.Fprintf(w, "Forgot the decision %s.", id)
					if len(reopened) > 0 {
						fmt.Fprintf(w, " Re-opened %s.", strings.Join(reopened, ", "))
					}
					fmt.Fprintln(w)
				})
			}
			if err := env.mem.Forget(ctx, id); err != nil {
				return memErr(err)
			}
			return app.Print(map[string]any{"forgotten": id}, func(w io.Writer) { fmt.Fprintf(w, "Forgot %s.\n", id) })
		},
	}
	cmd.Flags().BoolVar(&project, "all-entries", false, "forget every fix memory entry of this project")
	return cmd
}

func newMemoryRestoreCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "restore <id>",
		Short: "Bring back a retired fix memory entry",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := memOpen(ctx, app, true)
			if err != nil {
				return err
			}
			if err := env.mem.Restore(ctx, args[0]); err != nil {
				return memErr(err)
			}
			return app.Print(map[string]any{"restored": args[0]}, func(w io.Writer) {
				fmt.Fprintf(w, "%s is offered again; its count of failed reuses starts from zero.\n", args[0])
			})
		},
	}
}

func newMemoryExportCmd(app *App) *cobra.Command {
	var all bool
	var out string
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Write fix memory as JSON (secrets were removed when it was saved)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := memOpen(ctx, app, all)
			if err != nil {
				return err
			}
			w := app.Out
			if out != "" && out != "-" {
				fh, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
				if err != nil {
					return core.Usage("cannot create %s: %v (Kestiro does not overwrite files)", out, err)
				}
				defer fh.Close()
				w = fh
			}
			n, err := env.mem.Export(ctx, w, memory.Filter{ProjectID: env.projectID()})
			if err != nil {
				return err
			}
			if out != "" && out != "-" {
				app.Infof("Wrote %d entries to %s", n, out)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all-projects", false, "every project on this computer")
	cmd.Flags().StringVarP(&out, "output", "o", "", "new file to write (default: standard output)")
	return cmd
}

func newMemoryStatsCmd(app *App) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "stats",
		Short: "Count what fix memory holds and how often reuse helped",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := memOpen(ctx, app, all)
			if err != nil {
				return err
			}
			st, err := env.mem.Stats(ctx, env.projectID())
			if err != nil {
				return err
			}
			decisions, err := env.st.Patterns(ctx, env.projectID())
			if err != nil {
				return fndErr(err)
			}
			active, applied := 0, 0
			for _, d := range decisions {
				if d.Active {
					active++
				}
				applied += d.Applied
			}
			settings, err := env.mem.Settings(ctx)
			if err != nil {
				return err
			}
			hash, _, err := env.mem.Hash(ctx)
			if err != nil {
				return err
			}
			out := map[string]any{"fix_memory": st, "decisions": map[string]int{"active": active, "applied": applied, "total": len(decisions)},
				"settings": settings, "memory_hash": hash}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Fix memory: %d entries (%d passed every check, %d did not, %d retired)\n", st.Entries, st.Successes, st.Failures, st.Retired)
				fmt.Fprintf(w, "Reused %d times: %d led to a fix that passed every check, %d did not\n", st.Reused, st.ReuseSuccess, st.ReuseFailure)
				if len(st.ByWeakness) > 0 {
					var ks []string
					for k := range st.ByWeakness {
						ks = append(ks, k)
					}
					sort.Slice(ks, func(i, j int) bool {
						if st.ByWeakness[ks[i]] != st.ByWeakness[ks[j]] {
							return st.ByWeakness[ks[i]] > st.ByWeakness[ks[j]]
						}
						return ks[i] < ks[j]
					})
					var parts []string
					for _, k := range ks {
						parts = append(parts, k+" "+strconv.Itoa(st.ByWeakness[k]))
					}
					fmt.Fprintf(w, "By weakness: %s\n", strings.Join(parts, ", "))
				}
				fmt.Fprintf(w, "Remembered decisions: %d active, applied to %d findings\n", active, applied)
				share := "this project only"
				if settings.ShareAcrossProjects {
					share = "shared across your projects in the same organization"
				}
				state := "on"
				if !settings.Enabled {
					state = "off"
				}
				fmt.Fprintf(w, "Settings: memory %s, %s, top %d candidates, %d shown to the model, retire after %d failed reuses\n",
					state, share, settings.Candidates, settings.Inject, settings.RetireAfterFailures)
				fmt.Fprintf(w, "Memory hash (recorded in benchmark results): %s\n", hash)
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all-projects", false, "every project on this computer")
	return cmd
}

func newMemorySettingsCmd(app *App) *cobra.Command {
	var enabled, share string
	var retire, cands, inject int
	cmd := &cobra.Command{
		Use:   "settings",
		Short: "Show or change fix memory settings",
		Long: `Shows the fix memory settings, or changes them:

  --enabled on|off                 learn from fixes and use what was learned
  --share-across-projects on|off   let your other projects (same organization) use this memory
  --candidates N                   similar entries considered before re-ranking (default 10)
  --inject N                       entries shown to the fixing model (default 3; 0 shows none)
  --retire-after N                 failed reuses before an entry is retired (default 5)`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := memOpen(ctx, app, true)
			if err != nil {
				return err
			}
			st, err := env.mem.Settings(ctx)
			if err != nil {
				return err
			}
			changed := false
			onOff := func(flag, v string, dst *bool) error {
				if !cmd.Flags().Changed(flag) {
					return nil
				}
				switch strings.ToLower(v) {
				case "on", "true", "yes":
					*dst = true
				case "off", "false", "no":
					*dst = false
				default:
					return core.Usage("--%s must be on or off", flag)
				}
				changed = true
				return nil
			}
			if err := onOff("enabled", enabled, &st.Enabled); err != nil {
				return err
			}
			if err := onOff("share-across-projects", share, &st.ShareAcrossProjects); err != nil {
				return err
			}
			for flag, pair := range map[string]struct {
				v   int
				dst *int
			}{"retire-after": {retire, &st.RetireAfterFailures}, "candidates": {cands, &st.Candidates}, "inject": {inject, &st.Inject}} {
				if cmd.Flags().Changed(flag) {
					*pair.dst = pair.v
					changed = true
				}
			}
			if changed {
				if err := env.mem.SetSettings(ctx, st); err != nil {
					return memErr(err)
				}
			}
			return app.Print(st, func(w io.Writer) {
				if changed {
					fmt.Fprintln(w, "Saved.")
				}
				fmt.Fprintf(w, "Enabled: %v\nShared across your projects: %v (never across organizations)\nCandidates considered: %d\nShown to the fixing model: %d\nRetired after failed reuses: %d\n",
					st.Enabled, st.ShareAcrossProjects, st.Candidates, st.Inject, st.RetireAfterFailures)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&enabled, "enabled", "", "on or off")
	f.StringVar(&share, "share-across-projects", "", "on or off")
	f.IntVar(&retire, "retire-after", 0, "failed reuses before an entry is retired")
	f.IntVar(&cands, "candidates", 0, "similar entries considered before re-ranking")
	f.IntVar(&inject, "inject", 0, "entries shown to the fixing model")
	return cmd
}
