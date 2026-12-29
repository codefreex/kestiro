// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/dome"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/pentest"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/ti"
)

// newDomeCmd builds `kestiro coverage`: coverage across the twelve security
// areas, response playbooks with a safety replay, response controls through
// the vendors you already use, attack paths, and threat intelligence.
//
// The command was first called `dome` (an internal name customers never
// see, gap analysis section 7). "dome" stays as a hidden, deprecated alias so
// scripts keep working: it is left out of help and prints a note on stderr.
func newDomeCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "coverage",
		Aliases: []string{legacyCoverageName},
		Short:   "Coverage map, response playbooks and control checks",
		Long: `See which of the twelve security areas are protected, where Kestiro can act
through tools you already own, and where nothing covers you. Write response
playbooks, test them with a safety replay against past events (no vendor is
contacted), and carry out response actions through Cloudflare, Okta,
CrowdStrike, Entra ID, SentinelOne, Defender, Kubernetes, AWS WAF and AWS IAM.
Every action is a dry run unless you pass --live with your own credentials
and the name of the person approving it.

Files: ~/.kestiro/coverage/controls.yaml (your controls) and
~/.kestiro/coverage/playbooks/*.yaml (your playbooks). Files kept in the
folder older versions used are still read until you create new ones.`,
		Example: `  kestiro coverage map --init
  kestiro coverage playbooks
  kestiro coverage simulate contain-bad-login --events last-30-days.jsonl --out replay/
  kestiro coverage act block_ip 203.0.113.7 --connector cloudflare --ttl 12h --reason "Incident 4"
  kestiro coverage intel check --save`,
	}
	cmd.AddCommand(newDomeStatusCmd(app), newDomeCoverageCmd(app), newDomePlaybooksCmd(app), newDomeSimulateCmd(app),
		newDomeValidateCmd(app), newDomeActCmd(app), newDomeActionsCmd(app), newDomeUndoCmd(app), newDomeExpireCmd(app),
		newDomePathsCmd(app), newIntelCmd(app), newCoverageTestCmd(app))
	hideLegacyAlias(cmd, app, legacyCoverageName)
	return cmd
}

// Command names older versions used. They still work but are hidden.
const (
	legacyCoverageName = "dome"
	legacyRecoveryName = "rewind"
	legacyTripwireName = "canary"
	legacyRuntimeName  = "shield"
	legacyPackagesName = "pkgfw"
)

// cliArgs returns the arguments the program was started with (tests
// replace it).
var cliArgs = func() []string { return os.Args[1:] }

// legacyNameUsed reports whether the person typed legacy (rather than the
// command's own name) as the top-level command. Cobra does not tell a
// parent command which alias was used, so the arguments are read directly;
// flag values are skipped by stopping at the first word that names cmd.
func legacyNameUsed(cmd *cobra.Command, legacy string) bool {
	for _, a := range cliArgs() {
		switch {
		case a == "--":
			return false
		case a == legacy:
			return true
		case a == cmd.Name():
			return false
		}
	}
	return false
}

// hideLegacyAlias keeps a renamed command's old name working without
// showing it: help leaves the alias out, and using it prints a note on
// stderr (never with --json, so machine-readable output stays clean).
func hideLegacyAlias(cmd *cobra.Command, app *App, legacy string) {
	help := cmd.HelpFunc()
	cmd.SetHelpFunc(func(c *cobra.Command, args []string) {
		if c == cmd {
			saved := c.Aliases
			c.Aliases = withoutName(saved, legacy)
			defer func() { c.Aliases = saved }()
		}
		help(c, args)
	})
	cmd.PersistentPreRunE = func(c *cobra.Command, args []string) error {
		if legacyNameUsed(cmd, legacy) {
			app.Infof("Note: kestiro %s is now kestiro %s; the old name will be removed in a later version.", legacy, cmd.Name())
		}
		return nil
	}
}

func withoutName(list []string, name string) []string {
	var out []string
	for _, x := range list {
		if x != name {
			out = append(out, x)
		}
	}
	return out
}

// Coverage files live in ~/.kestiro/coverage (dome.Folder). Older versions
// used ~/.kestiro/protection and, before that, ~/.kestiro/dome; files there
// are still read until a file of the same name exists in the new folder (see
// dome.FolderPath, which the local API uses too). New files are always
// written to the new folder.
func domeDir() (string, error) {
	h, err := store.Home()
	if err != nil {
		return "", err
	}
	d := filepath.Join(h, dome.Folder)
	return d, os.MkdirAll(d, 0o700)
}

// coverageRead returns where to read name (a file or folder inside the
// coverage folder).
func coverageRead(name string) (string, error) {
	d, err := domeDir()
	if err != nil {
		return "", err
	}
	return dome.FolderPath(filepath.Dir(d), name), nil
}

func domeControlsPath(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	return coverageRead("controls.yaml")
}

func domePlaybookDir(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	return coverageRead("playbooks")
}

// domeSendAlert sends an alert to the channels that want it (kestiro alerts).
// Without one it does nothing.
func domeSendAlert(cmd *cobra.Command, app *App, ev notify.Event) error {
	return tellPeople(cmd.Context(), app, ev)
}

// domeAdapters builds connectors only from credentials the user set
// explicitly in environment variables. Nothing is read from the project.
func domeAdapters(zone string) ([]dome.Adapter, []string) {
	var out []dome.Adapter
	var notes []string
	if tok := os.Getenv("KESTIRO_CLOUDFLARE_API_TOKEN"); tok != "" {
		if zone == "" {
			zone = os.Getenv("KESTIRO_CLOUDFLARE_ZONE_ID")
		}
		if c, err := dome.NewCloudflare(tok, zone); err == nil {
			out = append(out, c)
		} else {
			notes = append(notes, err.Error())
		}
	}
	if tok := os.Getenv("KESTIRO_OKTA_API_TOKEN"); tok != "" {
		if o, err := dome.NewOkta(os.Getenv("KESTIRO_OKTA_ORG_URL"), tok); err == nil {
			out = append(out, o)
		} else {
			notes = append(notes, err.Error())
		}
	}
	if id := os.Getenv("KESTIRO_CROWDSTRIKE_CLIENT_ID"); id != "" {
		if c, err := dome.NewCrowdStrike(os.Getenv("KESTIRO_CROWDSTRIKE_API_URL"), id, os.Getenv("KESTIRO_CROWDSTRIKE_CLIENT_SECRET")); err == nil {
			out = append(out, c)
		} else {
			notes = append(notes, err.Error())
		}
	}
	if id := os.Getenv("KESTIRO_ENTRA_CLIENT_ID"); id != "" {
		if e, err := dome.NewEntra(os.Getenv("KESTIRO_ENTRA_TENANT"), id, os.Getenv("KESTIRO_ENTRA_CLIENT_SECRET")); err == nil {
			out = append(out, e)
		} else {
			notes = append(notes, err.Error())
		}
	}
	if tok := os.Getenv("KESTIRO_SENTINELONE_API_TOKEN"); tok != "" {
		if s, err := dome.NewSentinelOne(os.Getenv("KESTIRO_SENTINELONE_URL"), tok); err == nil {
			out = append(out, s)
		} else {
			notes = append(notes, err.Error())
		}
	}
	if id := os.Getenv("KESTIRO_DEFENDER_CLIENT_ID"); id != "" {
		if d, err := dome.NewDefender(os.Getenv("KESTIRO_DEFENDER_TENANT"), id, os.Getenv("KESTIRO_DEFENDER_CLIENT_SECRET")); err == nil {
			out = append(out, d)
		} else {
			notes = append(notes, err.Error())
		}
	}
	if tok := os.Getenv("KESTIRO_KUBE_TOKEN"); tok != "" {
		if k, err := dome.NewKubernetes(os.Getenv("KESTIRO_KUBE_API"), tok); err == nil {
			out = append(out, k)
		} else {
			notes = append(notes, err.Error())
		}
	}
	if key := os.Getenv("KESTIRO_AWS_ACCESS_KEY_ID"); key != "" {
		secret := os.Getenv("KESTIRO_AWS_SECRET_ACCESS_KEY")
		if os.Getenv("KESTIRO_AWS_WAF_IPSET_ID") != "" {
			if w, err := dome.NewAWSWAF(os.Getenv("KESTIRO_AWS_REGION"), os.Getenv("KESTIRO_AWS_WAF_SCOPE"), os.Getenv("KESTIRO_AWS_WAF_IPSET_NAME"), os.Getenv("KESTIRO_AWS_WAF_IPSET_ID"), key, secret); err == nil {
				out = append(out, w)
			} else {
				notes = append(notes, err.Error())
			}
		}
		if iam, err := dome.NewAWSIAM(key, secret); err == nil {
			out = append(out, iam)
		} else {
			notes = append(notes, err.Error())
		}
	}
	return out, notes
}

const domeCredentialHelp = `Credentials are read only from these environment variables, never from
arguments or project files:
  Cloudflare:  KESTIRO_CLOUDFLARE_API_TOKEN, KESTIRO_CLOUDFLARE_ZONE_ID (or --zone)
  Okta:        KESTIRO_OKTA_ORG_URL, KESTIRO_OKTA_API_TOKEN
  CrowdStrike: KESTIRO_CROWDSTRIKE_CLIENT_ID, KESTIRO_CROWDSTRIKE_CLIENT_SECRET,
               KESTIRO_CROWDSTRIKE_API_URL (optional, default US-1)
  Entra ID:    KESTIRO_ENTRA_TENANT, KESTIRO_ENTRA_CLIENT_ID, KESTIRO_ENTRA_CLIENT_SECRET
  SentinelOne: KESTIRO_SENTINELONE_URL, KESTIRO_SENTINELONE_API_TOKEN
  Defender:    KESTIRO_DEFENDER_TENANT, KESTIRO_DEFENDER_CLIENT_ID, KESTIRO_DEFENDER_CLIENT_SECRET
  Kubernetes:  KESTIRO_KUBE_API, KESTIRO_KUBE_TOKEN
  AWS WAF:     KESTIRO_AWS_ACCESS_KEY_ID, KESTIRO_AWS_SECRET_ACCESS_KEY,
               KESTIRO_AWS_WAF_IPSET_NAME, KESTIRO_AWS_WAF_IPSET_ID,
               KESTIRO_AWS_REGION, KESTIRO_AWS_WAF_SCOPE
  AWS IAM:     KESTIRO_AWS_ACCESS_KEY_ID, KESTIRO_AWS_SECRET_ACCESS_KEY`

func domeExecutor(ctx context.Context, app *App, zone string, withCreds bool) (*dome.Executor, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	if !withCreds {
		return dome.NewExecutor(db), nil
	}
	ads, notes := domeAdapters(zone)
	for _, n := range notes {
		app.Infof("Warning: %s", n)
	}
	return dome.NewExecutor(db, ads...), nil
}

func newDomeStatusCmd(app *App) *cobra.Command {
	var controls, playbooks string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Summary: coverage, playbooks and active response actions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cp, err := domeControlsPath(controls)
			if err != nil {
				return err
			}
			f, err := dome.LoadControls(cp)
			if err != nil {
				return core.Usage("%v", err)
			}
			cov := dome.Coverage(f, time.Now().UTC())
			pd, err := domePlaybookDir(playbooks)
			if err != nil {
				return err
			}
			pbs, perr := dome.LoadPlaybooks(pd)
			x, err := domeExecutor(ctx, app, "", false)
			if err != nil {
				return err
			}
			recs, err := x.List(ctx, 500)
			if err != nil {
				return err
			}
			active, unverified := 0, 0
			for _, r := range recs {
				switch r.State {
				case dome.StateActive:
					active++
				case dome.StateUnverified:
					unverified++
				}
			}
			out := map[string]any{"coverage": cov.Counts, "critical_systems": cov.Critical, "playbooks": len(pbs),
				"active_actions": active, "unconfirmed_actions": unverified}
			if perr != nil {
				out["playbook_error"] = perr.Error()
			}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Coverage: %d protected, %d where Kestiro can act, %d monitored only, %d not covered (of 12 areas)\n",
					cov.Counts[dome.CovProtected], cov.Counts[dome.CovCanAct], cov.Counts[dome.CovMonitored], cov.Counts[dome.CovNotCovered])
				for _, c := range cov.Critical {
					if c.Covered {
						fmt.Fprintf(w, "Critical system %s: every area covered\n", c.Name)
					} else {
						fmt.Fprintf(w, "Critical system %s: gaps in %s\n", c.Name, strings.Join(c.Gaps, "; "))
					}
				}
				fmt.Fprintf(w, "Playbooks: %d\n", len(pbs))
				if perr != nil {
					fmt.Fprintf(w, "Playbook problem: %v\n", perr)
				}
				fmt.Fprintf(w, "Response actions in place: %d confirmed, %d not confirmed\n", active, unverified)
				if unverified > 0 {
					fmt.Fprintln(w, "Check the unconfirmed actions with: kestiro coverage actions")
				}
			})
		},
	}
	cmd.Flags().StringVar(&controls, "controls", "", "controls file (default ~/.kestiro/coverage/controls.yaml)")
	cmd.Flags().StringVar(&playbooks, "playbooks", "", "playbook folder (default ~/.kestiro/coverage/playbooks)")
	return cmd
}

func newDomeCoverageCmd(app *App) *cobra.Command {
	var controls string
	var initFile bool
	cmd := &cobra.Command{
		Use:     "map",
		Aliases: []string{"coverage"},
		Short:   "Show the coverage map of the twelve security areas",
		Long: `Each area shows one state: Protected (a Kestiro layer is active), Kestiro can
act (a connected control was confirmed healthy in the last 24 hours),
Monitored only, or Not covered, always with the reason. Gaps are never hidden.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cp, err := domeControlsPath(controls)
			if err != nil {
				return err
			}
			if initFile {
				if _, err := os.Stat(cp); err == nil {
					return core.Usage("%s already exists; edit it instead", cp)
				}
				if err := os.WriteFile(cp, []byte(dome.ExampleControls), 0o600); err != nil {
					return err
				}
				app.Infof("Wrote an example controls file to %s. Edit it to match your organization.", cp)
			}
			f, err := dome.LoadControls(cp)
			if err != nil {
				return core.Usage("%v", err)
			}
			rep := dome.Coverage(f, time.Now().UTC())
			return app.Print(rep, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "AREA\tSTATE\tWHY")
				for _, d := range rep.Domains {
					fmt.Fprintf(tw, "%s\t%s\t%s\n", d.Domain.Title, dome.CoverageText(d.State), d.Reason)
				}
				tw.Flush()
				for _, c := range rep.Critical {
					if !c.Covered {
						fmt.Fprintf(w, "\nCritical system %s is not fully covered: %s\n", c.Name, strings.Join(c.Gaps, "; "))
					}
				}
				if len(f.Controls) == 0 {
					fmt.Fprintf(w, "\nNo controls declared yet. Create %s with: kestiro coverage map --init\n", cp)
				}
			})
		},
	}
	cmd.Flags().StringVar(&controls, "controls", "", "controls file (default ~/.kestiro/coverage/controls.yaml)")
	cmd.Flags().BoolVar(&initFile, "init", false, "write an example controls file first")
	return cmd
}

func newDomePlaybooksCmd(app *App) *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:   "playbooks",
		Short: "List and check response playbooks",
		Long: `Lists every playbook with the most each step may do. Limits always apply:
no step acts without a person until an owner signs off on a signed safety
replay of that exact playbook from the last 30 days (the production_raise
block: reason, approved_by, replay_report), in every environment; the
action's own maximum; the environment's maximum (production: Ask first, and
with that sign-off never above Act and tell me); actions that cannot be undone
need a person; critical systems need pre-approval; and each incident has an
impact limit.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			pd, err := domePlaybookDir(dir)
			if err != nil {
				return err
			}
			pbs, err := dome.LoadPlaybooks(pd)
			if err != nil {
				return core.Usage("%v", err)
			}
			trusted, err := fndTrustedKeys(nil, true)
			if err != nil {
				return err
			}
			type stepView struct {
				Action    string     `json:"action"`
				Connector string     `json:"connector"`
				Target    string     `json:"target"`
				Requested dome.Level `json:"requested"`
				MostItCan dome.Level `json:"most_it_can_do"`
				Why       []string   `json:"why,omitempty"`
			}
			type pbView struct {
				Name       string     `json:"name"`
				Env        string     `json:"environment"`
				Level      dome.Level `json:"level"`
				Triggers   []string   `json:"triggers"`
				Steps      []stepView `json:"steps"`
				RaiseValid *bool      `json:"production_raise_valid,omitempty"`
				RaiseError string     `json:"production_raise_problem,omitempty"`
				File       string     `json:"file"`
			}
			var views []pbView
			for _, p := range pbs {
				env := p.Env
				if env == "" {
					env = "production"
				}
				lvl, _ := dome.ParseLevel(p.Level)
				v := pbView{Name: p.Name, Env: env, Level: lvl, Triggers: p.Trigger.Events, File: p.Source}
				raiseOK := false
				if p.Raise != nil {
					err := dome.CheckRaise(p, trusted)
					raiseOK = err == nil
					v.RaiseValid = &raiseOK
					if err != nil {
						v.RaiseError = err.Error()
					}
				}
				for _, s := range p.Steps {
					// The most a step can do: on a verified target, with a confident detection.
					d := dome.Decide(dome.DecisionInput{Kind: s.Action, Requested: p.StepLevel(s), Env: env, TargetVerified: true, Confidence: 1, ProductionRaise: raiseOK, SafetyReplay: raiseOK, TTL: dome.StepTTL(s)})
					v.Steps = append(v.Steps, stepView{Action: s.Action, Connector: s.Adapter, Target: s.Target, Requested: d.Requested, MostItCan: d.Effective, Why: d.Reasons})
				}
				views = append(views, v)
			}
			return app.Print(map[string]any{"playbooks": views, "folder": pd}, func(w io.Writer) {
				if len(views) == 0 {
					fmt.Fprintf(w, "No playbooks in %s. Write one as YAML; see kestiro coverage playbooks --help.\n", pd)
					return
				}
				for _, v := range views {
					fmt.Fprintf(w, "%s (%s, asks for %s) on %s\n", v.Name, v.Env, v.Level.Text(), strings.Join(v.Triggers, ", "))
					if v.RaiseError != "" {
						fmt.Fprintf(w, "  Production raise not accepted: %s\n", v.RaiseError)
					}
					for i, s := range v.Steps {
						fmt.Fprintf(w, "  %d. %s via %s on %s: most it can do is %s\n", i+1, s.Action, s.Connector, s.Target, s.MostItCan.Text())
						for _, why := range s.Why {
							fmt.Fprintf(w, "     - %s\n", why)
						}
					}
				}
			})
		},
	}
	cmd.Flags().StringVar(&dir, "playbooks", "", "playbook folder (default ~/.kestiro/coverage/playbooks)")
	return cmd
}

func newDomeSimulateCmd(app *App) *cobra.Command {
	var dir, events, out, controls string
	var days int
	cmd := &cobra.Command{
		Use:   "simulate <playbook>",
		Short: "Safety replay: what a playbook would have done over past events",
		Long: `Replays a playbook against past events (JSON Lines: time, type, severity,
confidence, data, and optionally label "malicious" or "benign") and shows what
it would have done, including false actions on benign events. Nothing is sent
to any vendor. With --out the report is written and signed. A playbook acts
above Ask first only when its production_raise block points at a signed replay
of that exact playbook, covering 30 days of events, made in the last 30 days,
with no false actions.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if events == "" {
				return core.Usage("give the past events with --events <file.jsonl>")
			}
			pd, err := domePlaybookDir(dir)
			if err != nil {
				return err
			}
			pbs, err := dome.LoadPlaybooks(pd)
			if err != nil {
				return core.Usage("%v", err)
			}
			var pb *dome.Playbook
			for _, p := range pbs {
				if p.Name == args[0] {
					pb = p
				}
			}
			if pb == nil {
				return core.Usage("no playbook named %q in %s", args[0], pd)
			}
			raw, err := os.ReadFile(events)
			if err != nil {
				return core.Usage("read events: %v", err)
			}
			evs, err := dome.ReadEvents(raw)
			if err != nil {
				return core.Usage("%v", err)
			}
			cp, err := domeControlsPath(controls)
			if err != nil {
				return err
			}
			cf, err := dome.LoadControls(cp)
			if err != nil {
				return core.Usage("%v", err)
			}
			var critical []string
			for _, c := range cf.CriticalSystems {
				critical = append(critical, c.Name)
			}
			now := time.Now().UTC()
			rep := dome.Replay(pb, evs, dome.ReplayOptions{Now: now, Since: now.Add(-time.Duration(days) * 24 * time.Hour), CriticalSystems: critical, AssumeRaise: true})
			if out != "" {
				kd, err := fndKeyDir()
				if err != nil {
					return err
				}
				s, err := evidence.LoadOrCreateSigner(kd)
				if err != nil {
					return err
				}
				if err := dome.SignReplay(out, rep, s); err != nil {
					return err
				}
			}
			return app.Print(rep, func(w io.Writer) {
				fmt.Fprint(w, rep.Markdown())
				if out != "" {
					fmt.Fprintf(w, "\nSigned report written to %s.\n", out)
				}
				if days < 30 {
					fmt.Fprintln(w, "\nNote: acting above Ask first needs a replay of at least 30 days.")
				}
			})
		},
	}
	cmd.Flags().StringVar(&dir, "playbooks", "", "playbook folder (default ~/.kestiro/coverage/playbooks)")
	cmd.Flags().StringVar(&events, "events", "", "past events as JSON Lines (required)")
	cmd.Flags().IntVar(&days, "days", 30, "how many days back to replay")
	cmd.Flags().StringVar(&out, "out", "", "write and sign the report in this new folder")
	cmd.Flags().StringVar(&controls, "controls", "", "controls file, for the list of critical systems")
	return cmd
}

func newDomeValidateCmd(app *App) *cobra.Command {
	var controls, zone string
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Check that connected controls answer and your credentials work (read-only)",
		Long:  "Checks each connector that has credentials with one read-only request, and lists declared controls that have not been confirmed healthy in the last 24 hours.\n\n" + domeCredentialHelp,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.Offline {
				return core.Refused("offline mode is on, so no connector was contacted")
			}
			cp, err := domeControlsPath(controls)
			if err != nil {
				return err
			}
			f, err := dome.LoadControls(cp)
			if err != nil {
				return core.Usage("%v", err)
			}
			type check struct {
				Name   string `json:"name"`
				OK     bool   `json:"ok"`
				Detail string `json:"detail"`
			}
			var checks []check
			ads, notes := domeAdapters(zone)
			for _, n := range notes {
				checks = append(checks, check{Name: "connector settings", Detail: n})
			}
			for _, a := range ads {
				p, ok := a.(dome.Pinger)
				if !ok {
					continue
				}
				ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
				err := p.Ping(ctx)
				cancel()
				c := check{Name: a.Name(), OK: err == nil, Detail: "Credentials work and the service answers"}
				if err != nil {
					c.Detail = err.Error()
				}
				checks = append(checks, c)
			}
			now := time.Now().UTC()
			for _, c := range f.Controls {
				if c.Mode != dome.ModeCommanded {
					continue
				}
				healthy := c.Healthy == nil || *c.Healthy
				fresh := !c.VerifiedAt.IsZero() && now.Sub(c.VerifiedAt) <= dome.HealthWindow
				if !healthy || !fresh {
					why := "not confirmed healthy in the last 24 hours"
					if !healthy {
						why = "reported unhealthy"
					}
					checks = append(checks, check{Name: c.Name, OK: false, Detail: why})
				}
			}
			failed := 0
			for _, c := range checks {
				if !c.OK {
					failed++
				}
			}
			if err := app.Print(map[string]any{"checks": checks, "failed": failed}, func(w io.Writer) {
				if len(checks) == 0 {
					fmt.Fprintln(w, "No connector has credentials and no declared control needs attention.")
					fmt.Fprintln(w, domeCredentialHelp)
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "CONTROL\tRESULT\tDETAIL")
				for _, c := range checks {
					r := "OK"
					if !c.OK {
						r = "Problem"
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\n", c.Name, r, c.Detail)
				}
				tw.Flush()
			}); err != nil {
				return err
			}
			if failed > 0 {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d control checks found a problem", failed)}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&controls, "controls", "", "controls file (default ~/.kestiro/coverage/controls.yaml)")
	cmd.Flags().StringVar(&zone, "zone", "", "Cloudflare zone ID (default KESTIRO_CLOUDFLARE_ZONE_ID)")
	return cmd
}

func newDomeActCmd(app *App) *cobra.Command {
	var connector, ttl, reason, env, level, approvedBy, zone string
	var live, critical, preapproved, unverified bool
	var confidence float64
	cmd := &cobra.Command{
		Use:   "act <action> <target>",
		Short: "Carry out a response action (a dry run unless --live)",
		Long: `Actions: block_ip (cloudflare, aws-waf), revoke_sessions and disable_account
(okta, entra), isolate_host (crowdstrike, sentinelone, defender),
quarantine_workload (kubernetes), disable_account (aws-iam).

Without --live, Kestiro only shows the exact request it would send and the
limits that apply; nothing leaves your machine. With --live it needs the
connector's credentials, --approved-by and --reason, sends the request, then
reads the result back from the vendor. An action that cannot be confirmed is
reported as not confirmed, never as done. Blocks expire after their time limit
(default 24 hours); run kestiro coverage expire on a schedule.

` + domeCredentialHelp,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			kind, target := args[0], args[1]
			spec, ok := dome.Spec(kind)
			if !ok {
				var kinds []string
				for _, s := range dome.Catalogue {
					kinds = append(kinds, s.Kind)
				}
				return core.Usage("unknown action %q (known: %s)", kind, strings.Join(kinds, ", "))
			}
			if connector == "" {
				for _, n := range dome.AdapterNames() {
					if dome.AdapterSupports(n, kind) {
						connector = n
					}
				}
				if connector == "" {
					return core.Usage("no connector in this build can %s", strings.ToLower(spec.Title))
				}
			}
			var d time.Duration
			if ttl != "" {
				var err error
				if d, err = time.ParseDuration(ttl); err != nil || d <= 0 {
					return core.Usage("--ttl %q is not a duration like 12h", ttl)
				}
			}
			req := spec.Default
			if level != "" {
				l, err := dome.ParseLevel(level)
				if err != nil {
					return core.Usage("%v", err)
				}
				req = l
			}
			if live && req < dome.AskFirst {
				req = dome.AskFirst // a live, approved action is at least "Ask first"
			}
			dec := dome.Decide(dome.DecisionInput{Kind: kind, Requested: req, Env: env, CriticalSys: critical, PreApproved: preapproved,
				Confidence: confidence, TargetVerified: !unverified, TTL: d})
			if live && app.Offline {
				return core.Refused("offline mode is on, so nothing was sent")
			}
			x, err := domeExecutor(ctx, app, zone, live)
			if err != nil {
				return err
			}
			var appr *dome.Approval
			if live {
				appr = &dome.Approval{By: approvedBy, Reason: reason}
			}
			rec, err := x.Run(ctx, dome.Request{Adapter: connector, Action: dome.Action{Kind: kind, Target: target, TTL: dec.TTL, Reason: reason}, Decision: dec, Live: live, Approval: appr})
			if rec == nil && err != nil {
				return err
			}
			if send, sev, prefix := dome.AlertFor(rec); send {
				ev := notify.Event{ID: rec.ID, Type: notify.EventDomeActionTaken, Time: time.Now().UTC(), Severity: sev,
					Title: fmt.Sprintf("%s: %s: %s", prefix, spec.Title, rec.Target), Summary: fmt.Sprintf("Approved by %s. %s", rec.ApprovedBy, rec.Detail)}
				if aerr := domeSendAlert(cmd, app, ev); aerr != nil {
					app.Infof("Warning: the alert was not delivered: %v", aerr)
				}
			}
			perr := app.Print(map[string]any{"decision": dec, "action": rec}, func(w io.Writer) {
				fmt.Fprintf(w, "%s on %s through %s\n", spec.Title, target, connector)
				fmt.Fprintf(w, "Most Kestiro can do here: %s\n", dec.Effective.Text())
				for _, why := range dec.Reasons {
					fmt.Fprintf(w, "  - %s\n", why)
				}
				fmt.Fprintf(w, "Request: %s\n", rec.Plan)
				fmt.Fprintf(w, "Result: %s", dome.StateText(rec.State))
				if rec.Detail != "" {
					fmt.Fprintf(w, " (%s)", rec.Detail)
				}
				fmt.Fprintln(w)
				if !rec.ExpiresAt.IsZero() && !rec.DryRun {
					fmt.Fprintf(w, "Expires: %s\n", rec.ExpiresAt.Local().Format("Mon 2 Jan 15:04"))
				}
				if rec.DryRun {
					fmt.Fprintln(w, "Nothing was sent. Add --live --approved-by \"Name\" --reason \"...\" to carry it out.")
				} else if rec.State != dome.StateFailed {
					fmt.Fprintf(w, "Undo with: kestiro coverage undo %s\n", rec.ID)
				}
			})
			if err != nil {
				return err
			}
			if perr != nil {
				return perr
			}
			if rec.State == dome.StateUnverified {
				return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("the action was sent but could not be confirmed: %s", rec.Detail)}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&connector, "connector", "", "cloudflare, okta or crowdstrike (default: the one that supports the action)")
	f.StringVar(&ttl, "ttl", "", "time limit for blocks, e.g. 12h (default 24h, at most 7 days)")
	f.StringVar(&reason, "reason", "", "why (recorded and sent to the vendor as a note)")
	f.StringVar(&env, "env", "production", "environment of the target: lab, staging or production")
	f.StringVar(&level, "level", "", "automation level asked for (default: the action's default)")
	f.BoolVar(&live, "live", false, "send the action to the vendor (needs credentials and --approved-by)")
	f.StringVar(&approvedBy, "approved-by", "", "name of the person approving a live action")
	f.BoolVar(&critical, "critical-system", false, "the target is a declared critical system")
	f.BoolVar(&preapproved, "preapproved", false, "the owner pre-approved this action for the critical system")
	f.BoolVar(&unverified, "unverified-target", false, "the target is not a verified asset")
	f.Float64Var(&confidence, "confidence", 0, "detection confidence from 0 to 1 (below 0.8 limits the action to Suggest; without it a person approves)")
	f.StringVar(&zone, "zone", "", "Cloudflare zone ID (default KESTIRO_CLOUDFLARE_ZONE_ID)")
	return cmd
}

func newDomeActionsCmd(app *App) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "actions",
		Short: "List response actions and their state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			x, err := domeExecutor(ctx, app, "", false)
			if err != nil {
				return err
			}
			recs, err := x.List(ctx, limit)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"actions": recs}, func(w io.Writer) {
				if len(recs) == 0 {
					fmt.Fprintln(w, "No response actions yet.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tWHEN\tACTION\tTARGET\tCONNECTOR\tSTATE\tEXPIRES")
				for _, r := range recs {
					exp := "-"
					if !r.ExpiresAt.IsZero() && !r.DryRun {
						exp = r.ExpiresAt.Local().Format("2 Jan 15:04")
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.CreatedAt.Local().Format("2 Jan 15:04"), r.Kind, r.Target, r.Adapter, dome.StateText(r.State), exp)
				}
				tw.Flush()
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "how many to show")
	return cmd
}

func newDomeUndoCmd(app *App) *cobra.Command {
	var zone string
	cmd := &cobra.Command{
		Use:   "undo <action id>",
		Short: "Undo a live response action and confirm it is gone",
		Long:  "Undo needs the same connector credentials as the action.\n\n" + domeCredentialHelp,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.Offline {
				return core.Refused("offline mode is on, so nothing was sent")
			}
			ctx := cmd.Context()
			x, err := domeExecutor(ctx, app, zone, true)
			if err != nil {
				return err
			}
			rec, err := x.Undo(ctx, args[0])
			if err != nil {
				return err
			}
			ev := notify.Event{ID: rec.ID + "-undo", Type: notify.EventDomeActionUndone, Time: time.Now().UTC(), Title: "Undone: " + rec.Kind + " on " + rec.Target, Summary: rec.Detail}
			if aerr := domeSendAlert(cmd, app, ev); aerr != nil {
				app.Infof("Warning: the alert was not delivered: %v", aerr)
			}
			return app.Print(rec, func(w io.Writer) { fmt.Fprintf(w, "Undone: %s on %s. %s\n", rec.Kind, rec.Target, rec.Detail) })
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", "Cloudflare zone ID (default KESTIRO_CLOUDFLARE_ZONE_ID)")
	return cmd
}

func newDomeExpireCmd(app *App) *cobra.Command {
	var zone string
	cmd := &cobra.Command{
		Use:   "expire",
		Short: "Remove every block whose time limit has passed (run on a schedule)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.Offline {
				return core.Refused("offline mode is on, so nothing was sent")
			}
			ctx := cmd.Context()
			x, err := domeExecutor(ctx, app, zone, true)
			if err != nil {
				return err
			}
			done, errs := x.ExpireDue(ctx)
			var msgs []string
			for _, e := range errs {
				msgs = append(msgs, e.Error())
			}
			if err := app.Print(map[string]any{"expired": done, "problems": msgs}, func(w io.Writer) {
				fmt.Fprintf(w, "Removed %d expired blocks.\n", len(done))
				for _, m := range msgs {
					fmt.Fprintf(w, "Could not remove: %s\n", m)
				}
			}); err != nil {
				return err
			}
			if len(errs) > 0 {
				return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("%d expired blocks could not be removed", len(errs))}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", "Cloudflare zone ID (default KESTIRO_CLOUDFLARE_ZONE_ID)")
	return cmd
}

func newDomePathsCmd(app *App) *cobra.Command {
	var graphs, runs, keys []string
	var controls string
	cmd := &cobra.Command{
		Use:   "paths",
		Short: "Find attack paths to critical systems and label them from stored proof",
		Long: `Joins everything into one exposure graph and finds every route from an entry
point (such as the internet) to a critical system.

Without a source it uses what Kestiro already knows: your connected accounts
(kestiro accounts), the last test of every website, and the findings of your
projects. Or give your own sources, any mix of:
  --graph <file.json>   a graph file: nodes with id, kind, name, critical;
                        edges with from, to, technique and proof (the folder
                        of a signed evidence file). Repeat for several files.
  --pentest-run <run>   a saved safe-check run (see "kestiro pentest status").
  Your controls file    systems listed under critical_systems are marked
                        critical when a node's id or name matches.

A path is "Proven" only when every step has signed proof that checks out
against your trusted keys; otherwise it is "Possible". The label is decided
by this code, never by a model.`,
		Example: `  kestiro coverage paths
  kestiro coverage paths --pentest-run 20261221-101500-shop.example.com
  kestiro coverage paths --graph identities.json --graph cloud.json --pentest-run <run>`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(graphs) == 0 && len(runs) == 0 {
				return livePaths(cmd.Context(), app, controls, keys)
			}
			var parts []*dome.Graph
			for _, gp := range graphs {
				raw, err := os.ReadFile(gp)
				if err != nil {
					return core.Usage("read graph: %v", err)
				}
				g, err := dome.ParseGraph(raw)
				if err != nil {
					return core.Usage("%s: %v", gp, err)
				}
				// Relative proof folders are relative to the graph file.
				base := filepath.Dir(gp)
				rel := func(p string) string {
					if p != "" && !filepath.IsAbs(p) {
						return filepath.Join(base, p)
					}
					return p
				}
				for i := range g.Edges {
					g.Edges[i].Proof = rel(g.Edges[i].Proof)
					for j := range g.Edges[i].OtherProofs {
						g.Edges[i].OtherProofs[j] = rel(g.Edges[i].OtherProofs[j])
					}
				}
				parts = append(parts, g)
			}
			for _, r := range runs {
				rep, runDir, err := ptLoadRun(cmd.Context(), r)
				if err != nil {
					return err
				}
				parts = append(parts, pentest.RunGraph(rep, runDir))
			}
			g, err := dome.Merge(parts...)
			if err != nil {
				return core.Usage("%v", err)
			}
			cp, err := domeControlsPath(controls)
			if err != nil {
				return err
			}
			cf, err := dome.LoadControls(cp)
			if err != nil {
				return core.Usage("%v", err)
			}
			unmatched := g.MarkCritical(cf.CriticalSystems)
			trusted, err := fndTrustedKeys(keys, true)
			if err != nil {
				return err
			}
			paths, complete := g.PathsToCriticalLimited(dome.SignedProof(trusted), dome.MaxPaths)
			names := map[string]string{}
			for _, n := range g.Nodes {
				names[n.ID] = n.ID
				if n.Name != "" {
					names[n.ID] = n.Name
				}
			}
			out := map[string]any{"nodes": len(g.Nodes), "steps": len(g.Edges), "paths": paths, "complete": complete}
			if len(unmatched) > 0 {
				out["critical_systems_not_in_graph"] = unmatched
			}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Exposure graph: %d nodes, %d steps from %d source(s).\n", len(g.Nodes), len(g.Edges), len(parts))
				for _, u := range unmatched {
					fmt.Fprintf(w, "Note: critical system %q is not in any source, so no path to it can be shown.\n", u)
				}
				if !complete {
					fmt.Fprintf(w, "Note: the graph is too large to search fully; showing the %d paths found within the search limit, so there may be more.\n", len(paths))
				}
				if len(paths) == 0 {
					if complete {
						fmt.Fprintln(w, "No path from an entry point to a critical system.")
					}
					return
				}
				for i, p := range paths {
					var hops []string
					for _, n := range p.Nodes {
						hops = append(hops, names[n])
					}
					fmt.Fprintf(w, "%d. %s\n   %s\n", i+1, dome.PathLabelText(p.Label), strings.Join(hops, " -> "))
					for j, s := range p.Steps {
						mark := "proven"
						for _, u := range p.Unproven {
							if u == j+1 {
								mark = "no valid proof"
							}
						}
						fmt.Fprintf(w, "   step %d: %s (%s)\n", j+1, s.Technique, mark)
					}
				}
			})
		},
	}
	cmd.Flags().StringSliceVar(&graphs, "graph", nil, "exposure graph file (JSON); repeat for several")
	cmd.Flags().StringSliceVar(&runs, "pentest-run", nil, "saved safe-check run to include; repeat for several")
	cmd.Flags().StringVar(&controls, "controls", "", "controls file (default ~/.kestiro/coverage/controls.yaml)")
	cmd.Flags().StringSliceVar(&keys, "key", nil, "extra trusted public key (base64 or file)")
	return cmd
}

// ---------------------------------------------------------------------------
// kestiro coverage intel: threat intelligence and early warning
// ---------------------------------------------------------------------------

// newIntelCmd builds the threat-intelligence commands. It is mounted as
// `kestiro coverage intel`; the same constructor can be registered at the top
// level in tree.go.
func newIntelCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "intel",
		Aliases: []string{"advisories"},
		Short:   "Threat intelligence: match public advisories to your dependencies",
		Long: `Pulls public advisories (OSV.dev, GitHub Advisory Database, NVD), the CISA
list of vulnerabilities exploited in the wild and FIRST exploit likelihood
scores, keeps one record per real vulnerability, and matches them against the
lockfiles in your project. New matches raise alerts; a flaw that is being
exploited in the wild is raised to "Act now".

Only public sources are used, each can be turned off, and nothing is sent
except package names and versions (see kestiro coverage intel sources). For
machines without internet access, export a signed bundle on a connected
machine and import it.`,
		Example: `  kestiro coverage intel check
  kestiro coverage intel check --save --internet-exposed
  kestiro coverage intel sources disable github
  kestiro coverage intel export ./advisories-2026-12-20
  kestiro coverage intel import ./advisories-2026-12-20`,
	}
	cmd.AddCommand(newIntelCheckCmd(app), newIntelWatchCmd(app), newIntelSyncCmd(app), newIntelSourcesCmd(app), newIntelImportCmd(app),
		newIntelExportCmd(app), newIntelAlertsCmd(app), newIntelShowCmd(app))
	return cmd
}

func intelDB(ctx context.Context, app *App) (*ti.DB, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	return ti.Open(db), nil
}

func intelFetcher(app *App) *ti.Fetcher {
	f := ti.NewFetcher()
	f.Offline = app.Offline
	f.GitHubToken = os.Getenv("GITHUB_TOKEN")
	f.NVDAPIKey = os.Getenv("NVD_API_KEY")
	return f
}

func intelPrintSync(w io.Writer, res []ti.SyncResult) {
	for _, r := range res {
		switch {
		case r.Error != "":
			fmt.Fprintf(w, "  %s: failed: %s\n", r.Source, r.Error)
		case r.Skipped != "":
			fmt.Fprintf(w, "  %s: skipped (%s)\n", r.Source, r.Skipped)
		case r.Stats != nil:
			fmt.Fprintf(w, "  %s: %d new, %d updated, %d merged, %d exploited entries, %d scores\n", r.Source, r.Stats.New, r.Stats.Updated, r.Stats.Merged, r.Stats.KEV, r.Stats.EPSS)
		}
	}
}

func newIntelCheckCmd(app *App) *cobra.Command {
	var noSync, save, exposed, pii, dev bool
	var failOn string
	var nvd int
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Match advisories to this project's dependencies",
		Long: `Reads the project's lockfiles (` + strings.Join(ti.LockfileNames(), ", ") + `)
and, without a lockfile, the exact versions in manifests such as package.json and build.gradle,
updates advisories from the enabled sources (unless --no-sync or --offline),
and lists every dependency with a known flaw, ranked by how exposed you are.
"Used by your code" means an import of the package was found, not that the
flawed function is called.

--save records each match as a finding (KST-n). Exit code 1 when a match is at
or above --fail-on.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			d, err := intelDB(ctx, app)
			if err != nil {
				return err
			}
			root := app.Project()
			comps, warns, err := ti.FindComponents(root)
			if err != nil {
				return err
			}
			for _, w := range warns {
				app.Infof("Warning: %s", w)
			}
			var syncRes []ti.SyncResult
			if !noSync && !app.Offline {
				app.Infof("Updating advisories for %d dependencies...", len(comps))
				syncRes = d.Sync(ctx, intelFetcher(app), comps, ti.SyncOptions{NVDLimit: nvd})
			}
			ix := ti.BuildImportIndex(root)
			ms, err := d.Match(ctx, comps, ti.MatchOptions{Reach: ix.Reach, Exposure: ti.Exposure{InternetExposed: exposed, HandlesMoneyOrPII: pii}, IncludeDev: dev})
			if err != nil {
				return err
			}
			alerts, err := d.RaiseAlerts(ctx, root, ms, "P2")
			if err != nil {
				return err
			}
			for _, a := range alerts {
				if a.Priority != "P0" {
					continue
				}
				if aerr := domeSendAlert(cmd, app, advisoryAlert(a)); aerr != nil {
					app.Infof("Warning: the alert was not delivered: %v", aerr)
				}
			}
			var ids []string
			if save && len(ms) > 0 {
				ids, err = intelSave(ctx, app, ms)
				if err != nil {
					return err
				}
			}
			out := map[string]any{"dependencies": len(comps), "matches": ms, "new_alerts": alerts, "finding_ids": ids}
			if syncRes != nil {
				out["sync"] = syncRes
			}
			if err := app.Print(out, func(w io.Writer) {
				if syncRes != nil {
					fmt.Fprintln(w, "Sources:")
					intelPrintSync(w, syncRes)
					fmt.Fprintln(w)
				}
				if len(comps) == 1 {
					fmt.Fprintln(w, "Checked 1 dependency.")
				} else {
					fmt.Fprintf(w, "Checked %d dependencies.\n", len(comps))
				}
				if len(ms) == 0 {
					fmt.Fprintln(w, "No known flaws match your dependencies.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "SCORE\tPRIORITY\tPACKAGE\tVERSION\tADVISORY\tFIXED IN\tUSE\tFILE")
				for i, m := range ms {
					fix := m.FixedVersion
					if fix == "" {
						fix = "no fix yet"
					}
					id := m.Advisory.ID
					if i < len(ids) && ids[i] != "" {
						id = ids[i] + " " + id
					}
					fmt.Fprintf(tw, "%.1f\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m.Score, ti.PriorityText(m.Priority), m.Component.Name, m.Component.Version, id, fix, intelReachText(m.Reach), m.Component.File)
				}
				tw.Flush()
				if len(alerts) > 0 {
					fmt.Fprintf(w, "\n%d new alerts. See kestiro coverage intel alerts.\n", len(alerts))
				}
				if !save {
					fmt.Fprintln(w, "\nRecord these as findings with --save. Upgrade commands are in --json output and in each finding.")
				}
			}); err != nil {
				return err
			}
			if failOn != "" {
				min, err := core.ParseSeverity(failOn)
				if err != nil {
					return core.Usage("%v", err)
				}
				for _, m := range ms {
					if m.Severity.Rank() >= min.Rank() {
						return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("dependencies with known flaws at or above %s", min)}
					}
				}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&noSync, "no-sync", false, "use only advisories already stored")
	f.BoolVar(&save, "save", false, "record matches as findings")
	f.BoolVar(&exposed, "internet-exposed", false, "this project is reachable from the internet (raises scores)")
	f.BoolVar(&pii, "handles-money-or-personal-data", false, "this project handles money or personal data (raises scores)")
	f.BoolVar(&dev, "include-dev", false, "also check development-only dependencies")
	f.StringVar(&failOn, "fail-on", "", "exit 1 when a match is at or above this severity")
	f.IntVar(&nvd, "nvd", 0, "also fetch up to this many CVE records from NVD for matches without a score (slow without NVD_API_KEY)")
	return cmd
}

// intelWatched is one round of the advisory watch and what was done about the
// packages it found.
type intelWatched struct {
	*ti.RunReport
	Upgrades []deliver.UpgradeOutcome `json:"upgrades,omitempty"`
}

// newIntelWatchCmd is the continuous runner (MON-010): it keeps the
// on-demand `check` pipeline running on an interval, so a newly published or
// newly exploited advisory becomes a finding and an alert within one interval
// without a person running a command. It adds no scheduler of its own; a new
// dependency finding is what the scheduled-jobs runner turns into a
// dependency_advisory trigger.
func newIntelWatchCmd(app *App) *cobra.Command {
	var every time.Duration
	var once, exposed, pii, dev, noUpgrades bool
	var nvd int
	cmd := &cobra.Command{
		Use:   "watch",
		Short: "Keep checking for new advisories and open findings and alerts",
		Long: `Keep checking this project's dependencies against the public advisory sources.
Each round updates advisories from the enabled sources (unless --offline),
matches them against your lockfiles, records every affected dependency as a
finding, and raises an alert for each new or newly dangerous match. A flaw
being exploited in the wild is raised to "Act now". By default it runs every
30 minutes, so a new advisory becomes a finding within the hour. --once runs a
single round.

When a version with a fix exists, Kestiro proposes the upgrade as far as the
automation level of the project allows: it only says so, prepares the upgrade
and asks you, or opens a draft pull request with the release notes and the
result of your tests. See kestiro fix upgrades. --no-upgrades leaves that out.

Only package names and versions leave your machine, every source can be turned
off (kestiro coverage intel sources), and with --offline it still matches and
alerts against advisories you imported from a signed bundle.`,
		Example: `  kestiro coverage intel watch --once
  kestiro coverage intel watch --every 1h --internet-exposed
  kestiro --offline coverage intel watch --once`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !once && every < time.Minute {
				return core.Usage("--every must be at least 1m")
			}
			ctx := cmd.Context()
			d, err := intelDB(ctx, app)
			if err != nil {
				return err
			}
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			proj, err := fndProject(ctx, app, st, true)
			if err != nil {
				return fndErr(err)
			}
			r := &ti.Runner{
				DB: d, Fetcher: intelFetcher(app), Findings: st, ProjectID: proj.ID, Root: app.Project(),
				Exposure:   ti.Exposure{InternetExposed: exposed, HandlesMoneyOrPII: pii},
				IncludeDev: dev, NVDLimit: nvd, Actor: fndActor(), Offline: app.Offline,
			}
			runOnce := func() error {
				rep, err := r.RunOnce(ctx)
				if err != nil {
					return err
				}
				for _, a := range rep.NewAlerts {
					if a.Priority != "P0" {
						continue
					}
					if aerr := domeSendAlert(cmd, app, advisoryAlert(a)); aerr != nil {
						app.Infof("Warning: the alert was not delivered: %v", aerr)
					}
				}
				doc := intelWatched{RunReport: rep}
				if !noUpgrades {
					doc.Upgrades = fixAfterWatch(ctx, app, st, proj, rep.FindingIDs, deliver.OriginAdvisory)
				}
				return app.Print(doc, func(w io.Writer) {
					intelPrintWatch(w, rep)
					fixPrintWatched(w, doc.Upgrades)
				})
			}
			if err := runOnce(); err != nil || once {
				return err
			}
			app.Infof("Watching for new advisories every %s. Stop with Ctrl+C.", every)
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-t.C:
					if err := runOnce(); err != nil {
						app.Infof("Warning: a round did not finish: %v", err)
					}
				}
			}
		},
	}
	f := cmd.Flags()
	f.DurationVar(&every, "every", ti.DefaultWatchInterval, "how often to check (at least 1m)")
	f.BoolVar(&once, "once", false, "run a single round and stop")
	f.BoolVar(&exposed, "internet-exposed", false, "this project is reachable from the internet (raises scores)")
	f.BoolVar(&pii, "handles-money-or-personal-data", false, "this project handles money or personal data (raises scores)")
	f.BoolVar(&dev, "include-dev", false, "also check development-only dependencies")
	f.IntVar(&nvd, "nvd", 0, "also fetch up to this many CVE records from NVD per round")
	f.BoolVar(&noUpgrades, "no-upgrades", false, "only record findings and alerts; propose no upgrades")
	return cmd
}

func intelPrintWatch(w io.Writer, rep *ti.RunReport) {
	fmt.Fprintf(w, "%s  Checked %d dependencies against the advisory sources.\n", rep.At.Local().Format("15:04:05"), rep.Dependencies)
	if rep.Sync != nil {
		intelPrintSync(w, rep.Sync)
	}
	if len(rep.Matches) == 0 {
		fmt.Fprintln(w, "No known flaws match your dependencies.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "PRIORITY\tPACKAGE\tVERSION\tADVISORY\tFIXED IN\tFILE")
	for _, m := range rep.Matches {
		fix := m.FixedVersion
		if fix == "" {
			fix = "no fix yet"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", ti.PriorityText(m.Priority), m.Component.Name, m.Component.Version, m.Advisory.ID, fix, m.Component.File)
	}
	tw.Flush()
	if n := len(rep.NewAlerts); n > 0 {
		fmt.Fprintf(w, "%d new alert(s). See kestiro coverage intel alerts.\n", n)
	}
	if n := len(rep.FindingIDs); n > 0 {
		fmt.Fprintf(w, "%d finding(s) recorded or seen again.\n", n)
	}
}

func intelReachText(r ti.Reach) string {
	switch r {
	case ti.ReachImported:
		return "Used by your code"
	case ti.ReachNotImported:
		return "Not imported"
	}
	return "Not checked"
}

func intelSave(ctx context.Context, app *App, ms []ti.Match) ([]string, error) {
	st, err := fndOpen(ctx, app)
	if err != nil {
		return nil, err
	}
	proj, err := fndProject(ctx, app, st, true)
	if err != nil {
		return nil, fndErr(err)
	}
	scan, err := st.StartScan(ctx, proj.ID, findings.ScanStart{Kinds: []string{"deps"}, Source: "kestiro"})
	if err != nil {
		return nil, fndErr(err)
	}
	res, err := st.Ingest(ctx, proj.ID, scan.ID, ti.FindingInputs(ms), findings.IngestOptions{Actor: fndActor()})
	if err != nil {
		_, _ = st.FinishScan(ctx, scan.ID, findings.ScanFinish{Status: findings.ScanFailed, Note: "saving advisory matches failed"})
		return nil, fndErr(err)
	}
	for _, w := range res.Warnings {
		app.Infof("Warning: %s", w)
	}
	if _, err := st.FinishScan(ctx, scan.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100, Note: "dependency advisories"}); err != nil {
		return nil, fndErr(err)
	}
	app.Infof("Findings: %d new, %d seen before, %d reopened.", res.Created, res.Seen, res.Reopened)
	return res.IDs, nil
}

func newIntelSyncCmd(app *App) *cobra.Command {
	var nvd int
	var whole []string
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Update advisories for this project's dependencies without matching",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.Offline {
				return ti.ErrOffline
			}
			ctx := cmd.Context()
			d, err := intelDB(ctx, app)
			if err != nil {
				return err
			}
			if len(whole) > 0 {
				return syncWholeLists(ctx, app, d, whole)
			}
			comps, _, err := ti.FindComponents(app.Project())
			if err != nil {
				return err
			}
			res := d.Sync(ctx, intelFetcher(app), comps, ti.SyncOptions{NVDLimit: nvd})
			n, _ := d.Count(ctx)
			if err := app.Print(map[string]any{"sync": res, "records": n}, func(w io.Writer) {
				intelPrintSync(w, res)
				fmt.Fprintf(w, "%d advisory records stored.\n", n)
			}); err != nil {
				return err
			}
			for _, r := range res {
				if r.Error != "" {
					return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("some sources failed")}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&whole, "ecosystems", nil, "store the complete advisory lists of these ecosystems instead, to check without a connection (for example npm,PyPI, or all)")
	cmd.Flags().IntVar(&nvd, "nvd", 0, "also fetch up to this many CVE records from NVD")
	return cmd
}

func newIntelSourcesCmd(app *App) *cobra.Command {
	show := func(cmd *cobra.Command) error {
		ctx := cmd.Context()
		d, err := intelDB(ctx, app)
		if err != nil {
			return err
		}
		states, err := d.SourceStates(ctx)
		if err != nil {
			return err
		}
		on := map[string]bool{}
		for _, s := range states {
			on[s.Name] = s.Enabled
		}
		return app.Print(map[string]any{"sources": states}, func(w io.Writer) {
			fmt.Fprint(w, ti.DataFlow(on))
			fmt.Fprintln(w)
			tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tON\tLAST UPDATE\tRECORDS\tLAST ERROR")
			for _, s := range states {
				last := "never"
				if !s.LastSync.IsZero() {
					last = s.LastSync.Local().Format("2 Jan 15:04")
				}
				onText := "yes"
				if !s.Enabled {
					onText = "no"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", s.Name, onText, last, s.Records, fndTrunc(s.LastError, 60))
			}
			tw.Flush()
		})
	}
	cmd := &cobra.Command{
		Use:   "sources",
		Short: "Show where threat information comes from, and turn sources on or off",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return show(cmd) },
	}
	toggle := func(on bool) *cobra.Command {
		verb := "disable"
		if on {
			verb = "enable"
		}
		return &cobra.Command{
			Use:   verb + " <source>",
			Short: strings.ToUpper(verb[:1]) + verb[1:] + " a source",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				ctx := cmd.Context()
				d, err := intelDB(ctx, app)
				if err != nil {
					return err
				}
				if err := d.SetSourceEnabled(ctx, args[0], on); err != nil {
					return err
				}
				return show(cmd)
			},
		}
	}
	cmd.AddCommand(toggle(true), toggle(false))
	return cmd
}

func newIntelImportCmd(app *App) *cobra.Command {
	var source string
	var keys []string
	cmd := &cobra.Command{
		Use:   "import <bundle folder | feed file>",
		Short: "Import a signed offline bundle, or a feed file from one source",
		Long: `A folder is treated as a signed offline bundle made by kestiro coverage intel
export: it is imported only if its signature checks out against your trusted
keys (your own key, ~/.kestiro/keys/trusted/*.pub, or --key).

A file is a feed downloaded from one source: an OSV record or list, GitHub
advisories JSON, an NVD CVE API 2.0 response, the CISA known exploited list, or
an EPSS CSV or API response (gzip is fine). The source is detected; name it
with --source if detection fails.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			d, err := intelDB(ctx, app)
			if err != nil {
				return err
			}
			fi, err := os.Stat(args[0])
			if err != nil {
				return core.Usage("%v", err)
			}
			if fi.IsDir() {
				trusted, err := fndTrustedKeys(keys, true)
				if err != nil {
					return err
				}
				m, stats, lists, err := offlineData(d, app).Import(ctx, args[0], trusted)
				if err != nil {
					return err
				}
				return app.Print(map[string]any{"bundle": m, "imported": stats, "complete_ecosystems": lists}, func(w io.Writer) {
					printOfflineLists(w, lists)
					fmt.Fprintf(w, "Imported a signed bundle from %s: %d advisories, %d exploited entries, %d scores.\n", m.CreatedAt.Local().Format("2 Jan 2006"), m.Advisories, m.KEV, m.EPSS)
				})
			}
			raw, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			feed, err := ti.ParseFeed(source, raw)
			if err != nil {
				return core.Usage("%v", err)
			}
			st, err := d.Ingest(ctx, feed)
			if err != nil {
				return err
			}
			return app.Print(st, func(w io.Writer) {
				fmt.Fprintf(w, "%s: %d new, %d updated, %d merged, %d exploited entries, %d scores. %d records stored.\n", feed.Source, st.New, st.Updated, st.Merged, st.KEV, st.EPSS, st.Records)
			})
		},
	}
	cmd.Flags().StringVar(&source, "source", "", "source of a feed file: osv, github, nvd, cisa-kev or epss")
	cmd.Flags().StringSliceVar(&keys, "key", nil, "extra trusted public key for bundles (base64 or file)")
	return cmd
}

func newIntelExportCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "export <new folder>",
		Short: "Write every stored advisory to a signed offline bundle",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			d, err := intelDB(ctx, app)
			if err != nil {
				return err
			}
			kd, err := fndKeyDir()
			if err != nil {
				return err
			}
			s, err := evidence.LoadOrCreateSigner(kd)
			if err != nil {
				return err
			}
			m, lists, err := offlineData(d, app).Export(ctx, args[0], s)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"bundle": m, "folder": args[0], "key_id": s.KeyID(), "complete_ecosystems": lists}, func(w io.Writer) {
				printOfflineLists(w, lists)
				fmt.Fprintf(w, "Signed bundle written to %s: %d advisories, %d exploited entries, %d scores.\n", args[0], m.Advisories, m.KEV, m.EPSS)
				fmt.Fprintf(w, "Carry over that folder and the public key %s.\n", filepath.Join(kd, "evidence_ed25519.pub"))
				fmt.Fprintf(w, "Then run there: kestiro coverage intel import %s --key evidence_ed25519.pub\n", filepath.Base(args[0]))
			})
		},
	}
}

func newIntelAlertsCmd(app *App) *cobra.Command {
	var all bool
	var ack string
	cmd := &cobra.Command{
		Use:   "alerts",
		Short: "List early-warning alerts for this project",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			d, err := intelDB(ctx, app)
			if err != nil {
				return err
			}
			if ack != "" {
				if err := d.AckAlert(ctx, ack); err != nil {
					return err
				}
				app.Infof("Marked %s as seen.", ack)
			}
			list, err := d.Alerts(ctx, app.Project(), all, 200)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"alerts": list}, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No open alerts.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tPRIORITY\tRAISED\tALERT\tWHY")
				for _, a := range list {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.ID, ti.PriorityText(a.Priority), a.CreatedAt.Local().Format("2 Jan 15:04"), a.Title, a.Reason)
				}
				tw.Flush()
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "include alerts already marked as seen")
	cmd.Flags().StringVar(&ack, "ack", "", "mark this alert as seen")
	return cmd
}

func newIntelShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "show <advisory id>",
		Short: "Show one advisory (GHSA, CVE or OSV identifier)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			d, err := intelDB(ctx, app)
			if err != nil {
				return err
			}
			a, err := d.Get(ctx, args[0])
			if err != nil {
				return core.Usage("%v: %s", err, args[0])
			}
			return app.Print(a, func(w io.Writer) {
				fmt.Fprintf(w, "%s: %s\n", a.ID, a.Summary)
				if len(a.Aliases) > 0 {
					fmt.Fprintf(w, "Also known as: %s\n", strings.Join(a.Aliases, ", "))
				}
				fmt.Fprintf(w, "Severity: %s", a.SeverityOf())
				if a.CVSSScore > 0 {
					fmt.Fprintf(w, " (score %.1f)", a.CVSSScore)
				}
				fmt.Fprintln(w)
				if a.KEV != nil {
					fmt.Fprintf(w, "Exploited in the wild: yes, on the CISA list since %s\n", a.KEV.DateAdded)
				}
				if a.EPSS != nil {
					fmt.Fprintf(w, "Chance of exploitation in 30 days: %.1f%%\n", a.EPSS.Score*100)
				}
				for _, af := range a.Affected {
					fmt.Fprintf(w, "Affects %s %s\n", af.Ecosystem, af.Package)
				}
				fmt.Fprintf(w, "Sources: %s\n", strings.Join(a.Sources, ", "))
				for _, r := range a.References {
					fmt.Fprintf(w, "  %s\n", r)
				}
			})
		},
	}
}
