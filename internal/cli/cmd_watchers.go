// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// Scheduled jobs: customers see "scheduled jobs"; the package is watchers.

// cliResolver reads skills and extensions for jobs from the local stores.
type cliResolver struct {
	app *App
	ctx context.Context
}

func (r cliResolver) Pins(ctx context.Context, d watchers.Definition) watchers.Pins {
	sk, _ := openSkills(ctx, r.app)
	ex, _ := openExtensions(ctx, r.app)
	cfg, err := loadUserConfig(r.app)
	if err != nil {
		cfg = nil
	}
	gp, _ := guard.DefaultPaths()
	return api.JobPins(ctx, d, sk, ex, cfg, gp)
}

func (r cliResolver) Resolve(ctx context.Context, d watchers.Definition) ([]missions.SkillRef, []missions.ExtensionRef, error) {
	sk, err := openSkills(ctx, r.app)
	if err != nil {
		return nil, nil, err
	}
	ex, err := openExtensions(ctx, r.app)
	if err != nil {
		return nil, nil, err
	}
	return api.JobResolve(ctx, d, sk, ex)
}

// noRunner refuses to start tasks: commands that only manage jobs never
// start one.
type noRunner struct{}

func (noRunner) Start(context.Context, missions.Spec) (string, error) {
	return "", errors.New("this command does not start threads")
}
func (noRunner) Stop(string) error { return missions.ErrUnknownMission }

func openJobs(cmd *cobra.Command, app *App) (*watchers.Service, error) {
	ctx := cmd.Context()
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	gp, err := guard.DefaultPaths()
	if err != nil {
		return nil, err
	}
	ks, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: gp.KillSignal})
	if err != nil {
		return nil, err
	}
	return &watchers.Service{St: &watchers.Store{DB: db}, Runner: noRunner{}, Resolver: cliResolver{app: app, ctx: ctx}, Kill: ks,
		Alert: func(ctx context.Context, key string, e notify.Event) error {
			_, err := alertTeller(app, db).Tell(ctx, key, e)
			return err
		},
		OpenPulls: jobOpenPulls(app)}, nil
}

func jobErr(err error) error {
	var fe *watchers.FieldError
	switch {
	case errors.As(err, &fe):
		return core.Usage("%s (%s)", fe.Message, strings.ReplaceAll(fe.Field, "_", "-"))
	case errors.Is(err, watchers.ErrNotFound):
		return core.Usage("there is no such scheduled job; list them with kestiro scheduled-jobs list")
	case errors.Is(err, watchers.ErrStaleReview):
		return core.Usage("the job changed since that fingerprint; look at it again with kestiro scheduled-jobs show")
	case errors.Is(err, watchers.ErrNotReviewed):
		return core.Refused("review the job as it is now first: kestiro scheduled-jobs review <id>")
	case errors.Is(err, watchers.ErrStopped):
		return core.Refused("agents are stopped; lift the stop first (kestiro guard resume), then resume the job")
	case errors.Is(err, watchers.ErrOverBudget):
		return core.Refused("this job has used its daily or monthly budget")
	case errors.Is(err, watchers.ErrRunning):
		return core.Refused("a run of this job is still going")
	case errors.Is(err, watchers.ErrStartFailed):
		return core.Refused("%s", err.Error())
	case errors.Is(err, watchers.ErrInvalid):
		return core.Refused("%s", strings.TrimPrefix(err.Error(), watchers.ErrInvalid.Error()+": "))
	}
	return err
}

func newScheduledJobsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scheduled-jobs",
		Short: "Custom agents that run on a schedule, on each pull request or on an event",
		Long: `A scheduled job starts a Kestiro thread on a schedule (cron with a time zone, at least five
minutes apart), on each new pull request in a repository, or when something happens: a new finding,
a finding close to its due date, a new dependency advisory, an advisory about a flaw that is being
exploited, an action that Guard holds, an incident, or a restore check that failed.

You choose its scope, skills, extensions, Guard policy, the most it can do on its own, its budget,
and how many pull requests, protection rules and database rows a run may make. A run that would go
over one of these stops, and the job is paused until you resume it. So does a job that fails several
times in a row. The people on your alert channels are told (kestiro alerts).

A job starts paused and runs only after you review it. Changing anything a review covers pauses it
again: its settings, a new version of a skill or extension, the Guard policy, and the model.
Stop agents (kestiro guard kill) stops every running job within a second.

Jobs run while kestiro ui, kestiro scheduled-jobs serve or kestiro service is running. kestiro scheduled-jobs run
starts one run here and now.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newJobsPresetsCmd(app), newJobsListCmd(app), newJobsShowCmd(app), newJobsCreateCmd(app), newJobsSetCmd(app),
		newJobsReviewCmd(app), newJobsPauseCmd(app), newJobsResumeCmd(app), newJobsRunCmd(app), newJobsRunsCmd(app), newJobsNotesCmd(app),
		newJobsDeleteCmd(app), newJobsPoliciesCmd(app), newJobsServeCmd(app))
	return cmd
}

func newJobsPresetsCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "presets", Short: "List ready-made jobs", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ps := watchers.Presets()
			return app.Print(ps, func(w io.Writer) {
				for _, p := range ps {
					fmt.Fprintf(w, "%s\n  %s\n  %s\n\n", p.ID, p.Name, p.Description)
				}
			})
		},
	}
}

func when(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func stateLabel(s string) string {
	switch s {
	case watchers.StateKilled:
		return "stopped (Stop agents)"
	case watchers.StateOverBudget:
		return "over budget"
	}
	return s
}

func newJobsListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List scheduled jobs", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			jobs, err := sv.St.Jobs(cmd.Context())
			if err != nil {
				return err
			}
			views := make([]watchers.View, 0, len(jobs))
			for _, j := range jobs {
				v, err := sv.ViewOf(cmd.Context(), j)
				if err != nil {
					return err
				}
				views = append(views, v)
			}
			return app.Print(views, func(w io.Writer) {
				if len(views) == 0 {
					fmt.Fprintln(w, "No scheduled jobs yet. Start from a preset: kestiro scheduled-jobs create --preset dependency-watcher")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tNAME\tSTATE\tREVIEWED\tNEXT RUN\tTODAY")
				for _, v := range views {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\tUSD %.2f of %.2f\n", v.ID, v.Name, stateLabel(v.State), v.Reviewed, when(v.NextRunAt), v.SpentToday, v.Budget.PerDayUSD)
				}
				tw.Flush()
			})
		},
	}
}

func printJob(w io.Writer, v watchers.View) {
	fmt.Fprintf(w, "%s (%s): %s\n", v.Name, v.ID, stateLabel(v.State))
	if v.StateReason != "" {
		fmt.Fprintf(w, "  %s\n", v.StateReason)
	}
	sched := "none"
	if v.Schedule != nil {
		sched = v.Schedule.Cron + " (" + v.Schedule.Timezone + ")"
	}
	var trig []string
	for _, t := range v.Triggers {
		s := strings.ReplaceAll(t.Kind, "_", " ")
		if t.Filter != "" {
			s += " in " + t.Filter
		}
		trig = append(trig, s)
	}
	fmt.Fprintf(w, "  Project: %s · Most it can do here: %s\n", v.ProjectID, v.MaxLevel.Label())
	fmt.Fprintf(w, "  Schedule: %s · Triggers: %s\n", sched, list(trig))
	fmt.Fprintf(w, "  Skills: %s · Extensions: %s · Memory: %v\n", list(v.Skills), list(v.Extensions), v.Memory)
	fmt.Fprintf(w, "  Budget: USD %.2f a run, %.2f a day (spent %.2f), %.2f a month (spent %.2f)\n",
		v.Budget.PerRunUSD, v.Budget.PerDayUSD, v.SpentToday, v.Budget.PerMonthUSD, v.SpentMonth)
	fmt.Fprintf(w, "  Model: %s · Guard policy: %s\n", v.UsesModel, jobPolicyName(v.GuardPolicyID))
	c := v.Caps.Filled()
	fmt.Fprintf(w, "  Limits: %d open pull requests, %d new protection rules and %d changed rows a run; paused after %d failed runs in a row\n", c.PullRequests, c.Rules, c.Rows, c.Failures)
	if v.SendResult {
		fmt.Fprintln(w, "  What each run reports is sent to the alert channels")
	}
	fmt.Fprintf(w, "  Next run: %s · Last run: %s\n", when(v.NextRunAt), when(v.LastRunAt))
	fmt.Fprintf(w, "  Fingerprint: %s · Reviewed: %v\n", v.Fingerprint, v.Reviewed)
	fmt.Fprintf(w, "  Instructions:\n    %s\n", strings.ReplaceAll(v.Prompt, "\n", "\n    "))
}

func newJobsShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "show <id>", Short: "Show a scheduled job and the fingerprint to review", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			j, err := sv.St.Job(cmd.Context(), args[0])
			if err != nil {
				return jobErr(err)
			}
			v, err := sv.ViewOf(cmd.Context(), j)
			if err != nil {
				return err
			}
			return app.Print(v, func(w io.Writer) { printJob(w, v) })
		},
	}
}

// jobFlags are the fields create and set share.
type jobFlags struct {
	preset, name, prompt, cron, tz, level, model, policy, env string
	skills, exts, paths, assets, pr                           []string
	onFinding, onAdvisory, noMemory, noSchedule               bool
	perRun, perDay, perMonth                                  float64
	onExploited, onHold, onIncident, onRestore, onDue         bool
	sendResult                                                bool
	caps                                                      watchers.Caps
}

// events are the triggers that are on or off, by flag.
func (f *jobFlags) events() []jobEvent {
	return []jobEvent{
		{"on-finding", watchers.TriggerFinding, &f.onFinding, "run when a new finding appears"},
		{"on-due-soon", watchers.TriggerDueSoon, &f.onDue, "run when a finding comes close to its due date (kestiro alerts rules --due)"},
		{"on-advisory", watchers.TriggerAdvisory, &f.onAdvisory, "run when a new dependency advisory appears"},
		{"on-exploited", watchers.TriggerAdvisoryExploited, &f.onExploited, "run when an advisory says that a flaw in a package you use is being exploited"},
		{"on-guard-hold", watchers.TriggerGuardHold, &f.onHold, "run when Guard holds an action"},
		{"on-incident", watchers.TriggerIncident, &f.onIncident, "run when an incident is opened"},
		{"on-restore-failed", watchers.TriggerRestoreFailed, &f.onRestore, "run when a restore check fails"},
	}
}

type jobEvent struct {
	flag, kind string
	on         *bool
	help       string
}

func (f *jobFlags) add(cmd *cobra.Command, create bool) {
	fl := cmd.Flags()
	if create {
		fl.StringVar(&f.preset, "preset", "", "start from a ready-made job (see kestiro scheduled-jobs presets)")
	}
	fl.StringVar(&f.name, "name", "", "name of the job")
	fl.StringVar(&f.prompt, "instructions", "", "what the job should do on each run")
	fl.StringVar(&f.cron, "cron", "", `schedule as five-part cron, for example "0 7 * * 1-5"`)
	fl.StringVar(&f.tz, "timezone", "", "time zone of the schedule, for example Europe/Berlin (default UTC)")
	fl.BoolVar(&f.noSchedule, "no-schedule", false, "run only on triggers or by hand")
	fl.StringSliceVar(&f.pr, "on-pull-request", nil, "run on each new pull request in this repository (owner/name)")
	for _, e := range f.events() {
		fl.BoolVar(e.on, e.flag, false, e.help)
	}
	fl.StringSliceVar(&f.skills, "skill", nil, "skill the job may load (repeat)")
	fl.StringSliceVar(&f.exts, "extension", nil, "extension the job may use (repeat)")
	fl.StringSliceVar(&f.paths, "path", nil, "folder or file in the project it may look at (repeat; default the whole project)")
	fl.StringSliceVar(&f.assets, "asset", nil, "registered, verified asset it may send traffic to (repeat)")
	fl.StringVar(&f.env, "env", "", "environment: lab, staging or production")
	fl.StringVar(&f.level, "max-level", "", `most it can do on its own: "watch only", "suggest", "ask first", "act and tell me"`)
	fl.StringVar(&f.model, "model-choice", "", "provider:model for its threads (default: the model in your settings)")
	fl.StringVar(&f.policy, "guard-policy", "", "Guard policy that applies to its runs on top of the ones in force (see kestiro scheduled-jobs policies)")
	fl.Float64Var(&f.perRun, "per-run", 0, "USD cap for one run")
	fl.Float64Var(&f.perDay, "per-day", 0, "USD cap for a day")
	fl.Float64Var(&f.perMonth, "per-month", 0, "USD cap for a month")
	fl.BoolVar(&f.noMemory, "no-memory", false, "do not keep notes between runs")
	fl.IntVar(&f.caps.PullRequests, "max-open-prs", watchers.DefaultCaps.PullRequests, "most pull requests the job may have open at once")
	fl.IntVar(&f.caps.Rules, "max-new-rules", watchers.DefaultCaps.Rules, "most protection rules one run may add")
	fl.IntVar(&f.caps.Rows, "max-rows", watchers.DefaultCaps.Rows, "most database rows one run may change")
	fl.IntVar(&f.caps.Failures, "pause-after-failures", watchers.DefaultCaps.Failures, "pause the job after this many failed runs in a row")
	fl.BoolVar(&f.sendResult, "send-result", false, "send what each run reports to the alert channels")
}

func (f *jobFlags) apply(cmd *cobra.Command, d *watchers.Definition) error {
	ch := cmd.Flags().Changed
	if ch("name") {
		d.Name = f.name
	}
	if ch("instructions") {
		d.Prompt = f.prompt
	}
	if f.noSchedule {
		d.Schedule = nil
	}
	if ch("cron") {
		tz := f.tz
		if tz == "" && d.Schedule != nil {
			tz = d.Schedule.Timezone
		}
		d.Schedule = &watchers.Schedule{Cron: f.cron, Timezone: tz}
	} else if ch("timezone") && d.Schedule != nil {
		d.Schedule.Timezone = f.tz
	}
	trigger := ch("on-pull-request")
	for _, e := range f.events() {
		trigger = trigger || ch(e.flag)
	}
	if trigger {
		d.Triggers = nil
		for _, r := range f.pr {
			d.Triggers = append(d.Triggers, watchers.Trigger{Kind: watchers.TriggerPullRequest, Filter: r})
		}
		for _, e := range f.events() {
			if *e.on {
				d.Triggers = append(d.Triggers, watchers.Trigger{Kind: e.kind})
			}
		}
	}
	if ch("skill") {
		d.Skills = f.skills
	}
	if ch("extension") {
		d.Extensions = f.exts
	}
	if ch("path") {
		d.Paths = f.paths
	}
	if ch("asset") {
		d.AssetIDs = f.assets
	}
	if ch("env") {
		e, err := assets.ParseEnv(f.env)
		if err != nil {
			return core.Usage("--env must be lab, staging or production")
		}
		d.Environment = e
	}
	if ch("max-level") {
		l, err := autonomy.ParseLevel(f.level)
		if err != nil {
			return core.Usage("%v", err)
		}
		d.MaxLevel = l
	}
	if ch("model-choice") {
		d.Model = f.model
	}
	if ch("guard-policy") {
		d.GuardPolicyID = f.policy
	}
	if ch("per-run") {
		d.Budget.PerRunUSD = f.perRun
	}
	if ch("per-day") {
		d.Budget.PerDayUSD = f.perDay
	}
	if ch("per-month") {
		d.Budget.PerMonthUSD = f.perMonth
	}
	if f.noMemory {
		d.Memory = false
	}
	if ch("max-open-prs") {
		d.Caps.PullRequests = f.caps.PullRequests
	}
	if ch("max-new-rules") {
		d.Caps.Rules = f.caps.Rules
	}
	if ch("max-rows") {
		d.Caps.Rows = f.caps.Rows
	}
	if ch("pause-after-failures") {
		d.Caps.Failures = f.caps.Failures
	}
	if ch("send-result") {
		d.SendResult = f.sendResult
	}
	return nil
}

func checkJobAssets(cmd *cobra.Command, app *App, d watchers.Definition) error {
	if len(d.AssetIDs) == 0 {
		return nil
	}
	db, err := app.DB(cmd.Context())
	if err != nil {
		return err
	}
	reg := assets.New(db)
	mid, _ := assets.MachineID()
	for _, id := range d.AssetIDs {
		a, err := reg.Get(cmd.Context(), id)
		if err != nil {
			return core.Refused("there is no asset %s; register and verify it first (kestiro assets)", id)
		}
		if a.StatusAt(time.Now(), mid) != assets.StatusVerified {
			return core.Refused("asset %s is not verified; only registered and verified targets can be in a job's scope", a.Value)
		}
	}
	return nil
}

func newJobsCreateCmd(app *App) *cobra.Command {
	var f jobFlags
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a scheduled job for this project (it starts paused)",
		Example: `  kestiro scheduled-jobs create --preset dependency-watcher
  kestiro scheduled-jobs create --preset pr-reviewer --on-pull-request acme/shop
  kestiro scheduled-jobs create --name "Nightly auth check" --instructions "Review the auth code for access control gaps" --cron "0 2 * * *" --skill auth-review`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			var d watchers.Definition
			if f.preset != "" {
				p, ok := watchers.PresetByID(f.preset)
				if !ok {
					return core.Usage("there is no preset %q; see kestiro scheduled-jobs presets", f.preset)
				}
				d, d.PresetID = p.Defaults, p.ID
			} else {
				d.MaxLevel, d.Memory = autonomy.Suggest, true
			}
			if err := f.apply(cmd, &d); err != nil {
				return err
			}
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			p, err := findings.New(db, findings.Options{}).EnsureProject(cmd.Context(), app.Project(), "")
			if err != nil {
				return fndErr(err)
			}
			d.ProjectID = p.ID
			if err := checkJobAssets(cmd, app, d); err != nil {
				return err
			}
			j, err := sv.Create(cmd.Context(), d, fndActor())
			if err != nil {
				return jobErr(err)
			}
			v, _ := sv.ViewOf(cmd.Context(), j)
			return app.Print(v, func(w io.Writer) {
				printJob(w, v)
				fmt.Fprintf(w, "\nIt is paused. Review it with kestiro scheduled-jobs review %s, then resume it.\n", j.ID)
			})
		},
	}
	f.add(cmd, true)
	return cmd
}

func newJobsSetCmd(app *App) *cobra.Command {
	var f jobFlags
	cmd := &cobra.Command{
		Use: "set <id>", Short: "Change a scheduled job (a change a review covers pauses it)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			j, err := sv.St.Job(cmd.Context(), args[0])
			if err != nil {
				return jobErr(err)
			}
			d := j.Definition
			if err := f.apply(cmd, &d); err != nil {
				return err
			}
			if err := checkJobAssets(cmd, app, d); err != nil {
				return err
			}
			j, err = sv.Update(cmd.Context(), j.ID, d)
			if err != nil {
				return jobErr(err)
			}
			v, _ := sv.ViewOf(cmd.Context(), j)
			return app.Print(v, func(w io.Writer) { printJob(w, v) })
		},
	}
	f.add(cmd, false)
	return cmd
}

func newJobsReviewCmd(app *App) *cobra.Command {
	var fp string
	cmd := &cobra.Command{
		Use: "review <id>", Short: "Record that you reviewed the job as it is now", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("reviewing a scheduled job"); err != nil {
				return err
			}
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			if fp == "" {
				return core.Usage("give the fingerprint that kestiro scheduled-jobs show %s prints, with --fingerprint", args[0])
			}
			j, err := sv.Review(cmd.Context(), args[0], fp, fndActor())
			if err != nil {
				return jobErr(err)
			}
			app.Infof("Reviewed %s. Resume it with kestiro scheduled-jobs resume %s", j.Name, j.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&fp, "fingerprint", "", "the fingerprint you reviewed")
	return cmd
}

func newJobsPauseCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "pause <id>", Short: "Pause a scheduled job and stop its run in progress", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			j, err := sv.Pause(cmd.Context(), args[0], "")
			if err != nil {
				return jobErr(err)
			}
			app.Infof("Paused %s.", j.Name)
			return nil
		},
	}
}

func newJobsResumeCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "resume <id>", Short: "Let a reviewed job run", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("resuming a scheduled job"); err != nil {
				return err
			}
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			j, err := sv.Resume(cmd.Context(), args[0], fndActor())
			if err != nil {
				return jobErr(err)
			}
			app.Infof("%s is active. Next run: %s. Jobs run while kestiro ui or kestiro scheduled-jobs serve is running.", j.Name, when(j.NextRunAt))
			return nil
		},
	}
}

func newJobsRunCmd(app *App) *cobra.Command {
	var approvalTimeout time.Duration
	cmd := &cobra.Command{
		Use: "run <id>", Short: "Run a reviewed job once, here and now, and follow it", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			menv, err := openMissionEnv(cmd, app, missionEnvOptions{approvalTimeout: approvalTimeout, noProject: true})
			if err != nil {
				return err
			}
			defer menv.close()
			sv.Runner = menv.eng
			sv.Status = func(ctx context.Context, id string) (watchers.TaskOutcome, error) {
				d, err := menv.st.Detail(ctx, id)
				if err != nil {
					return watchers.TaskOutcome{}, err
				}
				return api.JobOutcome(d), nil
			}
			run, err := sv.RunNow(ctx, args[0], fndActor())
			if err != nil {
				return jobErr(err)
			}
			app.Infof("Run %s started thread %s.", run.ID, run.TaskID)
			format := "text"
			if app.JSON {
				format = "json"
			}
			d, err := menv.follow(ctx, run.TaskID, format, 0)
			if err != nil {
				return err
			}
			sv.Tick(ctx) // records the run's result and the job's notes
			return taskExit(d)
		},
	}
	cmd.Flags().DurationVar(&approvalTimeout, "approval-timeout", 10*time.Minute, "how long to wait for an approval before it is denied")
	return cmd
}

func newJobsRunsCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "runs <id>", Short: "List a job's runs, newest first", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			if _, err := sv.St.Job(cmd.Context(), args[0]); err != nil {
				return jobErr(err)
			}
			runs, err := sv.St.Runs(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return app.Print(runs, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "RUN\tSTARTED\tCAUSE\tSTATUS\tUSD\tTHREAD")
				for _, r := range runs {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%.2f\t%s\n", r.ID, when(r.StartedAt), r.Cause, strings.ReplaceAll(r.Status, "_", " "), r.USD, r.TaskID)
				}
				tw.Flush()
			})
		},
	}
}

func newJobsNotesCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "notes <id>", Short: "Show the job's memory: notes from its runs", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			if _, err := sv.St.Job(cmd.Context(), args[0]); err != nil {
				return jobErr(err)
			}
			notes, err := sv.St.Notes(cmd.Context(), args[0], 50)
			if err != nil {
				return err
			}
			return app.Print(notes, func(w io.Writer) {
				if len(notes) == 0 {
					fmt.Fprintln(w, "No notes yet.")
				}
				for _, n := range notes {
					fmt.Fprintf(w, "%s  %s\n", when(n.At), n.Text)
				}
			})
		},
	}
}

func newJobsDeleteCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "delete <id>", Short: "Delete a scheduled job (its past runs stay on record)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sv, err := openJobs(cmd, app)
			if err != nil {
				return err
			}
			if err := sv.Delete(cmd.Context(), args[0]); err != nil {
				return jobErr(err)
			}
			app.Infof("Deleted %s.", args[0])
			return nil
		},
	}
}
