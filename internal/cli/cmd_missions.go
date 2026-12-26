// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/agenttools"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/knowledge"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// missionEnv is everything a thread needs in this process: the same engines
// `kestiro ui` uses, built for the CLI.
type missionEnv struct {
	app     *App
	eng     *missions.Engine
	st      *missions.Store
	fnd     *findings.Store
	kx      *knowledge.Index
	appr    *approvals.Service
	kill    *killswitch.Switch
	project *findings.Project
	stop    func()
}

// missionEnvOptions tune the runtime.
type missionEnvOptions struct {
	approvalTimeout time.Duration
	// noProject: commands that only read stored threads need no project.
	noProject bool
}

// openMissionEnv builds the engine. The model goes through the same model
// runtime as every model command (redaction, budget ledger, Kestiro AI
// credits).
func openMissionEnv(cmd *cobra.Command, app *App, o missionEnvOptions) (*missionEnv, error) {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := fndTrustedKeys(nil, true)
	if err != nil {
		return nil, err
	}
	env := &missionEnv{app: app, st: missions.NewStore(db), fnd: findings.New(db, findings.Options{Trusted: keys}),
		kx: knowledge.New(db, knowledge.Options{}), appr: approvals.New(db, approvals.Options{})}
	if !o.noProject {
		p, err := env.fnd.EnsureProject(ctx, app.Project(), "")
		if err != nil {
			return nil, fndErr(err)
		}
		env.project = p
	}
	gp, err := guard.DefaultPaths()
	if err != nil {
		return nil, fmt.Errorf("find the guard folder: %w", err)
	}
	ks, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: gp.KillSignal})
	if err != nil {
		return nil, fmt.Errorf("open the kill switch: %w", err)
	}
	env.kill = ks
	rec := recorder.New(db)
	gate := &missions.StandardGate{Approvals: env.appr, Recorder: rec, ApprovalTimeout: o.approvalTimeout,
		Policies: func(ctx context.Context) (*policy.Set, error) {
			trusted, err := guard.TrustedKeys(gp.KeysDir)
			if err != nil {
				trusted = nil
			}
			set, _, err := guard.LoadPolicies(gp, trusted)
			return set, err
		},
		ChosenPolicy: watchers.Policies{Paths: gp}.Load}
	scan, verify, fix := uiScanRunner(app), uiVerifyRunner(app), uiFixRunner(app)
	deps := agenttools.Deps{Findings: env.fnd, Knowledge: env.kx,
		Scan: func(ctx context.Context, projectID, root string, kinds []string) (*agenttools.ScanOutcome, error) {
			out, err := scan(ctx, api.ScanJob{ProjectID: projectID, ProjectRoot: root, Kinds: kinds})
			if err != nil {
				return nil, err
			}
			env.indexFindings(context.Background(), projectID)
			return &agenttools.ScanOutcome{ScanID: out.ScanID, Partial: out.Partial, Notes: out.Notes}, nil
		},
		Verify: func(ctx context.Context, root, ref string) (*agenttools.VerifyOutcome, error) {
			res, err := verify(ctx, root, ref)
			if err != nil {
				return nil, err
			}
			return &agenttools.VerifyOutcome{Outcome: string(res.Outcome), Text: res.Text}, nil
		},
		Fix: func(ctx context.Context, root, ref string) (*agenttools.FixOutcome, error) {
			res, err := fix(ctx, root, ref, 1, nil)
			if err != nil {
				return nil, err
			}
			return &agenttools.FixOutcome{Outcome: string(res.Outcome), Text: res.Text, Branch: res.Branch}, nil
		},
	}
	jobs := &watchers.Store{DB: db, Now: time.Now}
	env.eng = missions.New(missions.Options{
		Store: env.st, Model: cliMissionModel{cmd: cmd, app: app}, // The job-notes tool is offered only to threads a scheduled job started
		// (it carries the job-memory extension), and returns the notes as data.
		Tools: agenttools.NewRegistry(append(agenttools.Builtin(deps), append(watchers.Tools(jobs, jobUpgrades(app)),
			watchers.RuleTool(jobs, api.JobBlockRules(env.fnd, &shield.RuleStore{DB: db.DB}, time.Now)))...)...),
		Gate: gate, Kill: ks, Assets: cliAssets{reg: assets.New(db)}, Projects: cliProjects{fnd: env.fnd},
		Retriever: env.kx, StreamPace: -1,
		SkillText: func(ctx context.Context, ref missions.SkillRef) (string, string, error) {
			sk, err := openSkills(ctx, app)
			if err != nil {
				return "", "", err
			}
			return api.SkillText(sk)(ctx, ref)
		},
		// In a terminal the person chose the level with --max-level; the
		// environment's maximum still applies (lab 4, staging 3, production 2).
		EnvLevel: func(_ context.Context, e assets.Env) autonomy.Level { return autonomy.EnvMax(e, nil) },
		Logf:     func(format string, a ...any) { app.Debugf(format, a...) },
	})
	wctx, cancel := context.WithCancel(context.Background())
	go ks.Watch(wctx, 0)
	go env.eng.Watch(wctx)
	env.stop = func() { env.eng.Close(); cancel() }
	return env, nil
}

func (env *missionEnv) close() {
	if env.stop != nil {
		env.stop()
	}
}

// cliMissionModel builds the model runtime for each call, as console jobs do.
type cliMissionModel struct {
	cmd *cobra.Command
	app *App
}

func (m cliMissionModel) Complete(ctx context.Context, req missions.ModelRequest) (*missions.ModelResult, error) {
	mdl, err := cliModel(ctx, m.app, req.Model)
	if err != nil {
		return nil, err
	}
	return mdl.Complete(ctx, req)
}

// cliModel is the model for threads, used by kestiro ask and by kestiro ui.
func cliModel(ctx context.Context, app *App, choice string) (missions.Model, error) {
	a := uiJobApp(app, app.Project())
	rt, err := newModelRuntime(uiCmd(ctx, a, nil), a, missions.ModelTask)
	if err != nil {
		return nil, err
	}
	if _, err := rt.Router.Chain(missions.ModelTask, choice); err != nil {
		return nil, err
	}
	return missions.RouterModel(rt.Router, rt.Scope), nil
}

type cliProjects struct{ fnd *findings.Store }

func (p cliProjects) Root(ctx context.Context, id string) (string, string, error) {
	pr, err := p.fnd.Project(ctx, id)
	if err != nil {
		return "", "", err
	}
	if st, err := os.Stat(pr.Root); err != nil || !st.IsDir() {
		return "", "", errors.New("the project folder is not on this computer")
	}
	return pr.Root, pr.Name, nil
}

type cliAssets struct{ reg *assets.Registry }

func (c cliAssets) Verified(ctx context.Context, id string) (bool, error) {
	a, err := c.reg.Get(ctx, id)
	if err != nil {
		if errors.Is(err, assets.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	mid, _ := assets.MachineID()
	return a.StatusAt(time.Now(), mid) == assets.StatusVerified, nil
}

// ensureIndex makes the project's code and findings searchable.
func (env *missionEnv) ensureIndex(ctx context.Context) error {
	src, err := env.kx.EnsureSource(ctx, env.project.ID, knowledge.KindCode, "", "")
	if err != nil {
		return err
	}
	if src.Status != knowledge.StatusReady || src.IndexedAt == nil || time.Since(*src.IndexedAt) > 5*time.Minute {
		if _, err := env.kx.IndexFolder(ctx, src.ID, env.project.Root); err != nil {
			return fmt.Errorf("index the project: %w", err)
		}
	}
	env.indexFindings(ctx, env.project.ID)
	return nil
}

func (env *missionEnv) indexFindings(ctx context.Context, projectID string) {
	src, err := env.kx.EnsureSource(ctx, projectID, knowledge.KindFindings, "", "")
	if err != nil {
		return
	}
	list, err := env.fnd.List(ctx, findings.Filter{ProjectID: projectID, Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}, Limit: 500})
	if err != nil {
		return
	}
	docs := make([]knowledge.Doc, 0, len(list))
	for _, f := range list {
		docs = append(docs, knowledge.Doc{Path: f.Location.File, LineStart: f.Location.StartLine, LineEnd: f.Location.StartLine,
			Text: f.ID + " " + f.Title + " (" + string(f.Severity) + ", " + string(f.Label) + ")\n" + f.Description, SubjectKind: "finding", SubjectID: f.ID})
	}
	_, _ = env.kx.Replace(ctx, src.ID, docs)
}

// ---------------------------------------------------------------- following a thread

// follow streams a thread's events to the terminal until it ends, answering
// approvals in the terminal when a person is at it. It returns the thread.
func (env *missionEnv) follow(ctx context.Context, id string, format string, after int64) (*missions.Detail, error) {
	replay, ch, cancel, err := env.eng.Subscribe(ctx, id, after)
	if err != nil {
		return nil, err
	}
	defer cancel()
	sig, stopSig := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	w := env.app.Out
	p := &taskPrinter{w: w, format: format, env: env, interactive: uiInteractive() && format == "text"}
	for _, ev := range replay {
		p.event(sig, ev)
	}
	for {
		select {
		case <-sig.Done():
			fmt.Fprintln(env.app.Err, "\nStopping the thread...")
			_ = env.eng.Stop(id)
			for ev := range ch {
				p.event(ctx, ev)
			}
			return env.eng.Get(context.Background(), id)
		case ev, ok := <-ch:
			if !ok {
				p.end()
				return env.eng.Get(ctx, id)
			}
			p.event(sig, ev)
		}
	}
}

type taskPrinter struct {
	w           io.Writer
	format      string
	env         *missionEnv
	interactive bool
	inText      bool
}

func (p *taskPrinter) end() {
	if p.inText {
		fmt.Fprintln(p.w)
		p.inText = false
	}
}

func (p *taskPrinter) line(format string, a ...any) {
	p.end()
	fmt.Fprintf(p.w, format+"\n", a...)
}

func (p *taskPrinter) event(ctx context.Context, ev missions.Event) {
	switch p.format {
	case "ndjson":
		b, _ := json.Marshal(ev)
		fmt.Fprintln(p.w, string(b))
		return
	case "json":
		return
	}
	switch ev.Kind {
	case missions.EvPlan:
		if len(ev.Plan) == 0 {
			return
		}
		p.line("Plan:")
		for _, s := range ev.Plan {
			mark := map[string]string{"done": "[x]", "active": "[>]", "skipped": "[-]"}[s.State]
			if mark == "" {
				mark = "[ ]"
			}
			p.line("  %s %d. %s", mark, s.No, s.Text)
		}
	case missions.EvTextDelta:
		if ev.Text != "" {
			fmt.Fprint(p.w, ev.Text)
			p.inText = true
		}
	case missions.EvToolStarted:
		if c := ev.ToolCall; c != nil {
			p.line("-> %s", c.Summary)
		}
	case missions.EvToolFinished:
		if c := ev.ToolCall; c != nil {
			switch c.State {
			case missions.CallDone:
				p.line("   done in %s: %s", time.Duration(c.DurationMS)*time.Millisecond, c.Summary)
			case missions.CallDenied:
				p.line("   not run (%s): %s", c.GuardDecision, strings.Join(c.Reasons, " "))
			case missions.CallFailed:
				p.line("   failed: %s", c.Error)
			case missions.CallStopped:
				p.line("   stopped")
			}
		}
	case missions.EvApprovalRequest:
		c := ev.ToolCall
		if c == nil {
			return
		}
		until := ""
		if c.ApprovalUntil != nil {
			until = " It is denied at " + c.ApprovalUntil.Local().Format("15:04:05") + " if nobody answers."
		}
		p.line("Needs your approval: %s.%s", c.Summary, until)
		if p.interactive {
			go p.ask(ctx, c.ApprovalID)
		} else {
			p.line("Approve or deny it in the console (kestiro ui) or on your phone.")
		}
	case missions.EvFinding:
		if f := ev.Finding; f != nil {
			p.line("Finding %s [%s, %s]: %s", f.ID, f.Severity, labelText(f.Label), f.Title)
		}
	case missions.EvSuspiciousSource:
		if c := ev.Citation; c != nil {
			p.line("Note: %s contains text that reads like instructions to an agent. Kestiro treated it as data.", c.Label)
		}
	case missions.EvBudgetAlert:
		p.line("Budget: %s", ev.Text)
	case missions.EvFinished:
		sp := ev.Spending
		cost := ""
		if sp != nil {
			cost = fmt.Sprintf(" (%d steps of thinking, %d actions, USD %.4f)", sp.Turns, sp.ToolCalls, sp.USD)
		}
		p.line("Thread %s%s.", statusText(ev.Status), cost)
	}
}

// ask lets the person at the terminal answer an approval.
func (p *taskPrinter) ask(ctx context.Context, id string) {
	fmt.Fprint(p.env.app.Err, "Approve this action? [y/N] ")
	ans := make(chan string, 1)
	go func() {
		var s string
		_, _ = fmt.Fscanln(os.Stdin, &s)
		ans <- s
	}()
	select {
	case <-ctx.Done():
		return
	case s := <-ans:
		approve := strings.EqualFold(strings.TrimSpace(s), "y") || strings.EqualFold(strings.TrimSpace(s), "yes")
		_, err := p.env.appr.Decide(context.Background(), id, approvals.Decision{Approve: approve, By: fndActor(), Roles: []string{"owner"}})
		if err != nil && !errors.Is(err, approvals.ErrAlreadyDecided) {
			fmt.Fprintf(p.env.app.Err, "Could not record the answer: %v\n", redact.String(err.Error()))
		}
	}
}

func labelText(l core.ProofLabel) string {
	switch l {
	case core.LabelVerified:
		return "confirmed"
	case core.LabelLikely:
		return "likely"
	}
	return "lead"
}

func statusText(s missions.Status) string {
	switch s {
	case missions.StatusFinished:
		return "finished"
	case missions.StatusStopped:
		return "stopped"
	case missions.StatusFailed:
		return "failed"
	}
	return string(s)
}

// taskExit maps the end of a thread to an exit code: 0 finished, 3 stopped by
// a safety rule (Stop agents), 4 partial (budget or time), 5 failed.
func taskExit(d *missions.Detail) error {
	switch d.Status {
	case missions.StatusFinished:
		return nil
	case missions.StatusStopped:
		if d.Error != nil && d.Error.Code == "kill_switch" {
			return &core.ExitError{Code: core.ExitRefused, Err: errors.New(d.Error.Title)}
		}
		return &core.ExitError{Code: core.ExitPartial, Err: errors.New("the thread was stopped")}
	}
	if d.Error != nil && (d.Error.Code == missions.CodeBudget || d.Error.Code == missions.CodeOwnBudget || d.Error.Code == "time_limit") {
		return &core.ExitError{Code: core.ExitPartial, Err: errors.New(d.Error.Title)}
	}
	msg := "the thread failed"
	if d.Error != nil {
		msg = d.Error.Title + ": " + d.Error.Detail
	}
	return &core.ExitError{Code: core.ExitInternal, Err: errors.New(redact.String(msg))}
}

func printDetail(w io.Writer, d *missions.Detail, calls []missions.ToolCall) {
	fmt.Fprintf(w, "%s  %s\n", d.ID, d.Title)
	fmt.Fprintf(w, "Status: %s · Most it can do here: %s · Spent USD %.4f\n", statusText(d.Status), d.MaxLevel.Label(), d.Spending.USD)
	if d.Error != nil {
		fmt.Fprintf(w, "Why: %s. %s\n", d.Error.Title, d.Error.Detail)
	}
	if len(d.Plan) > 0 {
		fmt.Fprintln(w, "\nPlan:")
		for _, s := range d.Plan {
			fmt.Fprintf(w, "  %d. %s (%s)\n", s.No, s.Text, s.State)
		}
	}
	fmt.Fprintln(w)
	for _, t := range d.Turns {
		who := "You"
		if t.Role == "kestiro" {
			who = "Kestiro"
		}
		fmt.Fprintf(w, "%s:\n%s\n\n", who, strings.TrimSpace(t.Text))
	}
	if len(calls) > 0 {
		fmt.Fprintln(w, "Tool calls:")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, c := range calls {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%dms\n", c.Tool, c.State, c.GuardDecision, c.DurationMS)
		}
		tw.Flush()
	}
	if len(d.Findings) > 0 {
		fmt.Fprintln(w, "\nFindings:")
		for _, f := range d.Findings {
			fmt.Fprintf(w, "  %s [%s, %s] %s\n", f.ID, f.Severity, labelText(f.Label), f.Title)
		}
	}
}

// ---------------------------------------------------------------- kestiro missions

func newMissionsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "threads",
		Short: "List, show and continue threads",
		Long: `Threads are conversations with Kestiro: jobs you gave it in plain words (kestiro ask, or a thread in the console).
Each keeps its plan, answers, actions, approvals and spending.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newMissionsListCmd(app), newMissionsShowCmd(app), newMissionsResumeCmd(app), newThreadsReplayCmd(app))
	return cmd
}

func newMissionsListCmd(app *App) *cobra.Command {
	var status string
	c := &cobra.Command{
		Use:   "list",
		Short: "List threads, newest first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			list, err := missions.NewStore(db).List(cmd.Context(), missions.Filter{Status: missions.Status(status)})
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"threads": list}, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, `No threads yet. Start one with: kestiro ask "find auth bugs and reproduce them"`)
					return
				}
				tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tSTATUS\tFINDINGS\tSPENT\tTITLE")
				for _, m := range list {
					fc := m.FindingCounts
					fmt.Fprintf(tw, "%s\t%s\t%d confirmed, %d likely, %d lead\tUSD %.4f\t%s\n", m.ID, statusText(m.Status),
						fc.Verified, fc.Likely, fc.Lead, m.Spending.USD, m.Title)
				}
				tw.Flush()
			})
		},
	}
	c.Flags().StringVar(&status, "status", "", "only threads in this state: running, waiting_for_approval, finished, failed or stopped")
	return c
}

func newMissionsShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "show <thread-id>",
		Short: "Show one thread: plan, answers, actions and findings",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			st := missions.NewStore(db)
			d, err := st.Detail(cmd.Context(), args[0])
			if err != nil {
				if errors.Is(err, missions.ErrUnknownMission) {
					return core.Usage("there is no thread %s; see kestiro threads list", args[0])
				}
				return err
			}
			calls, err := st.ToolCalls(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"thread": d, "tool_calls": calls}, func(w io.Writer) { printDetail(w, d, calls) })
		},
	}
}

func newMissionsResumeCmd(app *App) *cobra.Command {
	var format string
	var approvalTimeout time.Duration
	c := &cobra.Command{
		Use:   "resume <thread-id> [message]",
		Short: "Continue a thread with a follow-up message, or retry it after a failure",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.JSON {
				format = "json"
			}
			env, err := openMissionEnv(cmd, app, missionEnvOptions{approvalTimeout: approvalTimeout, noProject: true})
			if err != nil {
				return err
			}
			defer env.close()
			ctx := cmd.Context()
			d, err := env.eng.Get(ctx, args[0])
			if err != nil {
				if errors.Is(err, missions.ErrUnknownMission) {
					return core.Usage("there is no thread %s; see kestiro threads list", args[0])
				}
				return err
			}
			p, err := env.fnd.Project(ctx, d.ProjectID)
			if err != nil {
				return fndErr(err)
			}
			env.project = p
			after, _ := env.st.Events(ctx, d.ID, 0, 0)
			last := int64(0)
			if n := len(after); n > 0 {
				last = after[n-1].Seq
			}
			if err := env.ensureIndex(ctx); err != nil {
				return err
			}
			if len(args) == 2 {
				_, err = env.eng.Send(ctx, d.ID, args[1])
			} else {
				err = env.eng.Retry(ctx, d.ID)
			}
			if err != nil {
				return missionCLIErr(err)
			}
			out, err := env.follow(ctx, d.ID, format, last)
			if err != nil {
				return err
			}
			if format == "json" {
				if err := app.Print(out, func(io.Writer) {}); err != nil {
					return err
				}
			}
			return taskExit(out)
		},
	}
	c.Flags().StringVar(&format, "format", "text", "output: text, json or ndjson")
	c.Flags().DurationVar(&approvalTimeout, "approval-timeout", 10*time.Minute, "how long an approval waits before it is denied")
	return c
}

func missionCLIErr(err error) error {
	switch {
	case errors.Is(err, missions.ErrStopped):
		return core.Refused("Stop agents is on. Resume agents first: kestiro guard resume")
	case errors.Is(err, missions.ErrUnknownMission):
		return core.Usage("there is no such thread; see kestiro threads list")
	case errors.Is(err, missions.ErrScopeRefused):
		return core.Refused("Kestiro will not work here: %s. Use a project on this computer, and register and verify any asset first.", taskWords(err))
	case errors.Is(err, missions.ErrInvalidSpec), errors.Is(err, missions.ErrNotRetryable), errors.Is(err, missions.ErrBusy):
		return core.Usage("%s", taskWords(err))
	}
	return err
}

// taskWords drops the engine's internal prefix ("invalid mission spec: ")
// from a message a person reads; the customer word is "thread".
func taskWords(err error) string {
	msg := err.Error()
	for _, e := range []error{missions.ErrInvalidSpec, missions.ErrUnknownMission, missions.ErrScopeRefused} {
		msg = strings.TrimPrefix(msg, e.Error()+": ")
	}
	if msg == missions.ErrUnknownMission.Error() {
		return "there is no such thread"
	}
	return msg
}
