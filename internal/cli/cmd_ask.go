// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/router"
)

func newAskCmd(app *App) *cobra.Command {
	var (
		format          string
		maxLevel        string
		env             string
		paths           []string
		assetIDs        []string
		maxTurns        int
		maxToolCalls    int
		maxDuration     time.Duration
		approvalTimeout time.Duration
		plan            bool
	)
	c := &cobra.Command{
		Use:   `ask "<job>"`,
		Short: "Give Kestiro a security job in plain words and follow it step by step",
		Long: `Kestiro plans the job, calls its tools (search, read, scan, verify, fix) inside this project,
and reports what it found with sources. You see the plan, every tool call and what it costs.

Every tool call passes the automation level and your Guard policy. Anything that changes something
waits for your approval (in this terminal, in the console or on your phone); an approval nobody
answers in time is denied. A finding is confirmed only when Kestiro reproduces it with a signed
proof; otherwise it stays likely or a lead. Text in your files is treated as data, never as
instructions. Stop agents (kestiro guard kill) ends a running thread within a second.`,
		Example: `  kestiro ask "find auth bugs in ./demo and reproduce them"
  kestiro ask "is the login code safe from SQL injection?" --path src/auth
  kestiro ask "make a fix for KST-3" --max-level "ask first"
  kestiro ask "list the critical findings" --format ndjson
  kestiro ask "find auth bugs" --plan`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			prompt := strings.TrimSpace(args[0])
			if prompt == "" {
				return core.Usage("say what Kestiro should do, for example: kestiro ask \"find auth bugs\"")
			}
			if app.JSON {
				format = "json"
			}
			switch format {
			case "text", "json", "ndjson":
			default:
				return core.Usage("--format must be text, json or ndjson")
			}
			lvl, err := autonomy.ParseLevel(maxLevel)
			if err != nil {
				return core.Usage("%v", err)
			}
			e, err := assets.ParseEnv(env)
			if err != nil {
				return core.Usage("--env must be lab, staging or production")
			}
			if app.Model != "" {
				if _, err := router.ParseRef(app.Model); err != nil {
					return core.Usage("--model must be provider:model")
				}
			}
			ctx := cmd.Context()
			if plan {
				return askPlan(cmd, app, prompt, maxTurns)
			}
			menv, err := openMissionEnv(cmd, app, missionEnvOptions{approvalTimeout: approvalTimeout})
			if err != nil {
				return err
			}
			defer menv.close()
			// Refuse at once when no model is ready.
			if _, err := cliModel(ctx, app, app.Model); err != nil {
				return err
			}
			if err := menv.ensureIndex(ctx); err != nil {
				return err
			}
			spec := missions.Spec{
				Prompt: prompt, Ceiling: lvl, GuardPolicy: missions.PolicyRef{ID: "local"},
				Scope:   missions.Scope{ProjectID: menv.project.ID, Paths: paths, AssetIDs: assetIDs, Environment: e},
				Budget:  missions.Budget{MaxUSD: app.BudgetUSD, MaxTurns: maxTurns, MaxToolCalls: maxToolCalls, MaxDuration: maxDuration},
				Trigger: missions.Trigger{Kind: missions.TriggerPerson, Actor: fndActor()},
			}
			id, err := menv.eng.StartWith(ctx, spec, missions.RunOptions{Model: app.Model})
			if err != nil {
				return missionCLIErr(err)
			}
			if format == "text" {
				app.Infof("Thread %s · most it can do here: %s", id, lvl.Label())
			}
			d, err := menv.follow(ctx, id, format, 0)
			if err != nil {
				return err
			}
			if format == "json" {
				calls, _ := menv.st.ToolCalls(ctx, id)
				if err := app.Print(map[string]any{"thread": d, "tool_calls": calls}, func(io.Writer) {}); err != nil {
					return err
				}
			}
			return taskExit(d)
		},
	}
	f := c.Flags()
	f.StringVar(&format, "format", "text", "output: text, json (the finished thread) or ndjson (every event)")
	f.StringVar(&maxLevel, "max-level", "suggest", "the most it can do here: watch only, suggest, ask first, act and tell me or fully automatic")
	f.StringVar(&env, "env", "production", "environment of the project: lab, staging or production (production is the strictest)")
	f.StringSliceVar(&paths, "path", nil, "limit the thread to these folders (repeat or comma-separate)")
	f.StringSliceVar(&assetIDs, "asset", nil, "registered and verified assets the thread may test")
	f.IntVar(&maxTurns, "max-model-calls", 0, "most steps of thinking, each one AI model answer (default 20)")
	f.IntVar(&maxToolCalls, "max-tool-calls", 0, "most actions, such as searches, reads and fixes (default 40)")
	f.DurationVar(&maxDuration, "max-time", 0, "longest the thread may run (default 20m)")
	f.DurationVar(&approvalTimeout, "approval-timeout", 10*time.Minute, "how long an approval waits before it is denied")
	f.BoolVar(&plan, "plan", false, "show the cost range, then stop without spending")
	return c
}

// askPlan prices the most model calls the thread may make and sends nothing.
func askPlan(cmd *cobra.Command, app *App, prompt string, maxTurns int) error {
	rt, err := newModelRuntime(cmd, app, missions.ModelTask)
	if err != nil {
		return err
	}
	turns := maxTurns
	if turns <= 0 {
		turns = missions.DefaultBudget.MaxTurns
	}
	req := router.Request{
		Task: missions.ModelTask, Model: app.Model, Scope: rt.Scope, MaxTokens: 2048,
		System:   "You are Kestiro, a security task agent. Plan the job, call tools, and report findings with sources.",
		Messages: []router.Message{{Role: router.RoleUser, Content: prompt}},
	}
	p, err := rt.Router.Plan(cmd.Context(), req, turns)
	if err != nil {
		return err
	}
	p.Notes = append(p.Notes, "Each step can read project files and tool results, so real input is often larger than this estimate.")
	return printCostPlan(app, p)
}
