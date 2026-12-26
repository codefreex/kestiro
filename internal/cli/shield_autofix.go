// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/codehost"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/memory"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

// shdAutoFix verifies a live-attack finding and, when the proof holds,
// prepares a fix. A pull request is opened only when the automation level
// allows it; production still waits for a person. The default branch is
// never pushed.
func shdAutoFix(ctx context.Context, app *App, id string) {
	if id == "" {
		return
	}
	env, err := vfyOpen(ctx, app)
	if err != nil {
		app.Infof("Could not verify %s: %v", id, err)
		return
	}
	var model verify.Completer
	rt, rtErr := newModelRuntime(uiCmd(ctx, app, nil), app, "verify")
	if rtErr == nil {
		model = rt.Router
	}
	o := verify.Options{
		Store: env.st, ProjectID: env.project.ID, Root: env.project.Root, Model: model, ModelName: app.Model,
		Sandbox: &verify.Sandbox{Runners: vfySandboxRunners(), Preference: sandbox.PreferAuto, DB: env.db},
		Live:    false, Rotate: vfyRotateOptions(), Signer: env.signer, EvidenceDir: env.evDir, Offline: app.Offline,
		Actor: "kestiro runtime", Attempts: 2, Log: func(s string) { app.Infof("%s", s) },
	}
	if rt != nil {
		o.Scope = rt.Scope
	}
	res, err := verify.Run(ctx, o, id)
	if err != nil {
		app.Infof("Could not verify %s: %v", id, err)
		return
	}
	if res.Outcome != verify.Reproduced {
		app.Infof("%s was not reproduced (%s). No fix was opened.", id, res.Text)
		return
	}
	app.Infof("%s is confirmed with a signed proof.", id)

	levels, err := api.FixLevels(ctx, env.db)
	if err != nil {
		app.Infof("Could not read the automation level: %v", err)
		return
	}
	lab := levels.Env["lab"]
	if lab == 0 {
		lab = autonomy.EnvMax("lab", levels.Config.ProductionRaise)
	}
	if lab < autonomy.AskFirst {
		app.Infof("A fix for %s is ready to prepare. Raise automation or run kestiro fix %s.", id, id)
		return
	}

	fixRT, err := newModelRuntime(uiCmd(ctx, app, nil), app, "fix")
	if err != nil {
		app.Infof("A fix for %s needs a model: %v", id, err)
		return
	}
	root := env.project.Root
	home, err := store.Home()
	if err != nil {
		app.Infof("Could not read the project settings: %v", err)
		return
	}
	pc, _, err := config.LoadProject(home, root, false)
	if err != nil || pc == nil {
		pc = &config.Project{}
	}
	host, _, hostErr := codehost.Open(ctx, verify.Inspect(ctx, root, "").Remote, fixAccounts(env.db, fixRT.Keys, false))
	noPR := hostErr != nil || lab < autonomy.ActAndTell
	if hostErr != nil {
		app.Infof("No code host is connected, so the fix for %s will stay on this computer: %v", id, hostErr)
	}
	fo := fix.Options{
		Store: env.st, ProjectID: env.project.ID, Root: root, Models: fixWatchModels{Models: fixRT.Router}, FixModel: app.Model,
		Scope: fixRT.Scope, Candidates: 3,
		Sandbox: &verify.Sandbox{Runners: vfySandboxRunners(), Preference: sandbox.PreferAuto, DB: env.db},
		Offline: app.Offline, DefaultBranch: env.project.DefaultBranch, ProtectedBranches: pc.ProtectedBranches,
		NoPR: noPR, Draft: true, Host: host, Signer: env.signer, EvidenceDir: env.evDir,
		Actor: "kestiro runtime", Log: func(s string) { app.Infof("%s", s) },
		Memory: memory.New(env.db, memory.Options{}), MemoryOrg: memOrg(),
	}
	f, err := env.st.Get(ctx, env.project.ID, id)
	if err != nil {
		app.Infof("Could not load %s: %v", id, err)
		return
	}
	fo.TestCmd, fo.BuildCmd = fixCommands(root, f.Location.File, "", "", pc)
	svc, err := fixService(ctx, app, env.db, env.st, false)
	if err != nil {
		app.Infof("Could not start a fix for %s: %v", id, err)
		return
	}
	rec, _, err := svc.Make(ctx, deliver.MakeRun{Finding: f, By: "kestiro runtime", Root: root, Protected: pc.ProtectedBranches,
		Run: func(ctx context.Context) (*fix.Result, error) { return fix.Run(ctx, fo, id) }})
	if err != nil {
		app.Infof("The fix for %s did not finish: %v", id, err)
		return
	}
	if rec != nil && rec.Pull != nil && rec.Pull.URL != "" {
		app.Infof("Opened a draft pull request for %s: %s", id, rec.Pull.URL)
		return
	}
	app.Infof("Prepared a fix for %s. Open it with kestiro fix %s.", id, id)
}
