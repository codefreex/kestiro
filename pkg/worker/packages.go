// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"context"
	"errors"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/toolchain/project"
	"github.com/codefreex/kestiro/pkg/worker/wire"
)

// installTimeout caps the package step of a hosted job.
const installTimeout = 10 * time.Minute

// installPackages installs the packages of a verify job's project in fresh
// containers that reach only the public registries the project's language
// uses, through Kestiro's proxy. It points spec at the result, which belongs
// to this job alone. The project's own registries, credentials and settings
// are never used. seen is what looked like misuse meanwhile; a non-empty why
// says why the job cannot go on.
func (w *Worker) installPackages(ctx context.Context, job wire.Job, src string, runner sandbox.Runner, spec *sandbox.Spec, lg *jobLog) (info *wire.PackagesInfo, seen, why string) {
	file := job.Proof.Path
	if job.Finding != nil && job.Finding.File != "" {
		file = job.Finding.File
	}
	plan := project.Detect(src, file)
	if !plan.NeedsPackages {
		return nil, "", ""
	}
	pr, err := sandbox.AsPreparer(ctx, runner)
	if err != nil {
		lg.worker(err.Error())
		return nil, "", "This server's isolation (" + runner.Name() + ") cannot install the project's packages, so the proof was not run."
	}
	lg.worker("Installing the packages of " + plan.Describe() + ".")
	ps := sandbox.PrepareSpec{Purpose: spec.Purpose, Image: spec.Image, WorkDir: src, Key: job.ID, Fetch: plan.Fetch, Build: plan.Build, Dir: plan.Root,
		Env: plan.Env, Path: plan.Path, SystemPackages: plan.SystemPackages, Fresh: true, CPUs: spec.CPUs, MemoryBytes: int64(plan.MemoryMB) << 20,
		Pids: 1024, Timeout: min(installTimeout, spec.Timeout), Log: lg.worker}
	if plan.Fetch != "" {
		for _, h := range plan.Hosts {
			ps.Hosts = append(ps.Hosts, sandbox.DownloadHost{Host: h.Name, Paths: h.Paths, Git: h.Git})
		}
	}
	watch := *spec
	rctx, misuse := w.watchAbuse(ctx, job.ID, &watch)
	ps.Ref = watch.Ref
	prep, err := pr.Prepare(rctx, ps)
	seen = misuse()
	if seen == wire.MisuseMining && ctx.Err() == nil {
		prep.Discard(ctx)
		return nil, seen, "Installing the project's packages ran a program that mines cryptocurrency, which the Acceptable Use Policy forbids. It was stopped."
	}
	if err != nil {
		var ie *sandbox.PrepareError
		if errors.As(err, &ie) {
			lg.output("stderr", []byte(ie.Output))
		}
		return nil, seen, "The project's packages could not be installed: " + err.Error()
	}
	spec.Prepared, spec.Env, spec.MemoryBytes, spec.Pids = prep, plan.OfflineEnv, ps.MemoryBytes, ps.Pids
	return &wire.PackagesInfo{BaseImage: prep.Info.Base, Registries: prep.Info.Hosts, Bytes: prep.Info.Bytes, Seconds: prep.Info.Seconds,
		Isolation: prep.Info.Isolation}, seen, ""
}
