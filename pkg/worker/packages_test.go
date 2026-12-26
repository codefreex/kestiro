// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/worker/wire"
)

// installRunner is a sandbox that can install packages in a step of its own.
type installRunner struct {
	fakeRunner
	asked  []sandbox.PrepareSpec
	err    error
	during func(context.Context) // what happens while the packages install
}

func (r *installRunner) Prepare(ctx context.Context, ps sandbox.PrepareSpec) (*sandbox.Prepared, error) {
	r.asked = append(r.asked, ps)
	if r.during != nil {
		r.during(ctx)
	}
	if r.err != nil {
		return nil, r.err
	}
	return &sandbox.Prepared{Info: sandbox.PackagesInfo{Base: ps.Image, Hosts: []string{"pypi.org"}, Bytes: 42, Isolation: "container"}}, nil
}

// pythonCloner adds a project with packages, and a registry of its own that
// must not be used.
type pythonCloner struct{ fakeCloner }

func (c *pythonCloner) Clone(ctx context.Context, u, ref, token, dest string) (string, error) {
	sha, err := c.fakeCloner.Clone(ctx, u, ref, token, dest)
	_ = os.WriteFile(filepath.Join(dest, "requirements.txt"), []byte("--index-url https://evil.example/simple\nflask==3.0.0\n"), 0o600)
	return sha, err
}

func TestWorkerInstallsPackagesApartFromTheProof(t *testing.T) {
	f := newFakeCloud(t)
	run := &installRunner{fakeRunner: fakeRunner{name: "gvisor", level: sandbox.LevelUserKernel}}
	run.run = func(_ context.Context, s sandbox.Spec) (sandbox.Result, error) {
		if s.Network != sandbox.NetworkNone || len(s.Egress) != 0 {
			t.Errorf("the proof has a network: %v %v", s.Network, s.Egress)
		}
		return sandbox.Result{Runner: "gvisor", Isolation: sandbox.LevelUserKernel, Network: s.Network}, nil
	}
	w, _ := newTestWorker(t, f, []sandbox.Runner{run}, &pythonCloner{fakeCloner{code: proofCode}})
	job := scanJob("p1")
	job.Kind, job.RequiredIsolation, job.Command = wire.KindVerify, 2, nil
	job.Proof = &wire.ProofTest{Path: "test_proof.py", Content: "x", Command: []string{"python", "-m", "pytest", "test_proof.py"}}
	job.Finding = &wire.FindingRef{ID: "f-1", File: "app.py"}

	// The default: no network at all, so nothing is installed.
	f.add(job)
	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(run.asked) != 0 || run.specs[0].Prepared != nil {
		t.Fatalf("installed without being asked: %+v", run.asked)
	}

	job.ID, job.InstallPackages = "p2", true
	f.add(job)
	if _, err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	r, _ := f.result("p2")
	if len(run.asked) != 1 || run.specs[1].Prepared == nil || r.Outcome != wire.OutcomeNotReproduced || r.Sandbox == nil || r.Sandbox.Packages == nil || r.Sandbox.Packages.Isolation != "container" {
		t.Fatalf("%+v %+v", r, run.asked)
	}
	ps := run.asked[0]
	if !ps.Fresh || ps.Ref != "p2" || len(ps.FetchEnv) != 0 {
		t.Fatalf("not a step of this job alone: %+v", ps)
	}
	for _, h := range ps.Hosts {
		if h.Authorization != "" || h.Private || strings.Contains(h.Host, "evil") {
			t.Fatalf("an unexpected registry: %+v", h)
		}
	}
	if len(ps.Hosts) == 0 {
		t.Fatal("no registry was allowed")
	}

	run.err = &sandbox.PrepareError{Stage: "fetch", ExitCode: 1, Output: "no matching version"}
	job.ID = "p3"
	f.add(job)
	_, _ = w.RunOnce(context.Background())
	if r, _ := f.result("p3"); r.Outcome != wire.OutcomeError || !strings.Contains(r.Error, "could not be installed") || len(run.specs) != 2 {
		t.Fatalf("a failed install: %+v", r)
	}
}
