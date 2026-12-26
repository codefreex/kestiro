// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/worker/wire"
)

func TestMinerIn(t *testing.T) {
	for c, want := range map[string]bool{
		"/tmp/xmrig -o pool.example:3333": true, `C:\tmp\XMRig.exe`: true, "/tmp/.x/kworker -o stratum+tcp://pool.example:3333 -u wallet": true,
		"node --donate-level 1": true, "python -m pytest -q": false, "node test/stratum.test.js": false, "grep -r minerd /work": false, "": false,
	} {
		if got := minerIn([]string{"sh -c run", c}) != ""; got != want {
			t.Errorf("%q: %v, want %v", c, got, want)
		}
	}
}

func TestHighCPUIsFlaggedOnceAfterTenMinutes(t *testing.T) {
	a := &abuseWatch{cpus: 2}
	at := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	flags := 0
	for i := 0; i < 400; i++ { // 33 minutes, with a pause after 5
		cpu := 1.95
		if i == 60 {
			cpu = 0.2
		}
		if a.look(usageSample{CPU: cpu}, at.Add(time.Duration(i)*5*time.Second)) != "" {
			flags++
			if i < 61+120 {
				t.Fatalf("flagged after %d looks", i)
			}
		}
	}
	if flags != 1 {
		t.Errorf("%d flags", flags)
	}
}

// TestREQ_SEC002_AMiningJobIsStoppedAndReported runs a job through the whole
// worker: it must end at once, and the report must say why.
func TestREQ_SEC002_AMiningJobIsStoppedAndReported(t *testing.T) {
	f := newFakeCloud(t)
	job := scanJob("11111111-1111-4111-8111-111111111111")
	f.add(job)
	run := &fakeRunner{name: "docker", level: 1, run: func(ctx context.Context, s sandbox.Spec) (sandbox.Result, error) {
		if s.Ref != job.ID || len(s.Env) != 0 {
			t.Errorf("the container is not marked: %q %v", s.Ref, s.Env)
		}
		select {
		case <-ctx.Done():
			return sandbox.Result{}, ctx.Err()
		case <-time.After(20 * time.Second):
			return sandbox.Result{ExitCode: 0}, nil
		}
	}}
	w, _ := newTestWorker(t, f, []sandbox.Runner{run}, &fakeCloner{code: proofCode})
	w.cfg.usageEvery = 20 * time.Millisecond
	w.cfg.usage = func(_ context.Context, id string) (usageSample, bool) {
		return usageSample{CPU: 1, Commands: []string{"/work/build -o stratum+tcp://pool.example:3333"}}, id == job.ID
	}
	start := time.Now()
	if ran, err := w.RunOnce(context.Background()); !ran || err != nil {
		t.Fatal(ran, err)
	}
	res, ok := f.result(job.ID)
	if !ok || res.Misuse != wire.MisuseMining || res.Status != "failed" || !strings.Contains(res.Error, "mines cryptocurrency") || time.Since(start) > 10*time.Second {
		t.Fatalf("after %s: %+v", time.Since(start), res)
	}
}

// TestREQ_SEC002_MisuseWhileInstallingPackagesIsReported: the packages of a
// project run code too, and what happened then is not lost in later steps.
func TestREQ_SEC002_MisuseWhileInstallingPackagesIsReported(t *testing.T) {
	job := func(id string) wire.Job {
		j := scanJob(id)
		j.Kind, j.RequiredIsolation, j.Command, j.InstallPackages = wire.KindVerify, 2, nil, true
		j.Proof = &wire.ProofTest{Path: "test_proof.py", Content: "x", Command: []string{"python", "-m", "pytest", "test_proof.py"}}
		j.Finding = &wire.FindingRef{ID: "f-1", File: "app.py"}
		return j
	}
	for _, c := range []struct {
		name, want, status string
		sample             usageSample
	}{
		{"mining", wire.MisuseMining, "failed", usageSample{Commands: []string{"xmrig -o pool.example:3333"}}},
		{"nothing", "", "finished", usageSample{CPU: 0.1, Commands: []string{"pip install flask"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeCloud(t)
			run := &installRunner{fakeRunner: fakeRunner{name: "gvisor", level: sandbox.LevelUserKernel}, during: func(ctx context.Context) {
				select {
				case <-ctx.Done():
				case <-time.After(300 * time.Millisecond):
				}
			}}
			ran := false
			run.run = func(_ context.Context, s sandbox.Spec) (sandbox.Result, error) {
				ran = true
				return sandbox.Result{Runner: "gvisor", Isolation: sandbox.LevelUserKernel, Network: s.Network}, nil
			}
			w, _ := newTestWorker(t, f, []sandbox.Runner{run}, &pythonCloner{fakeCloner{code: proofCode}})
			w.cfg.usageEvery = 10 * time.Millisecond
			w.cfg.usage = func(context.Context, string) (usageSample, bool) { return c.sample, true }
			f.add(job("i1"))
			if _, err := w.RunOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			res, _ := f.result("i1")
			if res.Misuse != c.want || (res.Status == "failed") != (c.status == "failed") || ran == (c.status == "failed") {
				t.Fatalf("ran=%v %+v", ran, res)
			}
		})
	}
	if worse(wire.MisuseHighCPU, "") != wire.MisuseHighCPU || worse("", wire.MisuseHighCPU) != wire.MisuseHighCPU ||
		worse(wire.MisuseHighCPU, wire.MisuseMining) != wire.MisuseMining || worse(wire.MisuseMining, wire.MisuseHighCPU) != wire.MisuseMining {
		t.Error("a later step hides what an earlier one did")
	}
}

func TestOnlyGVisor(t *testing.T) {
	for _, c := range []struct {
		commands []string
		want     bool
	}{
		{[]string{"runsc-sandbox --root=/run boot"}, true},
		{[]string{"runsc-sandbox boot", "/usr/local/bin/runsc gofer"}, true},
		{[]string{"/sbin/docker-init -- sh", "sh -c run"}, false},
		{[]string{"runsc-sandbox boot", "xmrig"}, false},
	} {
		if got := onlyGVisor(c.commands); got != c.want {
			t.Errorf("%q: %v, want %v", c.commands, got, c.want)
		}
	}
}

// TestREQ_SEC002_RealContainerIsRecognised looks at a real container. It
// needs a container program; the image is only started, never downloaded in
// CI without KESTIRO_TEST_IMAGE.
func TestREQ_SEC002_RealContainerIsRecognised(t *testing.T) {
	img := os.Getenv("KESTIRO_TEST_IMAGE")
	if img == "" {
		t.Skip("set KESTIRO_TEST_IMAGE to an image with a shell to look at a real container")
	}
	name := "kb-w1-release-miner"
	// A busy loop started with a miner's address: nothing is mined.
	args := []string{"run", "-d", "--rm", "--name", name, "--label", "io.kestiro.sandbox=1", "--label", "io.kestiro.ref=job-real", "--cpus", "1", "--network", "none"}
	if rt := os.Getenv("KESTIRO_TEST_RUNTIME"); rt != "" {
		args = append(args, "--runtime", rt)
	}
	args = append(args, img, "sh", "-c", "while :; do :; done", "worker", "stratum+tcp://pool.example:3333")
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	defer exec.Command("docker", "kill", name).Run()
	time.Sleep(3 * time.Second)
	s, ok := dockerUsage(context.Background(), "job-real")
	t.Logf("%+v", s)
	if !ok || s.CPU < 0.5 || minerIn(s.Commands) == "" {
		t.Fatalf("%v %+v", ok, s)
	}
	if _, ok := dockerUsage(context.Background(), "another-job"); ok {
		t.Error("another job's container was matched")
	}
}

// machineRunner is a runner that can be looked into, as the virtual machine
// runner can.
type machineRunner struct {
	fakeRunner
	look sandbox.Activity
}

func (m *machineRunner) Activity(_ context.Context, ref string) (sandbox.Activity, bool) {
	return m.look, ref == "in-a-machine"
}

func TestREQ_SEC002_MachinesAreLookedInto(t *testing.T) {
	m := &machineRunner{look: sandbox.Activity{CPU: 1.9, Commands: []string{"xmrig"}}}
	w := &Worker{cfg: Config{Runners: []sandbox.Runner{&fakeRunner{name: "docker"}, m}}}
	if s, ok := w.usage(context.Background(), "in-a-machine"); !ok || s.CPU != 1.9 || minerIn(s.Commands) != "xmrig" {
		t.Fatalf("%v %+v", ok, s)
	}
	if s, ok := w.usage(context.Background(), "another-job"); ok {
		t.Fatalf("another job was matched: %+v", s)
	}
}

// TestREQ_SEC002_RealMachineIsRecognised looks at a real virtual machine and
// then lets a mining job run through the whole worker in one. It needs what
// virtual machines need (KVM, root, KESTIRO_FC_*, a container engine).
func TestREQ_SEC002_RealMachineIsRecognised(t *testing.T) {
	vm := sandbox.NewFirecracker(sandbox.FirecrackerConfigFromEnv())
	if err := vm.Available(context.Background()); err != nil {
		t.Skip(err)
	}
	// A busy loop with a miner's address in its arguments, behind a crowd of
	// idle processes: nothing is mined. That makes 11 processes, because the
	// outer shell becomes its last command.
	busy := []string{"sh", "-c", "for i in 1 2 3 4 5 6 7 8 9 10; do sleep 100 & done; sh -c 'while :; do :; done' worker stratum+tcp://pool.example:3333"}
	w := &Worker{cfg: Config{Runners: []sandbox.Runner{vm}}}
	spec := sandbox.Spec{Purpose: sandbox.PurposeVerify, Image: "busybox:1.36.1", Timeout: time.Minute, Cmd: busy, Ref: "job-real"}
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { _, err := vm.Run(ctx, spec); ended <- err }()
	var s usageSample
	ok := false
	for end := time.Now().Add(40 * time.Second); time.Now().Before(end) && (!ok || s.CPU < 0.5 || len(s.Commands) < 11); {
		time.Sleep(200 * time.Millisecond)
		s, ok = w.usage(ctx, "job-real")
	}
	t.Logf("%v %+v", ok, s)
	if !ok || s.CPU < 0.5 || s.CPU > 1.2 || len(s.Commands) != 11 || !strings.Contains(s.Commands[0], "stratum") || minerIn(s.Commands) == "" {
		t.Errorf("%v %+v", ok, s)
	}
	if _, ok := vm.Activity(ctx, "another-job"); ok {
		t.Error("another job's machine was matched")
	}
	stop()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if _, ok := vm.Activity(context.Background(), "job-real"); ok {
		t.Error("a machine that has ended is still looked at")
	}

	f := newFakeCloud(t)
	job := scanJob("22222222-2222-4222-8222-222222222222")
	job.Image, job.Command, job.RequiredIsolation = spec.Image, busy, int(sandbox.LevelMicroVM)
	f.add(job)
	w, _ = newTestWorker(t, f, []sandbox.Runner{vm}, &fakeCloner{code: proofCode})
	w.cfg.usageEvery = time.Second
	start := time.Now()
	if ran, err := w.RunOnce(context.Background()); !ran || err != nil {
		t.Fatal(ran, err)
	}
	res, _ := f.result(job.ID)
	if res.Misuse != wire.MisuseMining || res.Status != "failed" || !strings.Contains(res.Error, "mines cryptocurrency") || time.Since(start) > 30*time.Second {
		t.Fatalf("after %s: %+v", time.Since(start), res)
	}
	t.Logf("the job was stopped %s after it was taken", time.Since(start).Round(100*time.Millisecond))
}
