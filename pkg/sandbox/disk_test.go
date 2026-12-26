// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"context"
	"errors"
	"testing"
	"time"
)

func lowDiskLimit(t *testing.T) {
	size, every := maxWritten, diskEvery
	maxWritten, diskEvery = 64<<20, 100*time.Millisecond
	t.Cleanup(func() { maxWritten, diskEvery = size, every })
}

// TestREQ_ENT010_DiskLimitEndsTheRun: a project that keeps writing is ended
// long before its time is up, and the result says why.
func TestREQ_ENT010_DiskLimitEndsTheRun(t *testing.T) {
	lowDiskLimit(t)
	d, _ := fakeDockerRunner(t, "ok", "")
	dir := projectDir(t, map[string]string{"package.json": "{}", "package-lock.json": "{}"})
	p, err := d.Prepare(context.Background(), npmPrepare(dir))
	if err != nil {
		t.Fatal(err)
	}
	full, _ := fakeDockerRunner(t, "fulldisk", "")
	full.stopGrace = 100 * time.Millisecond
	p.owner = full
	start := time.Now()
	res, err := full.Run(context.Background(), Spec{Purpose: PurposeVerify, Cmd: []string{"node", "--test"}, WorkDir: Mount{HostPath: dir}, Prepared: p, Timeout: time.Minute})
	if err != nil || res.LimitHit != "disk" || res.ExitCode == 0 || res.TimedOut || time.Since(start) > 30*time.Second {
		t.Fatalf("%v after %s: %+v", err, time.Since(start), res)
	}
}

// TestREQ_ENT010_EscapeDiskLimit does the same on a real engine, for a
// project that writes while it is installed and one that writes in its test.
func TestREQ_ENT010_EscapeDiskLimit(t *testing.T) {
	forEachPreparer(t, func(t *testing.T, r Preparer) {
		lowDiskLimit(t)
		dir := projectDir(t, map[string]string{"a.txt": "a"})
		ctx, cancel := context.WithTimeout(context.Background(), slowly(5*time.Minute))
		defer cancel()
		// Slow enough not to fill a disk if the limit does not work.
		fill := "for i in $(seq 300); do dd if=/dev/zero of=/work/big$i bs=1M count=8 2>/dev/null; sleep 0.2; done; echo NEVER_ENDED"
		ps := PrepareSpec{Purpose: PurposeVerify, Image: nodeImage(), WorkDir: dir, Key: "disk:" + time.Now().String(), Fresh: true, Timeout: 2 * time.Minute, Build: "true"}
		p, err := r.Prepare(ctx, ps)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Discard(ctx)
		res, err := r.Run(ctx, Spec{Purpose: PurposeVerify, WorkDir: Mount{HostPath: dir}, Prepared: p, Timeout: 2 * time.Minute, Cmd: []string{"sh", "-c", fill}})
		t.Logf("test: %v exit=%d limit=%q in %s", err, res.ExitCode, res.LimitHit, res.Duration)
		if err != nil || res.LimitHit != "disk" || res.ExitCode == 0 || res.Duration > time.Minute {
			t.Error("a test that fills the disk was not ended")
		}
		ps.Key, ps.Fetch = "disk2:"+time.Now().String(), fill
		ps.Hosts = []DownloadHost{{Host: "registry.npmjs.org"}}
		start := time.Now()
		p2, err := r.Prepare(ctx, ps)
		p2.Discard(ctx)
		var pe *PrepareError
		t.Logf("install: %v in %s", err, time.Since(start))
		if !errors.As(err, &pe) || pe.Limit != "disk" || time.Since(start) > time.Minute {
			t.Error("an installation that fills the disk was not ended")
		}
	})
}

// TestREQ_ENT010_EscapeDiskLimitOfACopy: the same for a run that works on a
// copy of the project in the computer's temp folder, as a fuzz run does.
func TestREQ_ENT010_EscapeDiskLimitOfACopy(t *testing.T) {
	forEachIsolatingRunner(t, func(t *testing.T, r Runner) {
		lowDiskLimit(t)
		dir := projectDir(t, map[string]string{"a.txt": "a"})
		res, err := r.Run(context.Background(), Spec{Purpose: PurposeVerify, Image: nodeImage(), WorkDir: Mount{HostPath: dir, Mode: MountCopy}, Timeout: 2 * time.Minute,
			Cmd: []string{"sh", "-c", "for i in $(seq 300); do dd if=/dev/zero of=/work/big$i bs=1M count=8 2>/dev/null; sleep 0.2; done"}})
		t.Logf("%v exit=%d limit=%q in %s", err, res.ExitCode, res.LimitHit, res.Duration)
		if err != nil || res.LimitHit != "disk" || res.ExitCode == 0 || res.Duration > time.Minute {
			t.Error("a run that fills the disk was not ended")
		}
	})
}

func TestFolderSizeAndGrowth(t *testing.T) {
	lowDiskLimit(t)
	maxWritten = 10
	dir := projectDir(t, map[string]string{"a.txt": "0123456789012345", "b/c.txt": "1234"})
	if n := folderSize(context.Background(), dir); n != 20 {
		t.Fatalf("size %d", n)
	}
	size := int64(100) // what was there before does not count
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	got := make(chan int64, 100)
	full := watchDisk(ctx, func(context.Context) (int64, bool) { size += 4; got <- size; return size, true })
	select {
	case <-full:
	case <-ctx.Done():
		t.Fatal("the growth was not noticed")
	}
	if n := len(got); n != 4 { // 104, 108, 112, 116
		t.Fatalf("ended after looking %d times", n)
	}
}

// On a busy server one look took 9 seconds, and the next came 90 seconds
// later: far too late for a project that fills the disk.
func TestDiskIsLookedAtOftenOnASlowEngine(t *testing.T) {
	for took, want := range map[time.Duration]time.Duration{
		time.Millisecond: 2 * time.Second, 300 * time.Millisecond: 3 * time.Second, 9 * time.Second: 5 * time.Second,
	} {
		if got := diskWait(took); got != want {
			t.Errorf("a look of %s: next one after %s, want %s", took, got, want)
		}
	}
}
