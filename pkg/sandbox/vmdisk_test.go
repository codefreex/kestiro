// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox/guest/agent"
)

func fakeVM(t *testing.T, mode string) (*Firecracker, string) {
	t.Helper()
	d, log := fakeDockerRunner(t, mode, "")
	return NewFirecracker(FirecrackerConfig{ChrootBase: filepath.Join(t.TempDir(), "jail"), Engines: []*Docker{d}}), log
}

func called(t *testing.T, log, verb string) int {
	n := 0
	for _, c := range readCalls(t, log) {
		if c[0] == verb {
			n++
		}
	}
	return n
}

func testImageID(n int) string { return fmt.Sprintf("sha256:%064d", n) }

// Several runs that need the same disk at once make it once, and each gets a
// name of its own for it.
func TestREQ_ENT010_DiskIsMadeOnceAndShared(t *testing.T) {
	f, log := fakeVM(t, "ok")
	order := diskOrder{engine: f.cfg.Engines[0], image: testImageID(5), name: "node:22"}
	runs := 6
	if runtime.GOOS != "linux" {
		runs = 1 // only Linux has the lock, and only Linux needs it
	}
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := range runs {
		wg.Go(func() {
			info, err := f.disks.link(context.Background(), order, filepath.Join(dir, fmt.Sprint(i)))
			if err != nil || info.Bytes == 0 || strings.Join(info.Env, " ") != "PATH=/usr/bin:/bin LANG=C.UTF-8" {
				t.Errorf("%+v %v", info, err)
			}
		})
	}
	wg.Wait()
	if n := called(t, log, "export"); n != 1 {
		t.Fatalf("the image was exported %d times", n)
	}
	if created := called(t, log, "create"); created != 1 || called(t, log, "rm") != 1 {
		t.Fatal("the container made for the export is still there")
	}
	disk := f.disks.file(strings.TrimPrefix(order.image, "sha256:"), ".ext4")
	b, err := os.ReadFile(disk)
	if err != nil || !bytes.Contains(b, []byte("file bin/sh")) || !bytes.Contains(b, []byte("file etc/hosts")) {
		t.Fatalf("the disk lacks the files of the image: %v", err)
	}
	for _, not := range []string{"file .dockerenv", "file dev/console"} {
		if bytes.Contains(b, []byte(not)) {
			t.Errorf("the disk has %q", not)
		}
	}
	first, err := os.Stat(filepath.Join(dir, "0"))
	st, err2 := os.Stat(disk)
	if err != nil || err2 != nil || !os.SameFile(first, st) || st.Mode().Perm()&0o222 != 0 {
		t.Fatalf("the disk was copied or can be written to: %v %v %v", err, err2, st.Mode())
	}
	if _, err := f.disks.link(context.Background(), order, ""); err != nil || called(t, log, "export") != 1 {
		t.Fatal("a kept disk was made again", err)
	}
	f.disks.remove(order.image)
	if len(f.disks.list()) != 0 {
		t.Fatal("the disk is still listed")
	}
	if _, err := os.Stat(filepath.Join(dir, "0")); err != nil {
		t.Fatal("a run lost its disk: ", err)
	}
}

// A disk that could not be finished is never used and leaves no file behind.
func TestREQ_ENT010_BrokenExportMakesNoDisk(t *testing.T) {
	for mode, want := range map[string]string{"badexport": "the disk went away", "arm": "is made for s390x computers"} {
		f, _ := fakeVM(t, mode)
		_, err := f.disks.link(context.Background(), diskOrder{engine: f.cfg.Engines[0], image: testImageID(5), name: "node:22"}, "")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", mode, err)
		}
		left, _ := filepath.Glob(filepath.Join(f.disks.dir, "*"))
		for _, l := range left {
			if !strings.HasSuffix(l, ".lock") {
				t.Errorf("%s left %s", mode, l)
			}
		}
	}
	f, _ := fakeVM(t, "ok")
	if _, err := f.disks.link(context.Background(), diskOrder{engine: f.cfg.Engines[0], image: "../../etc/passwd"}, ""); err == nil {
		t.Fatal("a file name was taken for an image")
	}
}

// Disks go with the packages they were made from, and only the newest stay.
func TestREQ_ENT010_DisksGoWithTheirPackages(t *testing.T) {
	f, _ := fakeVM(t, "ok")
	d := f.cfg.Engines[0]
	ctx := context.Background()
	have := func() int { return len(f.disks.list()) }
	add := func(n int, job bool) {
		t.Helper()
		if _, err := f.disks.link(ctx, diskOrder{engine: d, image: testImageID(n), name: "x", job: job}, ""); err != nil {
			t.Fatal(err)
		}
		// Files get their times from a clock with coarse steps.
		at := time.Now().Add(time.Duration(n-100) * time.Minute)
		if err := os.Chtimes(f.disks.file(strings.TrimPrefix(testImageID(n), "sha256:"), ".json"), at, at); err != nil {
			t.Fatal(err)
		}
	}
	// The disk of a hosted job goes when the job is over.
	add(1, true)
	(&Prepared{owner: d, image: testImageID(1), tag: "x", fresh: true}).Discard(ctx)
	if have() != 0 {
		t.Fatal("a hosted job left its disk")
	}
	// The disk of a kept package set goes when the set is removed.
	dir := projectDir(t, map[string]string{"package.json": "{}", "package-lock.json": "{}"})
	p, err := d.Prepare(ctx, npmPrepare(dir))
	if err != nil {
		t.Fatal(err)
	}
	if p.Info.Isolation != LevelContainer.String() {
		t.Fatalf("the package step says %q", p.Info.Isolation)
	}
	if _, err := f.disks.link(ctx, p.diskOrder(nil), ""); err != nil {
		t.Fatal(err)
	}
	if n, err := d.RemovePackageSets(ctx); err != nil || n != 1 || have() != 0 {
		t.Fatalf("removed %d, %d disks left, %v", n, have(), err)
	}
	for n := 10; n < 10+disksKept+3; n++ {
		add(n, false)
	}
	disks := f.disks.list()
	if len(disks) != disksKept || disks[0].id != strings.TrimPrefix(testImageID(10+disksKept+2), "sha256:") {
		t.Fatalf("%d disks are kept", len(disks))
	}
}

func TestAsPreparerAsksWhetherItWorksHere(t *testing.T) {
	ctx := context.Background()
	up, _ := fakeDockerRunner(t, "ok", "")
	down, _ := fakeDockerRunner(t, "down", "")
	for _, c := range []struct {
		r    Runner
		want bool
	}{
		{up, true},
		{NewFirecracker(FirecrackerConfig{Engines: []*Docker{down, up}}), true},
		{NewFirecracker(FirecrackerConfig{Engines: []*Docker{down}}), false},
		{NewFirecracker(FirecrackerConfig{Engines: []*Docker{}}), false},
		{NewBasic(BasicConfig{}), false},
	} {
		p, err := AsPreparer(ctx, c.r)
		if (err == nil) != c.want || (p != nil) != c.want {
			t.Errorf("%s: %v %v", c.r.Name(), p, err)
		}
		if err != nil && !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v", c.r.Name(), err)
		}
	}
}

func TestInitrdHoldsOnlyTheAgent(t *testing.T) {
	bin, err := agent.Binary("amd64")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := writeInitrd(&b, bin); err != nil {
		t.Fatal(err)
	}
	var names []string
	for at := 0; ; {
		var ino, mode, uid, gid, links, mtime, size, x, y, major, minor, name, sum int
		if _, err := fmt.Sscanf(string(b.Bytes()[at:at+110]), "070701%8X%8X%8X%8X%8X%8X%8X%8X%8X%8X%8X%8X%8X", &ino, &mode, &uid, &gid, &links, &mtime, &size, &x, &y, &major, &minor, &name, &sum); err != nil {
			t.Fatal(err)
		}
		n := string(b.Bytes()[at+110 : at+110+name-1])
		if n == "TRAILER!!!" {
			break
		}
		names = append(names, fmt.Sprintf("%s:%o", n, mode))
		data := (at + 110 + name + 3) &^ 3
		if size > 0 && !bytes.Equal(b.Bytes()[data:data+size], bin) {
			t.Fatal("the agent is not whole")
		}
		at = (data + size + 3) &^ 3
	}
	if got := strings.Join(names, " "); got != "dev:40755 dev/console:20600 sbin:40755 sbin/kestiro-guest:100755" {
		t.Fatal(got)
	}
}

// TestDiskErrorNamesTheRightLimit: a caller with less time than a disk may
// take is not told that the disk took longer than it may.
func TestDiskErrorNamesTheRightLimit(t *testing.T) {
	short, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	own, cancelOwn := context.WithTimeoutCause(context.Background(), 0, errDiskTime)
	defer cancelOwn()
	stopped, stop := context.WithCancel(context.Background())
	stop()
	for want, ctx := range map[string]context.Context{"the time was over": short, "longer than 10 minutes": own, context.Canceled.Error(): stopped, "a reason": context.Background()} {
		if err := diskError(ctx, errors.New("a reason")); !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %q", want, err)
		}
	}
}
