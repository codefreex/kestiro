// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox/guest/job"
)

// Activity is one look at a running job, for finding misuse of a server that
// runs jobs of other people (SEC-002).
type Activity struct {
	// CPU is the processor use now, in processors (1.5 = one and a half). It
	// is measured from outside the job.
	CPU float64
	// Commands are command lines of the job, the busiest first. The job runs
	// on the same system as the program that lists them, so a clever one can
	// hide: they are a reason to stop a job, never a proof that it is fine.
	Commands []string
}

// Watcher is a Runner that can show what a running job does. Containers are
// looked at through their engine instead.
type Watcher interface {
	// Activity looks at the run with this Spec.Ref for about a second. ok is
	// false when there is none just now.
	Activity(ctx context.Context, ref string) (a Activity, ok bool)
}

// watch lets Activity find a machine until the returned function is called.
func (f *Firecracker) watch(j *jail, ref string, report int64) (stop func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.named == nil {
		f.named = map[*jail]string{}
	}
	j.report = report
	f.named[j] = ref
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.named, j)
	}
}

const activityFor = time.Second

// Activity implements Watcher.
func (f *Firecracker) Activity(ctx context.Context, ref string) (a Activity, ok bool) {
	if ref == "" {
		return a, false
	}
	f.mu.Lock()
	var j *jail
	for m, r := range f.named {
		if r == ref {
			j = m
		}
	}
	f.mu.Unlock()
	if j == nil {
		return a, false
	}
	from, at := cpuUsed(j.cgroup), time.Now()
	select {
	case <-ctx.Done():
		return a, false
	case <-time.After(activityFor):
	}
	if to := cpuUsed(j.cgroup); from >= 0 && to >= from {
		a.CPU = (to - from).Seconds() / time.Since(at).Seconds()
	}
	out, err := os.Open(filepath.Join(j.root, "out.img"))
	if err != nil {
		return a, false // the machine has ended
	}
	defer out.Close()
	for range 3 { // the machine may be writing a new list
		if list, ok := job.ReadReport(out, j.report); ok {
			a.Commands = list
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return a, true
}

// cpuUsed is the processor time a control group has used, or less than 0.
func cpuUsed(cgroup string) time.Duration {
	b, err := os.ReadFile(filepath.Join(cgroup, "cpu.stat"))
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "usage_usec "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Duration(n) * time.Microsecond
			}
		}
	}
	return -1
}
