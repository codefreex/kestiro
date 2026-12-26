// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/worker/wire"
)

// Hosted jobs run on Kestiro's servers, so somebody will try to mine coins
// on them (SEC-002). While a job runs, its container or virtual machine is
// looked at every few seconds from outside:
//
//   - a known mining program, or a program talking the mining protocol,
//     stops the job at once;
//   - a job that uses nearly all of its processor share for ten minutes
//     goes on (tests may do that) but is reported for a person to look at.

const (
	abuseEvery   = 5 * time.Second
	highCPUShare = 0.9
	highCPUFor   = 10 * time.Minute
)

var errAbuse = errors.New("stopped for misuse")

// usageSample is what one look at a running job shows.
type usageSample struct {
	// CPU is the processor use now, in processors (1.5 = one and a half).
	CPU float64
	// Commands are the command lines of its processes.
	Commands []string
}

// usageSource looks at one job. ok is false when nothing of it runs (yet).
type usageSource func(ctx context.Context, jobID string) (s usageSample, ok bool)

var minerNames = map[string]bool{
	"xmrig": true, "xmrig-notls": true, "xmr-stak": true, "xmr-stak-cpu": true, "minerd": true, "cpuminer": true, "cpuminer-multi": true,
	"cpuminer-opt": true, "ccminer": true, "cgminer": true, "bfgminer": true, "ethminer": true, "nbminer": true, "lolminer": true, "t-rex": true,
	"phoenixminer": true, "gminer": true, "teamredminer": true, "nanominer": true, "srbminer-multi": true, "claymore": true, "xmr-node-proxy": true,
	"xmrig-proxy": true, "kinsing": true, "kdevtmpfsi": true, "nheqminer": true, "wildrig-multi": true, "bzminer": true, "rigel": true,
}

var minerArgs = []string{"stratum+tcp://", "stratum+ssl://", "stratum+tls://", "stratum1+tcp://", "stratum2+tcp://", "--donate-level", "--randomx-", "--nicehash", "-a rx/0", "--algo=rx/", "--coin=monero", "--algo=randomx"}

// minerIn returns the first command that is a mining program.
func minerIn(commands []string) string {
	for _, c := range commands {
		f := strings.Fields(strings.ToLower(c))
		if len(f) == 0 {
			continue
		}
		name := strings.TrimSuffix(path.Base(strings.ReplaceAll(f[0], `\`, "/")), ".exe")
		if minerNames[name] {
			return name
		}
		low := strings.Join(f, " ")
		for _, a := range minerArgs {
			if strings.Contains(low, a) {
				return name
			}
		}
	}
	return ""
}

// abuseWatch decides from samples.
type abuseWatch struct {
	cpus     float64 // the job's processor limit
	highFrom time.Time
	flagged  bool
}

// look returns wire.MisuseMining, wire.MisuseHighCPU (once) or "".
func (a *abuseWatch) look(s usageSample, now time.Time) string {
	if minerIn(s.Commands) != "" {
		return wire.MisuseMining
	}
	if a.cpus <= 0 || s.CPU < a.cpus*highCPUShare {
		a.highFrom = time.Time{}
		return ""
	}
	if a.highFrom.IsZero() {
		a.highFrom = now
	}
	if !a.flagged && now.Sub(a.highFrom) >= highCPUFor {
		a.flagged = true
		return wire.MisuseHighCPU
	}
	return ""
}

// worse returns the more serious of two things seen, so a later step of a job
// does not hide what an earlier one did.
func worse(a, b string) string {
	if a == "" || b == wire.MisuseMining {
		return b
	}
	return a
}

// watchAbuse marks what the job runs in and watches it until the returned
// function is called, which tells what was seen. The returned context ends
// when the job has to stop.
func (w *Worker) watchAbuse(ctx context.Context, jobID string, spec *sandbox.Spec) (context.Context, func() string) {
	spec.Ref = jobID
	src := w.cfg.usage
	if src == nil {
		src = w.usage
	}
	every := w.cfg.usageEvery
	if every <= 0 {
		every = abuseEvery
	}
	rctx, cancel := context.WithCancelCause(ctx)
	a := &abuseWatch{cpus: spec.CPUs}
	if a.cpus <= 0 {
		a.cpus = sandbox.DefaultCPUs
	}
	var mu sync.Mutex
	seen := ""
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-rctx.Done():
				return
			case now := <-t.C:
				s, ok := src(rctx, jobID)
				if !ok {
					continue
				}
				if why := a.look(s, now); why != "" {
					mu.Lock()
					seen = why
					mu.Unlock()
					w.cfg.Log.Warn("a job looks like misuse", "job", jobID, "what", why)
					if why == wire.MisuseMining {
						cancel(errAbuse)
						return
					}
				}
			}
		}
	}()
	return rctx, func() string {
		cancel(nil)
		<-done
		mu.Lock()
		defer mu.Unlock()
		return seen
	}
}

// usage looks at the virtual machine of a job, or at its container: a job in
// a virtual machine still installs its packages in one.
func (w *Worker) usage(ctx context.Context, jobID string) (usageSample, bool) {
	for _, r := range w.cfg.Runners {
		if m, ok := r.(sandbox.Watcher); ok {
			if a, ok := m.Activity(ctx, jobID); ok {
				return usageSample{CPU: a.CPU, Commands: a.Commands}, true
			}
		}
	}
	return dockerUsage(ctx, jobID)
}

// dockerUsage reads one job's container through the container program.
func dockerUsage(ctx context.Context, jobID string) (usageSample, bool) {
	var s usageSample
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	bin := "docker"
	if _, err := exec.LookPath(bin); err != nil {
		bin = "podman"
	}
	run := func(args ...string) []byte {
		out, err := exec.CommandContext(ctx, bin, args...).Output()
		if err != nil {
			return nil
		}
		return out
	}
	ids := strings.Fields(string(run("ps", "-q", "--no-trunc", "--filter", "label=io.kestiro.sandbox=1", "--filter", "label=io.kestiro.ref="+jobID)))
	if len(ids) == 0 {
		return s, false
	}
	id := ids[0]
	pct := strings.TrimSuffix(strings.TrimSpace(string(run("stats", "--no-stream", "--format", "{{.CPUPerc}}", id))), "%")
	if v, err := strconv.ParseFloat(pct, 64); err == nil {
		s.CPU = v / 100
	}
	// Docker needs the process number in the list to pick the container's.
	sc := bufio.NewScanner(bytes.NewReader(run("top", id, "-eo", "pid,args")))
	for sc.Scan() {
		if pid, args, ok := strings.Cut(strings.TrimSpace(sc.Text()), " "); ok && pid != "PID" {
			s.Commands = append(s.Commands, strings.TrimSpace(args))
		}
	}
	if len(s.Commands) == 0 || onlyGVisor(s.Commands) {
		// With gVisor the list above holds gVisor's own program, never what
		// runs inside, so ask inside the container.
		out := string(run("exec", id, "sh", "-c", insideCommands))
		for _, l := range strings.Split(out, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				s.Commands = append(s.Commands, l)
			}
		}
	}
	return s, true
}

// insideCommands prints the command line of every process in a container.
const insideCommands = `for p in /proc/[0-9]*/cmdline; do tr '\000' ' ' < "$p"; echo; done 2>/dev/null`

func onlyGVisor(commands []string) bool {
	for _, c := range commands {
		name, _, _ := strings.Cut(c, " ")
		if n := path.Base(name); n != "runsc" && !strings.HasPrefix(n, "runsc-") {
			return false
		}
	}
	return true
}
