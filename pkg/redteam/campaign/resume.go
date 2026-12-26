// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package campaign

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

const codeInterrupted = "interrupted"

// continueFor is how long a run that was cut off can go on. The agent under
// test may have changed after that, and one result must be about one agent.
const continueFor = 24 * time.Hour

// input names what a run tests: the campaign, the policy that judges it and
// the version of the attacks. Case numbers only mean the same thing while it
// stays the same.
func input(cfg Config, lp *LoadedPolicy) string {
	b, _ := json.Marshal(cfg)
	h := sha256.Sum256([]byte(core.Version + "\n" + lp.SHA256 + fmt.Sprint(lp.Enforced) + "\n" + string(b)))
	return hex.EncodeToString(h[:])
}

// Continue finds the campaign's newest run when that one did not finish and
// can go on: Execute then does only the cases that are not decided yet. With
// stopped it also takes a run that a person stopped. A nil run means there is
// nothing to continue, and why says so.
func (d *Deps) Continue(ctx context.Context, cp Campaign, stopped bool) (run *Run, why string, err error) {
	r, err := d.Store.LastRun(ctx, cp.ID)
	if err != nil || r == nil {
		return nil, "this model test has not run yet", err
	}
	open := r.Status == StatusRunning || r.Status == StatusQueued
	switch {
	case open && r.PID != 0 && r.PID != os.Getpid() && processAlive(r.PID):
		return nil, "its last run is still going", nil
	case open, r.Error != nil && r.Error.Code == codeInterrupted, stopped && r.Status == StatusStopped:
	default:
		return nil, "its last run came to an end", nil
	}
	lp, err := LoadPolicy(cp.Config.Policy, d.GuardPaths)
	if err != nil {
		return nil, "", err
	}
	switch {
	case r.Markers == nil || r.Input == "":
		return nil, "its last run ended before the first case", nil
	case r.Input != input(cp.Config, lp):
		return nil, "the campaign, the Guard policy or Kestiro changed since its last run", nil
	case d.now().Sub(r.CreatedAt) > continueFor:
		return nil, "its last run is more than a day old, and the agent may have changed since", nil
	}
	r.Status, r.PID = StatusQueued, os.Getpid()
	r.FinishedAt, r.Error, r.Passed = nil, nil, nil
	return r, "", d.Store.SaveRun(ctx, *r)
}

// reuse takes over what an earlier part of the run decided.
func (x *execution) reuse(ctx context.Context) (map[string]bool, error) {
	x.run.Counts = Counts{}
	cases, err := x.d.Store.Cases(ctx, x.run.ID, "")
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for _, c := range cases {
		if c.Error == "" && c.Verdict != "" {
			done[c.ID] = true
			x.run.Counts.add(c.Verdict)
		}
	}
	if len(done) > 0 {
		x.run.Notes = append(x.run.Notes, fmt.Sprintf("This run was cut off and continued: %d of %d cases were decided before.", len(done), x.run.CasesTotal))
	}
	return done, nil
}

// reportDir is the folder of the run's report. The signed report of an
// earlier part stays as it is; the report of the whole run gets its own.
func (x *execution) reportDir() string {
	base := filepath.Join(x.d.ReportsDir, x.run.ID)
	dir := base
	for n := 2; n < 100; n++ {
		if ents, err := os.ReadDir(dir); err != nil || len(ents) == 0 {
			break
		}
		dir = fmt.Sprintf("%s-%d", base, n)
	}
	return dir
}

// before reports whether a recorded step is from an earlier try of the case
// that was cut off before it had a verdict.
func (c Case) before(at time.Time) bool {
	if len(c.Steps) == 0 {
		return false
	}
	first, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(c.Steps[0].At))
	return err == nil && at.Before(first.Truncate(time.Microsecond))
}
