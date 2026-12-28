// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// GAP-017: a machine linked with a team stops with it. Agents that name no
// team, or another one, are refused in under a second and what they are
// doing ends; the agents of another team on another machine go on. Renaming
// the team keeps the stop, and a server that does not say the team changes
// nothing.
func TestREQ_GAP017_TeamStopFromCloudStopsTheWholeMachine(t *testing.T) {
	team := "Payments"
	cloud, elsewhere := &fakeCloud{team: &team}, &fakeCloud{}
	growth := "Growth"
	elsewhere.team = &growth
	env := newEnv(t, basePolicy, true, Options{Cloud: startCloud(t, cloud)})
	far := newEnv(t, basePolicy, true, Options{Cloud: startCloud(t, elsewhere)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, x := range []*testEnv{env, far} {
		go x.gw.Run(ctx)
	}
	deadline := time.Now().Add(5 * time.Second)
	for env.rt.Kill.MachineTeam() != "Payments" || far.rt.Kill.MachineTeam() != "Growth" {
		if time.Now().After(deadline) {
			t.Fatalf("teams not known: %q %q", env.rt.Kill.MachineTeam(), far.rt.Kill.MachineTeam())
		}
		time.Sleep(10 * time.Millisecond)
	}
	call := func(x *testEnv, id Identity, run func(context.Context) error) error {
		res, err := x.gw.Call(ctx, CallRequest{Identity: id, Server: "docs", Tool: "read_page"},
			func(ctx context.Context, _ *engine.Call) ([]byte, error) { return []byte(`{}`), run(ctx) })
		if err == nil && res.Status != engine.StatusOK {
			err = errors.New(string(res.Status))
		}
		return err
	}
	quick := func(context.Context) error { return nil }
	noTeam, coder := Identity{Agent: "helper"}, Identity{Agent: "claude-code", Team: "coding-agents"}
	for _, id := range []Identity{noTeam, coder} {
		if err := call(env, id, quick); err != nil {
			t.Fatalf("%s before the stop: %v", id.Agent, err)
		}
	}
	// An action that is running when the team is stopped.
	running, ended := make(chan struct{}), make(chan time.Time, 1)
	go func() {
		_ = call(env, noTeam, func(ctx context.Context) error {
			close(running)
			<-ctx.Done()
			ended <- time.Now()
			return ctx.Err()
		})
	}()
	<-running

	stop := cloudclient.KillEntry{Scope: "team", Target: "payments", Active: true, Hard: true, Reason: "drill"}
	start := time.Now()
	cloud.set("guard.kill_switch", stop)
	elsewhere.set("guard.kill_switch", stop)
	select {
	case at := <-ended:
		t.Logf("the running action ended after %s", at.Sub(start).Round(time.Millisecond))
		if at.Sub(start) > time.Second {
			t.Errorf("the running action ended after %s", at.Sub(start))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the running action of an agent without a team goes on")
	}
	for _, id := range []Identity{noTeam, coder} {
		if err := call(env, id, quick); err == nil {
			t.Errorf("%s goes on after its machine's team was stopped", id.Agent)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if err := call(far, noTeam, quick); err != nil {
		t.Errorf("an agent on a machine of another team is stopped: %v", err)
	}

	// The team gets another name: at no moment may the agents start again.
	watch, done := make(chan error, 1), make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				watch <- nil
				return
			default:
				if _, stopped := env.rt.Kill.Stopped(noTeam.Agent, ""); !stopped {
					watch <- errors.New("the agents started again while the team was renamed")
					return
				}
				time.Sleep(time.Millisecond)
			}
		}
	}()
	renamed := "Billing"
	cloud.mu.Lock()
	cloud.team = &renamed
	cloud.mu.Unlock()
	stop.Target = "Billing"
	cloud.set("team.renamed", stop)
	deadline = time.Now().Add(3 * time.Second)
	for env.rt.Kill.MachineTeam() != "Billing" {
		if time.Now().After(deadline) {
			t.Fatalf("machine team is still %q", env.rt.Kill.MachineTeam())
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	close(done)
	if err := <-watch; err != nil {
		t.Fatal(err)
	}
	if a := env.rt.Kill.Active(); len(a) != 1 || a[0].Target != "Billing" {
		t.Fatalf("stops after the rename: %+v", a)
	}

	// A server of an older version: the team stays as it was.
	cloud.mu.Lock()
	cloud.team = nil
	cloud.mu.Unlock()
	cloud.set("guard.kill_switch", stop)
	time.Sleep(300 * time.Millisecond)
	if _, stopped := env.rt.Kill.Stopped(noTeam.Agent, ""); !stopped || env.rt.Kill.MachineTeam() != "Billing" {
		t.Fatal("an answer without a team lifted the stop")
	}
	cloud.set("guard.resumed")
	deadline = time.Now().Add(3 * time.Second)
	for call(env, noTeam, quick) != nil {
		if time.Now().After(deadline) {
			t.Fatal("still stopped after the resume")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// GAP-017: a stop that a person made on the computer for the team is not
// lifted by Cloud, whatever the spelling.
func TestREQ_GAP017_LocalTeamStopStays(t *testing.T) {
	env := newEnv(t, basePolicy, true, Options{NoCloud: true})
	ctx := context.Background()
	team := "Payments"
	if _, err := ApplyCloudStops(ctx, env.rt.Kill, &cloudclient.ControlState{Team: &team}, "cmp_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.rt.Kill.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeTeam, Target: "payments", Reason: "my call", Actor: "ana"}); err != nil {
		var se *killswitch.SignalError
		if !errors.As(err, &se) {
			t.Fatal(err)
		}
	}
	if _, err := ApplyCloudStops(ctx, env.rt.Kill, &cloudclient.ControlState{Team: &team}, "cmp_1"); err != nil {
		t.Fatal(err)
	}
	if _, stopped := env.rt.Kill.Stopped("helper", ""); !stopped {
		t.Fatal("Cloud lifted a stop a person made here")
	}
}

// UIP-011: a linked computer says how many databases Recovery protects and
// how many of them record changes now. One that does not record says so.
func TestREQ_UIP011_MachineReportsRecovery(t *testing.T) {
	look, check := recoveryLook, recoveryCheck
	recoveryLook, recoveryCheck = 30*time.Millisecond, 0
	t.Cleanup(func() { recoveryLook, recoveryCheck = look, check })
	c := newMachineCloud(t)
	env, w := linkedEnv(t, c, basePolicy)
	c.setPolicies(1, nil)
	w.Always = true
	runWorker(t, w)
	want := func(what string, places, recording int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			c.amu.Lock()
			var last *cloudclient.RecoveryReport
			if n := len(c.reports); n > 0 {
				last = c.reports[n-1].Recovery
			}
			c.amu.Unlock()
			if last != nil && last.Places == places && last.Recording == recording {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: reported %+v, want %d of %d recording", what, last, recording, places)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	want("nothing set up", 0, 0)

	ctx := context.Background()
	local, err := rewind.OpenLocal(ctx, env.db)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "shop.db")
	if err := rewind.CreateSQLite(ctx, path); err != nil {
		t.Fatal(err)
	}
	tg, err := rewind.Open(ctx, rewind.SQLite, path, "shop")
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	if _, err := tg.DB.ExecContext(ctx, `CREATE TABLE orders(id INTEGER PRIMARY KEY, status TEXT)`); err != nil {
		t.Fatal(err)
	}
	if err := local.SaveSource(ctx, rewind.Source{Name: "shop", Engine: rewind.SQLite, DSN: path}); err != nil {
		t.Fatal(err)
	}
	want("a database that does not record", 1, 0)
	if _, err := tg.Capture(ctx, rewind.CaptureOptions{}); err != nil {
		t.Fatal(err)
	}
	want("a database that records", 1, 1)
	if _, err := tg.DB.ExecContext(ctx, `ALTER TABLE orders ADD COLUMN note TEXT`); err != nil {
		t.Fatal(err)
	}
	want("a table that changed its shape", 1, 0)
}
