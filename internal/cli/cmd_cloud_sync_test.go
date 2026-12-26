// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_GRD007_CloudStopReachesLocalGuard: a stop made in Kestiro Cloud is
// applied to this machine's kill switch, and lifting it in Cloud lifts only
// the stop Cloud made.
func TestREQ_GRD007_CloudStopReachesLocalGuard(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ks, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: filepath.Join(dir, "kill.signal")})
	if err != nil {
		t.Fatal(err)
	}
	// A person stopped team payments on this machine.
	if _, err := ks.Stop(ctx, killswitch.Request{Scope: killswitch.ScopeTeam, Target: "payments", Reason: "local check", Actor: "ana", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	st := &cloudclient.ControlState{Kill: []cloudclient.KillEntry{
		{Scope: "agent", Target: "billing-bot", Active: true, Reason: "refunds look wrong"},
		{Scope: "team", Target: "payments", Active: true, Reason: "incident"},
		{Scope: "component", Target: "other-machine", Active: true},
	}}
	res, err := gateway.ApplyCloudStops(ctx, ks, st, "m1")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stopped) != 1 || res.Stopped[0].Target != "billing-bot" {
		t.Fatalf("stopped %+v", res.Stopped)
	}
	if e, ok := ks.Stopped("billing-bot", ""); !ok || e.Actor != gateway.CloudActor {
		t.Fatalf("billing-bot not stopped by Cloud: %+v %v", e, ok)
	}
	if _, ok := ks.Stopped("someone-else", ""); ok {
		t.Fatal("a stop of another machine must not stop this one")
	}
	// Second sync changes nothing.
	if res, _ = gateway.ApplyCloudStops(ctx, ks, st, "m1"); len(res.Stopped)+len(res.Resumed) != 0 {
		t.Fatalf("repeat sync changed %+v", res)
	}
	// This machine stopped in Cloud means all agents here.
	st.Kill = append(st.Kill, cloudclient.KillEntry{Scope: "component", Target: "m1", Active: true, Reason: "laptop lost"})
	if _, err = gateway.ApplyCloudStops(ctx, ks, st, "m1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := ks.Stopped("anyone", ""); !ok {
		t.Fatal("stopping this machine in Cloud must stop every agent here")
	}
	// Everything lifted in Cloud: Cloud's stops go, the person's stop stays.
	res, err = gateway.ApplyCloudStops(ctx, ks, &cloudclient.ControlState{}, "m1")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Resumed) != 2 {
		t.Fatalf("resumed %+v", res.Resumed)
	}
	if _, ok := ks.Stopped("billing-bot", ""); ok {
		t.Fatal("billing-bot still stopped")
	}
	if e, ok := ks.Stopped("x", "payments"); !ok || e.Actor != "ana" {
		t.Fatalf("the person's own stop must stay: %+v %v", e, ok)
	}
}

func TestCloudSyncCommand(t *testing.T) {
	cloudTestSetup(t)
	if _, errs, code := runCLI(t, "cloud", "login", "--org", "acme"); code != 0 {
		t.Fatalf("login: %s", errs)
	}
	_, errs, code := runCLI(t, "cloud", "sync")
	if code != core.ExitUsage || !strings.Contains(errs, "kestiro cloud link") {
		t.Fatalf("sync before link: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "cloud", "link"); code != 0 {
		t.Fatalf("link: %s", errs)
	}
	out, errs, code := runCLI(t, "cloud", "sync")
	if code != 0 || !strings.Contains(out, "Stopped all agents (from Kestiro Cloud: incident)") {
		t.Fatalf("sync: %d %s %s", code, out, errs)
	}
	out, _, code = runCLI(t, "guard", "status")
	if code != 0 || !strings.Contains(strings.ToLower(out), "all agents") {
		t.Fatalf("guard status after sync: %d %s", code, out)
	}
	if _, errs, code = runCLI(t, "--offline", "cloud", "sync"); code != core.ExitRefused {
		t.Fatalf("offline: %d %s", code, errs)
	}
}
