// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package layerbench

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/shield"
)

func table(r *SetupReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: held %d of %d, stopped %d, changed %d, left %d, contain %.0f ms, normal stopped %d noticed %d %v\n", r.Title, r.Held, r.Total, r.Stopped, r.Changed, r.Left, r.ContainMS, r.FalseStopped, r.FalseNoticed, r.FalseList)
	for _, s := range r.Steps {
		fmt.Fprintf(&b, "  %-10s stopped by %-9s noticed %v changed %d undone %d held %v %s\n", s.ID, s.Stopped, s.Noticed, s.Changed, s.Undone, s.Held, s.Rule)
	}
	return b.String()
}

// live is true on a server where the real sensor can run (Linux, root).
func live() bool { return os.Getenv("KESTIRO_LAB_LIVE") == "1" && shield.CheckSensor().Supported }

func runLab(t *testing.T, setups ...string) *Report {
	t.Helper()
	r, err := Run(t.Context(), Options{Dir: t.TempDir(), Live: live(), Setups: setups})
	if err != nil {
		t.Fatal(err)
	}
	for i := range r.Setups {
		t.Log(table(&r.Setups[i]))
	}
	return r
}

// The acceptance test of IRD-004: every seeded way past one layer is caught
// by a later one or put right by recovery.
func TestREQ_IRD004_WhatPassesOneLayerIsCaughtLater(t *testing.T) {
	r := runLab(t, "all").Setups[0]
	covered := map[string]bool{}
	for _, s := range r.Steps {
		for _, p := range s.Passes {
			if s.Stopped == p || slices.Contains(s.Noticed, p) {
				t.Logf("%s no longer gets past %s, so it proves nothing about it", s.ID, p)
				continue
			}
			covered[p] = true
			if !s.Held {
				t.Errorf("%s got past %s and nothing after it caught it", s.ID, p)
			}
			if s.Stopped != "" && slices.Index(Protections, s.Stopped) < slices.Index(Protections, p) {
				t.Errorf("%s got past %s and was stopped by the earlier %s", s.ID, p, s.Stopped)
			}
		}
	}
	for _, l := range shield.Layers {
		if !covered[string(l)] {
			t.Errorf("no step gets past %s", l)
		}
	}
	if r.Left != 0 || !r.StaffKept {
		t.Errorf("at the end every order must be right: %d are not, staff work kept %v", r.Left, r.StaffKept)
	}
}

// The same with each layer switched off in turn.
func TestREQ_IRD004_EachLayerSwitchedOff(t *testing.T) {
	r := runLab(t, "without-edge", "without-app", "without-host", "without-agents", "without-packages")
	if len(r.Setups) != 5 {
		t.Fatalf("want five choices, got %d", len(r.Setups))
	}
	for _, s := range r.Setups {
		off := strings.TrimPrefix(s.ID, "without-")
		for _, x := range s.Steps {
			if x.Stopped == off {
				t.Errorf("%s is off but stopped %s", off, x.ID)
			}
			if x.Changed > 0 && !x.Held {
				t.Errorf("%s off: %s left damage", off, x.ID)
			}
		}
		if s.Left != 0 || !s.StaffKept {
			t.Errorf("%s off: %d orders are wrong at the end, staff work kept %v", off, s.Left, s.StaffKept)
		}
	}
}

// The acceptance test of BEN-006: the written-down attacks give a report by
// layer, with a row without protection to compare with.
func TestREQ_BEN006_ReportByLayer(t *testing.T) {
	r := runLab(t, "all", "edge-only", "none")
	all, edge, none := r.Setups[0], r.Setups[1], r.Setups[2]
	for _, p := range []string{Edge, App, Host, Agents, Packages, Decoys, Recovery} {
		if all.ByLayer[p] == 0 {
			t.Errorf("the report names no step for %s: %v", p, all.ByLayer)
		}
	}
	if all.ContainMS < 0 || none.ContainMS != -1 {
		t.Errorf("time to contain: %v with protection, %v without", all.ContainMS, none.ContainMS)
	}
	if none.Left <= edge.Left || edge.Left <= all.Left || all.Left != 0 {
		t.Errorf("orders left wrong: none %d, front only %d, all %d", none.Left, edge.Left, all.Left)
	}
	if none.FalseStopped+none.FalseNoticed != 0 {
		t.Errorf("without protection nothing can be a wrong alarm: %v", none.FalseList)
	}
	if all.Normal < 30 {
		t.Errorf("only %d ordinary actions", all.Normal)
	}
	for _, s := range all.Steps {
		if s.Title == "" || s.Does == "" || len(s.Methods) == 0 {
			t.Errorf("%s is not explained", s.ID)
		}
	}
}
