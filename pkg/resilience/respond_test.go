// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/approvals/approvalstest"
	"github.com/codefreex/kestiro/pkg/dome"
)

// sensor stands for the product that can cut computers off.
type sensor struct {
	cut []string
	bad error
}

func (s *sensor) Name() string              { return "crowdstrike" }
func (s *sensor) Supports(kind string) bool { return kind == "isolate_host" }
func (s *sensor) Plan(a dome.Action) (string, error) {
	return "cut off " + a.Target, nil
}
func (s *sensor) Act(_ context.Context, a dome.Action) (*dome.Receipt, error) {
	if s.bad != nil {
		return nil, s.bad
	}
	s.cut = append(s.cut, a.Target)
	return &dome.Receipt{Adapter: "crowdstrike", Kind: a.Kind, Target: a.Target, VendorRef: a.Target}, nil
}
func (s *sensor) Check(context.Context, *dome.Receipt) (dome.Check, error) {
	return dome.Check{Known: true, Present: true}, nil
}
func (s *sensor) Undo(context.Context, *dome.Receipt) error { return nil }

const device = "0123456789abcdef0123456789abcdef"

func (k *kit) burst(name string, w Watch) (*Burst, Item) {
	k.t.Helper()
	docs := filepath.Join(k.dir, name)
	for i := range 12 {
		write(k.t, filepath.Join(docs, fmt.Sprintf("d%d.txt", i)), strings.Repeat("A normal line of text. ", 100), time.Now().Add(-time.Hour))
	}
	w.Folder = docs
	it := k.save(KindWatch, name, 0, w)
	if _, err := k.Look(k.ctx, it); err != nil {
		k.t.Fatal(err)
	}
	encrypt(k.t, docs, ".locked")
	b, err := k.Look(k.ctx, it)
	if err != nil || b == nil {
		k.t.Fatalf("no burst: %v", err)
	}
	return b, it
}

func (k *kit) lastStep(it Item) Step {
	k.t.Helper()
	now, err := k.Item(k.ctx, KindWatch, it.ID)
	if err != nil || now.Last == nil {
		k.t.Fatalf("%v", err)
	}
	var b Burst
	if err := json.Unmarshal(now.Last.Result, &b); err != nil || len(b.Steps) == 0 {
		k.t.Fatalf("%v", err)
	}
	return b.Steps[len(b.Steps)-1]
}

func TestREQ_EID010_CutOffOnlyAfterAPersonOrAnApprovedPlan(t *testing.T) {
	k := setup(t)
	s := &sensor{}
	plan := &dome.Playbook{Name: "cut-off", Env: "staging", Level: "act and tell me", Trigger: dome.Trigger{Events: []string{EventEncryption}},
		Steps: []dome.Step{{Action: "isolate_host", Adapter: "crowdstrike", Target: "{{event.device}}"}}}
	accepted := false
	r := &Responder{Exec: dome.NewExecutor(k.DB, s), Plans: func() ([]*dome.Playbook, error) { return []*dome.Playbook{plan}, nil }, Accepted: func(*dome.Playbook) bool { return accepted }}
	k.Playbook, k.Isolate = r.Playbook, r.Isolate

	// A plan that nobody approved beforehand does not run; a person is asked.
	b, it := k.burst("one", Watch{Playbook: "cut-off", Device: device})
	if len(s.cut) != 0 || b.Approval == "" {
		t.Fatalf("the plan ran without approval: %+v", b.Steps)
	}
	// Nothing happens while nobody has answered.
	if err := k.LookAll(k.ctx, nil); err != nil || len(s.cut) != 0 {
		t.Fatalf("%v %v", err, s.cut)
	}
	approvalstest.Approve(t, k.Approvals, b.Approval, "anna")
	if err := k.LookAll(k.ctx, nil); err != nil || len(s.cut) != 1 || s.cut[0] != device {
		t.Fatalf("not cut off: %v %v", err, s.cut)
	}
	if x := k.lastStep(it); x.State != "done" || !strings.Contains(x.Detail, "kestiro coverage undo") {
		t.Fatalf("%+v", x)
	}
	if err := k.LookAll(k.ctx, nil); err != nil || len(s.cut) != 1 {
		t.Fatal("cut off twice")
	}

	// An approved plan runs at once, and no question is left open.
	accepted, plan.Raise = true, &dome.ProductionRaise{Reason: "agreed on 3 December", ApprovedBy: "Anna"}
	if b, _ = k.burst("two", Watch{Playbook: "cut-off", Device: device}); len(s.cut) != 2 || b.Approval != "" {
		t.Fatalf("the approved plan did not run: %+v", b.Steps)
	}
	// In production a person is always asked.
	plan.Env = ""
	if b, _ = k.burst("three", Watch{Playbook: "cut-off", Device: device}); len(s.cut) != 2 || b.Approval == "" {
		t.Fatalf("production was cut off without a person: %+v", b.Steps)
	}
	if _, err := k.Approvals.Decide(k.ctx, b.Approval, approvals.Decision{By: "anna"}); err != nil {
		t.Fatal(err)
	}
	b, bad := k.burst("four", Watch{})
	approvalstest.Approve(t, k.Approvals, b.Approval, "anna")
	if err := k.LookAll(k.ctx, nil); err != nil || len(s.cut) != 2 {
		t.Fatalf("%v %v", err, s.cut)
	}
	// Without a device ID the person is told what to do by hand.
	if x := k.lastStep(bad); x.State != "failed" || !strings.Contains(x.Detail, "by hand") {
		t.Fatalf("%+v", x)
	}
	s.bad = errors.New("the vendor is down")
	b, bad = k.burst("five", Watch{Device: device})
	approvalstest.Approve(t, k.Approvals, b.Approval, "anna")
	if err := k.LookAll(k.ctx, nil); err != nil {
		t.Fatal(err)
	}
	if x := k.lastStep(bad); x.State != "failed" || !strings.Contains(strings.ToLower(x.Detail), "vendor is down") {
		t.Fatalf("%+v", x)
	}
}
