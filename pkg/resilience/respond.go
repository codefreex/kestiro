// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/dome"
)

// Responder runs response plans, and cuts computers off, through the
// connected security products.
type Responder struct {
	Exec *dome.Executor
	// Plans reads the response plans; Accepted says whether the signed
	// safety replay of one was accepted.
	Plans    func() ([]*dome.Playbook, error)
	Accepted func(*dome.Playbook) bool
	// Critical says whether a system is one that needs a person.
	Critical func(string) bool
}

// EnvAdapters are the products whose access was given in the environment.
func EnvAdapters() []dome.Adapter {
	var out []dome.Adapter
	if id := os.Getenv("KESTIRO_CROWDSTRIKE_CLIENT_ID"); id != "" {
		if c, err := dome.NewCrowdStrike(os.Getenv("KESTIRO_CROWDSTRIKE_API_URL"), id, os.Getenv("KESTIRO_CROWDSTRIKE_CLIENT_SECRET")); err == nil {
			out = append(out, c)
		}
	}
	if t := os.Getenv("KESTIRO_CLOUDFLARE_API_TOKEN"); t != "" {
		if c, err := dome.NewCloudflare(t, os.Getenv("KESTIRO_CLOUDFLARE_ZONE_ID")); err == nil {
			out = append(out, c)
		}
	}
	if t := os.Getenv("KESTIRO_OKTA_API_TOKEN"); t != "" {
		if c, err := dome.NewOkta(os.Getenv("KESTIRO_OKTA_ORG_URL"), t); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func (b *Burst) event() dome.Event {
	sev := "high"
	if b.Kind == BurstEncryption {
		sev = "critical"
	}
	return dome.Event{Time: b.FoundAt, Type: b.Event(), Severity: sev, Confidence: 0.95, Data: map[string]string{"host": b.Host, "device": b.Device, "place": b.Place, "files": strconv.Itoa(b.Files), "incident": b.Incident}}
}

// Playbook runs a response plan. It refuses when any step of the plan needs
// a person: then nothing at all is done.
func (r *Responder) Playbook(ctx context.Context, name string, b *Burst) (string, error) {
	list, err := r.Plans()
	if err != nil {
		return "", err
	}
	var p *dome.Playbook
	for _, x := range list {
		if x.Name == name {
			p = x
		}
	}
	if p == nil {
		return "", fmt.Errorf("there is no response plan %s", name)
	}
	ev := b.event()
	if !p.Matches(ev) {
		return "", fmt.Errorf("the plan does not start at %s", ev.Type)
	}
	raise := p.Raise != nil && r.Accepted != nil && r.Accepted(p)
	sofar := map[string]int{}
	var todo []dome.Request
	for i, s := range p.Steps {
		target, err := dome.ResolveTarget(s.Target, ev)
		if err != nil {
			return "", fmt.Errorf("step %d: %w", i+1, err)
		}
		d := dome.Decide(dome.DecisionInput{Kind: s.Action, Requested: p.StepLevel(s), Env: p.Env, CriticalSys: r.Critical != nil && r.Critical(target), PreApproved: p.IsPreApproved(target),
			Confidence: ev.Confidence, TargetVerified: true, SoFar: sofar, ProductionRaise: raise, SafetyReplay: raise, TTL: dome.StepTTL(s)})
		if !d.Automatic {
			why := "it is not approved beforehand"
			if len(d.Reasons) > 0 {
				why = d.Reasons[len(d.Reasons)-1]
			}
			return "", fmt.Errorf("step %d needs a person: %s", i+1, why)
		}
		if spec, ok := dome.Spec(s.Action); ok && spec.Limit != "" {
			sofar[spec.Limit]++
		}
		todo = append(todo, dome.Request{Adapter: s.Adapter, Decision: d, Live: true, Action: dome.Action{Kind: s.Action, Target: target, TTL: d.TTL, Params: s.Params, Reason: b.Title()},
			Approval: &dome.Approval{By: p.Raise.ApprovedBy, Reason: "Plan " + p.Name + ", approved beforehand: " + p.Raise.Reason}})
	}
	var said []string
	for _, q := range todo {
		rec, err := r.Exec.Run(ctx, q)
		if err != nil {
			return strings.Join(said, " "), err
		}
		spec, _ := dome.Spec(q.Action.Kind)
		said = append(said, spec.Title+": "+strings.ToLower(dome.StateText(rec.State))+".")
	}
	return strings.Join(said, " "), nil
}

// Isolate takes a computer off the network after a person agreed.
func (r *Responder) Isolate(ctx context.Context, b *Burst, by string) (string, error) {
	if b.Device == "" {
		return "", errors.New("the device ID of this computer in CrowdStrike is not set, so Kestiro cannot cut it off")
	}
	d := dome.Decide(dome.DecisionInput{Kind: "isolate_host", Requested: dome.AskFirst, TargetVerified: true, Confidence: 0.95})
	rec, err := r.Exec.Run(ctx, dome.Request{Adapter: "crowdstrike", Decision: d, Live: true, Action: dome.Action{Kind: "isolate_host", Target: b.Device, Reason: b.Title()}, Approval: &dome.Approval{By: by, Reason: b.Title()}})
	if err != nil {
		return "", err
	}
	if rec.State != dome.StateActive {
		return "", errors.New("CrowdStrike took the order, but does not say that the computer is cut off. Look there")
	}
	return "CrowdStrike cut the computer off. Undo: kestiro coverage undo " + rec.ID, nil
}

const cutOffStep = "Cut this computer off"

// follow carries out what a person answered to the question whether to cut
// a computer off, and writes down when nobody answered.
func (e *Engine) follow(ctx context.Context, it Item) error {
	if e.Approvals == nil || it.Last == nil || it.Last.Status != StatusAttention {
		return nil
	}
	s := e.stateOf(it)
	b, run := s.burst, s.run
	if b == nil || run == nil {
		b, run = &Burst{}, it.Last
		if json.Unmarshal(it.Last.Result, b) != nil {
			return nil
		}
	}
	if b.Approval == "" || b.Answered {
		return nil
	}
	rec, err := e.Approvals.Get(ctx, b.Approval)
	if err != nil || rec.Status == approvals.StatusPending {
		return err
	}
	b.Answered = true
	if !rec.Approved() {
		if rec.Status == approvals.StatusDenied {
			b.step(e.now(), cutOffStep, "done", "A person decided against it: "+orElse(rec.DecidedBy, "no name")+".")
		} else {
			b.step(e.now(), cutOffStep, "failed", "Nobody answered in time, so nothing was done.")
		}
		return e.saveFollowed(ctx, run, b)
	}
	if rec, err = e.Approvals.Consume(ctx, rec.ID, approvals.ActionDigest("isolate_host", b.Host, b.Session)); err != nil {
		b.step(e.now(), cutOffStep, "failed", plain(err))
		return e.saveFollowed(ctx, run, b)
	}
	said, err := "", errors.New("no security product is connected that can cut a computer off")
	if e.Isolate != nil {
		said, err = e.Isolate(ctx, b, rec.DecidedBy)
	}
	if err != nil {
		b.step(e.now(), cutOffStep, "failed", sentence(err)+" Take "+b.Host+" off the network by hand: pull the cable and turn Wi-Fi off, but leave it running.")
	} else {
		b.step(e.now(), cutOffStep, "done", said)
	}
	return e.saveFollowed(ctx, run, b)
}

func (e *Engine) saveFollowed(ctx context.Context, run *Run, b *Burst) error {
	run.FinishedAt = time.Time{}
	return e.saveRun(context.WithoutCancel(ctx), run, b)
}
