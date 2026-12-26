// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
)

// ReplayWindow is how far back a safety replay looks by default (EID-016).
const ReplayWindow = 30 * 24 * time.Hour

// ReplayOptions tune a safety replay.
type ReplayOptions struct {
	Now   time.Time
	Since time.Time // default Now - 30 days
	// CriticalSystems are targets declared as critical systems.
	CriticalSystems []string
	// Verified reports whether a target is a verified asset (nil: all are).
	Verified func(target string) bool
	Limits   map[string]int
	// AssumeRaise simulates production as if the owner allowed the
	// playbook above Ask first: what the raise would do, before deciding.
	AssumeRaise bool
}

// ReplayAction is what one step would have done for one event.
type ReplayAction struct {
	EventTime   time.Time `json:"event_time"`
	EventType   string    `json:"event_type"`
	EventLabel  string    `json:"event_label,omitempty"`
	Step        int       `json:"step"`
	Action      string    `json:"action"`
	Adapter     string    `json:"adapter"`
	Target      string    `json:"target,omitempty"`
	Requested   Level     `json:"requested"`
	Effective   Level     `json:"effective"`
	Outcome     string    `json:"outcome"`
	FalseAction bool      `json:"false_action"`
	Reasons     []string  `json:"reasons,omitempty"`
}

// ReplayReport is the signed result an owner reviews before a playbook may
// act above Ask first.
type ReplayReport struct {
	Format          string         `json:"format"`
	Playbook        string         `json:"playbook"`
	PlaybookSHA256  string         `json:"playbook_sha256"` // the exact playbook replayed (without its raise block)
	PlaybookLevel   Level          `json:"playbook_level"`
	AssumedRaise    bool           `json:"assumed_production_raise"`
	Environment     string         `json:"environment"`
	From            time.Time      `json:"from"`
	To              time.Time      `json:"to"`
	Events          int            `json:"events_in_window"`
	Triggered       int            `json:"events_that_trigger"`
	Actions         []ReplayAction `json:"actions"`
	Automatic       int            `json:"would_act_automatically"`
	AskFirst        int            `json:"would_ask_a_person"`
	SuggestOnly     int            `json:"would_only_suggest"`
	Skipped         int            `json:"skipped"`
	FalseActions    int            `json:"false_actions"`
	ImpactLimitHits int            `json:"impact_limit_hits"`
	VendorCalls     int            `json:"vendor_calls"` // always 0: a replay never contacts a vendor
	GeneratedAt     time.Time      `json:"generated_at"`
	ToolVersion     string         `json:"tool_version"`
}

const replayFormat = "https://kestiro.io/safety-replay/v1"

// Replay simulates the playbook against past events. It only runs the
// decision engine; no adapter is created and nothing leaves the machine.
func Replay(p *Playbook, events []Event, o ReplayOptions) *ReplayReport {
	now := o.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	since := o.Since
	if since.IsZero() {
		since = now.Add(-ReplayWindow)
	}
	env := strings.ToLower(p.Env)
	if env == "" {
		env = "production"
	}
	lvl, _ := ParseLevel(p.Level)
	raise := p.Raise != nil || o.AssumeRaise
	rep := &ReplayReport{Format: replayFormat, Playbook: p.Name, PlaybookSHA256: p.ContentHash(), PlaybookLevel: lvl, AssumedRaise: raise,
		Environment: env, From: since, To: now, GeneratedAt: now, ToolVersion: core.Version}
	critical := map[string]bool{}
	for _, c := range o.CriticalSystems {
		critical[strings.ToLower(c)] = true
	}
	counts := map[string]map[string]int{} // incident -> unit -> automatic actions
	for i, e := range events {
		if e.Time.Before(since) || e.Time.After(now) {
			continue
		}
		rep.Events++
		if !p.Matches(e) {
			continue
		}
		rep.Triggered++
		inc := e.Data["incident"]
		if inc == "" {
			inc = fmt.Sprintf("event-%d", i)
		}
		if counts[inc] == nil {
			counts[inc] = map[string]int{}
		}
		for si, s := range p.Steps {
			ra := ReplayAction{EventTime: e.Time, EventType: e.Type, EventLabel: e.Label, Step: si + 1, Action: s.Action, Adapter: s.Adapter, Requested: p.StepLevel(s)}
			target, err := ResolveTarget(s.Target, e)
			if err != nil {
				ra.Outcome = "skipped: " + err.Error()
				rep.Skipped++
				rep.Actions = append(rep.Actions, ra)
				continue
			}
			ra.Target = target
			verified := true
			if o.Verified != nil {
				verified = o.Verified(target)
			}
			d := Decide(DecisionInput{Kind: s.Action, Requested: ra.Requested, Env: env, CriticalSys: critical[strings.ToLower(target)],
				PreApproved: p.IsPreApproved(target), Confidence: e.Confidence, TargetVerified: verified, SoFar: counts[inc],
				Limits: o.Limits, ProductionRaise: raise, SafetyReplay: raise, TTL: StepTTL(s)})
			ra.Effective, ra.Reasons = d.Effective, d.Reasons
			for _, r := range d.Reasons {
				if strings.HasPrefix(r, "Impact limit reached") {
					rep.ImpactLimitHits++
				}
			}
			switch {
			case d.Refused != "":
				ra.Outcome = "skipped: " + d.Refused
				rep.Skipped++
			case d.Automatic:
				ra.Outcome = "would act automatically"
				rep.Automatic++
				if spec, ok := Spec(s.Action); ok && spec.Limit != "" {
					counts[inc][spec.Limit]++
				}
				if strings.EqualFold(e.Label, "benign") {
					ra.FalseAction = true
					rep.FalseActions++
				}
			case d.Effective == AskFirst:
				ra.Outcome = "would ask a person"
				rep.AskFirst++
			default:
				ra.Outcome = "would only suggest"
				rep.SuggestOnly++
			}
			rep.Actions = append(rep.Actions, ra)
		}
	}
	return rep
}

// Markdown renders the replay for the owner's review.
func (r *ReplayReport) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Safety replay: %s\n\n", r.Playbook)
	fmt.Fprintf(&b, "Simulated against events from %s to %s. No vendor was contacted.\n\n", r.From.Format("2 Jan 2006"), r.To.Format("2 Jan 2006"))
	fmt.Fprintf(&b, "| | |\n| --- | --- |\n| Automation level asked for | %s |\n| Environment | %s |\n| Events in window | %d |\n| Events that start the playbook | %d |\n| Would act automatically | %d |\n| Would ask a person | %d |\n| Would only suggest | %d |\n| Skipped | %d |\n| False actions (benign events acted on) | %d |\n| Impact limit reached | %d times |\n\n",
		r.PlaybookLevel.Text(), r.Environment, r.Events, r.Triggered, r.Automatic, r.AskFirst, r.SuggestOnly, r.Skipped, r.FalseActions, r.ImpactLimitHits)
	if len(r.Actions) > 0 {
		b.WriteString("| Time | Event | Step | Action | Target | Outcome |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, a := range r.Actions {
			outcome := a.Outcome
			if a.FalseAction {
				outcome += " (false action)"
			}
			fmt.Fprintf(&b, "| %s | %s | %d | %s | %s | %s |\n", a.EventTime.UTC().Format("2006-01-02 15:04"), a.EventType, a.Step, a.Action, a.Target, outcome)
		}
	}
	return b.String()
}

// SignReplay writes the report to dir (new or empty) and signs it.
func SignReplay(dir string, r *ReplayReport, s *evidence.Signer) error {
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return core.Usage("%s is not empty; choose a new folder for the safety replay", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "replay.json"), b, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "replay.md"), []byte(r.Markdown()), 0o600); err != nil {
		return err
	}
	_, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: "safety-replay",
		Counts: map[string]int{"automatic": r.Automatic, "ask_first": r.AskFirst, "false_actions": r.FalseActions, "vendor_calls": r.VendorCalls}}, s)
	return err
}

// CheckRaise verifies the signed safety replay that a raise points at, as
// of now. See CheckRaiseAt.
func CheckRaise(p *Playbook, trusted []ed25519.PublicKey) error {
	return CheckRaiseAt(p, trusted, time.Now().UTC())
}

// CheckRaiseAt verifies the signed safety replay that a raise points at: it
// must be a valid signed replay of this exact playbook, cover at least 30
// days that hold events, be no older than 30 days at now (the replay is of
// "the last 30 days"), and show no false actions (EID-016). A playbook
// without a raise block returns nil and stays at Ask first or below.
func CheckRaiseAt(p *Playbook, trusted []ed25519.PublicKey, now time.Time) error {
	if p.Raise == nil {
		return nil
	}
	dir := p.Raise.ReplayReport
	if p.Source != "" && !filepath.IsAbs(dir) {
		dir = filepath.Join(filepath.Dir(p.Source), dir)
	}
	rep := evidence.Verify(dir, trusted)
	if rep.Result != evidence.Valid || rep.Statement == nil || rep.Statement.Predicate.Kind != "safety-replay" {
		return core.Refused("playbook %s may not act above Ask first: its safety replay is missing, altered or not signed by a trusted key (%s)", p.Name, strings.Join(rep.Reasons, "; "))
	}
	var r ReplayReport
	b, err := os.ReadFile(filepath.Join(dir, "replay.json"))
	if err != nil || json.Unmarshal(b, &r) != nil {
		return core.Refused("playbook %s: the safety replay report cannot be read", p.Name)
	}
	if r.Playbook != p.Name {
		return core.Refused("playbook %s: the safety replay is for %s", p.Name, r.Playbook)
	}
	// The replay must be of this exact playbook, in its environment, with
	// the raise simulated; otherwise its count of false actions says
	// nothing about what the raised playbook would do.
	if r.PlaybookSHA256 == "" || r.PlaybookSHA256 != p.ContentHash() {
		return core.Refused("playbook %s changed after its safety replay (or the replay does not say which version it tested); run kestiro coverage simulate again", p.Name)
	}
	env := strings.ToLower(p.Env)
	if env == "" {
		env = "production"
	}
	if r.Environment != env {
		return core.Refused("playbook %s: the safety replay was run for %s, not %s", p.Name, r.Environment, env)
	}
	if !r.AssumedRaise {
		return core.Refused("playbook %s: the safety replay did not simulate acting above Ask first, so it cannot support the raise", p.Name)
	}
	if r.To.Sub(r.From) < ReplayWindow-time.Hour {
		return core.Refused("playbook %s: the safety replay covers less than 30 days", p.Name)
	}
	if r.Events == 0 {
		return core.Refused("playbook %s: the safety replay had no events in its 30 days, so it shows nothing; replay it against your real event history", p.Name)
	}
	if !now.IsZero() && now.Sub(r.To) > ReplayWindow {
		return core.Refused("playbook %s: the safety replay ended on %s, more than 30 days ago; run kestiro coverage simulate again", p.Name, r.To.Format("2 Jan 2006"))
	}
	if r.FalseActions > 0 {
		return core.Refused("playbook %s: the safety replay shows %d false actions; fix the playbook and replay again", p.Name, r.FalseActions)
	}
	return nil
}
