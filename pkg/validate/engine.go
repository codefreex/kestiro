// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
)

// LayerNow is one protection layer as it is set and running.
type LayerNow struct {
	ID      shield.Layer
	Name    string
	Mode    shield.Mode
	Running []string // what runs, in a person's words
}

// Engine makes plans and runs them.
type Engine struct {
	DB *store.DB
	// Home is the Kestiro folder. Temporary files and results live in
	// Home/protection-tests.
	Home     string
	UserHome string
	Registry *assets.Registry
	Findings *findings.Store
	// Signer opens the key that signs results.
	Signer func() (*evidence.Signer, error)
	Kill   *killswitch.Switch
	// Guard holds the locations of Guard's files.
	Guard guard.Paths
	// Layers reads the protection layers.
	Layers func(ctx context.Context) ([]LayerNow, error)
	// Lower sets one layer to record only, because the events with these
	// ids were wrong alarms. With try it only says what would change.
	Lower func(ctx context.Context, id shield.Layer, events []string, try bool) (Lowered, error)
	// Packages is the address of the package firewall.
	Packages string
	Version  string
	Actor    string
	// Tell sends an alert to the people who want it (optional).
	Tell func(ctx context.Context, key string, e notify.Event) error
	Now  func() time.Time
	// Wait is how long a protection may take to notice a test.
	Wait time.Duration
	// OnResult is called after every test (optional).
	OnResult func(Result)

	busy sync.Mutex
	// marks makes counting a wrong alarm and acting on the limit one step.
	marks sync.Mutex
}

// PlanValid is how long a plan can be run after a person saw it.
const PlanValid = 30 * time.Minute

// maxRun bounds one run.
const maxRun = 15 * time.Minute

const thisComputer = "This computer"

// DefaultPackages is where the package firewall listens unless told
// otherwise.
const DefaultPackages = "http://127.0.0.1:8792"

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) wait() time.Duration {
	if e.Wait > 0 {
		return e.Wait
	}
	return 6 * time.Second
}

func (e *Engine) dir() string { return filepath.Join(e.Home, "protection-tests") }

func refusef(format string, a ...any) error { return core.Refused(format, a...) }

// Options say which tests to run and on what.
type Options struct {
	// Tests are test or area ids; empty means every test that can run here.
	Tests []string `json:"tests,omitempty"`
	// Web is the address of your app, or of the protection in front of it.
	// A query field at the end ("/search?q=") receives the test text.
	Web string `json:"web,omitempty"`
	// WebArea says which protection should notice the web tests: edge
	// (default) or app.
	WebArea string `json:"web_area,omitempty"`
	// Production confirms that the address is a system in use.
	Production bool `json:"production,omitempty"`
	// Destination is an address of your own that this computer must not
	// be able to reach.
	Destination string `json:"destination,omitempty"`
	// Controls are other security tools whose logs are read.
	Controls []string `json:"controls,omitempty"`
}

// Step is one test of a plan.
type Step struct {
	Test
	Will   bool   `json:"will_run"`
	WhyNot string `json:"why_not,omitempty"`
	// Target is what the test is run on.
	Target  string `json:"target"`
	AssetID string `json:"asset_id,omitempty"`
	// Expect is what should happen: stopped, noticed or let_through.
	Expect string `json:"expect"`
	// ExpectText says it in words.
	ExpectText string `json:"expect_text"`
	// Control is the other security tool that should notice the test.
	Control string `json:"control,omitempty"`
	// Mode is how the protection is set now.
	Mode string `json:"mode,omitempty"`
}

// Plan is what will happen, shown before anything does.
type Plan struct {
	ID        string    `json:"id"`
	MadeAt    time.Time `json:"made_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Options   Options   `json:"options"`
	Steps     []Step    `json:"steps"`
	// Notes hold for every test.
	Notes []string `json:"notes"`
}

// WillRun counts the tests that will run.
func (p *Plan) WillRun() int {
	n := 0
	for _, s := range p.Steps {
		if s.Will {
			n++
		}
	}
	return n
}

// Outcomes of a test.
const (
	Stopped     = "stopped"
	Noticed     = "noticed"
	Missed      = "missed"
	NotRunning  = "not_running"
	SwitchedOff = "switched_off"
	LetThrough  = "let_through"
	WrongAlarm  = "wrong_alarm"
	Skipped     = "skipped"
	Ended       = "ended"
	Broken      = "broken"
)

// OutcomeLabel is the customer-facing name of an outcome.
func OutcomeLabel(s string) string {
	switch s {
	case Stopped:
		return "Stopped"
	case Noticed:
		return "Noticed"
	case Missed:
		return "Missed"
	case NotRunning:
		return "Protection not running"
	case SwitchedOff:
		return "Protection is off"
	case LetThrough:
		return "Let through"
	case WrongAlarm:
		return "Wrong alarm"
	case Skipped:
		return "Not run"
	case Ended:
		return "Ended early"
	case Broken:
		return "Could not be tested"
	}
	return s
}

// label names the outcome. A test that did not go as it should must not read
// like one that did.
func (r *Result) label() string {
	if r.Counts && !r.Good {
		switch r.Outcome {
		case Stopped:
			return "Stopped too late"
		case Noticed:
			return "Noticed, not stopped"
		}
	}
	return OutcomeLabel(r.Outcome)
}

// Result is the outcome of one test.
type Result struct {
	ID         string      `json:"id"`
	Test       string      `json:"test"`
	Title      string      `json:"title"`
	Techniques []Technique `json:"techniques"`
	Target     string      `json:"target"`
	AssetID    string      `json:"asset_id,omitempty"`
	Marker     string      `json:"marker,omitempty"`
	Normal     bool        `json:"normal"`
	Expected   string      `json:"expected"`
	Area       string      `json:"expected_layer"`
	AreaName   string      `json:"expected_layer_name"`
	Seen       string      `json:"observed_layer,omitempty"`
	SeenName   string      `json:"observed_layer_name,omitempty"`
	Outcome    string      `json:"result"`
	Label      string      `json:"result_label"`
	// Good says that the protection did what it is set to do.
	Good bool `json:"good"`
	// Counts says that the outcome is a fact about the protection, not a
	// test that did not happen.
	Counts    bool      `json:"counts"`
	Why       string    `json:"why"`
	Fix       string    `json:"fix,omitempty"`
	StartedAt time.Time `json:"started_at"`
	TookMS    int64     `json:"took_ms"`
	// NoticedMS is how long the protection needed.
	NoticedMS int64    `json:"noticed_ms,omitempty"`
	Events    []string `json:"events,omitempty"`
	Finding   string   `json:"finding,omitempty"`
	CleanedUp bool     `json:"cleaned_up"`
	Left      string   `json:"left_behind,omitempty"`
}

// States of a run.
const (
	RunGoing  = "running"
	RunDone   = "finished"
	RunEnded  = "ended"
	RunBroken = "broken"
)

// Run is one run of a plan.
type Run struct {
	ID         string     `json:"id"`
	PlanID     string     `json:"plan_id"`
	ScheduleID string     `json:"schedule_id,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	State      string     `json:"state"`
	By         string     `json:"started_by"`
	Computer   string     `json:"computer"`
	Results    []Result   `json:"results"`
	Good       int        `json:"good"`
	Bad        int        `json:"bad"`
	NotRun     int        `json:"not_run"`
	Note       string     `json:"note,omitempty"`
	// SignedRef is the folder with the signed result.
	SignedRef string `json:"signed_ref,omitempty"`
	SignedBy  string `json:"signed_by,omitempty"`
}

func newMarker() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return MarkerPrefix + hex.EncodeToString(b)
}

// ErrStopped is returned while Stop agents is on.
var ErrStopped = refusef("Stop agents is on, so no protection test runs. Let the agents go on first")

// errBusy is returned while this program runs other tests.
var errBusy = refusef("another protection test is running. Wait until it is finished")

func (e *Engine) stopped() bool {
	if e.Kill == nil {
		return false
	}
	_, on := e.Kill.Stopped("", "")
	return on
}

// Plan says what a run would do. It touches nothing.
func (e *Engine) Plan(ctx context.Context, o Options) (*Plan, error) {
	tests, err := pick(o.Tests)
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	if o.WebArea == "" {
		o.WebArea = string(shield.LayerEdge)
	}
	if o.WebArea != string(shield.LayerEdge) && o.WebArea != string(shield.LayerApp) {
		return nil, core.Usage("the web tests can expect an answer from %q (in front of your app) or %q (inside your app)", shield.LayerEdge, shield.LayerApp)
	}
	layers, err := e.layers(ctx)
	if err != nil {
		return nil, err
	}
	controls, err := e.Controls(ctx)
	if err != nil {
		return nil, err
	}
	byTest := map[string]*Control{}
	for _, want := range o.Controls {
		i := slices.IndexFunc(controls, func(c Control) bool { return c.ID == want || strings.EqualFold(c.Name, want) })
		if i < 0 {
			return nil, core.Usage("there is no security tool called %q (list them with kestiro coverage test tools)", want)
		}
		for _, t := range controls[i].covers() {
			byTest[t] = &controls[i]
		}
	}
	var web, dest *target
	if o.Web != "" {
		if web, err = e.target(ctx, o.Web, o.Production); err != nil {
			return nil, err
		}
	}
	if o.Destination != "" {
		if dest, err = e.target(ctx, o.Destination, o.Production); err != nil {
			return nil, err
		}
	}
	now := e.now().UTC()
	p := &Plan{ID: core.NewID("plan"), MadeAt: now, ExpiresAt: now.Add(PlanValid), Options: o, Notes: []string{
		"Every test carries its own text " + MarkerPrefix + "…, so its traces can be told apart from a real attack.",
		"Your protection may send the alerts it sends for a real attack. That is part of the test.",
		"Tests run one after the other, never more than two requests a second, and end at once when somebody presses Stop agents.",
	}}
	for _, t := range tests {
		s := Step{Test: t, Will: true, Target: thisComputer}
		if t.Needs == NeedsWeb {
			s.Area, s.AreaName = o.WebArea, AreaName(o.WebArea)
		}
		if c := byTest[t.ID]; c != nil {
			s.Control, s.AreaName = c.ID, c.Name
		}
		switch t.Needs {
		case NeedsWeb:
			if web == nil {
				s.Will, s.WhyNot, s.Target = false, "Give the web address of your own app or of the protection in front of it.", ""
			} else {
				s.Target, s.AssetID = web.shown, web.d.Asset.ID
			}
		case NeedsDestination:
			if dest == nil {
				s.Will, s.WhyNot, s.Target = false, "Give an address of your own that this computer must not be able to reach.", ""
			} else {
				s.Target, s.AssetID = dest.shown, dest.d.Asset.ID
			}
		case NeedsLinux:
			if runtime.GOOS != "linux" {
				s.Will, s.WhyNot = false, "The server sensor works on Linux only. Run this test on the server itself."
			}
		case NeedsControl:
			switch {
			case s.Control == "":
				s.Will, s.WhyNot = false, "Add the security tool that should notice it, so that Kestiro can read its log."
			case runtime.GOOS == "windows":
				s.Will, s.WhyNot = false, "This test uses the find program of Linux and macOS."
			}
		}
		e.expect(&s, layers)
		p.Steps = append(p.Steps, s)
	}
	if err := e.savePlan(ctx, p); err != nil {
		return nil, err
	}
	return p, nil
}

func (e *Engine) layers(ctx context.Context) (map[string]LayerNow, error) {
	out := map[string]LayerNow{}
	if e.Layers == nil {
		return out, nil
	}
	ls, err := e.Layers(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the protection layers: %w", err)
	}
	for _, l := range ls {
		out[string(l.ID)] = l
	}
	return out, nil
}

// expect works out what should happen from how the protection is set.
func (e *Engine) expect(s *Step, layers map[string]LayerNow) {
	switch {
	case s.Normal:
		s.Expect, s.ExpectText = LetThrough, "Nothing is stopped or reported, because this is ordinary use."
	case s.Control != "":
		s.Expect, s.ExpectText = Noticed, s.AreaName+" writes it to its log."
	default:
		l, ok := layers[s.Area]
		if !ok {
			s.Expect, s.ExpectText = Stopped, subject(s.Area, s.AreaName)+" works as it should."
			return
		}
		s.Mode = l.Mode.Label()
		switch l.Mode {
		case shield.ModeBlock:
			s.Expect, s.ExpectText = Stopped, subject(s.Area, s.AreaName)+" stops it. It is set to "+s.Mode+"."
		case shield.ModeOff:
			s.Expect, s.ExpectText = Noticed, subject(s.Area, s.AreaName)+" is off, so this will be missed."
		default:
			s.Expect, s.ExpectText = Noticed, subject(s.Area, s.AreaName)+" records it. It is set to "+s.Mode+"."
		}
	}
}

// target is an address of the customer that passed the ownership check.
type target struct {
	d     *assets.Decision
	u     *url.URL
	shown string
}

func (e *Engine) target(ctx context.Context, raw string, production bool) (*target, error) {
	if e.Registry == nil {
		return nil, refusef("the list of your systems cannot be read, so nothing outside this computer is tested")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, core.Usage("give a full web address without a password in it, for example http://127.0.0.1:8088/search?q=")
	}
	opts := []assets.Option{assets.WithRecheck()}
	if production {
		opts = append(opts, assets.WithProductionConfirmed())
	}
	d, err := e.Registry.ScopeCheck(ctx, raw, opts...)
	if err != nil {
		return nil, err
	}
	return &target{d: d, u: u, shown: u.Scheme + "://" + u.Host + u.Path}, nil
}

// Run carries out a plan that a person saw. It returns after the last test,
// or when ctx ends or somebody presses Stop agents; what the tests made is
// removed in every case.
func (e *Engine) Run(ctx context.Context, planID string) (*Run, error) {
	return e.run(ctx, planID, "")
}

// Start runs a plan in the background. done is called with the result.
func (e *Engine) Start(ctx context.Context, planID string, done func(*Run, error)) (*Run, error) {
	r, p, err := e.begin(ctx, planID, "")
	if err != nil {
		return nil, err
	}
	first := *r
	go func() {
		out, err := e.carryOut(ctx, r, p)
		done(out, err)
	}()
	return &first, nil
}

func (e *Engine) run(ctx context.Context, planID, schedule string) (*Run, error) {
	r, p, err := e.begin(ctx, planID, schedule)
	if err != nil {
		return nil, err
	}
	return e.carryOut(ctx, r, p)
}

func (e *Engine) begin(ctx context.Context, planID, schedule string) (*Run, *Plan, error) {
	if e.stopped() {
		return nil, nil, ErrStopped
	}
	if !e.busy.TryLock() {
		return nil, nil, errBusy
	}
	p, err := e.usePlan(ctx, planID)
	if err != nil {
		e.busy.Unlock()
		return nil, nil, err
	}
	host, _ := os.Hostname()
	r := &Run{ID: core.NewID("test"), PlanID: p.ID, ScheduleID: schedule, StartedAt: e.now().UTC(), State: RunGoing, By: e.Actor, Computer: host, Results: []Result{}}
	if err := e.saveRun(ctx, r); err != nil {
		e.busy.Unlock()
		return nil, nil, err
	}
	return r, p, nil
}

func (e *Engine) carryOut(ctx context.Context, r *Run, p *Plan) (*Run, error) {
	defer e.busy.Unlock()
	keep := context.WithoutCancel(ctx)
	ctx, cancel := context.WithTimeoutCause(ctx, maxRun, errors.New("the tests took too long"))
	defer cancel()
	if e.Kill != nil {
		// A stop from another program counts too.
		go e.Kill.Watch(ctx, 0)
		events, end := e.Kill.Subscribe()
		defer end()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case _, ok := <-events:
					if !ok {
						return
					}
					if e.stopped() {
						cancel()
						return
					}
				}
			}
		}()
	}
	var web, dest *target
	var err error
	if p.Options.Web != "" {
		if web, err = e.target(ctx, p.Options.Web, p.Options.Production); err != nil {
			return e.finish(keep, r, RunBroken, "The web address may no longer be tested: "+err.Error())
		}
	}
	if p.Options.Destination != "" {
		if dest, err = e.target(ctx, p.Options.Destination, p.Options.Production); err != nil {
			return e.finish(keep, r, RunBroken, "The address may no longer be tested: "+err.Error())
		}
	}
	before := map[string]bool{}
	open, err := e.liveAttacks(keep)
	if err != nil {
		return e.finish(keep, r, RunBroken, "Your findings cannot be read: "+err.Error())
	}
	for _, f := range open {
		before[f.UID] = true
	}
	state, note := RunDone, ""
	for i := range p.Steps {
		s := &p.Steps[i]
		res := Result{ID: core.NewID("res"), Test: s.ID, Title: s.Title, Techniques: s.Techniques, Target: s.Target, AssetID: s.AssetID, Normal: s.Normal,
			Expected: s.Expect, Area: s.Area, AreaName: s.AreaName, StartedAt: e.now().UTC(), CleanedUp: true}
		switch {
		case !s.Will:
			res.Outcome, res.Why = Skipped, s.WhyNot
		case ctx.Err() != nil:
			res.Outcome, res.Why = Ended, "The run was ended before this test."
		default:
			e.test(ctx, &res, s, web, dest)
		}
		if ctx.Err() != nil && state == RunDone {
			state, note = RunEnded, "The run was ended before all tests were done. What the tests made was removed."
			if e.stopped() {
				note = "Stop agents ended this run. What the tests made was removed."
			}
		}
		res.Label = res.label()
		if err := e.report(keep, r, s, s.Control != "" || slices.Contains(p.Options.Tests, s.ID), &res); err != nil {
			res.Why += " (The outcome could not be added to your findings: " + err.Error() + ")"
		}
		r.Results = append(r.Results, res)
		switch {
		case !res.Counts:
			r.NotRun++
		case res.Good:
			r.Good++
		default:
			r.Bad++
		}
		if err := e.saveRun(keep, r); err != nil {
			return r, err
		}
		if e.OnResult != nil {
			e.OnResult(res)
		}
	}
	if err := e.dropOwnTraces(keep, r, before); err != nil {
		note = strings.TrimSpace(note + " The findings that these tests caused could not be closed: " + err.Error())
	}
	return e.finish(keep, r, state, note)
}

// finish signs and saves the run.
func (e *Engine) finish(ctx context.Context, r *Run, state, note string) (*Run, error) {
	at := e.now().UTC()
	r.State, r.Note, r.FinishedAt = state, note, &at
	if err := e.sign(r); err != nil {
		r.Note = strings.TrimSpace(r.Note + " The result is not signed: " + err.Error())
	}
	if err := e.saveRun(ctx, r); err != nil {
		return r, err
	}
	if r.Bad > 0 && e.Tell != nil {
		var names []string
		for _, x := range r.Results {
			if x.Counts && !x.Good {
				names = append(names, x.Title+": "+strings.ToLower(x.Label))
			}
		}
		key := "protection-test:" + r.ID
		if r.ScheduleID != "" {
			key = "protection-scheduled-test:" + r.ID
		}
		_ = e.Tell(ctx, key, notify.Event{ID: r.ID, Type: notify.EventControlUnhealthy, Time: at, Severity: core.SevHigh,
			Title: fmt.Sprintf("%d of %d protection tests did not go as they should", r.Bad, r.Bad+r.Good), Summary: strings.Join(names, "\n"), Link: "/protection-tests/" + r.ID})
	}
	return r, nil
}

// ResultFile holds a run inside its signed folder.
const ResultFile = "protection-test.json"

func (e *Engine) sign(r *Run) error {
	if e.Signer == nil {
		return errors.New("there is no signing key")
	}
	s, err := e.Signer()
	if err != nil {
		return err
	}
	dir := filepath.Join(e.dir(), "results", r.StartedAt.Format("20060102T150405Z")+"-"+r.ID[len(r.ID)-8:])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	r.SignedRef, r.SignedBy = dir, s.KeyID()
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ResultFile), append(b, '\n'), 0o600); err != nil {
		return err
	}
	_, err = evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: e.Version, Kind: "protection-test",
		Counts: map[string]int{"good": r.Good, "bad": r.Bad, "not_run": r.NotRun}, GeneratedAt: *r.FinishedAt}, s)
	if err != nil {
		r.SignedRef, r.SignedBy = "", ""
	}
	return err
}
