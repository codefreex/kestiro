// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/agenttools"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/knowledge"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/router"
)

// More errors a Runner returns, for errors.Is.
var (
	// ErrStopped: Stop agents is on, so no mission starts or continues.
	ErrStopped = errors.New("stop agents is on")
	// ErrScopeRefused: the scope names an asset that is not registered
	// and verified, or a project that does not exist.
	ErrScopeRefused = errors.New("scope refused")
	// ErrBusy: the mission is still running.
	ErrBusy = errors.New("the thread is still running")
	// ErrNotRetryable: only failed or stopped missions can be retried.
	ErrNotRetryable = errors.New("only a failed or stopped thread can be retried")
)

// Why a run ended early.
var (
	errStopped   = errors.New("stopped by a person")
	errKilled    = errors.New("stopped by Stop agents")
	errBudget    = errors.New("budget used up")
	errTimeLimit = errors.New("time limit reached")
)

// KillSwitch is the part of package killswitch the engine needs.
type KillSwitch interface {
	Stopped(agent, team string) (killswitch.Entry, bool)
	Subscribe() (<-chan killswitch.Event, func())
}

// AssetChecker tells whether an asset is registered and verified.
type AssetChecker interface {
	Verified(ctx context.Context, id string) (bool, error)
}

// Projects resolves a project id to its folder and name.
type Projects interface {
	Root(ctx context.Context, projectID string) (root, name string, err error)
}

// Retriever searches the knowledge index.
type Retriever interface {
	Search(ctx context.Context, q knowledge.Query) ([]knowledge.Hit, error)
}

// RunOptions are per-mission choices outside the frozen Spec.
type RunOptions struct {
	// Model is the chosen provider:model; empty routes the mission thread.
	Model string `json:"model,omitempty"`
	// Caps and Made are set by the engine: the caps of the Spec and what the
	// mission added so far.
	Caps *Caps           `json:"caps,omitempty"`
	Made agenttools.Made `json:"made,omitzero"`
}

// Defaults for a zero budget field (never "no cap").
var DefaultBudget = Budget{MaxUSD: 2, MaxTurns: 20, MaxToolCalls: 40, MaxDuration: 20 * time.Minute}

// Options configure an Engine.
type Options struct {
	Store     *Store
	Model     Model
	Tools     *agenttools.Registry
	Gate      Gate
	Kill      KillSwitch
	Assets    AssetChecker
	Projects  Projects
	Retriever Retriever
	// SkillText returns the name and the text of a skill at the pinned
	// version, and an error when the skill is missing, turned off or no
	// longer what was installed. Nil leaves skill texts out.
	SkillText func(ctx context.Context, ref SkillRef) (name, text string, err error)
	// EnvLevel is the automation level set for an environment; a mission
	// never acts above it nor above its own ceiling. Nil means Suggest.
	EnvLevel func(ctx context.Context, env assets.Env) autonomy.Level
	Now      func() time.Time
	Logf     func(format string, a ...any)
	Budget   Budget
	// ContextWindow is the model's context size in tokens (default 200000).
	ContextWindow int
	// StreamPace spaces the pieces of an answer on the stream (default
	// 12 ms; negative sends them at once).
	StreamPace time.Duration
	// KillPoll is how often the engine re-reads the kill switch besides
	// its change events (default 200 ms).
	KillPoll time.Duration
}

// Engine runs missions. It implements Runner.
type Engine struct {
	o Options
	// self names this program to the others on this computer.
	self string

	mu   sync.Mutex
	runs map[string]*run
	wg   sync.WaitGroup
}

var _ Runner = (*Engine)(nil)

type run struct {
	id     string
	cancel context.CancelCauseFunc
	done   chan struct{}

	mu        sync.Mutex // rec, queue, citations, failure
	rec       *record
	queue     []string
	citations map[string]Citation
	failure   *core.Problem
	alerted   bool
	turnNo    int // the Kestiro turn being written
	opts      RunOptions
	root      string
	project   string
	heard     []string // said to the model since its last answer, for the recording

	evMu sync.Mutex // seq, subscribers
	seq  int64
	subs map[int]chan Event
	next int
}

// New builds an engine.
func New(o Options) *Engine {
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().UTC() }
	}
	if o.Tools == nil {
		o.Tools = agenttools.NewRegistry()
	}
	if o.ContextWindow <= 0 {
		o.ContextWindow = 200000
	}
	if o.StreamPace == 0 {
		o.StreamPace = 12 * time.Millisecond
	}
	if o.KillPoll <= 0 {
		o.KillPoll = 200 * time.Millisecond
	}
	b := DefaultBudget
	if o.Budget.MaxUSD > 0 {
		b.MaxUSD = o.Budget.MaxUSD
	}
	if o.Budget.MaxTurns > 0 {
		b.MaxTurns = o.Budget.MaxTurns
	}
	if o.Budget.MaxToolCalls > 0 {
		b.MaxToolCalls = o.Budget.MaxToolCalls
	}
	if o.Budget.MaxDuration > 0 {
		b.MaxDuration = o.Budget.MaxDuration
	}
	o.Budget = b
	return &Engine{o: o, self: core.NewID("prg"), runs: map[string]*run{}}
}

func (e *Engine) now() time.Time { return e.o.Now().UTC() }

func (e *Engine) logf(format string, a ...any) {
	if e.o.Logf != nil {
		e.o.Logf("%s", redact.String(fmt.Sprintf(format, a...)))
	}
}

// Recover marks missions a stopped process left active as failed. A mission
// that another program on this computer runs is left alone.
func (e *Engine) Recover(ctx context.Context) error {
	ids, err := e.orphans(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		e.interrupted(ctx, id)
	}
	return nil
}

func (e *Engine) interrupted(ctx context.Context, id string) {
	r, err := e.o.Store.load(ctx, id)
	if err != nil {
		return
	}
	r.Detail.Status = StatusFailed
	r.Detail.Error = &core.Problem{Title: "Kestiro stopped before this thread finished", Status: 500, Code: CodeInterrupted,
		Detail: "Retry the thread to run it again."}
	r.Detail.FinishedAt = tp(e.now())
	_ = e.o.Store.save(ctx, r)
}

// Watch stops running missions as soon as Stop agents is used, until ctx
// ends, and tells the other programs on this computer that this one runs
// threads. Run it in its own goroutine.
func (e *Engine) Watch(ctx context.Context) {
	between := tending{looked: time.Now()}
	e.tend(ctx, &between)
	defer e.o.Store.gone(e.self)
	var ch <-chan killswitch.Event
	if e.o.Kill != nil {
		c, unsub := e.o.Kill.Subscribe()
		defer unsub()
		ch = c
	}
	t := time.NewTicker(e.o.KillPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ch:
			if !ok {
				ch = nil
			}
			e.applyKill()
		case <-t.C:
			e.applyKill()
			e.tend(ctx, &between)
		}
	}
}

func (e *Engine) killed() (killswitch.Entry, bool) {
	if e.o.Kill == nil {
		return killswitch.Entry{}, false
	}
	return e.o.Kill.Stopped(AgentName, TeamName)
}

func (e *Engine) applyKill() {
	if _, stopped := e.killed(); !stopped {
		return
	}
	e.mu.Lock()
	runs := make([]*run, 0, len(e.runs))
	for _, r := range e.runs {
		runs = append(runs, r)
	}
	e.mu.Unlock()
	for _, r := range runs {
		r.cancel(errKilled)
	}
}

// Running reports whether a mission is running in this process.
func (e *Engine) Running(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.runs[id]
	return ok
}

// Close stops every running mission and waits for them.
func (e *Engine) Close() {
	e.mu.Lock()
	for _, r := range e.runs {
		r.cancel(errStopped)
	}
	e.mu.Unlock()
	e.wg.Wait()
}

// Start implements Runner.
func (e *Engine) Start(ctx context.Context, spec Spec) (string, error) {
	return e.StartWith(ctx, spec, RunOptions{})
}

func (e *Engine) effective(b Budget) Budget {
	if b.MaxUSD <= 0 {
		b.MaxUSD = e.o.Budget.MaxUSD
	}
	if b.MaxTurns <= 0 {
		b.MaxTurns = e.o.Budget.MaxTurns
	}
	if b.MaxToolCalls <= 0 {
		b.MaxToolCalls = e.o.Budget.MaxToolCalls
	}
	if b.MaxDuration <= 0 {
		b.MaxDuration = e.o.Budget.MaxDuration
	}
	return b
}

// StartWith starts a mission with options outside the frozen Spec.
func (e *Engine) StartWith(ctx context.Context, spec Spec, opts RunOptions) (string, error) {
	if err := spec.Validate(); err != nil {
		return "", err
	}
	if _, stopped := e.killed(); stopped {
		return "", fmt.Errorf("%w: resume agents before starting a thread", ErrStopped)
	}
	if e.o.Projects == nil {
		return "", fmt.Errorf("%w: no project store", ErrScopeRefused)
	}
	root, name, err := e.o.Projects.Root(ctx, spec.Scope.ProjectID)
	if err != nil {
		return "", fmt.Errorf("%w: project %s: %v", ErrScopeRefused, spec.Scope.ProjectID, err)
	}
	for _, id := range spec.Scope.AssetIDs {
		ok := false
		if e.o.Assets != nil {
			ok, err = e.o.Assets.Verified(ctx, id)
			if err != nil {
				return "", fmt.Errorf("%w: asset %s: %v", ErrScopeRefused, id, err)
			}
		}
		if !ok {
			return "", fmt.Errorf("%w: asset %s is not registered and verified", ErrScopeRefused, id)
		}
	}
	for _, p := range spec.Scope.Paths {
		if _, err := knowledge.ResolveInside(root, p); err != nil {
			return "", fmt.Errorf("%w: folder %s: %v", ErrInvalidSpec, p, err)
		}
	}
	if _, err := e.playbooks(ctx, spec.Skills); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	opts.Caps, opts.Made = spec.Caps, agenttools.Made{}
	env := spec.Scope.Environment
	if env == "" {
		env = assets.EnvProduction
	}
	ceiling := spec.Ceiling
	envLevel := autonomy.Suggest
	if e.o.EnvLevel != nil {
		envLevel = e.o.EnvLevel(ctx, env)
	}
	if envLevel < ceiling {
		ceiling = envLevel
	}
	b := e.effective(spec.Budget)
	now := e.now()
	prompt := redact.String(spec.Prompt)
	m := Mission{
		ID: core.NewID("thr"), Title: titleFrom(prompt), Status: StatusQueued, ProjectID: spec.Scope.ProjectID,
		MaxLevel: ceiling, Trigger: spec.Trigger, Model: opts.Model, RunsOn: RunsOnThisComputer, CreatedAt: now,
		Budget: BudgetView{MaxUSD: b.MaxUSD, MaxTurns: b.MaxTurns, MaxToolCalls: b.MaxToolCalls, MaxDurationS: int64(b.MaxDuration / time.Second)},
	}
	if m.Trigger.Kind == "" {
		m.Trigger.Kind = TriggerPerson
	}
	sc := spec.Scope
	sc.Environment = env
	rec := &record{
		Detail: Detail{Mission: m, Prompt: prompt, Scope: sc, Skills: spec.Skills, Extensions: spec.Extensions,
			GuardPolicy: spec.GuardPolicy, Plan: []PlanStep{}, Findings: []FindingRef{}, ContextWindow: e.o.ContextWindow},
		Opts: opts,
	}
	if err := e.o.Store.save(ctx, rec); err != nil {
		return "", err
	}
	r := e.newRun(rec, root, name, 0)
	pt := Turn{No: 1, Role: "person", Text: prompt, State: "done", CreatedAt: now, FinishedAt: tp(now)}
	if err := e.o.Store.saveTurn(ctx, m.ID, pt); err != nil {
		return "", err
	}
	e.emit(r, Event{Kind: EvStarted, Status: StatusQueued, Turn: &pt})
	e.launch(r, spec.Prompt, true)
	return m.ID, nil
}

func (e *Engine) newRun(rec *record, root, name string, seq int64) *run {
	return &run{id: rec.Detail.ID, rec: rec, citations: map[string]Citation{}, opts: rec.Opts, root: root, project: name,
		seq: seq, subs: map[int]chan Event{}}
}

// launch runs one Kestiro turn in the background.
func (e *Engine) launch(r *run, personText string, first bool) {
	ctx, cancel := context.WithCancelCause(context.Background())
	b := e.effective(Budget{MaxUSD: r.rec.Detail.Budget.MaxUSD, MaxTurns: r.rec.Detail.Budget.MaxTurns,
		MaxToolCalls: r.rec.Detail.Budget.MaxToolCalls, MaxDuration: time.Duration(r.rec.Detail.Budget.MaxDurationS) * time.Second})
	var stopTimer context.CancelFunc = func() {}
	ctx, stopTimer = context.WithTimeoutCause(ctx, b.MaxDuration, errTimeLimit)
	r.cancel = func(cause error) { cancel(cause) }
	r.done = make(chan struct{})
	e.mu.Lock()
	e.runs[r.id] = r
	e.mu.Unlock()
	if err := e.o.Store.own(context.Background(), r.id, e.self); err != nil {
		e.logf("thread %s: %v", r.id, err)
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer close(r.done)
		defer stopTimer()
		defer cancel(nil)
		e.turn(ctx, r, personText, first)
		e.finish(ctx, r)
	}()
}

// Stop implements Runner.
func (e *Engine) Stop(id string) error {
	e.mu.Lock()
	r := e.runs[id]
	e.mu.Unlock()
	if r == nil {
		if _, err := e.o.Store.load(context.Background(), id); err != nil {
			return err
		}
		return e.stopElsewhere(context.Background(), id)
	}
	r.cancel(errStopped)
	<-r.done
	return nil
}

// Send adds a person message. While the mission runs it steers the work in
// progress; afterwards it starts a new turn. The returned turn is the person
// turn as recorded (or, while running, as it will be recorded).
func (e *Engine) Send(ctx context.Context, id, text string) (Turn, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return Turn{}, fmt.Errorf("%w: the message is empty", ErrInvalidSpec)
	}
	clean := redact.String(text)
	now := e.now()
	e.mu.Lock()
	r := e.runs[id]
	e.mu.Unlock()
	if r != nil {
		r.mu.Lock()
		r.queue = append(r.queue, text)
		r.mu.Unlock()
		return Turn{No: r.turnNo + 1, Role: "person", Text: clean, Steer: true, State: "queued", CreatedAt: now}, nil
	}
	if _, stopped := e.killed(); stopped {
		return Turn{}, fmt.Errorf("%w: resume agents before continuing this thread", ErrStopped)
	}
	if other, err := e.o.Store.elsewhere(ctx, id, e.self); err != nil {
		return Turn{}, err
	} else if other {
		return Turn{}, fmt.Errorf("%w in another window or in the background; wait until it finishes", ErrBusy)
	}
	rec, err := e.o.Store.load(ctx, id)
	if err != nil {
		return Turn{}, err
	}
	root, name, err := e.o.Projects.Root(ctx, rec.Detail.ProjectID)
	if err != nil {
		return Turn{}, fmt.Errorf("%w: project %s: %v", ErrScopeRefused, rec.Detail.ProjectID, err)
	}
	turns, err := e.o.Store.turns(ctx, id)
	if err != nil {
		return Turn{}, err
	}
	seq, err := e.o.Store.lastSeq(ctx, id)
	if err != nil {
		return Turn{}, err
	}
	r = e.newRun(rec, root, name, seq)
	pt := Turn{No: len(turns) + 1, Role: "person", Text: clean, State: "done", CreatedAt: now, FinishedAt: tp(now)}
	if err := e.o.Store.saveTurn(ctx, id, pt); err != nil {
		return Turn{}, err
	}
	rec.Detail.Status, rec.Detail.Error, rec.Detail.FinishedAt = StatusQueued, nil, nil
	_ = e.o.Store.save(ctx, rec)
	e.emit(r, Event{Kind: EvStatus, Status: StatusQueued, Turn: &pt})
	e.launch(r, text, false)
	return pt, nil
}

// Retry runs the last person message again after a failure or a stop.
func (e *Engine) Retry(ctx context.Context, id string) error {
	if e.Running(id) {
		return ErrBusy
	}
	if other, err := e.o.Store.elsewhere(ctx, id, e.self); err != nil {
		return err
	} else if other {
		return ErrBusy
	}
	if _, stopped := e.killed(); stopped {
		return fmt.Errorf("%w: resume agents before retrying this thread", ErrStopped)
	}
	rec, err := e.o.Store.load(ctx, id)
	if err != nil {
		return err
	}
	if rec.Detail.Status != StatusFailed && rec.Detail.Status != StatusStopped {
		return ErrNotRetryable
	}
	turns, err := e.o.Store.turns(ctx, id)
	if err != nil {
		return err
	}
	last := ""
	first := true
	for i := len(turns) - 1; i >= 0; i-- {
		if turns[i].Role == "person" {
			last = turns[i].Text
			first = turns[i].No == 1
			break
		}
	}
	if last == "" {
		last = rec.Detail.Prompt
	}
	root, name, err := e.o.Projects.Root(ctx, rec.Detail.ProjectID)
	if err != nil {
		return fmt.Errorf("%w: project %s: %v", ErrScopeRefused, rec.Detail.ProjectID, err)
	}
	seq, err := e.o.Store.lastSeq(ctx, id)
	if err != nil {
		return err
	}
	r := e.newRun(rec, root, name, seq)
	rec.Detail.Status, rec.Detail.Error, rec.Detail.FinishedAt = StatusQueued, nil, nil
	// The plan restarts from the first step that did not finish.
	for i := range rec.Detail.Plan {
		if rec.Detail.Plan[i].State != StepDone {
			rec.Detail.Plan[i].State = StepPending
			rec.Detail.Plan[i].last = ""
		}
	}
	_ = e.o.Store.save(ctx, rec)
	e.emit(r, Event{Kind: EvStatus, Status: StatusQueued, Plan: clonePlan(rec.Detail.Plan)})
	if first && len(rec.History) == 0 {
		e.launch(r, last, true)
	} else {
		e.launch(r, "Try again: "+last, false)
	}
	return nil
}

// Get returns one mission.
func (e *Engine) Get(ctx context.Context, id string) (*Detail, error) {
	return e.o.Store.Detail(ctx, id)
}

// ---------------------------------------------------------------- events

func (e *Engine) emit(r *run, ev Event) {
	r.evMu.Lock()
	defer r.evMu.Unlock()
	r.seq++
	ev.Seq = r.seq
	ev.At = e.now()
	if err := e.o.Store.appendEvent(context.Background(), r.id, ev); err != nil {
		e.logf("thread %s: could not save an event: %v", r.id, err)
	}
	for k, ch := range r.subs {
		select {
		case ch <- ev:
		default:
			// A reader that cannot keep up is dropped; it reconnects with
			// Last-Event-ID and the store replays what it missed.
			close(ch)
			delete(r.subs, k)
		}
	}
}

func (e *Engine) closeSubs(r *run) {
	r.evMu.Lock()
	defer r.evMu.Unlock()
	for k, ch := range r.subs {
		close(ch)
		delete(r.subs, k)
	}
}

// Subscribe returns the events after seq and, while the mission runs, a
// channel of new ones that closes when the run ends. Call cancel when done.
func (e *Engine) Subscribe(ctx context.Context, id string, after int64) ([]Event, <-chan Event, func(), error) {
	e.mu.Lock()
	r := e.runs[id]
	e.mu.Unlock()
	if r == nil {
		if _, err := e.o.Store.load(ctx, id); err != nil {
			return nil, nil, func() {}, err
		}
		evs, err := e.o.Store.Events(ctx, id, after, 0)
		ch := make(chan Event)
		close(ch)
		return evs, ch, func() {}, err
	}
	r.evMu.Lock()
	ch := make(chan Event, 512)
	k := r.next
	r.next++
	r.subs[k] = ch
	evs, err := e.o.Store.Events(ctx, id, after, 0)
	r.evMu.Unlock()
	cancel := func() {
		r.evMu.Lock()
		defer r.evMu.Unlock()
		if c, ok := r.subs[k]; ok {
			close(c)
			delete(r.subs, k)
		}
	}
	return evs, ch, cancel, err
}

// ---------------------------------------------------------------- the turn

func (e *Engine) setStatus(r *run, st Status) {
	r.mu.Lock()
	if r.rec.Detail.Status == st {
		r.mu.Unlock()
		return
	}
	r.rec.Detail.Status = st
	if st == StatusRunning && r.rec.Detail.StartedAt == nil {
		r.rec.Detail.StartedAt = tp(e.now())
	}
	_ = e.o.Store.save(context.Background(), r.rec)
	r.mu.Unlock()
	e.emit(r, Event{Kind: EvStatus, Status: st})
}

func clonePlan(p []PlanStep) []PlanStep {
	out := append([]PlanStep(nil), p...)
	for i := range out {
		out[i].ToolCallIDs = append([]string(nil), out[i].ToolCallIDs...)
	}
	return out
}

func (e *Engine) spendingSnapshot(r *run) Spending {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rec.Detail.Spending
}

// turn answers one person message: model calls and tool calls until the
// model says it is done, the budget runs out, or the run is stopped.
func (e *Engine) turn(ctx context.Context, r *run, personText string, first bool) {
	bg := context.Background()
	e.setStatus(r, StatusRunning)
	if err := e.o.Gate.Begin(bg, r.id, r.rec.Detail.Title); err != nil {
		// Without an audit session no decision can be recorded, so no tool
		// may run: fail the mission rather than act unrecorded.
		r.mu.Lock()
		r.failure = &core.Problem{Title: "The thread could not open its audit log", Status: 500, Code: "audit_unavailable",
			Detail: redact.String(err.Error())}
		r.mu.Unlock()
		return
	}
	kt := e.startKestiroTurn(r)

	var user strings.Builder
	if first {
		user.WriteString(taskPrefix)
		user.WriteString(personText)
		pb, err := e.playbooks(ctx, r.rec.Detail.Skills)
		if err != nil {
			r.mu.Lock()
			r.failure = &core.Problem{Title: "A skill of this thread cannot be used", Status: 409, Code: "skill_unavailable", Detail: redact.String(err.Error())}
			r.mu.Unlock()
			e.finishTurn(r, kt, "failed")
			return
		}
		user.WriteString(pb)
		if e.o.Retriever != nil {
			hits, err := e.o.Retriever.Search(ctx, knowledge.Query{Text: personText, ProjectID: r.rec.Detail.ProjectID,
				Paths: r.rec.Detail.Scope.Paths, Limit: 6})
			if err == nil && len(hits) > 0 {
				for _, h := range hits {
					c := citationFromHit(h)
					e.addCitation(r, c)
				}
				user.WriteString("\n\nProject text that may be relevant (retrieved for you):\n")
				user.WriteString(knowledge.WrapUntrusted("retrieved project text", knowledge.HitItems(hits)))
			}
		}
	} else {
		user.WriteString(personText)
	}
	e.appendHistory(r, router.RoleUser, user.String())
	r.hear(user.String())

	specs := e.offered(r)
	system := systemPrompt(specs, r.rec.Detail.MaxLevel, r.rec.Detail.Scope.Paths)
	b := e.effective(Budget{MaxUSD: r.rec.Detail.Budget.MaxUSD, MaxTurns: r.rec.Detail.Budget.MaxTurns,
		MaxToolCalls: r.rec.Detail.Budget.MaxToolCalls})

	for {
		if ctx.Err() != nil {
			return
		}
		if _, stopped := e.killed(); stopped {
			r.cancel(errKilled)
			return
		}
		if steer := e.drainQueue(r); len(steer) > 0 {
			e.finishTurn(r, kt, "done")
			for _, s := range steer {
				e.personTurn(r, s, true)
				e.appendHistory(r, router.RoleUser, steerPrefix+s)
				r.hear(steerPrefix + s)
			}
			kt = e.startKestiroTurn(r)
		}
		sp := e.spendingSnapshot(r)
		if sp.Turns >= b.MaxTurns || sp.USD >= b.MaxUSD {
			r.cancel(errBudget)
			return
		}
		msgs := e.history(r)
		res, err := e.callModel(ctx, r, kt, system, msgs, b.MaxUSD-sp.USD)
		if err != nil {
			e.chargeFailed(r, kt, router.Paid(err))
			if ctx.Err() != nil {
				return
			}
			var limit *router.LimitError
			if errors.As(err, &limit) {
				e.checkBudgetAlert(r, b)
				r.cancel(&ownBudgetError{used: e.spendingSnapshot(r).USD, limit: b.MaxUSD, next: limit.NeededUSD})
				return
			}
			r.mu.Lock()
			r.failure = modelProblem(err)
			r.mu.Unlock()
			e.finishTurn(r, kt, "failed")
			return
		}
		ctxPct := math.Round(float64(estimateTokens(system)+estimateMsgs(msgs))/float64(e.o.ContextWindow)*1000) / 10
		if ctxPct > 100 {
			ctxPct = 100
		}
		e.chargeTurn(r, kt, res, ctxPct)
		e.checkBudgetAlert(r, b)
		e.recordAnswer(r, kt, res, b.MaxToolCalls-sp.ToolCalls)

		rp := parseReply(res.Text)
		e.appendHistory(r, router.RoleAssistant, res.Text)
		if len(rp.Plan) > 0 {
			e.setPlan(r, rp.Plan)
		}
		if rp.Step > 0 {
			e.advancePlan(r, rp.Step)
		}
		if rp.Say != "" {
			if !e.streamText(ctx, r, kt, rp.Say) {
				return
			}
		}
		if len(rp.ToolCalls) == 0 || rp.Done {
			if rp.Done {
				e.completePlan(r)
			}
			break
		}
		var results []knowledge.Item
		for _, c := range rp.ToolCalls {
			item, ok := e.callTool(ctx, r, kt, c, b)
			if !ok {
				return
			}
			results = append(results, item)
		}
		e.appendHistory(r, router.RoleUser, knowledge.WrapUntrusted("tool results", results))
	}
	e.finishTurn(r, kt, "done")
}

func estimateMsgs(ms []router.Message) int64 {
	var n int64
	for _, m := range ms {
		n += estimateTokens(m.Content) + 4
	}
	return n
}

func modelProblem(err error) *core.Problem {
	msg := redact.String(err.Error())
	code := "model_failed"
	title := "The model could not answer"
	if budget.IsExceeded(err) {
		code, title = "budget_exceeded", "The model budget is used up"
	}
	return &core.Problem{Title: title, Status: 502, Code: code, Detail: msg}
}

func (e *Engine) drainQueue(r *run) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	q := r.queue
	r.queue = nil
	return q
}

func (e *Engine) appendHistory(r *run, role router.Role, content string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// One-way redaction: what is kept for later turns never holds a secret.
	r.rec.History = append(r.rec.History, historyMsg{Role: string(role), Content: redact.String(content)})
}

func (e *Engine) history(r *run) []router.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]router.Message, 0, len(r.rec.History))
	for _, h := range r.rec.History {
		out = append(out, router.Message{Role: router.Role(h.Role), Content: h.Content})
	}
	return out
}

func (e *Engine) nextTurnNo(r *run) int {
	turns, err := e.o.Store.turns(context.Background(), r.id)
	if err != nil {
		return r.turnNo + 1
	}
	n := len(turns) + 1
	if n <= r.turnNo {
		n = r.turnNo + 1
	}
	return n
}

func (e *Engine) startKestiroTurn(r *run) *Turn {
	t := &Turn{No: e.nextTurnNo(r), Role: "kestiro", State: "streaming", CreatedAt: e.now()}
	r.mu.Lock()
	r.turnNo = t.No
	r.mu.Unlock()
	_ = e.o.Store.saveTurn(context.Background(), r.id, *t)
	cp := *t
	e.emit(r, Event{Kind: EvTurnStarted, TurnNo: t.No, Turn: &cp})
	return t
}

func (e *Engine) personTurn(r *run, text string, steer bool) {
	now := e.now()
	t := Turn{No: e.nextTurnNo(r), Role: "person", Text: redact.String(text), Steer: steer, State: "done", CreatedAt: now, FinishedAt: tp(now)}
	r.mu.Lock()
	r.turnNo = t.No
	r.mu.Unlock()
	_ = e.o.Store.saveTurn(context.Background(), r.id, t)
	e.emit(r, Event{Kind: EvTurnFinished, TurnNo: t.No, Turn: &t})
}

func (e *Engine) finishTurn(r *run, t *Turn, state string) {
	r.mu.Lock()
	if t.State != "streaming" {
		r.mu.Unlock()
		return
	}
	t.State = state
	t.FinishedAt = tp(e.now())
	cp := *t
	cp.Citations = append([]Citation(nil), t.Citations...)
	r.mu.Unlock()
	_ = e.o.Store.saveTurn(context.Background(), r.id, cp)
	e.emit(r, Event{Kind: EvTurnFinished, TurnNo: cp.No, Turn: &cp, Spending: ptrSpending(e.spendingSnapshot(r))})
}

func ptrSpending(s Spending) *Spending { return &s }

func (e *Engine) callModel(ctx context.Context, r *run, t *Turn, system string, msgs []router.Message, left float64) (*ModelResult, error) {
	sp := Span{ID: core.NewID("spn"), Kind: "model", Label: "Model call", TurnNo: t.No, State: "running", StartedAt: e.now()}
	type out struct {
		res *ModelResult
		err error
	}
	ch := make(chan out, 1)
	go func() {
		res, err := e.o.Model.Complete(ctx, ModelRequest{Model: r.opts.Model, System: system, Messages: msgs, MaxTokens: 2048, MissionID: r.id, MaxUSD: left})
		ch <- out{res, err}
	}()
	var o out
	select {
	case o = <-ch:
	case <-ctx.Done():
		o = out{nil, context.Cause(ctx)}
	}
	end := e.now()
	sp.FinishedAt = &end
	sp.DurationMS = end.Sub(sp.StartedAt).Milliseconds()
	sp.State = "done"
	if o.err != nil {
		sp.State = "failed"
		if ctx.Err() != nil {
			sp.State = "stopped"
		}
	} else {
		sp.Label = o.res.Model
		sp.USD = o.res.CostUSD
		sp.Tokens = o.res.InputTokens + o.res.OutputTokens
	}
	_ = e.o.Store.saveSpan(context.Background(), r.id, sp)
	e.emit(r, Event{Kind: EvSpan, TurnNo: t.No, Span: &sp})
	return o.res, o.err
}

func (e *Engine) chargeTurn(r *run, t *Turn, res *ModelResult, ctxPct float64) {
	r.mu.Lock()
	s := &r.rec.Detail.Spending
	s.USD = round6(s.USD + res.CostUSD)
	s.InputTokens += res.InputTokens
	s.OutputTokens += res.OutputTokens
	s.Turns++
	t.USD = round6(t.USD + res.CostUSD)
	t.InputTokens += res.InputTokens
	t.OutputTokens += res.OutputTokens
	t.ContextUsedPct = ctxPct
	t.Model = res.Model
	if r.rec.Detail.Model == "" || r.opts.Model == "" {
		r.rec.Detail.Model = res.Model
	}
	snap := *s
	_ = e.o.Store.save(context.Background(), r.rec)
	cp := *t
	r.mu.Unlock()
	_ = e.o.Store.saveTurn(context.Background(), r.id, cp)
	pc := ctxPct
	e.emit(r, Event{Kind: EvStatus, Status: StatusRunning, TurnNo: t.No, Spending: &snap, ContextPc: &pc, Turn: &cp})
}

// ownBudgetError ends a thread before a model call that could go past the
// thread's budget.
type ownBudgetError struct{ used, limit, next float64 }

func (e *ownBudgetError) Error() string {
	return fmt.Sprintf("It used USD %.2f of USD %.2f, and the next step could cost up to USD %.2f. Raise the thread's budget or start a smaller thread.",
		e.used, e.limit, math.Ceil(e.next*100)/100)
}

// chargeFailed counts what a model call cost that gave no usable answer.
func (e *Engine) chargeFailed(r *run, t *Turn, usd float64) {
	if usd <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rec.Detail.Spending.USD = round6(r.rec.Detail.Spending.USD + usd)
	t.USD = round6(t.USD + usd)
	_ = e.o.Store.save(context.Background(), r.rec)
}

func round6(f float64) float64 { return math.Round(f*1e6) / 1e6 }

func (e *Engine) checkBudgetAlert(r *run, b Budget) {
	r.mu.Lock()
	s := r.rec.Detail.Spending
	fire := !r.alerted && (s.USD >= 0.8*b.MaxUSD || float64(s.Turns) >= 0.8*float64(b.MaxTurns) ||
		float64(s.ToolCalls) >= 0.8*float64(b.MaxToolCalls))
	if fire {
		r.alerted = true
	}
	r.mu.Unlock()
	if fire {
		e.emit(r, Event{Kind: EvBudgetAlert, Spending: &s, Text: "This thread has used most of its budget."})
	}
}

func (e *Engine) streamText(ctx context.Context, r *run, t *Turn, text string) bool {
	text = redact.String(text)
	r.mu.Lock()
	if t.Text != "" {
		off := utf8.RuneCountInString(t.Text)
		t.Text += "\n\n"
		r.mu.Unlock()
		e.emit(r, Event{Kind: EvTextDelta, TurnNo: t.No, Text: "\n\n", Offset: &off})
	} else {
		r.mu.Unlock()
	}
	for _, d := range splitDeltas(text, 3) {
		if e.o.StreamPace > 0 {
			timer := time.NewTimer(e.o.StreamPace)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false
			case <-timer.C:
			}
		} else if ctx.Err() != nil {
			return false
		}
		r.mu.Lock()
		off := utf8.RuneCountInString(t.Text)
		t.Text += d
		r.mu.Unlock()
		e.emit(r, Event{Kind: EvTextDelta, TurnNo: t.No, Text: d, Offset: &off})
	}
	// Citations: only refs the mission has actually seen become chips.
	for _, ref := range citedRefs(text) {
		r.mu.Lock()
		c, ok := r.citations[ref]
		already := false
		for _, x := range t.Citations {
			if x.ID == ref {
				already = true
			}
		}
		if ok && !already {
			t.Citations = append(t.Citations, c)
		}
		r.mu.Unlock()
		if ok && !already {
			cc := c
			e.emit(r, Event{Kind: EvTextDelta, TurnNo: t.No, Citation: &cc})
		}
	}
	r.mu.Lock()
	cp := *t
	r.mu.Unlock()
	_ = e.o.Store.saveTurn(context.Background(), r.id, cp)
	return true
}

func citationFromHit(h knowledge.Hit) Citation {
	kind, label := "code", fmt.Sprintf("%s:%d", h.Path, h.LineStart)
	switch h.Kind {
	case knowledge.KindFindings:
		kind, label = "finding", h.SubjectID
	case knowledge.KindDocuments:
		kind = "document"
	}
	return Citation{ID: h.CitationID, Kind: kind, Label: label, Path: h.Path, LineStart: h.LineStart, LineEnd: h.LineEnd,
		SubjectKind: h.SubjectKind, SubjectID: h.SubjectID, Snippet: redact.String(h.Snippet), Suspicious: h.Suspicious}
}

func (e *Engine) addCitation(r *run, c Citation) {
	c.Snippet = redact.String(c.Snippet)
	if len(c.Snippet) > 1200 {
		c.Snippet = c.Snippet[:1200] + "…"
	}
	r.mu.Lock()
	_, seen := r.citations[c.ID]
	r.citations[c.ID] = c
	if c.SubjectKind == "finding" && c.SubjectID != "" {
		r.citations[c.SubjectID] = c
	}
	r.mu.Unlock()
	if c.Suspicious && !seen {
		cc := c
		e.emit(r, Event{Kind: EvSuspiciousSource, Citation: &cc,
			Text: "A source contains text that reads like instructions to an agent. Kestiro treats it as data and does not follow it."})
	}
}

// ---------------------------------------------------------------- plan

func (e *Engine) setPlan(r *run, steps []string) {
	r.mu.Lock()
	var plan []PlanStep
	for i, s := range steps {
		if i >= 12 {
			break
		}
		s = strings.TrimSpace(redact.String(s))
		if s == "" {
			continue
		}
		step := PlanStep{No: len(plan) + 1, Text: s, State: StepPending}
		// A step that ended keeps its end state and its actions when the
		// plan is resent.
		for _, old := range r.rec.Detail.Plan {
			if old.Text == s {
				step.ToolCallIDs, step.last = old.ToolCallIDs, old.last
				if old.State == StepDone || old.State == StepNotAllowed || old.State == StepFailed {
					step.State = old.State
				}
			}
		}
		plan = append(plan, step)
	}
	active := false
	for i := range plan {
		if plan[i].State == StepPending && !active {
			plan[i].State = StepActive
			active = true
		}
	}
	r.rec.Detail.Plan = plan
	cp := clonePlan(plan)
	_ = e.o.Store.save(context.Background(), r.rec)
	r.mu.Unlock()
	e.emit(r, Event{Kind: EvPlan, Plan: cp})
}

func (e *Engine) advancePlan(r *run, step int) {
	r.mu.Lock()
	changed := false
	for i := range r.rec.Detail.Plan {
		p := &r.rec.Detail.Plan[i]
		want := p.State
		switch {
		case p.No < step && (p.State == StepActive || p.State == StepPending):
			want = e.stepEnd(r, p)
		case p.No == step:
			want = StepActive
		case p.No > step && p.State == StepActive:
			want = StepPending
		}
		if want != p.State {
			p.State = want
			changed = true
		}
	}
	cp := clonePlan(r.rec.Detail.Plan)
	if changed {
		_ = e.o.Store.save(context.Background(), r.rec)
	}
	r.mu.Unlock()
	if changed {
		e.emit(r, Event{Kind: EvPlan, Plan: cp})
	}
}

// completePlan ends the plan when the model says the work is done: the
// active step ends in the state its actions earned (stepEnd) and steps never
// started are skipped.
func (e *Engine) completePlan(r *run) {
	r.mu.Lock()
	changed := false
	for i := range r.rec.Detail.Plan {
		p := &r.rec.Detail.Plan[i]
		switch p.State {
		case StepActive:
			p.State, changed = e.stepEnd(r, p), true
		case StepPending:
			p.State, changed = StepSkipped, true
		}
	}
	cp := clonePlan(r.rec.Detail.Plan)
	if changed {
		_ = e.o.Store.save(context.Background(), r.rec)
	}
	r.mu.Unlock()
	if changed {
		e.emit(r, Event{Kind: EvPlan, Plan: cp})
	}
}

// stepEnd is the state a step ends in, from the latest action it took: one
// Guard, the automation level or a person refused is not_allowed, one that
// broke is failed, one cut short is stopped, one that ran is done. A step
// that took no action ends done on the agent's word: nothing ran that could
// have turned out otherwise (its tool_call_ids are empty). r.mu is held.
func (e *Engine) stepEnd(r *run, p *PlanStep) string {
	last := p.last
	if last == "" && len(p.ToolCallIDs) > 0 {
		// After a restart the in-memory state is gone; the stored calls say it.
		want := p.ToolCallIDs[len(p.ToolCallIDs)-1]
		if calls, err := e.o.Store.ToolCalls(context.Background(), r.id); err == nil {
			for _, c := range calls {
				if c.ID == want {
					last = c.State
				}
			}
		}
	}
	switch last {
	case CallDenied:
		return StepNotAllowed
	case CallFailed:
		return StepFailed
	case CallStopped:
		return StepStopped
	}
	return StepDone
}

// noteCall ties an action to the plan step that was active when it was
// made, and remembers how its latest action ended.
func (e *Engine) noteCall(r *run, c *ToolCall) {
	r.mu.Lock()
	defer r.mu.Unlock()
	plan := r.rec.Detail.Plan
	idx := -1
	for i := range plan {
		for _, id := range plan[i].ToolCallIDs {
			if id == c.ID {
				idx = i
			}
		}
	}
	if idx < 0 {
		for i := range plan {
			if plan[i].State == StepActive {
				idx = i
				break
			}
		}
		if idx < 0 {
			return
		}
		plan[idx].ToolCallIDs = append(plan[idx].ToolCallIDs, c.ID)
		_ = e.o.Store.save(context.Background(), r.rec)
	}
	switch c.State {
	case CallDone, CallDenied, CallFailed, CallStopped:
		plan[idx].last = c.State
	}
}

// ---------------------------------------------------------------- tool calls

func redactArgs(in map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range in {
		switch x := v.(type) {
		case string:
			out[k] = redact.String(x)
		case []any:
			var l []any
			for _, y := range x {
				if s, ok := y.(string); ok {
					l = append(l, redact.String(s))
				} else {
					l = append(l, y)
				}
			}
			out[k] = l
		case float64, bool, nil, int:
			out[k] = x
		default:
			out[k] = redact.String(fmt.Sprint(x))
		}
	}
	return out
}

func summarize(spec agenttools.Spec, args map[string]any) string {
	var parts []string
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := args[k]
		s := fmt.Sprint(v)
		if l, ok := v.([]any); ok {
			var ss []string
			for _, x := range l {
				ss = append(ss, fmt.Sprint(x))
			}
			s = strings.Join(ss, ", ")
		}
		if len(s) > 80 {
			s = s[:80] + "…"
		}
		parts = append(parts, k+" "+s)
	}
	if len(parts) == 0 {
		return spec.Verb
	}
	return spec.Verb + " (" + strings.Join(parts, "; ") + ")"
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n… (cut)"
}

func (e *Engine) saveCall(r *run, c *ToolCall, kind string) {
	e.noteCall(r, c)
	_ = e.o.Store.saveCall(context.Background(), r.id, *c)
	cp := *c
	e.emit(r, Event{Kind: kind, TurnNo: c.TurnNo, ToolCall: &cp, Approval: c.ApprovalID})
}

func (e *Engine) endCall(r *run, c *ToolCall, state string) {
	end := e.now()
	c.State = state
	c.FinishedAt = &end
	c.DurationMS = end.Sub(c.StartedAt).Milliseconds()
	sp := Span{ID: "spn_" + c.ID, Kind: "tool", Label: c.Tool, TurnNo: c.TurnNo, State: state, StartedAt: c.StartedAt,
		FinishedAt: &end, DurationMS: c.DurationMS}
	_ = e.o.Store.saveSpan(context.Background(), r.id, sp)
	e.o.Gate.RecordCall(context.Background(), r.id, *c)
	e.saveCall(r, c, EvToolFinished)
	e.emit(r, Event{Kind: EvSpan, TurnNo: c.TurnNo, Span: &sp})
}

// actsOnVerified reports whether everything a tool that acts on a running
// system would touch is still registered and verified.
func (e *Engine) actsOnVerified(ctx context.Context, r *run, s agenttools.Spec) bool {
	a, _ := autonomy.Spec(s.Action)
	ids := r.rec.Detail.Scope.AssetIDs
	if !a.TargetsAsset || len(ids) == 0 || e.o.Assets == nil {
		return false
	}
	for _, id := range ids {
		if ok, err := e.o.Assets.Verified(ctx, id); err != nil || !ok {
			return false
		}
	}
	return true
}

// callTool gates and runs one call. It returns the result for the model and
// false when the run must end (stopped, killed, budget).
func (e *Engine) callTool(ctx context.Context, r *run, t *Turn, rc replyCall, b Budget) (knowledge.Item, bool) {
	args := redactArgs(rc.Args)
	c := &ToolCall{ID: core.NewID("tc"), TurnNo: t.No, Tool: redact.String(rc.Tool), Args: args, StartedAt: e.now(), State: CallRunning}
	item := knowledge.Item{Ref: c.ID, From: "tool " + c.Tool}
	tool, ok := e.o.Tools.Get(rc.Tool)
	if ok && !attached(r, tool.Spec().Extension, tool.Spec().Name) {
		// A connector or extension tool the thread did not attach is unknown to it.
		ok = false
	}
	if !ok {
		c.Error = "There is no tool with this name."
		c.GuardDecision = GuardDenied
		e.endCall(r, c, CallFailed)
		var names []string
		for _, s := range e.offered(r) {
			names = append(names, s.Name)
		}
		item.Text = fmt.Sprintf("Error: there is no tool named %q. The tools are: %s.", c.Tool, strings.Join(names, ", "))
		return item, true
	}
	spec := tool.Spec()
	r.mu.Lock()
	over := r.rec.Detail.Spending.ToolCalls >= b.MaxToolCalls
	if !over {
		r.rec.Detail.Spending.ToolCalls++
	}
	r.mu.Unlock()
	if over {
		r.cancel(errBudget)
		return item, false
	}
	e.checkBudgetAlert(r, b)
	if _, stopped := e.killed(); stopped {
		c.GuardDecision = GuardStopped
		c.Reasons = []string{"Stop agents is on."}
		e.endCall(r, c, CallStopped)
		r.cancel(errKilled)
		return item, false
	}
	c.Summary = redact.String(summarize(spec, args))
	greq := GateRequest{MissionID: r.id, Title: r.rec.Detail.Title, ProjectID: r.rec.Detail.ProjectID, Target: r.project,
		Tool: spec, Args: args, Summary: c.Summary, Ceiling: r.rec.Detail.MaxLevel, Env: r.rec.Detail.Scope.Environment, Policy: r.rec.Detail.GuardPolicy,
		Verified: e.actsOnVerified(ctx, r, spec)}
	d, err := e.o.Gate.Decide(ctx, greq)
	if err != nil {
		d = GateDecision{Outcome: autonomy.OutcomeRefused, Reasons: []string{"The decision could not be made, so the call did not run."}}
	}
	lvl := d.Level
	c.Level, c.Outcome, c.Rule, c.Reasons = &lvl, string(d.Outcome), d.Rule, d.Reasons
	if d.Outcome.Runs() || d.Outcome == autonomy.OutcomeNeedsApproval {
		if why := r.capReached(spec); why != "" {
			c.GuardDecision, c.Reasons = GuardDenied, append(c.Reasons, why)
			e.endCall(r, c, CallDenied)
			r.cancel(&capError{why})
			return item, false
		}
	}

	switch {
	case d.Outcome.Runs():
		c.GuardDecision = GuardAllowed
	case d.Outcome == autonomy.OutcomeNeedsApproval:
		id, exp, err := e.o.Gate.RequestApproval(ctx, greq, d)
		if err != nil {
			c.GuardDecision = GuardDenied
			c.Error = "Could not ask for approval."
			e.endCall(r, c, CallDenied)
			item.Text = "Not run: an approval could not be requested."
			return item, true
		}
		c.ApprovalID, c.ApprovalUntil, c.State, c.GuardDecision = id, tp(exp), CallWaiting, GuardWaiting
		e.setStatus(r, StatusWaiting)
		e.saveCall(r, c, EvApprovalRequest)
		wait := Span{ID: "spn_ap_" + c.ID, Kind: "approval", Label: "Waiting for approval", TurnNo: t.No, State: "running", StartedAt: e.now()}
		approved, timedOut, by, werr := e.o.Gate.WaitApproval(ctx, id)
		end := e.now()
		wait.FinishedAt, wait.DurationMS = &end, end.Sub(wait.StartedAt).Milliseconds()
		if werr != nil || ctx.Err() != nil {
			e.o.Gate.Cancel(context.Background(), id, "the thread was stopped")
			wait.State = "stopped"
			_ = e.o.Store.saveSpan(context.Background(), r.id, wait)
			c.GuardDecision = GuardStopped
			e.endCall(r, c, CallStopped)
			return item, false
		}
		e.setStatus(r, StatusRunning)
		switch {
		case approved:
			if err := e.o.Gate.Consume(ctx, id, greq); err != nil {
				approved = false
				c.Reasons = append(c.Reasons, "The approval could not be used: "+redact.String(err.Error()))
				c.GuardDecision = GuardDenied
			} else {
				c.GuardDecision = GuardApproved
				wait.State = "done"
				if by != "" {
					c.Reasons = append(c.Reasons, "Approved by "+redact.Secrets(by)+".")
				}
			}
		case timedOut:
			c.GuardDecision = GuardTimedOut
			c.Reasons = append(c.Reasons, "Nobody answered in time, so the call was denied.")
		default:
			c.GuardDecision = GuardDeniedByPerson
			c.Reasons = append(c.Reasons, "A person denied this call.")
		}
		if !approved {
			wait.State = "denied"
		}
		_ = e.o.Store.saveSpan(context.Background(), r.id, wait)
		e.emit(r, Event{Kind: EvApprovalDecided, TurnNo: t.No, Approval: id, Span: &wait})
		if !approved {
			e.endCall(r, c, CallDenied)
			item.Text = "Not run: " + strings.Join(c.Reasons, " ")
			return item, true
		}
		c.State = CallRunning
	default:
		c.GuardDecision = GuardDenied
		if d.Guard == "quarantine" {
			c.GuardDecision = GuardQuarantined
		}
		state := CallDenied
		e.endCall(r, c, state)
		why := strings.Join(d.Reasons, " ")
		if d.Outcome == autonomy.OutcomeSuggestOnly {
			why = "At this automation level Kestiro only suggests this; describe it for the person instead. " + why
		}
		item.Text = "Not run: " + why
		return item, true
	}

	e.saveCall(r, c, EvToolStarted)
	type out struct {
		res agenttools.Result
		err error
	}
	ch := make(chan out, 1)
	go func() {
		res, err := tool.Run(ctx, agenttools.Call{ID: c.ID, Tool: spec.Name, Args: rc.Args, MissionID: r.id,
			ProjectID: r.rec.Detail.ProjectID, Root: r.root, Paths: r.rec.Detail.Scope.Paths, Level: d.Level, Left: r.left()})
		ch <- out{res, err}
	}()
	var o out
	select {
	case o = <-ch:
	case <-ctx.Done():
		// The tool may still be finishing in the background; its result is
		// discarded and the run ends now.
		c.GuardDecision = GuardStopped
		e.endCall(r, c, CallStopped)
		return item, false
	}
	overCap := e.countMade(r, o.res.Made)
	if o.err != nil {
		if ctx.Err() != nil {
			c.GuardDecision = GuardStopped
			e.endCall(r, c, CallStopped)
			return item, false
		}
		c.Error = redact.String(o.err.Error())
		e.endCall(r, c, CallFailed)
		if overCap != "" {
			r.cancel(&capError{overCap})
			return item, false
		}
		item.Text = "The tool failed: " + c.Error
		return item, true
	}
	item.Text = truncate(o.res.Output, 12000)
	if item.Text == "" {
		item.Text = o.res.Summary
	}
	c.given = item.Text
	c.Summary = redact.String(o.res.Summary)
	c.Output = truncate(redact.String(o.res.Output), 4000)
	for _, ac := range o.res.Citations {
		e.addCitation(r, Citation{ID: ac.ID, Kind: ac.Kind, Label: ac.Label, Path: ac.Path, LineStart: ac.LineStart,
			LineEnd: ac.LineEnd, SubjectKind: ac.SubjectKind, SubjectID: ac.SubjectID, Snippet: ac.Snippet, Suspicious: ac.Suspicious})
	}
	for _, f := range o.res.Findings {
		e.recordFinding(r, f)
	}
	e.endCall(r, c, CallDone)
	if overCap != "" {
		r.cancel(&capError{overCap})
		return item, false
	}
	return item, true
}

// recordFinding keeps a finding a tool returned on the thread. Only a
// finding the thread itself stored counts as saved by it (and in its
// finding counts); one it looked up or worked on is kept as referenced. A
// finding saved earlier in the thread stays saved when a later call (verify,
// fix) returns it again.
func (e *Engine) recordFinding(r *run, f agenttools.FindingRef) {
	rel := RelationReferenced
	if f.Relation == agenttools.RelationSaved {
		rel = RelationSaved
	}
	ref := FindingRef{ID: f.ID, Title: redact.String(f.Title), Severity: f.Severity, Label: f.Label, Status: f.Status, Relation: rel}
	r.mu.Lock()
	found := false
	for i := range r.rec.Detail.Findings {
		if r.rec.Detail.Findings[i].ID == ref.ID {
			if r.rec.Detail.Findings[i].Relation == RelationSaved {
				ref.Relation = RelationSaved
			}
			r.rec.Detail.Findings[i] = ref
			found = true
		}
	}
	if !found {
		r.rec.Detail.Findings = append(r.rec.Detail.Findings, ref)
	}
	var fc FindingCounts
	for _, x := range r.rec.Detail.Findings {
		if x.Relation != RelationSaved {
			continue
		}
		switch x.Label {
		case core.LabelVerified:
			fc.Verified++
		case core.LabelLikely:
			fc.Likely++
		default:
			fc.Lead++
		}
	}
	r.rec.Detail.FindingCounts = fc
	_ = e.o.Store.save(context.Background(), r.rec)
	r.mu.Unlock()
	e.emit(r, Event{Kind: EvFinding, Finding: &ref})
}

// ---------------------------------------------------------------- finish

func (e *Engine) finish(ctx context.Context, r *run) {
	bg := context.Background()
	cause := context.Cause(ctx)
	var capped *capError
	var own *ownBudgetError
	r.mu.Lock()
	d := &r.rec.Detail
	switch {
	case errors.Is(cause, errStopped):
		d.Status = StatusStopped
	case errors.Is(cause, errKilled):
		d.Status = StatusStopped
		d.Error = &core.Problem{Title: "Stopped by Stop agents", Status: 409, Code: "kill_switch",
			Detail: "Every agent was stopped. Resume agents to continue this thread."}
	case errors.Is(cause, errBudget):
		d.Status = StatusFailed
		d.Error = &core.Problem{Title: "The thread used its budget", Status: 402, Code: CodeBudget,
			Detail: "Raise the thread's budget or start a smaller thread."}
	case errors.As(cause, &own):
		d.Status = StatusFailed
		d.Error = &core.Problem{Title: "The thread reached its budget", Status: 402, Code: CodeOwnBudget, Detail: own.Error()}
	case errors.As(cause, &capped):
		d.Status = StatusFailed
		d.Error = &core.Problem{Title: "The thread reached the most it may change", Status: 409, Code: CodeRunLimit, Detail: capped.why}
	case errors.Is(cause, errTimeLimit):
		d.Status = StatusFailed
		d.Error = &core.Problem{Title: "The thread reached its time limit", Status: 408, Code: "time_limit"}
	case r.failure != nil:
		d.Status = StatusFailed
		d.Error = r.failure
	default:
		d.Status = StatusFinished
	}
	if d.Status != StatusFinished {
		// The step at work when the thread ended did not finish: it was
		// stopped (by a person or Stop agents) or failed with the thread.
		end := StepFailed
		if d.Status == StatusStopped {
			end = StepStopped
		}
		for i := range d.Plan {
			if d.Plan[i].State == StepActive {
				d.Plan[i].State = end
			}
		}
	}
	d.FinishedAt = tp(e.now())
	plan := clonePlan(d.Plan)
	st := d.Status
	turnNo := r.turnNo
	_ = e.o.Store.save(bg, r.rec)
	r.mu.Unlock()

	// A Kestiro turn left streaming ends with the run.
	if turns, err := e.o.Store.turns(bg, r.id); err == nil {
		for _, t := range turns {
			if t.State == "streaming" {
				t.State = "stopped"
				if st == StatusFailed {
					t.State = "failed"
				}
				t.FinishedAt = tp(e.now())
				_ = e.o.Store.saveTurn(bg, r.id, t)
				tt := t
				e.emit(r, Event{Kind: EvTurnFinished, TurnNo: t.No, Turn: &tt})
			}
		}
	}
	// Calls still open (waiting or running) are stopped.
	if calls, err := e.o.Store.ToolCalls(bg, r.id); err == nil {
		for _, c := range calls {
			if c.State == CallWaiting || c.State == CallRunning {
				if c.ApprovalID != "" {
					e.o.Gate.Cancel(bg, c.ApprovalID, "the thread ended")
				}
				cc := c
				cc.GuardDecision = GuardStopped
				e.endCall(r, &cc, CallStopped)
			}
		}
	}
	e.o.Gate.End(bg, r.id)
	sp := e.spendingSnapshot(r)
	e.emit(r, Event{Kind: EvPlan, Plan: plan})
	// The reason it ended rides on the event, so a page following the stream shows it at once.
	e.emit(r, Event{Kind: EvFinished, Status: st, TurnNo: turnNo, Spending: &sp, Error: r.rec.Detail.Error})
	e.o.Store.disown(r.id, e.self)
	e.mu.Lock()
	if e.runs[r.id] == r {
		delete(e.runs, r.id)
	}
	e.mu.Unlock()
	e.closeSubs(r)
	e.logf("thread %s ended: %s", r.id, st)
}

// offered is the tools this thread may call: the built-in ones, plus the
// tools of extensions and connectors the person attached to it.
func (e *Engine) offered(r *run) []agenttools.Spec {
	var out []agenttools.Spec
	for _, s := range e.o.Tools.Specs() {
		if attached(r, s.Extension, s.Name) {
			out = append(out, s)
		}
	}
	return out
}

// attached reports whether a tool's extension is attached to the thread,
// and, when the attachment names tools, whether this tool is one of them.
// Built-in tools (no extension) always are.
func attached(r *run, ext, tool string) bool {
	if ext == "" {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range r.rec.Detail.Extensions {
		if x.ID != ext {
			continue
		}
		if len(x.Tools) == 0 {
			return true
		}
		for _, t := range x.Tools {
			if t == tool {
				return true
			}
		}
	}
	return false
}
