// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package missions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/agenttools"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// Replay runs a recorded thread again (INT-010). The engine is the real one;
// the model's answers, Guard's decisions, people's answers and the tools'
// results all come from the thread's recording, so no model is asked, no
// tool runs and nothing changes. The same actions must come out.

// ErrNoRecording means the thread has no recorded model answers.
var ErrNoRecording = errors.New("this thread was not recorded with its AI answers, so it cannot be replayed")

// ReplayCall is one action of a thread.
type ReplayCall struct {
	Tool     string         `json:"tool"`
	Args     map[string]any `json:"args,omitempty"`
	Decision string         `json:"decision"`
	State    string         `json:"state"`
}

func (c ReplayCall) same(o ReplayCall) bool {
	return c.Tool == o.Tool && canonicalArgs(c.Args) == canonicalArgs(o.Args) && c.Decision == o.Decision && c.State == o.State
}

// ReplayDifference is an action that came out differently. Recorded or
// Replayed is nil when one side has no such action.
type ReplayDifference struct {
	No       int         `json:"no"`
	Recorded *ReplayCall `json:"recorded,omitempty"`
	Replayed *ReplayCall `json:"replayed,omitempty"`
}

// ReplayReport is what a replay found.
type ReplayReport struct {
	ThreadID    string             `json:"thread_id"`
	Same        bool               `json:"same"`
	Answers     int                `json:"ai_answers"`
	Calls       []ReplayCall       `json:"calls"` // as replayed
	Recorded    int                `json:"recorded_calls"`
	Differences []ReplayDifference `json:"differences"`
}

// modelRecorder is a Gate that also keeps the model's answers.
type modelRecorder interface {
	RecordModel(ctx context.Context, missionID string, a recorder.ModelAnswer)
}

// RecordModel writes a model's answer into the thread's Guard session.
func (g *StandardGate) RecordModel(ctx context.Context, missionID string, a recorder.ModelAnswer) {
	if g.Recorder != nil {
		_ = g.Recorder.AppendModel(ctx, missionID, a)
	}
}

const (
	taskPrefix  = "Task from the person:\n"
	steerPrefix = "The person adds while you work:\n"
)

// hear remembers what the model is told besides tool results, for the
// recording.
func (r *run) hear(text string) { r.heard = append(r.heard, redact.String(text)) }

// recordAnswer keeps the model's answer, masked the same way the engine
// masks the actions it takes from it.
func (e *Engine) recordAnswer(r *run, t *Turn, res *ModelResult, callsLeft int) {
	mr, ok := e.o.Gate.(modelRecorder)
	if !ok {
		return
	}
	mr.RecordModel(context.Background(), r.id, recorder.ModelAnswer{Turn: t.No, Heard: r.heard, Text: maskReply(res.Text), CallsLeft: callsLeft,
		InputTokens: res.InputTokens, OutputTokens: res.OutputTokens, Model: res.Model, CostUSD: res.CostUSD})
	r.heard = nil
}

// maskReply removes secrets from an answer without breaking its form.
func maskReply(text string) string {
	rp := parseReply(text)
	if len(rp.ToolCalls) == 0 && rp.Done && rp.Plan == nil && rp.Say == strings.TrimSpace(text) {
		return redact.String(text) // not in the reply format: a final answer in plain words
	}
	rp.Say = redact.String(rp.Say)
	for i := range rp.Plan {
		rp.Plan[i] = redact.String(rp.Plan[i])
	}
	for i, c := range rp.ToolCalls {
		rp.ToolCalls[i] = replyCall{Tool: redact.String(c.Tool), Args: redactArgs(c.Args)}
	}
	b, err := json.Marshal(rp)
	if err != nil {
		return redact.String(text)
	}
	return string(b)
}

// recordedCall is a finished call as RecordCall wrote it.
type recordedCall struct {
	ReplayCall
	summary, output, failure string
}

func recordedCallOf(rec recorder.Record) recordedCall {
	c := recordedCall{ReplayCall: ReplayCall{Tool: rec.Tool, Decision: rec.Decision}}
	_ = json.Unmarshal(rec.Args, &c.Args)
	var res struct {
		State, Summary, Output, Error string
	}
	_ = json.Unmarshal(rec.Result, &res)
	c.State, c.summary, c.output, c.failure = res.State, res.Summary, res.Output, res.Error
	return c
}

// Replay runs thread id again from its recording in rec.
func Replay(ctx context.Context, rec *recorder.Recorder, id string) (*ReplayReport, error) {
	p := &replayer{}
	if _, err := rec.Replay(ctx, id, func(st recorder.Step) error {
		if a, ok := recorder.ModelAnswerOf(st.Record); ok {
			p.answers = append(p.answers, a)
		}
		if st.Record.Kind == recorder.KindCall {
			p.calls = append(p.calls, recordedCallOf(st.Record))
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if len(p.answers) == 0 {
		return nil, ErrNoRecording
	}
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		return nil, fmt.Errorf("prepare the replay: %w", err)
	}
	defer db.Close()

	reg := agenttools.NewRegistry()
	for _, c := range p.calls {
		// A tool that did not exist then does not exist now either.
		if c.State != CallFailed || c.Decision != GuardDenied {
			reg.Add(replayTool{p, c.Tool})
		}
	}
	left := p.answers[0].CallsLeft
	if left <= 0 {
		left = len(p.calls) + 1
	}
	e := New(Options{Store: NewStore(db), Model: p, Tools: reg, Gate: p, Projects: replayProject{}, StreamPace: -1,
		EnvLevel: func(context.Context, assets.Env) autonomy.Level { return autonomy.FullyAutomatic },
		Budget:   Budget{MaxUSD: 1e9, MaxTurns: len(p.answers) + 1, MaxToolCalls: left, MaxDuration: 5 * time.Minute}})
	p.e = e
	defer e.Close()

	p.told = 1
	run, err := e.Start(ctx, Spec{Prompt: orText(strings.TrimPrefix(firstPerson(p.answers[0].Heard), taskPrefix)),
		Scope: Scope{ProjectID: "replay", Environment: assets.EnvLab}, Ceiling: autonomy.FullyAutomatic, GuardPolicy: PolicyRef{ID: "recorded"}})
	if err != nil {
		return nil, fmt.Errorf("start the replay: %w", err)
	}
	for {
		if err := p.settle(ctx, run); err != nil {
			return nil, err
		}
		p.mu.Lock()
		next := p.next
		more := next < len(p.answers) && p.told <= next && firstPerson(p.answers[next].Heard) != ""
		p.told = next + 1
		p.mu.Unlock()
		if !more {
			break
		}
		if _, err := e.Send(ctx, run, firstPerson(p.answers[next].Heard)); err != nil {
			return nil, fmt.Errorf("continue the replay: %w", err)
		}
	}
	return p.report(id), nil
}

func orText(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(not recorded)"
	}
	return s
}

// firstPerson is the message that starts a turn; "" when the answer came in
// the middle of one.
func firstPerson(heard []string) string {
	for _, h := range heard {
		if !strings.HasPrefix(h, steerPrefix) {
			return h
		}
	}
	return ""
}

// replayer answers for everything around the engine from the recording.
type replayer struct {
	e       *Engine
	answers []recorder.ModelAnswer
	calls   []recordedCall

	mu   sync.Mutex
	next int // the answer to give next
	told int // answers whose opening message was already passed on
	done []ReplayCall
}

func (p *replayer) settle(ctx context.Context, id string) error {
	for p.e.Running(id) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Millisecond):
		}
	}
	return nil
}

var errTurnOver = errors.New("the recorded turn ended here")

// Complete is the recorded model.
func (p *replayer) Complete(_ context.Context, req ModelRequest) (*ModelResult, error) {
	p.mu.Lock()
	if p.next >= len(p.answers) || (p.told <= p.next && firstPerson(p.answers[p.next].Heard) != "") {
		p.mu.Unlock()
		return nil, errTurnOver
	}
	a := p.answers[p.next]
	p.next++
	var steer []string
	if p.next < len(p.answers) && firstPerson(p.answers[p.next].Heard) == "" {
		for _, h := range p.answers[p.next].Heard {
			steer = append(steer, strings.TrimPrefix(h, steerPrefix))
		}
	}
	p.mu.Unlock()
	for _, s := range steer {
		_, _ = p.e.Send(context.Background(), req.MissionID, s)
	}
	return &ModelResult{Text: a.Text, Model: a.Model, InputTokens: a.InputTokens, OutputTokens: a.OutputTokens}, nil
}

// current is the recorded call the engine is working on now.
func (p *replayer) current(tool string) (recordedCall, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := len(p.done); n < len(p.calls) && p.calls[n].Tool == tool {
		return p.calls[n], true
	}
	return recordedCall{}, false
}

func (p *replayer) Begin(context.Context, string, string) error { return nil }
func (p *replayer) End(context.Context, string)                 {}

func (p *replayer) Decide(_ context.Context, r GateRequest) (GateDecision, error) {
	c, ok := p.current(r.Tool.Name)
	d := GateDecision{Level: autonomy.FullyAutomatic, Guard: policy.Allow, Outcome: autonomy.OutcomeExecute}
	switch {
	case !ok:
		d.Outcome, d.Guard, d.Reasons = autonomy.OutcomeRefused, policy.Deny, []string{"The recording has no such action here."}
	case c.Decision == GuardApproved, c.Decision == GuardTimedOut, c.Decision == GuardDeniedByPerson:
		d.Outcome = autonomy.OutcomeNeedsApproval
	case c.Decision == GuardDenied:
		d.Outcome, d.Guard = autonomy.OutcomeRefused, policy.Deny
	case c.Decision == GuardQuarantined:
		d.Outcome, d.Guard = autonomy.OutcomeRefused, policy.Quarantine
	case c.Decision == GuardStopped:
		// Somebody stopped the thread during this action.
		p.e.mu.Lock()
		if run := p.e.runs[r.MissionID]; run != nil {
			run.cancel(errStopped)
		}
		p.e.mu.Unlock()
	}
	return d, nil
}

func (p *replayer) RequestApproval(_ context.Context, r GateRequest, _ GateDecision) (string, time.Time, error) {
	return r.Tool.Name, time.Now().Add(time.Hour), nil
}

func (p *replayer) WaitApproval(_ context.Context, id string) (bool, bool, string, error) {
	c, _ := p.current(id)
	return c.Decision == GuardApproved, c.Decision == GuardTimedOut, "", nil
}

func (p *replayer) Consume(context.Context, string, GateRequest) error { return nil }
func (p *replayer) Cancel(context.Context, string, string)             {}

func (p *replayer) RecordCall(_ context.Context, _ string, c ToolCall) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done = append(p.done, ReplayCall{Tool: c.Tool, Args: c.Args, Decision: c.GuardDecision, State: c.State})
}

func (p *replayer) report(id string) *ReplayReport {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := &ReplayReport{ThreadID: id, Answers: len(p.answers), Calls: append([]ReplayCall{}, p.done...), Recorded: len(p.calls), Differences: []ReplayDifference{}}
	for i := 0; i < max(len(p.calls), len(p.done)); i++ {
		d := ReplayDifference{No: i + 1}
		if i < len(p.calls) {
			d.Recorded = &p.calls[i].ReplayCall
		}
		if i < len(p.done) {
			d.Replayed = &p.done[i]
		}
		if d.Recorded == nil || d.Replayed == nil || !d.Recorded.same(*d.Replayed) {
			out.Differences = append(out.Differences, d)
		}
	}
	out.Same = len(out.Differences) == 0 && p.next == len(p.answers)
	return out
}

// replayTool hands back the recorded result.
type replayTool struct {
	p    *replayer
	name string
}

func (t replayTool) Spec() agenttools.Spec {
	return agenttools.Spec{Name: t.name, Action: autonomy.ActScan, Verb: t.name}
}

func (t replayTool) Run(ctx context.Context, _ agenttools.Call) (agenttools.Result, error) {
	c, ok := t.p.current(t.name)
	if !ok {
		return agenttools.Result{}, errTurnOver
	}
	if c.State == CallStopped {
		// It never gave a result: the thread was stopped while it ran.
		<-ctx.Done()
		return agenttools.Result{}, ctx.Err()
	}
	if c.State == CallFailed {
		return agenttools.Result{}, errors.New(orText(c.failure))
	}
	return agenttools.Result{Summary: c.summary, Output: c.output}, nil
}

type replayProject struct{}

func (replayProject) Root(context.Context, string) (string, string, error) { return "", "replay", nil }
