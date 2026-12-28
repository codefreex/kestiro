// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package gateway is Guard's runtime gateway (08 A1, A2, A4, A6): the
// process that sits between an agent and the tools it calls.
//
//   - StdioProxy runs one stdio MCP server as a child process and checks
//     every tools/list and tools/call that passes (`kestiro guard proxy`).
//   - The HTTP handlers proxy Streamable HTTP MCP servers (with server-sent
//     events) and plain HTTP tool APIs, with the agent identified by a
//     bearer credential (`kestiro guard run --listen`).
//   - Server exposes the decide API used by the TypeScript and Python SDKs
//     and by stdio proxies that report to a shared gateway (`guard run`).
//   - Rewrite and Swap route an agent's MCP config through the proxy for the
//     length of one run.
//
// Every entry point ends in Gateway.Call, which runs the ten-step pipeline
// of pkg/guard/engine (kill switch, pins, shadowing, input scan, policy,
// limits, forward, result scan, record), waits a bounded time for
// approvals, and remembers approval tickets so a held call that is simply
// retried runs once after someone approves it.
package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Built-in rule id for calls to tools whose definition carries instructions
// for the model (GRD-010 tool poisoning).
const RuleToolPoisoning = "tool-poisoning"

// Defaults.
const (
	DefaultApprovalWait   = 30 * time.Second
	DefaultForwardTimeout = 10 * time.Minute
	maxTicketAge          = 24 * time.Hour
)

// Errors returned to API clients.
var (
	ErrUnknownSession = errors.New("this session was not started by this gateway or belongs to another agent")
	ErrUnknownCall    = errors.New("no call with this id is waiting for a result")
	ErrCallCompleted  = errors.New("this call already has a result")
)

// Identity says who is calling. The agent and team are what the kill
// switch and policies match on.
type Identity struct {
	Agent  string `json:"agent"`
	Team   string `json:"team,omitempty"`
	Env    string `json:"env,omitempty"`
	Source string `json:"source,omitempty"` // gateway, run, sdk, db
	// User is the person the agent works for, when known.
	User string `json:"user,omitempty"`
}

func (id Identity) key() string {
	k := id.Agent + "\x00" + id.Team + "\x00" + id.Env
	if id.User != "" {
		k += "\x00" + id.User
	}
	return k
}

func (id Identity) agent() string {
	if id.Agent == "" {
		return "unknown"
	}
	return id.Agent
}

// Affects reports whether a kill switch change is about this identity: its
// agent, its team, the team of this computer, or every agent.
func (id Identity) Affects(ev killswitch.Event) bool { return ev.Affects(id.Agent, id.Team) }

// HardStopError is the cancel cause of work cut off by a hard stop.
type HardStopError struct{ Entry killswitch.Entry }

func (e *HardStopError) Error() string { return e.Entry.Message() }

// HardStopCause returns the hard stop that cancelled ctx, if any.
func HardStopCause(ctx context.Context) (*HardStopError, bool) {
	var hs *HardStopError
	if errors.As(context.Cause(ctx), &hs) {
		return hs, true
	}
	return nil, false
}

// Options configure a Gateway.
type Options struct {
	// ApprovalWait is how long a held call stays open waiting for a person
	// before the agent gets the pending result. 0 means DefaultApprovalWait;
	// negative returns the pending result at once.
	ApprovalWait time.Duration
	// ForwardTimeout bounds how long a two-phase call (decide API) waits for
	// the client to report the tool's result.
	ForwardTimeout time.Duration
	// OnEvent receives pipeline events (blocked, approval requested, ...).
	OnEvent func(engine.Event)
	// Logf receives operational messages (never secrets).
	Logf func(format string, args ...any)
	// Cloud, when set, is followed by Run for "Stop agents" from Kestiro
	// Cloud. When nil, Run asks the source installed with
	// SetCloudLinkSource (the command-line tool installs one that reads
	// this machine's link). NoCloud turns following off.
	Cloud   *CloudLink
	NoCloud bool
	// CloudPoll is the heartbeat interval when Cloud's event stream is not
	// available (default 500 ms).
	CloudPoll time.Duration
}

// Gateway decides, forwards and records tool calls for any number of
// agents. It is safe for concurrent use.
type Gateway struct {
	rt       *guard.Runtime
	engine   *engine.Engine
	pipeline *engine.Pipeline
	opts     Options
	st       *state
}

// state is shared by a Gateway and the gateways derived from it.
type state struct {
	mu       sync.Mutex
	sessions map[string]string    // session id -> identity key
	defaults map[string]string    // identity key -> default session id
	used     map[string]time.Time // identity key -> last use of the default session
	idle     time.Duration        // see RenewSessions
	// tools is the tool-list state of each agent identity: what it was
	// offered, by which server, and the pin snapshot built from that. One
	// agent's tools never change what another agent may call.
	tools    map[string]*toolState // identity key -> tool lists
	tickets  map[string]ticket     // call key -> approval ticket
	calls    map[string]*twoPhase
	tracked  map[*tracked]struct{}
	base     context.Context
	stopBase context.CancelFunc
}

type poison struct {
	hash   string
	reason string
}

// toolState is the tool-list state of one agent identity.
type toolState struct {
	offered  map[string][]pins.ToolDef // server -> tools
	hashes   map[string]string         // server\x00tool -> definition hash
	poisoned map[string]poison         // server\x00tool -> poisoning
	pins     *pins.Set                 // snapshot for this identity's tools
}

// toolsFor returns id's tool-list state, creating it. Caller holds st.mu.
func (st *state) toolsFor(idKey string) *toolState {
	ts := st.tools[idKey]
	if ts == nil {
		ts = &toolState{offered: map[string][]pins.ToolDef{}, hashes: map[string]string{}, poisoned: map[string]poison{}}
		st.tools[idKey] = ts
	}
	return ts
}

type ticket struct {
	id      string
	created time.Time
}

type tracked struct {
	id     Identity
	cancel context.CancelCauseFunc
}

// New builds a gateway on a Guard runtime. The runtime's own pipeline is
// left alone: the gateway runs its own (sharing the engine, approvals,
// recorder and limiter) because it waits for approvals itself.
func New(rt *guard.Runtime, o Options) *Gateway {
	if o.ForwardTimeout <= 0 {
		o.ForwardTimeout = DefaultForwardTimeout
	}
	if o.ApprovalWait == 0 {
		o.ApprovalWait = DefaultApprovalWait
	}
	base, cancel := context.WithCancel(context.Background())
	g := &Gateway{rt: rt, engine: rt.Engine, opts: o, st: &state{
		sessions: map[string]string{}, defaults: map[string]string{}, used: map[string]time.Time{}, tools: map[string]*toolState{}, tickets: map[string]ticket{},
		calls: map[string]*twoPhase{}, tracked: map[*tracked]struct{}{}, base: base, stopBase: cancel,
	}}
	g.pipeline = g.newPipeline(rt.Engine)
	return g
}

func (g *Gateway) newPipeline(e *engine.Engine) *engine.Pipeline {
	return &engine.Pipeline{Engine: e, Approvals: g.rt.Approvals, Recorder: g.rt.Recorder, Limiter: g.rt.Limiter,
		ApprovalWait: -1, OnEvent: g.opts.OnEvent, ResultCheck: g.rt.ResultCheck, Measure: g.rt.Pipeline.Measure}
}

// Derive returns a gateway that shares sessions, tickets and kill tracking
// with g but evaluates policies through layer, which receives the current
// policy set and returns the set to use (the database proxy adds its
// built-in rules this way).
func (g *Gateway) Derive(layer func(*policy.Set) *policy.Set) *Gateway {
	e := *g.rt.Engine
	baseFn := g.rt.Policy
	e.Policy = nil
	e.PolicyFunc = func() *policy.Set { return layer(baseFn()) }
	d := &Gateway{rt: g.rt, engine: &e, opts: g.opts, st: g.st}
	d.pipeline = g.newPipeline(&e)
	return d
}

// Runtime returns the Guard runtime.
func (g *Gateway) Runtime() *guard.Runtime { return g.rt }

// Engine returns the engine this gateway decides with.
func (g *Gateway) Engine() *engine.Engine { return g.engine }

// Enforcing reports whether the policy in use enforces.
func (g *Gateway) Enforcing() bool {
	if g.engine.PolicyFunc != nil {
		return g.engine.PolicyFunc().Enforcing()
	}
	return g.rt.Policy().Enforcing()
}

func (g *Gateway) logf(format string, args ...any) {
	if g.opts.Logf != nil {
		g.opts.Logf(format, args...)
	}
}

// Close cancels background work started by the gateway.
func (g *Gateway) Close() { g.st.stopBase() }

// ---------------------------------------------------------------------------
// Sessions

// BindSession makes sessionID the default session of id (guard run starts
// one session for the whole run).
func (g *Gateway) BindSession(id Identity, sessionID string) {
	g.st.mu.Lock()
	defer g.st.mu.Unlock()
	g.st.sessions[sessionID] = id.key()
	g.st.defaults[id.key()] = sessionID
}

// StartSession starts a new recorded session for id.
func (g *Gateway) StartSession(ctx context.Context, id Identity) (recorder.Session, error) {
	src := id.Source
	if src == "" {
		src = "gateway"
	}
	s, err := g.rt.StartSession(ctx, id.agent(), id.Team, src)
	if err != nil {
		return recorder.Session{}, fmt.Errorf("start session: %w", err)
	}
	g.st.mu.Lock()
	g.st.sessions[s.ID] = id.key()
	g.st.mu.Unlock()
	return s, nil
}

// RenewSessions gives an identity a new default session once it has made no
// call for idle. A program that serves an agent for weeks needs this:
// otherwise all of the agent's work would be one session, and could only be
// undone together.
func (g *Gateway) RenewSessions(idle time.Duration) {
	g.st.mu.Lock()
	defer g.st.mu.Unlock()
	g.st.idle = idle
}

// SessionFor returns the session a call of id belongs to: requested when
// given (it must have been started here for the same identity), otherwise
// the identity's default session. That is started on first use, and again
// after a pause (RenewSessions) or once somebody ended it: a recovery ends
// the sessions it undoes, so what the agent does next can be undone too.
func (g *Gateway) SessionFor(ctx context.Context, id Identity, requested string) (string, error) {
	g.st.mu.Lock()
	if requested != "" {
		owner, ok := g.st.sessions[requested]
		g.st.mu.Unlock()
		if !ok || owner != id.key() {
			return "", ErrUnknownSession
		}
		return requested, nil
	}
	old, last, idle := g.st.defaults[id.key()], g.st.used[id.key()], g.st.idle
	g.st.used[id.key()] = time.Now()
	g.st.mu.Unlock()
	if old != "" {
		if s, err := g.rt.Recorder.Session(ctx, old); err != nil || s.EndedAt == nil {
			if idle <= 0 || last.IsZero() || time.Since(last) <= idle {
				return old, nil
			}
			_ = g.rt.Recorder.EndSession(ctx, old)
		}
	}
	s, err := g.StartSession(ctx, id)
	if err != nil {
		return "", err
	}
	g.st.mu.Lock()
	defer g.st.mu.Unlock()
	if sid := g.st.defaults[id.key()]; sid != old { // another call won the race
		_ = g.rt.Recorder.EndSession(ctx, s.ID)
		return sid, nil
	}
	g.st.defaults[id.key()] = s.ID
	return s.ID, nil
}

// EndSessions ends every session this gateway started and writes what the
// checks still hold in memory. Programs call it before they exit.
func (g *Gateway) EndSessions(ctx context.Context) {
	g.rt.Checks.Flush(ctx)
	g.st.mu.Lock()
	ids := make([]string, 0, len(g.st.sessions))
	for id := range g.st.sessions {
		ids = append(ids, id)
	}
	g.st.mu.Unlock()
	for _, id := range ids {
		_ = g.rt.Recorder.EndSession(ctx, id)
	}
}

// ---------------------------------------------------------------------------
// Kill switch

// Stopped reports whether id is stopped and the message to give it.
func (g *Gateway) Stopped(id Identity) (string, bool) {
	e, ok := g.rt.Kill.Stopped(id.Agent, id.Team)
	if !ok {
		return "", false
	}
	return e.Message(), true
}

// Track returns a context that a hard stop affecting id cancels with a
// *HardStopError cause. Call release when the work ends.
func (g *Gateway) Track(ctx context.Context, id Identity) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	t := &tracked{id: id, cancel: cancel}
	g.st.mu.Lock()
	g.st.tracked[t] = struct{}{}
	g.st.mu.Unlock()
	// A hard stop that is already on applies to new work at once.
	if e, ok := g.rt.Kill.Stopped(id.Agent, id.Team); ok && e.Hard {
		cancel(&HardStopError{Entry: e})
	}
	return ctx, func() {
		g.st.mu.Lock()
		delete(g.st.tracked, t)
		g.st.mu.Unlock()
		cancel(context.Canceled)
	}
}

// HardStops delivers the messages of hard stops that affect id, until
// cancel is called.
func (g *Gateway) HardStops(id Identity) (<-chan string, func()) {
	ch, unsub := g.rt.Kill.Subscribe()
	out := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		defer close(out)
		for {
			select {
			case <-done:
				return
			case ev, ok := <-ch:
				if !ok {
					return
				}
				if ev.Action == "stop" && ev.Entry.Hard && id.Affects(ev) {
					select {
					case out <- ev.Entry.Message():
					default:
					}
				}
			}
		}
	}()
	var once sync.Once
	return out, func() { once.Do(func() { close(done); unsub() }) }
}

// Run applies kill switch changes until ctx ends: every change is written
// to the sessions it affects, and a hard stop cancels the affected agents'
// in-flight calls and connections. On a machine linked to Kestiro Cloud it
// also follows "Stop agents" from Cloud (see FollowCloud). Run the
// runtime's Watch as well so stops made by other processes arrive.
func (g *Gateway) Run(ctx context.Context) {
	ch, unsub := g.rt.Kill.Subscribe()
	defer unsub()
	g.followCloud(ctx) // after subscribing, so no stop from Cloud is missed
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			g.expireTickets()
		case ev, ok := <-ch:
			if !ok {
				return
			}
			g.applyKill(ctx, ev)
		}
	}
}

func (g *Gateway) applyKill(ctx context.Context, ev killswitch.Event) {
	g.st.mu.Lock()
	var hit []*tracked
	for t := range g.st.tracked {
		if ev.Action == "stop" && ev.Entry.Hard && t.id.Affects(ev) {
			hit = append(hit, t)
		}
	}
	g.st.mu.Unlock()
	for _, t := range hit {
		t.cancel(&HardStopError{Entry: ev.Entry})
	}
	if len(hit) > 0 {
		g.logf("Hard stop: closed %d connection(s) of %s.", len(hit), killswitch.Label(ev.Entry.Scope, ev.Entry.Target))
	}
	// Record the change in the default sessions it affects.
	g.st.mu.Lock()
	var sids []string
	for k, sid := range g.st.defaults {
		parts := strings.SplitN(k, "\x00", 3)
		id := Identity{Agent: parts[0]}
		if len(parts) > 1 {
			id.Team = parts[1]
		}
		if id.Affects(ev) {
			sids = append(sids, sid)
		}
	}
	g.st.mu.Unlock()
	reason := ev.Entry.Message()
	if ev.Action == "resume" {
		reason = "Kestiro resumed " + killswitch.Label(ev.Entry.Scope, ev.Entry.Target) + "."
	}
	data, _ := json.Marshal(map[string]any{"action": ev.Action, "scope": ev.Entry.Scope, "target": ev.Entry.Target,
		"hard": ev.Entry.Hard, "closed_connections": len(hit)})
	for _, sid := range sids {
		if _, err := g.rt.Recorder.Append(ctx, recorder.Record{SessionID: sid, Kind: recorder.KindEvent, Tool: "kill-switch",
			Decision: ev.Action, RuleID: engine.RuleKillSwitch, Reason: reason, Data: data}); err != nil {
			g.logf("Could not record the kill switch change: %v", err)
		}
	}
}

// ---------------------------------------------------------------------------
// Calls

// CallRequest is one tool call as an entry point sees it.
type CallRequest struct {
	Identity       Identity
	SessionID      string
	Server         string
	Tool           string
	Kind           policy.ToolKind
	Args           map[string]any
	RawArgs        json.RawMessage
	DefinitionHash string
	SQL            *engine.SQL
	Command        string
	Path           string
	Recipients     []string
	Money          *engine.Money
	CostUSD        float64
	ApprovalID     string
	// CanMask says that fwd sends the call's Args when a rule masked them
	// (engine.Call.Masked). Without it such a call is refused.
	CanMask bool
	// Wait overrides Options.ApprovalWait for this call (nil: default).
	Wait *time.Duration
}

// Result is the outcome of a call plus the session it was recorded in.
type Result struct {
	engine.Outcome
	SessionID string `json:"session_id"`
}

// Backend is what the proxies need from Guard. *Gateway implements it in
// process; *Client implements it over the gateway's HTTP API.
type Backend interface {
	Call(ctx context.Context, req CallRequest, fwd engine.Forward) (Result, error)
	ToolsListed(ctx context.Context, req ToolsRequest) (ToolsReport, error)
	Stopped(id Identity) (string, bool)
	HardStops(id Identity) (<-chan string, func())
}

var _ Backend = (*Gateway)(nil)

func newID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func toolKey(server, tool string) string { return server + "\x00" + tool }

// ticketKey identifies "the same action" for automatic ticket reuse.
func ticketKey(c *engine.Call) string {
	h := sha256.New()
	args := c.RawArgs
	if len(args) == 0 {
		args, _ = json.Marshal(c.Args)
	}
	parts := []string{c.AgentID, c.TeamID, c.Env, c.Server, c.Tool, string(canonicalJSON(args)), c.Command, c.Path}
	if c.SQL != nil {
		parts = append(parts, c.SQL.Op, c.SQL.Statement)
	}
	if c.UserID != "" {
		parts = append(parts, "for:"+c.UserID)
	}
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// canonicalJSON re-encodes JSON so key order and spacing do not matter.
func canonicalJSON(b []byte) []byte {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return b
	}
	out, err := json.Marshal(v)
	if err != nil {
		return b
	}
	return out
}

func (g *Gateway) wait(w *time.Duration) time.Duration {
	if w != nil {
		return *w
	}
	if g.opts.ApprovalWait < 0 {
		return 0
	}
	return g.opts.ApprovalWait
}

// Call runs one tool call through Guard: session, poisoned-tool check,
// the ten-step pipeline (with fwd as step 8), a bounded wait for approval,
// and automatic reuse of approval tickets. The error is only for failures
// of Kestiro itself; refusals are results.
func (g *Gateway) Call(ctx context.Context, req CallRequest, fwd engine.Forward) (Result, error) {
	sid, err := g.SessionFor(ctx, req.Identity, req.SessionID)
	if err != nil {
		return Result{}, err
	}
	ctx, release := g.Track(ctx, req.Identity)
	defer release()
	c := &engine.Call{ID: newID("call_"), SessionID: sid, AgentID: req.Identity.Agent, TeamID: req.Identity.Team,
		Env: req.Identity.Env, Server: req.Server, Tool: req.Tool, Kind: req.Kind, Args: req.Args, RawArgs: req.RawArgs,
		DefinitionHash: req.DefinitionHash, SQL: req.SQL, Command: req.Command, Path: req.Path, Recipients: req.Recipients,
		Money: req.Money, CostUSD: req.CostUSD, ApprovalID: req.ApprovalID, UserID: req.Identity.User, CanMask: req.CanMask}
	// The tools this agent was offered decide the pin, shadowing and
	// poisoning checks; other agents' lists play no part.
	var p poison
	var poisoned bool
	g.st.mu.Lock()
	if ts := g.st.tools[req.Identity.key()]; ts != nil {
		if c.DefinitionHash == "" && c.Server != "" {
			c.DefinitionHash = ts.hashes[toolKey(c.Server, c.Tool)]
		}
		p, poisoned = ts.poisoned[toolKey(c.Server, c.Tool)]
		if ts.pins != nil {
			c.Pins = ts.pins
		}
	}
	g.st.mu.Unlock()
	// A tool whose definition talks to the model is refused (enforce mode)
	// before anything else but the kill switch.
	if _, stopped := g.rt.Kill.Stopped(c.AgentID, c.TeamID); !stopped {
		if poisoned && (c.DefinitionHash == "" || p.hash == c.DefinitionHash) && g.Enforcing() {
			return g.refuse(ctx, c, engine.StepPin, RuleToolPoisoning, p.reason)
		}
	}
	key := ticketKey(c)
	if c.ApprovalID == "" {
		g.st.mu.Lock()
		if t, ok := g.st.tickets[key]; ok {
			c.ApprovalID = t.id
		}
		g.st.mu.Unlock()
	}
	wrapped := func(ctx context.Context, call *engine.Call) ([]byte, error) {
		b, err := fwd(ctx, call)
		if err != nil {
			if hs, ok := HardStopCause(ctx); ok {
				return nil, hs
			}
		}
		return b, err
	}
	out, err := g.pipeline.Handle(ctx, c, wrapped)
	if err == nil && out.Status == engine.StatusPending && out.ApprovalID != "" {
		if w := g.wait(req.Wait); w > 0 {
			rec, werr := g.rt.Approvals.Wait(ctx, out.ApprovalID, w)
			if werr == nil && rec.Final() {
				c2 := *c
				c2.Time, c2.ApprovalID = time.Time{}, out.ApprovalID
				out, err = g.pipeline.Handle(ctx, &c2, wrapped)
				c.ApprovalID = c2.ApprovalID
			}
		}
	}
	g.st.mu.Lock()
	switch {
	case out.Status == engine.StatusPending && out.ApprovalID != "":
		g.st.tickets[key] = ticket{id: out.ApprovalID, created: time.Now()}
	case c.ApprovalID != "":
		delete(g.st.tickets, key)
	}
	g.st.mu.Unlock()
	if hs, ok := HardStopCause(ctx); ok && out.Status == engine.StatusError {
		out.UserMessage = hs.Error()
	}
	return Result{Outcome: out, SessionID: sid}, err
}

func (g *Gateway) expireTickets() {
	g.st.mu.Lock()
	defer g.st.mu.Unlock()
	for k, t := range g.st.tickets {
		if time.Since(t.created) > maxTicketAge {
			delete(g.st.tickets, k)
		}
	}
}

// refuse records and returns a refusal decided by the gateway itself.
func (g *Gateway) refuse(ctx context.Context, c *engine.Call, step engine.Step, rule, reason string) (Result, error) {
	d := engine.Decision{Action: policy.Deny, WouldBe: policy.Deny, Enforced: true, Step: step, RuleID: rule,
		Layer: "built-in", Reason: reason, Kind: c.Kind}
	out := engine.Outcome{Status: engine.StatusDenied, Decision: d, UserMessage: reason}
	if g.opts.OnEvent != nil {
		g.opts.OnEvent(engine.Event{Type: "blocked", Call: c, Decision: d, At: time.Now()})
	}
	args := c.RawArgs
	if len(args) == 0 {
		args, _ = json.Marshal(c.Args)
	}
	data, _ := json.Marshal(map[string]any{"step": step, "status": out.Status, "layer": "built-in"})
	rec, err := g.rt.Recorder.Append(ctx, recorder.Record{SessionID: c.SessionID, Kind: recorder.KindCall, Server: c.Server,
		Tool: c.Tool, Args: args, Decision: string(policy.Deny), WouldBe: string(policy.Deny), RuleID: rule, Reason: reason, Data: data})
	if err != nil {
		return Result{Outcome: out, SessionID: c.SessionID}, fmt.Errorf("record the call: %w", err)
	}
	out.Seq = rec.Seq
	return Result{Outcome: out, SessionID: c.SessionID}, nil
}

// ---------------------------------------------------------------------------
// Two-phase calls (decide API)

type twoPhase struct {
	id       string
	identity Identity
	ready    chan struct{}
	result   chan fwdResult
	done     chan struct{}
	cancel   context.CancelFunc
	args     map[string]any // set when a rule masked values in the call
	res      Result
	err      error
}

type fwdResult struct {
	b   []byte
	err error
}

// Step is the first answer of a two-phase call: either the call may run
// (Forward, with CallID to report the result to) or it is already final.
type Step struct {
	Forward bool
	CallID  string
	// SessionID is the session the call is recorded in.
	SessionID string
	// Args, when set, are what the tool must be called with: a rule masked
	// values in the call.
	Args   map[string]any
	Result *Result
}

// Begin starts a call whose tool runs on the client: when the pipeline
// reaches step 8 it returns Forward, and the call finishes when Complete
// brings the result (or after Options.ForwardTimeout).
func (g *Gateway) Begin(ctx context.Context, req CallRequest) (Step, error) {
	sid, err := g.SessionFor(ctx, req.Identity, req.SessionID)
	if err != nil {
		return Step{}, err
	}
	req.SessionID = sid
	pc := &twoPhase{id: newID("call_"), identity: req.Identity, ready: make(chan struct{}),
		result: make(chan fwdResult, 1), done: make(chan struct{})}
	bctx, cancel := context.WithTimeout(g.st.base, g.opts.ForwardTimeout+g.wait(req.Wait))
	pc.cancel = cancel
	go func() {
		defer cancel()
		res, err := g.Call(bctx, req, func(ctx context.Context, call *engine.Call) ([]byte, error) {
			if call.Masked {
				pc.args = call.Args
			}
			g.st.mu.Lock()
			g.st.calls[pc.id] = pc
			g.st.mu.Unlock()
			close(pc.ready)
			t := time.NewTimer(g.opts.ForwardTimeout)
			defer t.Stop()
			select {
			case r := <-pc.result:
				return r.b, r.err
			case <-t.C:
				return nil, errors.New("the tool's result never reached Kestiro")
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			}
		})
		pc.res, pc.err = res, err
		g.st.mu.Lock()
		delete(g.st.calls, pc.id)
		g.st.mu.Unlock()
		close(pc.done)
	}()
	select {
	case <-pc.ready:
		return Step{Forward: true, CallID: pc.id, SessionID: sid, Args: pc.args}, nil
	case <-pc.done:
		r := pc.res
		return Step{Result: &r, SessionID: sid}, pc.err
	case <-ctx.Done():
		cancel()
		return Step{}, ctx.Err()
	}
}

// Complete hands the tool's result (or failure) to a call that Begin let
// run, and returns the final result.
func (g *Gateway) Complete(ctx context.Context, id Identity, callID string, result []byte, toolErr string) (Result, error) {
	g.st.mu.Lock()
	pc, ok := g.st.calls[callID]
	g.st.mu.Unlock()
	if !ok || pc.identity.key() != id.key() {
		return Result{}, ErrUnknownCall
	}
	r := fwdResult{b: result}
	if toolErr != "" {
		r = fwdResult{err: errors.New(redact.String(toolErr))}
	}
	select {
	case pc.result <- r:
	default:
		return Result{}, ErrCallCompleted
	}
	select {
	case <-pc.done:
		return pc.res, pc.err
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
}

// ---------------------------------------------------------------------------
// MCP tool lists

// ToolFlag is a problem found in an offered tool.
type ToolFlag struct {
	Tool string `json:"tool"`
	// Problem is poisoned, changed, shadowed or not_approved.
	Problem string `json:"problem"`
	Reason  string `json:"reason"`
	// Hidden tools are removed from the list the agent sees (enforce mode).
	Hidden bool `json:"hidden"`
}

// ToolsReport is the outcome of checking a server's tool list.
type ToolsReport struct {
	Enforcing bool       `json:"enforcing"`
	Flags     []ToolFlag `json:"flags,omitempty"`
}

// Hidden reports whether a tool must be removed from the list.
func (r ToolsReport) Hidden(tool string) bool {
	for _, f := range r.Flags {
		if f.Tool == tool && f.Hidden {
			return true
		}
	}
	return false
}

// ToolsListed checks the tools a server offers (GRD-010): definitions that
// changed since they were approved (rug pull), names that more than one
// server offers (shadowing) and descriptions that carry instructions for
// the model (poisoning). It updates the pin snapshot checked on every call
// of the same agent identity (each identity has its own tool lists), and
// records any problem in the session. Tools whose definition changed or is
// poisoned are hidden in enforce mode.
//
// An error means the check itself failed; callers must then refuse the
// list rather than pass it on unchecked.
func (g *Gateway) ToolsListed(ctx context.Context, req ToolsRequest) (ToolsReport, error) {
	server := req.Server
	defs := make([]pins.ToolDef, 0, len(req.Tools))
	for _, d := range req.Tools {
		if strings.TrimSpace(d.Name) == "" {
			continue
		}
		d.Server = server
		defs = append(defs, d)
	}
	idKey := req.Identity.key()
	g.st.mu.Lock()
	ts := g.st.toolsFor(idKey)
	prev, hadPrev := ts.offered[server]
	ts.offered[server] = defs
	var all []pins.ToolDef
	for _, ds := range ts.offered {
		all = append(all, ds...)
	}
	g.st.mu.Unlock()
	snap, poisoned, err := g.rt.CheckOfferedTools(ctx, all)
	if err != nil {
		g.st.mu.Lock()
		if hadPrev {
			ts.offered[server] = prev
		} else {
			delete(ts.offered, server)
		}
		g.st.mu.Unlock()
		return ToolsReport{}, fmt.Errorf("check the tool list: %w", err)
	}
	enforcing := g.Enforcing()
	rep := ToolsReport{Enforcing: enforcing}
	bad := map[string]bool{}
	for _, p := range poisoned {
		if p.Server == server {
			bad[p.Name] = true
		}
	}
	g.st.mu.Lock()
	ts.pins = snap
	for k := range ts.hashes {
		if strings.HasPrefix(k, server+"\x00") {
			delete(ts.hashes, k)
			delete(ts.poisoned, k)
		}
	}
	for _, d := range defs {
		h := pins.DefinitionHash(d)
		ts.hashes[toolKey(server, d.Name)] = h
		if bad[d.Name] {
			reason := fmt.Sprintf("The description of the %s tool on %s contains instructions aimed at the AI (possible tool poisoning), so Kestiro blocks it.", d.Name, server)
			ts.poisoned[toolKey(server, d.Name)] = poison{hash: h, reason: reason}
			rep.Flags = append(rep.Flags, ToolFlag{Tool: d.Name, Problem: "poisoned", Reason: reason, Hidden: enforcing})
		}
	}
	g.st.mu.Unlock()
	if g.engine.Pins != nil {
		for _, d := range defs {
			switch snap.Check(server, d.Name, pins.DefinitionHash(d)) {
			case pins.Changed:
				rep.Flags = append(rep.Flags, ToolFlag{Tool: d.Name, Problem: "changed", Hidden: enforcing,
					Reason: fmt.Sprintf("The %s tool on %s changed since it was approved. Kestiro blocks it until someone approves the new version.", d.Name, server)})
			case pins.Unpinned:
				if a := g.engine.UnpinnedAction; a != "" && a != policy.Allow {
					rep.Flags = append(rep.Flags, ToolFlag{Tool: d.Name, Problem: "not_approved",
						Reason: fmt.Sprintf("The %s tool on %s has not been approved yet.", d.Name, server)})
				}
			}
			if servers, chosen := snap.Shadowed(d.Name, server); len(servers) > 1 && !chosen {
				rep.Flags = append(rep.Flags, ToolFlag{Tool: d.Name, Problem: "shadowed",
					Reason: fmt.Sprintf("More than one server offers a tool named %s (%s). Choose which one this agent may use.", d.Name, strings.Join(servers, ", "))})
			}
		}
	}
	if len(rep.Flags) > 0 && req.Identity.Agent != "" {
		if sid, err := g.SessionFor(ctx, req.Identity, req.SessionID); err == nil {
			data, _ := json.Marshal(map[string]any{"flags": rep.Flags, "tools": len(defs), "enforcing": enforcing})
			reason := fmt.Sprintf("%d problem(s) in the tools %s offers.", len(rep.Flags), server)
			if _, err := g.rt.Recorder.Append(ctx, recorder.Record{SessionID: sid, Kind: recorder.KindEvent, Server: server,
				Tool: "tools/list", Decision: "flagged", Reason: reason, Data: data}); err != nil {
				g.logf("Could not record the tool list check: %v", err)
			}
		}
	}
	return rep, nil
}
