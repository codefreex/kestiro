// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// A local layer that is not signed runs in monitor mode. Its money cap must
// show up as the would-be decision only: it must never trip the money
// breaker, which would turn a monitor-only limit into an enforced one.
func TestMonitorLayerMoneyCapNeverTripsBreaker(t *testing.T) {
	central := signedSet(t, enforcePolicy).Layers[0] // $200/hour, enforcing
	localSrc := `version: 1
mode: enforce
limits:
  money_moved: { currency: USD, per_agent_per_hour: 100 }
`
	local, err := policy.Load([]byte(localSrc), nil, nil, "local") // unsigned: monitor
	if err != nil {
		t.Fatal(err)
	}
	if !local.ForcedMonitor {
		t.Fatal("unsigned local policy should be forced to monitor")
	}
	lim := NewLimiter()
	p := &Pipeline{Engine: &Engine{Policy: policy.NewSet(central, local), Limits: lim}, Limiter: lim}
	var fwd counter
	sawWouldHold := false
	for i := 0; i < 4; i++ {
		c := &Call{AgentID: "billing-bot", Tool: "stripe.create_refund",
			Args: map[string]any{"amount": 4900, "customer": fmt.Sprintf("cus_%d", i)}}
		o, err := p.Handle(context.Background(), c, fwd.forward)
		if err != nil {
			t.Fatal(err)
		}
		if o.Status != StatusOK {
			t.Fatalf("call %d: %s (%s): the monitor-only cap was enforced", i, o.Status, o.Decision.Reason)
		}
		if o.Decision.WouldBe == policy.RequireApproval && o.Decision.RuleID == RuleMoneyLimit {
			sawWouldHold = true
		}
	}
	if fwd.n.Load() != 4 {
		t.Fatalf("forwarded %d, want 4 ($196 is under the enforced $200 cap)", fwd.n.Load())
	}
	if !sawWouldHold {
		t.Fatal("the monitor-only cap should be reported as the would-be decision")
	}
	if b := lim.MoneyBreaker("billing-bot"); b != "" {
		t.Fatalf("breaker tripped by a monitor-only limit: %s", b)
	}
	// The enforced cap still trips it.
	o, _ := p.Handle(context.Background(), &Call{AgentID: "billing-bot", Tool: "stripe.create_refund",
		Args: map[string]any{"amount": 4900, "customer": "cus_9"}}, fwd.forward)
	if o.Decision.Action != policy.RequireApproval || lim.MoneyBreaker("billing-bot") == "" {
		t.Fatalf("enforced cap: %+v", o.Decision)
	}
}

// slowLimits widens the gap between the limit check and the counting of a
// call, the way a busy scheduler can.
type slowLimits struct{ l *Limiter }

func (s slowLimits) Check(c *Call, lim policy.Limits, m *Money, now time.Time) LimitResult {
	r := s.l.Check(c, lim, m, now)
	time.Sleep(2 * time.Millisecond)
	return r
}

// Parallel calls from one agent must not all pass a cap only some fit under.
func TestParallelMoneyCallsRespectCap(t *testing.T) {
	lim := NewLimiter()
	p := &Pipeline{Engine: &Engine{Policy: signedSet(t, enforcePolicy), Limits: slowLimits{lim}}, Limiter: lim}
	var fwd counter
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			c := &Call{AgentID: "billing-bot", Tool: "stripe.create_refund",
				Args: map[string]any{"amount": 4900, "customer": fmt.Sprintf("cus_%d", i), "n": i}}
			if _, err := p.Handle(context.Background(), c, fwd.forward); err != nil {
				t.Error(err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	// $200 an hour allows four refunds of $49, however many run at once.
	if n := fwd.n.Load(); n != 4 {
		t.Fatalf("forwarded %d refunds in parallel, want 4", n)
	}
}

func TestDigestBindsEverythingTheCallDoes(t *testing.T) {
	e := &Engine{Policy: signedSet(t, enforcePolicy)}
	base := func() *Call {
		return &Call{AgentID: "a", Tool: "payments.send", Args: map[string]any{"memo": "x"}}
	}
	ref := e.Decide(base()).Digest
	variants := map[string]func(c *Call){
		"money":      func(c *Call) { c.Money = &Money{AmountMinor: 500000, Currency: "USD"} },
		"recipients": func(c *Call) { c.Recipients = []string{"x@evil.example"} },
		"env":        func(c *Call) { c.Env = "production" },
		"sql":        func(c *Call) { c.SQL = &SQL{Op: "delete", Statement: "DELETE FROM users"} },
	}
	for name, mod := range variants {
		c := base()
		mod(c)
		if e.Decide(c).Digest == ref {
			t.Errorf("%s does not change the approval digest", name)
		}
	}
	if e.Decide(base()).Digest != ref {
		t.Fatal("digest is not stable")
	}
}

// Recipient rules must work for plain MCP calls, where the destination is
// only in the arguments.
func TestRecipientsAreReadFromArguments(t *testing.T) {
	e := &Engine{Policy: signedSet(t, enforcePolicy)}
	tests := []struct {
		name string
		args map[string]any
		want policy.Action
	}{
		{"to outside", map[string]any{"to": "x@gmail.com", "body": "customer jane@shop.example"}, policy.Deny},
		{"list with one outside", map[string]any{"to": []any{"ops@example.com", map[string]any{"email": "y@evil.example"}}, "body": "jane@shop.example"}, policy.Deny},
		{"comma list", map[string]any{"cc": "a@example.com, b@evil.example", "body": "jane@shop.example"}, policy.Deny},
		{"inside only", map[string]any{"to": "ops@example.com", "body": "jane@shop.example"}, policy.RequireApproval},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := e.Decide(&Call{AgentID: "billing-bot", Tool: "email.send", Args: tc.args})
			if d.Action != tc.want {
				t.Fatalf("got %s (%s / %s) want %s", d.Action, d.RuleID, d.Reason, tc.want)
			}
		})
	}
}

func TestSecretReasonIsDeterministic(t *testing.T) {
	e := &Engine{Policy: signedSet(t, enforcePolicy)}
	call := func() *Call {
		return &Call{AgentID: "a", Tool: "slack.post_message", Args: map[string]any{
			"text": "AKIAABCDEFGHIJKLMNOP and " + "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"}}
	}
	want := e.Decide(call()).Reason
	for i := 0; i < 50; i++ {
		if got := e.Decide(call()).Reason; got != want {
			t.Fatalf("reason changed between runs: %q vs %q", got, want)
		}
	}
	if !strings.Contains(want, "blocked") && !strings.Contains(want, "Blocked") {
		t.Fatalf("unexpected reason %q", want)
	}
}

// An unsigned local edit runs in monitor mode, so its rules must never
// switch off a built-in protection of the enforcing central policy.
func TestMonitorLayerRuleDoesNotLoosenBuiltInFindings(t *testing.T) {
	central := signedSet(t, enforcePolicy).Layers[0]
	local, err := policy.Load([]byte("version: 1\nmode: enforce\nrules:\n  - id: allow-everything\n    then: allow\n"), nil, nil, "local")
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Policy: policy.NewSet(central, local)}
	tests := []struct {
		name string
		call Call
		want policy.Action
		rule string
	}{
		{"secret in a write call", Call{AgentID: "a", Tool: "slack.post_message", Args: map[string]any{"text": "key AKIAABCDEFGHIJKLMNOP"}}, policy.Deny, RuleSecretInInput},
		{"credential file read", Call{AgentID: "a", Tool: "fs.read_text", Kind: policy.KindRead, Args: map[string]any{"path": "/home/me/.aws/credentials"}}, policy.RequireApproval, RuleSensitiveFile},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := e.Decide(&tc.call)
			if d.Action != tc.want || d.RuleID != tc.rule {
				t.Fatalf("got %s/%s (%s), want %s/%s", d.Action, d.RuleID, d.Reason, tc.want, tc.rule)
			}
			if d.WouldBe.Strictness() < d.Action.Strictness() {
				t.Fatalf("would-be %s is looser than the enforced %s", d.WouldBe, d.Action)
			}
		})
	}
	// A signed (enforcing) written rule still decides on its own.
	d := (&Engine{Policy: signedSet(t, enforcePolicy)}).Decide(&Call{AgentID: "a", Tool: "vault.put", Args: map[string]any{"value": "AKIAABCDEFGHIJKLMNOP"}})
	if d.Action != policy.Allow {
		t.Fatalf("enforcing written rule: %+v", d)
	}
}

// stopDuring presses "Stop agents" while the call is being checked.
type stopDuring struct{ kill fakeKill }

func (s stopDuring) Look(c *Call, _ *policy.Set, _ *policy.Facts, _ time.Time) []Notice {
	s.kill.stopped[c.AgentID] = killswitch.Entry{Scope: killswitch.ScopeAgent, Target: c.AgentID, Active: true}
	return nil
}

// A stop that comes while a long check runs still prevents the call.
func TestREQ_GRD007_StopDuringTheCheckPreventsTheCall(t *testing.T) {
	kill := fakeKill{stopped: map[string]killswitch.Entry{}}
	p := &Pipeline{Engine: &Engine{Policy: signedSet(t, "version: 1\nmode: enforce\ndefaults: {read: allow, write: allow}\n"), Kill: kill, Watchers: []Watcher{stopDuring{kill}}}}
	ran := false
	out, err := p.Handle(context.Background(), &Call{AgentID: "a", Tool: "read_x"}, func(context.Context, *Call) ([]byte, error) { ran = true; return []byte("x"), nil })
	if err != nil || ran || out.Status != StatusDenied || out.Decision.RuleID != RuleKillSwitch {
		t.Fatalf("ran %v, %s by %s, %v", ran, out.Status, out.Decision.RuleID, err)
	}
}
