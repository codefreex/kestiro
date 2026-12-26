// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
)

func compiled(t testing.TB, src string) *policy.Set {
	t.Helper()
	p, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	c, err := policy.Compile(p, []byte(src), "local")
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewSet(c)
}

func openDB(t testing.TB, path string) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

const refundPolicy = `version: 1
mode: enforce
defaults: { read: allow, write: allow }
limits:
  usd_per_day: 5
  tokens_per_day: 1000
  identical_call_repeat: 3
  money_moved: { currency: usd, per_agent_per_hour: 200 }
tools:
  refund: { kind: write, money: { amount: amount, unit: minor, default_currency: usd } }
`

// Limits hold for several programs on one computer, and a program that
// starts again goes on counting where the last one stopped.
func TestREQ_GRD006_LimitsSurviveRestartAndAreShared(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.db")
	set := compiled(t, refundPolicy)
	// Every call is made by a new limiter, as a coding-agent hook does.
	run := func(c *Call) Decision {
		db := openDB(t, path)
		lim := NewSharedLimiter(NewStoreLedger(db))
		e := &Engine{Policy: set, Limits: lim}
		d := e.Decide(c)
		if d.Action == policy.Allow {
			if r := lim.AdmitDecision(c, d, c.Time); r.Exceeded {
				d.Action, d.RuleID = r.Action, r.RuleID
			}
		}
		return d
	}
	now := time.Now()
	loop := func(i int) *Call {
		return &Call{AgentID: "a", Tool: "note", Args: map[string]any{"x": 1}, Time: now.Add(time.Duration(i) * time.Second)}
	}
	for i := 0; i < 3; i++ {
		if d := run(loop(i)); d.Action != policy.Allow {
			t.Fatalf("call %d: %+v", i, d)
		}
	}
	if d := run(loop(3)); d.Action != policy.Deny || d.RuleID != RuleLoop {
		t.Fatalf("the fourth identical call in a new program: %s %s", d.Action, d.RuleID)
	}
	ran := 0
	for i := 0; i < 10; i++ {
		c := &Call{AgentID: "b", Tool: "refund", Args: map[string]any{"amount": 4900, "n": i}, Time: now.Add(time.Duration(i) * time.Second)}
		if run(c).Action == policy.Allow {
			ran++
		}
	}
	if ran != 4 {
		t.Fatalf("%d refunds of $49 ran under a $200 limit, want 4", ran)
	}
	db := openDB(t, path)
	lim := NewSharedLimiter(NewStoreLedger(db))
	if why := lim.MoneyBreaker("b"); why == "" {
		t.Fatal("the hold on money calls did not survive")
	}
	lim.ResetMoneyBreaker("b")
	if why := NewSharedLimiter(NewStoreLedger(db)).MoneyBreaker("b"); why != "" {
		t.Fatalf("still on hold after a person reset it: %s", why)
	}
	lim.Used("c", Usage{Tokens: 1000, CostUSD: 0.5}, now)
	if d := run(&Call{AgentID: "c", Tool: "note", Time: now}); d.RuleID != RuleTokens || d.Action != policy.Deny {
		t.Fatalf("token limit: %+v", d)
	}
	lim.Used("d", Usage{Model: "new-model", CostUSD: 5.01, Guessed: true}, now)
	if d := run(&Call{AgentID: "d", Tool: "note", Time: now}); d.RuleID != RuleBudget || !strings.Contains(d.Reason, "new-model") {
		t.Fatalf("measured spending did not count: %+v", d)
	}
	us, err := NewStoreLedger(db).Usage(context.Background(), now)
	if err != nil || len(us) != 4 {
		t.Fatalf("usage: %+v %v", us, err)
	}
}

// Many calls at the same moment from several limiters: exactly as many run
// as fit.
func TestREQ_GRD006_SharedLimitsUnderLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.db")
	set := compiled(t, refundPolicy)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ran := 0
	for p := 0; p < 4; p++ {
		db := openDB(t, path)
		lim := NewSharedLimiter(NewStoreLedger(db))
		pipe := &Pipeline{Engine: &Engine{Policy: set, Limits: lim}, Limiter: lim}
		for i := 0; i < 10; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := &Call{AgentID: "b", Tool: "refund", Args: map[string]any{"amount": 4900, "n": fmt.Sprint(p, i)}}
				_, _ = pipe.Handle(context.Background(), c, func(context.Context, *Call) ([]byte, error) {
					mu.Lock()
					ran++
					mu.Unlock()
					return []byte(`{}`), nil
				})
			}()
		}
	}
	wg.Wait()
	if ran > 4 {
		t.Fatalf("%d refunds ran, at most 4 fit under the limit", ran)
	}
	if ran == 0 {
		t.Fatal("no refund ran")
	}
}

func TestREQ_GRD003_RateLimitAndMaskingInRules(t *testing.T) {
	set := compiled(t, `version: 1
mode: enforce
defaults: { read: allow, write: allow }
rules:
  - id: mails
    when: { tool: send_mail }
    then: { rate_limit: { calls: 2, per: 1h, by: user } }
  - id: lookups
    when: { tool: crm.* }
    then: { redact: [emails] }
  - id: exports
    when: { tool: export }
    then: { allow: { redact: [card_numbers], rate_limit: { calls: 1, per: day, over: require_approval } } }
  - id: finance-only
    when: { tool: ledger.*, not: { user: ["ana@example.com"] } }
    then: { deny: { message: Only Ana may use the ledger. } }
`)
	lim := NewLimiter()
	pipe := &Pipeline{Engine: &Engine{Policy: set, Limits: lim}, Limiter: lim}
	var sent map[string]any
	do := func(c *Call, answer string) Outcome {
		sent = nil
		c.CanMask = true
		o, err := pipe.Handle(context.Background(), c, func(_ context.Context, c *Call) ([]byte, error) {
			sent = c.Args
			return []byte(answer), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	// Two agents of the same person share the limit; another person has
	// their own.
	mail := func(agent, user string) string {
		return do(&Call{AgentID: agent, UserID: user, Tool: "send_mail", Args: map[string]any{"to": "x@example.org"}}, `{}`).Status
	}
	got := []string{mail("a", "Ana@example.com"), mail("b", "ana@example.com"), mail("a", "ana@example.com"), mail("a", "bo@example.com")}
	if fmt.Sprint(got) != "[ok ok denied ok]" {
		t.Fatalf("rate limit per person: %v", got)
	}
	o := do(&Call{AgentID: "a", Tool: "crm.find", Args: map[string]any{"q": "kim@example.org", "n": 3}}, `{"mail":"lee@example.org"}`)
	if o.Status != StatusOK || strings.Contains(fmt.Sprint(sent), "kim@example.org") || strings.Contains(string(o.Output), "lee@example.org") {
		t.Fatalf("masking: sent %v, got %s (%s)", sent, o.Output, o.Status)
	}
	if o := do(&Call{AgentID: "a", Tool: "export", Args: map[string]any{"card": "4242 4242 4242 4242"}}, `{}`); o.Status != StatusOK || strings.Contains(fmt.Sprint(sent), "4242 4242") {
		t.Fatalf("export: %+v %v", o, sent)
	}
	if o := do(&Call{AgentID: "a", Tool: "export"}, `{}`); o.Decision.Action != policy.RequireApproval && o.Status != StatusDenied {
		t.Fatalf("second export: %+v", o)
	}
	if o := do(&Call{AgentID: "a", UserID: "bo@example.com", Tool: "ledger.post"}, `{}`); o.Status != StatusDenied || o.UserMessage != "Only Ana may use the ledger." {
		t.Fatalf("person condition: %+v", o)
	}
	if o := do(&Call{AgentID: "a", UserID: "ANA@example.com", Tool: "ledger.post"}, `{}`); o.Status != StatusOK {
		t.Fatalf("person condition for Ana: %+v", o)
	}
	// A program that cannot send a changed call must not send the original.
	o, _ = pipe.Handle(context.Background(), &Call{AgentID: "a", Tool: "crm.find", Args: map[string]any{"q": "kim@example.org"}},
		func(context.Context, *Call) ([]byte, error) { t.Error("sent"); return nil, nil })
	if o.Status != StatusDenied || o.Decision.RuleID != RuleCannotMask {
		t.Fatalf("cannot mask: %+v", o)
	}
}

func BenchmarkSharedDecision(b *testing.B) {
	db := openDB(b, filepath.Join(b.TempDir(), "k.db"))
	lim := NewSharedLimiter(NewStoreLedger(db))
	set := compiled(b, refundPolicy)
	e := &Engine{Policy: set, Limits: lim}
	for i := 0; b.Loop(); i++ {
		c := &Call{AgentID: "a", Tool: "note", Args: map[string]any{"n": i}, Time: time.Now().Add(time.Duration(i) * time.Minute)}
		d := e.Decide(c)
		lim.AdmitDecision(c, d, c.Time)
	}
}
