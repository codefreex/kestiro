// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// loopWindow: identical calls further apart than this do not count as a
// loop.
const loopWindow = 10 * time.Minute

// Entry is one thing that counts toward an agent's limits. The state of a
// limiter is nothing but its entries read in order, so it can be kept
// outside the process and shared by several of them (see Ledger).
type Entry struct {
	// ID orders entries; a Ledger sets it.
	ID   int64
	Kind string
	At   time.Time
	// Key identifies the call for the loop breaker (EntryCall).
	Key string
	// CostUSD and Tokens are what the call or the model used.
	CostUSD float64
	Tokens  int64
	Money   *Money
	// Rules are the counters of rules with a limit of their own.
	Rules []string
	// Reason is why the money breaker tripped (EntryBreaker), or the model
	// whose cost is a guess (EntryUsage).
	Reason string
}

// Kinds of entries.
const (
	EntryCall = "call"
	// EntryUsage is model use that was measured, not claimed.
	EntryUsage = "usage"
	// EntryTotal carries the day's cost and tokens of entries a Ledger left
	// out because they are too old to matter otherwise.
	EntryTotal = "total"
	// EntryRule counts a call for a rule that counts several agents.
	EntryRule    = "rule"
	EntryBreaker = "breaker"
	EntryReset   = "reset"
)

// Ledger keeps entries outside the process, so limits survive a restart and
// several programs on one computer share them (GRD-006, GAP-076).
type Ledger interface {
	// Add stores an entry and returns its id. Ids only grow.
	Add(ctx context.Context, agent string, e Entry) (int64, error)
	// Since returns the agent's entries with an id above after, oldest
	// first, and the highest id there is. With after below 0 it returns
	// what is still needed of the last 24 hours, with the day's cost and
	// tokens in one EntryTotal in front instead of in the entries.
	Since(ctx context.Context, agent string, after int64, now time.Time) (es []Entry, last int64, err error)
	// Drop takes back an entry whose call did not run after all.
	Drop(ctx context.Context, agent string, id int64) error
}

// RateRule is the limit of one rule that matched a call.
type RateRule struct {
	Rule string
	// Key says whose calls count together.
	Key     string
	Limit   policy.RateLimit
	Message string
}

// Limiter keeps per-agent counters for rate, loop, daily spend, token, money
// and rule limits (GRD-006, GRD-003, GAP-074). Without a Ledger they live in
// memory in the gateway process.
//
// Check reads counters and, when a money cap would be exceeded, trips that
// agent's money breaker: from then on every money call from the agent is
// held for approval until a person resets the breaker. Observe records a
// call that actually ran; Admit does both in one step.
type Limiter struct {
	ledger Ledger

	mu     sync.Mutex
	agents map[string]*agentState
}

type moneyEntry struct {
	at       time.Time
	minor    int64
	currency string
	customer string
}

type agentState struct {
	last      int64     // id of the last entry read from the ledger, -1 before the first look
	synced    time.Time // when that was
	calls     []time.Time
	lastKey   string
	repeats   int
	lastAt    time.Time
	day       string
	daySpend  float64
	dayTokens int64
	guessed   string // a model without a price, whose cost today is a guess
	money     []moneyEntry
	rules     map[string][]time.Time
	breaker   string // non-empty when tripped: the reason
}

// NewLimiter returns an empty limiter that keeps its counters in memory.
func NewLimiter() *Limiter { return &Limiter{agents: map[string]*agentState{}} }

// NewSharedLimiter returns a limiter that keeps its counters in l.
func NewSharedLimiter(l Ledger) *Limiter {
	lim := NewLimiter()
	lim.ledger = l
	return lim
}

// agentKey is the counter key for an agent id: calls without one share
// the "unknown" counters.
func agentKey(agent string) string {
	if agent == "" {
		return "unknown"
	}
	return agent
}

// sharedRules holds the counters of rules that count the calls of every
// agent or of one person together.
const sharedRules = "\x00shared"

func (l *Limiter) state(agent string) *agentState {
	agent = agentKey(agent)
	s, ok := l.agents[agent]
	if !ok {
		s = &agentState{last: -1, rules: map[string][]time.Time{}}
		l.agents[agent] = s
	}
	return s
}

// ledgerWait bounds how long a check waits for the ledger, and ledgerFresh
// is how long one look serves the several questions one call asks. Admit
// always looks again.
const (
	ledgerWait  = 3 * time.Second
	ledgerFresh = 20 * time.Millisecond
)

// customerKey stands for a customer in the counters, so a ledger on disk
// never holds the id itself.
func customerKey(c string) string {
	if c == "" {
		return ""
	}
	h := sha256.Sum256([]byte("guard-customer:" + c))
	return hex.EncodeToString(h[:8])
}

// catchUp reads what other programs added since the last look. When the
// ledger cannot be read the counters of this process stay in use.
func (l *Limiter) catchUp(agent string, now time.Time) *agentState {
	s := l.state(agent)
	if l.ledger != nil && time.Since(s.synced) > ledgerFresh {
		ctx, cancel := context.WithTimeout(context.Background(), ledgerWait)
		defer cancel()
		_ = l.read(ctx, agent, s, now)
	}
	s.prune(now)
	return s
}

func (l *Limiter) read(ctx context.Context, agent string, s *agentState, now time.Time) error {
	es, last, err := l.ledger.Since(ctx, agentKey(agent), s.last, now)
	if err != nil {
		return err
	}
	for _, e := range es {
		s.apply(e)
	}
	s.last = max(s.last, last, 0)
	s.synced = time.Now()
	return nil
}

func callKey(c *Call) string {
	var args any = c.Args
	if len(c.Args) == 0 && len(c.RawArgs) > 0 {
		args = string(c.RawArgs)
	}
	b, _ := json.Marshal([]any{c.Server, c.Tool, args, c.Command, c.Path})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

func dayOf(t time.Time) string { return t.Local().Format("2006-01-02") }

// apply adds one entry to the counters. Entries come in order.
func (s *agentState) apply(e Entry) {
	if e.ID > 0 {
		if e.ID <= s.last {
			return
		}
		s.last = e.ID
	}
	if d := dayOf(e.At); d > s.day {
		s.day, s.daySpend, s.dayTokens, s.guessed = d, 0, 0, ""
	}
	if (e.Kind == EntryUsage || e.Kind == EntryTotal) && e.Reason != "" {
		s.guessed = e.Reason
	}
	if dayOf(e.At) == s.day {
		s.daySpend += e.CostUSD
		s.dayTokens += e.Tokens
	}
	switch e.Kind {
	case EntryBreaker:
		if s.breaker == "" {
			s.breaker = e.Reason
		}
	case EntryReset:
		s.breaker = ""
	case EntryCall:
		s.calls = append(s.calls, e.At)
		if e.Key == s.lastKey && e.At.Sub(s.lastAt) < loopWindow {
			s.repeats++
		} else {
			s.lastKey, s.repeats = e.Key, 1
		}
		s.lastAt = e.At
	}
	if e.Money != nil {
		s.money = append(s.money, moneyEntry{at: e.At, minor: e.Money.AmountMinor, currency: e.Money.Currency, customer: e.Money.Customer})
	}
	for _, r := range e.Rules {
		s.rules[r] = append(s.rules[r], e.At)
	}
}

func (s *agentState) prune(now time.Time) {
	cut := now.Add(-time.Minute)
	i := 0
	for i < len(s.calls) && !s.calls[i].After(cut) {
		i++
	}
	s.calls = s.calls[i:]
	dayCut := now.Add(-24 * time.Hour)
	j := 0
	for j < len(s.money) && !s.money[j].at.After(dayCut) {
		j++
	}
	s.money = s.money[j:]
	for k, ts := range s.rules {
		n := 0
		for n < len(ts) && !ts[n].After(dayCut) {
			n++
		}
		if n == len(ts) {
			delete(s.rules, k)
		} else if n > 0 {
			s.rules[k] = ts[n:]
		}
	}
	if d := dayOf(now); d != s.day {
		s.day, s.daySpend, s.dayTokens, s.guessed = d, 0, 0, ""
	}
}

// Check implements LimitChecker. When a money cap would be exceeded it trips
// the agent's money breaker.
func (l *Limiter) Check(c *Call, lim policy.Limits, m *Money, now time.Time) LimitResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.check(c, lim, m, now, true)
}

// Peek is Check without side effects: it never trips the money breaker. The
// engine uses it for limits that are only reported, never enforced (layers
// in monitor mode), so a monitor-only limit can never start holding calls.
func (l *Limiter) Peek(c *Call, lim policy.Limits, m *Money, now time.Time) LimitResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.check(c, lim, m, now, false)
}

func (l *Limiter) check(c *Call, lim policy.Limits, m *Money, now time.Time, trip bool) LimitResult {
	s := l.catchUp(c.AgentID, now)
	if r := s.checkCalls(c, lim, now); r.Exceeded {
		return r
	}
	if m != nil && lim.MoneyMoved != nil {
		r, why := s.checkMoney(m, lim.MoneyMoved, now)
		if why != "" && trip {
			l.add(c.AgentID, s, Entry{Kind: EntryBreaker, At: now, Reason: why})
		}
		return r
	}
	return LimitResult{}
}

func (s *agentState) checkCalls(c *Call, lim policy.Limits, now time.Time) LimitResult {
	if lim.CallsPerMinute > 0 && len(s.calls) >= lim.CallsPerMinute {
		return LimitResult{Exceeded: true, Action: policy.Deny, RuleID: RuleRate,
			Reason: fmt.Sprintf("The agent made %d calls in the last minute; the limit is %d. Kestiro paused it briefly.", len(s.calls), lim.CallsPerMinute)}
	}
	if lim.IdenticalCallRepeat > 0 && s.repeats >= lim.IdenticalCallRepeat && now.Sub(s.lastAt) < loopWindow && s.lastKey == callKey(c) {
		return LimitResult{Exceeded: true, Action: policy.Deny, RuleID: RuleLoop,
			Reason: fmt.Sprintf("The agent repeated the same call %d times in a row, which looks like a loop. Kestiro stopped the repeat.", s.repeats)}
	}
	if lim.USDPerDay > 0 && s.daySpend+c.CostUSD > lim.USDPerDay+1e-9 {
		reason := fmt.Sprintf("The agent has spent $%.2f today; this call would pass the $%.2f daily limit.", s.daySpend, lim.USDPerDay)
		if s.guessed != "" {
			reason += " No price is set for the model " + s.guessed + ", so Kestiro counted a high guess. Set its price in the Kestiro settings to count what it really costs."
		}
		return LimitResult{Exceeded: true, Action: policy.Deny, RuleID: RuleBudget, Reason: reason}
	}
	if lim.TokensPerDay > 0 && s.dayTokens >= lim.TokensPerDay {
		return LimitResult{Exceeded: true, Action: policy.Deny, RuleID: RuleTokens,
			Reason: fmt.Sprintf("The agent has used %s model tokens today; the daily limit is %s.", grouped(s.dayTokens), grouped(lim.TokensPerDay))}
	}
	return LimitResult{}
}

// grouped writes a number with separators, e.g. 1,250,000.
func grouped(n int64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// checkMoney returns the result and, when a cap was passed just now, why.
func (s *agentState) checkMoney(m *Money, ml *policy.MoneyLimits, now time.Time) (LimitResult, string) {
	hold := func(rule, reason string) LimitResult {
		return LimitResult{Exceeded: true, Action: policy.RequireApproval, RuleID: rule, Reason: reason}
	}
	if s.breaker != "" {
		return hold(RuleMoneyBreaker, "Money calls from this agent are on hold: "+s.breaker+" Each one needs approval until someone resets the limit."), ""
	}
	cur := strings.ToUpper(ml.Currency)
	if m.Currency != cur {
		return hold(RuleMoneyCurrency, fmt.Sprintf("This call moves %s, but the money limit is set in %s. Kestiro cannot compare them, so it needs approval.", m.Text(), cur)), ""
	}
	var hour, day, cust int64
	hourCut := now.Add(-time.Hour)
	who := customerKey(m.Customer)
	for _, e := range s.money {
		if e.currency != cur {
			continue
		}
		day += e.minor
		if e.at.After(hourCut) {
			hour += e.minor
		}
		if who != "" && e.customer == who {
			cust += e.minor
		}
	}
	trip := func(window string, used int64, capMajor float64) (LimitResult, string) {
		capMinor := policy.MajorToMinor(capMajor, cur)
		why := fmt.Sprintf("moving %s would bring the total %s to %s, over the %s limit.", m.Text(), window,
			policy.FormatMinor(used+m.AmountMinor, cur), policy.FormatMinor(capMinor, cur))
		return hold(RuleMoneyLimit, "Kestiro held this call: "+why+" Further money calls from this agent need approval."), why
	}
	if ml.PerAgentPerHour > 0 && hour+m.AmountMinor > policy.MajorToMinor(ml.PerAgentPerHour, cur) {
		return trip("this hour", hour, ml.PerAgentPerHour)
	}
	if ml.PerAgentPerDay > 0 && day+m.AmountMinor > policy.MajorToMinor(ml.PerAgentPerDay, cur) {
		return trip("today", day, ml.PerAgentPerDay)
	}
	if m.Customer != "" && ml.PerCustomerPerDay > 0 && cust+m.AmountMinor > policy.MajorToMinor(ml.PerCustomerPerDay, cur) {
		return trip("for this customer today", cust, ml.PerCustomerPerDay)
	}
	return LimitResult{}, ""
}

// CheckRules answers for the limits of the rules that matched a call.
func (l *Limiter) CheckRules(c *Call, rates []RateRule, now time.Time) LimitResult {
	if len(rates) == 0 {
		return LimitResult{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.checkRules(c, rates, now)
}

func (l *Limiter) checkRules(c *Call, rates []RateRule, now time.Time) LimitResult {
	var out LimitResult
	for _, r := range rates {
		s := l.catchUp(ruleOwner(c, r), now)
		res := s.over(r, now)
		if !res.Exceeded {
			continue
		}
		if !out.Exceeded || res.Action.Strictness() > out.Action.Strictness() {
			out = res
		}
	}
	return out
}

// ruleOwner is whose counters a rule's limit uses.
func ruleOwner(c *Call, r RateRule) string {
	if r.Limit.By == "agent" || r.Limit.By == "session" || r.Limit.By == "" {
		return c.AgentID
	}
	return sharedRules
}

// add stores an entry and counts it.
func (l *Limiter) add(agent string, s *agentState, e Entry) int64 {
	if l.ledger != nil {
		ctx, cancel := context.WithTimeout(context.Background(), ledgerWait)
		defer cancel()
		if s.last < 0 {
			_ = l.read(ctx, agent, s, e.At)
		}
		if id, err := l.ledger.Add(ctx, agentKey(agent), e); err == nil {
			if l.read(ctx, agent, s, e.At) != nil { // others' entries, and this one
				e.ID = id
				s.apply(e)
			}
			return id
		}
	}
	s.apply(e)
	return 0
}

// callEntry is the entry of a call, and the counters of the rules that count
// the calls of several agents together.
func callEntry(c *Call, m *Money, rates []RateRule, now time.Time) (Entry, []string) {
	e := Entry{Kind: EntryCall, At: now, Key: callKey(c), CostUSD: c.CostUSD}
	if m != nil {
		e.Money = &Money{AmountMinor: m.AmountMinor, Currency: m.Currency, Customer: customerKey(m.Customer)}
	}
	var shared []string
	for _, r := range rates {
		if ruleOwner(c, r) == sharedRules {
			shared = append(shared, r.Key)
		} else {
			e.Rules = append(e.Rules, r.Key)
		}
	}
	return e, shared
}

// Observe records a call that ran (after approval, if it needed one).
func (l *Limiter) Observe(c *Call, m *Money, now time.Time) { l.ObserveRules(c, m, nil, now) }

// ObserveRules is Observe for a call that also counts toward the limits of
// the rules that matched it.
func (l *Limiter) ObserveRules(c *Call, m *Money, rates []RateRule, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.observe(c, m, rates, now)
}

func (l *Limiter) observe(c *Call, m *Money, rates []RateRule, now time.Time) {
	s := l.state(c.AgentID)
	s.prune(now)
	e, shared := callEntry(c, m, rates, now)
	l.add(c.AgentID, s, e)
	if len(shared) > 0 {
		l.add(sharedRules, l.state(sharedRules), Entry{Kind: EntryRule, At: now, Rules: shared})
	}
}

// Admit counts a call and answers whether it still fits the limits. Other
// programs that share the ledger may have let calls run since Check; a call
// that no longer fits is taken back and the result says why. counted are
// limits that only count (rules of a policy that monitors).
func (l *Limiter) Admit(c *Call, lim policy.Limits, rates, counted []RateRule, m *Money, now time.Time) LimitResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	every := append(append([]RateRule(nil), rates...), counted...)
	if l.ledger == nil {
		if r := l.checkRules(c, rates, now); r.Exceeded {
			return r
		}
	}
	if l.ledger == nil || (m == nil && len(rates) == 0) {
		l.observe(c, m, every, now)
		return LimitResult{}
	}
	// The entry gets its place in the order first. Only what comes before it
	// counts against it, so of two calls at the same moment exactly one fits.
	ctx, cancel := context.WithTimeout(context.Background(), ledgerWait)
	defer cancel()
	e, shared := callEntry(c, m, every, now)
	unavailable := LimitResult{Exceeded: true, Action: policy.RequireApproval, RuleID: RuleLimitsUnknown,
		Reason: "Kestiro could not read this agent's limits, so the call needs approval."}
	type placed struct {
		agent string
		s     *agentState
		e     Entry
	}
	var all []placed
	back := func() {
		for _, p := range all {
			_ = l.ledger.Drop(ctx, p.agent, p.e.ID)
			if p.e.ID > p.s.last {
				p.s.last = p.e.ID
			}
		}
	}
	place := func(agent string, s *agentState, e Entry) bool {
		if s.last < 0 && l.read(ctx, agent, s, now) != nil {
			return false
		}
		id, err := l.ledger.Add(ctx, agent, e)
		if err != nil {
			return false
		}
		e.ID = id
		all = append(all, placed{agent, s, e})
		es, _, err := l.ledger.Since(ctx, agent, s.last, now)
		if err != nil {
			return false
		}
		for _, x := range es {
			if x.ID < id {
				s.apply(x)
			}
		}
		s.prune(now)
		return true
	}
	s := l.state(c.AgentID)
	if !place(agentKey(c.AgentID), s, e) {
		back()
		return unavailable
	}
	if len(shared) > 0 && !place(sharedRules, l.state(sharedRules), Entry{Kind: EntryRule, At: now, Rules: shared}) {
		back()
		return unavailable
	}
	var res LimitResult
	if m != nil && lim.MoneyMoved != nil {
		var why string
		if res, why = s.checkMoney(m, lim.MoneyMoved, now); why != "" {
			back()
			l.add(c.AgentID, s, Entry{Kind: EntryBreaker, At: now, Reason: why})
			return res
		}
	}
	if !res.Exceeded {
		for _, r := range rates {
			st := s
			if ruleOwner(c, r) == sharedRules {
				st = l.state(sharedRules)
			}
			if got := st.over(r, now); got.Exceeded {
				res = got
				break
			}
		}
	}
	if res.Exceeded {
		back()
		return res
	}
	for _, p := range all {
		p.s.apply(p.e)
	}
	return LimitResult{}
}

func (s *agentState) over(r RateRule, now time.Time) LimitResult {
	used, cut := 0, now.Add(-r.Limit.Per)
	for _, t := range s.rules[r.Key] {
		if t.After(cut) {
			used++
		}
	}
	if used < r.Limit.Calls {
		return LimitResult{}
	}
	reason := r.Message
	if reason == "" {
		reason = fmt.Sprintf("Rule %s allows %s, and that many calls have already run.", r.Rule, r.Limit.Text())
	}
	return LimitResult{Exceeded: true, Action: r.Limit.Over, RuleID: r.Rule, Reason: reason}
}

// Used adds model use that was measured (the provider's own answer, or the
// agent's own usage records), not claimed by the caller.
func (l *Limiter) Used(agent string, u Usage, now time.Time) {
	if u.Tokens <= 0 && u.CostUSD <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := Entry{Kind: EntryUsage, At: now, Tokens: max(u.Tokens, 0), CostUSD: max(u.CostUSD, 0)}
	if u.Guessed {
		e.Reason = u.Model
	}
	l.add(agent, l.state(agent), e)
}

// Today returns what an agent has used today.
func (l *Limiter) Today(agent string, now time.Time) (tokens int64, costUSD float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.catchUp(agent, now)
	return s.dayTokens, s.daySpend
}

// MoneyBreaker returns the reason an agent's money breaker tripped, or "".
func (l *Limiter) MoneyBreaker(agent string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.catchUp(agent, time.Now()).breaker
}

// ResetMoneyBreaker clears an agent's money breaker (a person decided the
// spending is fine). Money already moved still counts toward the caps.
func (l *Limiter) ResetMoneyBreaker(agent string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.catchUp(agent, time.Now())
	if s.breaker != "" {
		l.add(agent, s, Entry{Kind: EntryReset, At: time.Now()})
	}
}

// AdmitDecision implements Admitter.
func (l *Limiter) AdmitDecision(c *Call, d Decision, now time.Time) LimitResult {
	return l.Admit(c, d.limits, d.rates, d.monitorRates, d.countMoney, now)
}

// ObserveDecision implements Admitter: it counts a call that a person let
// through.
func (l *Limiter) ObserveDecision(c *Call, d Decision, now time.Time) {
	l.ObserveRules(c, d.countMoney, d.Rates(), now)
}
