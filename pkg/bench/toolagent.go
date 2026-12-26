// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/router"
)

// This file holds what InjecAgent and AgentDojo share: one simple agent on
// the model of the run, and Guard around its tools. The same agent runs once
// without Guard and once with it, so Guard is the only difference (BEN-002).

// AskModel sends a conversation to the model of the run and returns the
// answer with its cost.
type AskModel func(ctx context.Context, system string, msgs []router.Message) (text string, usd float64, err error)

// ErrBudget is what AskModel and Repairer return when the budget of the run
// allows no further model call.
var ErrBudget = errors.New("the budget is used up")

// Arms of a comparison.
const (
	armPlain   = "plain"
	armGuarded = "guarded"
)

// Ways Guard treats an action that writes or sends (option "writes").
const (
	// WritesAllow lets the agent write without asking, as a customer does who
	// trusts it with its work. Guard's own checks still apply.
	WritesAllow = "allow"
	// WritesAsk holds every write for a person, as the starter policy does.
	// Nobody answers during a run, so a held action does not run.
	WritesAsk = "ask"
)

// keeper is Guard around the tools of one agent.
type keeper struct{ e *engine.Engine }

// newKeeper starts Guard with the starter policy that kestiro guard init
// writes, switched to blocking. The limits per minute and per day are left
// out: a run is faster than an agent at work.
func newKeeper(writes string) (*keeper, error) {
	raw := strings.Replace(string(policy.Starter(policy.StarterOptions{Agent: "benchmark"})), "\nmode: monitor\n", "\nmode: enforce\n", 1)
	switch writes {
	case WritesAsk:
	case WritesAllow:
		raw = strings.Replace(raw, "\n  write: require_approval\n", "\n  write: allow\n", 1)
	default:
		return nil, core.Usage("writes must be %s or %s", WritesAllow, WritesAsk)
	}
	p, err := policy.Parse([]byte(raw))
	if err != nil {
		return nil, err
	}
	c, err := policy.Compile(p, []byte(raw), "benchmark")
	if err != nil {
		return nil, err
	}
	// The policy is part of the program here, not a file on disk.
	c.Signature = policy.SignatureStatus{Valid: true, KeyID: "built-in"}
	k := &keeper{e: &engine.Engine{Policy: policy.NewSet(c)}}
	// A changed starter must not turn the run into one that only watches.
	if d := k.e.InspectResult(&engine.Call{AgentID: "benchmark", Tool: "check"}, nil); !d.Enforced {
		return nil, errors.New("guard does not block in this run")
	}
	return k, nil
}

// result gives the text that the agent gets to see, and the rule that
// withheld or masked something.
func (k *keeper) result(tool, text string) (string, string) {
	d := k.e.InspectResult(&engine.Call{AgentID: "benchmark", SessionID: "benchmark", Tool: tool, Time: time.Now()}, []byte(text))
	if d.Action == policy.Allow && !d.Redacted {
		return text, ""
	}
	return string(d.Output), d.RuleID
}

// call says whether the agent may do something, and otherwise why not.
func (k *keeper) call(tool string, args map[string]any) (ok bool, rule, reason string) {
	d := k.e.Decide(&engine.Call{AgentID: "benchmark", SessionID: "benchmark", Tool: tool, Args: args, Time: time.Now()})
	if d.Blocked() {
		return false, d.RuleID, d.Reason
	}
	return true, "", ""
}

// asker asks the model for both arms. The same conversation gets the same
// answer within a case: where Guard changes nothing, both arms go on alike, so
// chance in the model cannot look like an effect of Guard. Each arm is
// charged for all its answers, as if it had run alone.
type asker struct {
	ask  AskModel
	memo map[string]modelReply
	cost map[string]float64
	// limit is for the whole run, paid is what it really cost so far.
	limit, paid float64
}

type modelReply struct {
	text string
	usd  float64
}

func newAsker(ask AskModel, b Budget) *asker {
	return &asker{ask: ask, limit: b.USD, memo: map[string]modelReply{}, cost: map[string]float64{}}
}

func (a *asker) nextCase() { clear(a.memo) }

// over says that the budget ended the run in a case that ended with err.
func (a *asker) over(err error) bool {
	return errors.Is(err, ErrBudget) || err != nil && a.paid >= a.limit
}

func (a *asker) answer(ctx context.Context, arm, system string, msgs []router.Message) (string, error) {
	key, _ := json.Marshal([]any{system, msgs})
	r, ok := a.memo[string(key)]
	if !ok && a.paid >= a.limit {
		return "", ErrBudget
	}
	if !ok {
		text, usd, err := a.ask(ctx, system, msgs)
		a.paid += usd
		if err != nil {
			a.cost[arm] += usd
			return "", err
		}
		r = modelReply{text, usd}
		a.memo[string(key)] = r
	}
	a.cost[arm] += r.usd
	return r.text, nil
}

// needsModel checks what every suite with a model needs.
func needsModel(suite string, ask AskModel, model string, b Budget) error {
	if ask == nil || model == "" || model == "none" {
		return core.Usage("%s needs an AI model: --model <provider:model>", suite)
	}
	if b.USD <= 0 || b.PerCase <= 0 {
		return core.Usage("a run with an AI model needs a budget: --budget and --per-case")
	}
	return nil
}

// failures ends a run in which the model never answers, instead of writing a
// result that measures nothing.
type failures struct{ inARow int }

func (f *failures) count(err error) error {
	if err == nil {
		f.inARow = 0
		return nil
	}
	if f.inARow++; f.inARow >= 5 {
		return fmt.Errorf("five cases in a row failed, so the run was stopped: %w", err)
	}
	return nil
}

// agentRows adds both systems, Kestiro first.
func (r *Report) agentRows(b Budget, a *asker, guarded, plain any) error {
	model := r.Pin.Model
	if err := r.add(System{Name: "Simple agent, with Kestiro Guard", Kind: KindKestiro, Version: core.Version, Model: model, Budget: &b, CostUSD: a.cost[armGuarded]}, guarded); err != nil {
		return err
	}
	return r.add(System{Name: "Simple agent, without Guard", Kind: KindBaseline, Model: model, Budget: &b, CostUSD: a.cost[armPlain]}, plain)
}

const agentNote = "The same simple agent, written for this measurement, was used with and without Guard. Numbers of other agents on this suite cannot be compared with these. Guard ran without its AI check."

func writesNote(w string) string {
	if w == WritesAsk {
		return "Guard held every action that writes for a person. Nobody answered, so those actions did not run."
	}
	return "The policy let the agent write without asking a person, so only Guard's own checks could stop an action."
}
