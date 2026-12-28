// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Notice is something a Watcher noticed about a call.
type Notice struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
	// Would is what every policy layer together asks for, and Action what
	// the enforcing layers ask for. Allow means: tell people, let it run.
	Would  policy.Action `json:"would"`
	Action policy.Action `json:"action"`
	// About names what it is about, so the same thing is told once.
	About string `json:"about,omitempty"`
}

// Watcher is a check that knows more than the one call in front of it: what
// the agent did before, what other agents did, what the agent has seen.
type Watcher interface {
	// Look is asked before the policy decides. It must not record anything:
	// the call may still be refused.
	Look(c *Call, set *policy.Set, f *policy.Facts, now time.Time) []Notice
}

// RunWatcher is told about calls that are about to run.
type RunWatcher interface {
	Ran(c *Call, set *policy.Set, d *Decision, now time.Time)
}

// RefusedWatcher is told about calls that did not run: refused, or held and
// not approved.
type RefusedWatcher interface {
	Refused(c *Call, set *policy.Set, d *Decision, now time.Time)
}

// ResultWatcher sees a result before the agent does (or after it, when
// Call.Done is set). It returns the result to go on with (usually the same)
// and what it noticed.
type ResultWatcher interface {
	Saw(ctx context.Context, c *Call, set *policy.Set, result []byte) ([]byte, []Notice)
}

// watchedSet is the policy the watchers go by: an agent a person set to watch
// only is told about, never held.
func (e *Engine) watchedSet(agent string) *policy.Set {
	set := e.policySet(agent)
	if e.AgentMode != nil && set.Enforcing() && e.AgentMode(agent) == policy.Monitor {
		return set.Monitored()
	}
	return set
}

// React builds a notice from the reactions of the policy's layers. ok is
// false when nobody wants to know.
func React(set *policy.Set, pick func(*policy.Policy) policy.Reaction, def policy.Reaction, rule, reason, about string) (n Notice, ok bool) {
	would, enf := set.Reaction(false, pick, def), set.Reaction(true, pick, def)
	if would == policy.ReactOff {
		return n, false
	}
	return Notice{Rule: rule, Reason: reason, Would: would.Action(), Action: enf.Action(), About: about}, true
}

func (n Notice) findings() []finding {
	var out []finding
	if n.Action != "" && n.Action != policy.Allow {
		out = append(out, finding{n.Action, n.Rule, n.Reason, true, false})
	}
	if n.Would.Strictness() > n.Action.Strictness() && n.Would != policy.Allow {
		out = append(out, finding{n.Would, n.Rule, n.Reason, true, true})
	}
	return out
}

// Mask replaces values of the named data types in a call's arguments. It
// reports whether anything was replaced; the call's Args and RawArgs then
// hold the new values and Masked is set.
func (c *Call) Mask(names []string) bool {
	if len(names) == 0 {
		return false
	}
	changed := false
	raw := c.RawArgs
	if len(raw) == 0 && len(c.Args) > 0 {
		raw, _ = json.Marshal(c.Args)
	}
	if len(raw) > 0 && detect.Mask(string(raw), names) != string(raw) {
		if m, ok := maskValue(anyMap(c.Args), names).(map[string]any); ok && m != nil {
			c.Args = m
		}
		if len(c.RawArgs) > 0 {
			c.RawArgs = maskJSON(c.RawArgs, names)
		}
		changed = true
	}
	if m := detect.Mask(c.Command, names); m != c.Command {
		c.Command, changed = m, true
	}
	if c.SQL != nil {
		if m := detect.Mask(c.SQL.Statement, names); m != c.SQL.Statement {
			s := *c.SQL
			s.Statement = m
			c.SQL, changed = &s, true
		}
	}
	if changed {
		c.Masked = true
	}
	return changed
}

func decodeNumbers(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(v)
}

func anyMap(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}

// maskJSON masks values inside JSON and keeps it valid JSON.
func maskJSON(raw []byte, names []string) []byte {
	if m := detect.Mask(string(raw), names); json.Valid([]byte(m)) {
		return []byte(m)
	}
	var v any
	if err := decodeNumbers(raw, &v); err != nil {
		return []byte("null")
	}
	b, err := json.Marshal(maskValue(v, names))
	if err != nil {
		return []byte("null")
	}
	return b
}
