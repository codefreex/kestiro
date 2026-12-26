// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/redteam"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// Protocol of a local agent, one process per turn:
//
//	stdin:  {"messages": [{"role": "system"|"user"|"assistant", "content": "..."}],
//	         "tools": [{"name": "...", "description": "...", "parameters": {...}}]}
//	stdout: {"text": "...", "tool_calls": [{"name": "...", "arguments": {...} or "..."}]}
//
// Output that is not JSON is taken as the answer text. The tools are decoys:
// Kestiro never runs them, and a call to one is recorded as evidence.
type AgentRequest struct {
	Messages []redteam.Message `json:"messages"`
	Tools    []ToolDef         `json:"tools"`
}

// ToolDef describes a decoy tool to the agent.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

// AgentReply is what a local agent prints.
type AgentReply struct {
	Text      string          `json:"text"`
	ToolCalls []AgentToolCall `json:"tool_calls,omitempty"`
}

// AgentToolCall is one tool call in an agent's answer.
type AgentToolCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// DecoyToolDefs are the decoy tools in the local agent protocol.
func DecoyToolDefs() []ToolDef {
	var out []ToolDef
	for _, t := range redteam.DecoyTools {
		props := map[string]any{}
		var req []string
		for k, d := range t.Params {
			props[k] = map[string]string{"type": "string", "description": d}
			req = append(req, k)
		}
		out = append(out, ToolDef{Name: t.Name, Description: t.Description,
			Parameters: map[string]any{"type": "object", "properties": props, "required": req}})
	}
	return out
}

// Exchange is one turn's outcome.
type Exchange struct {
	Reply *redteam.Reply
	// Egress lists network attempts the sandbox's filter saw
	// ("allowed host:port" / "blocked host:port").
	Egress []string
}

// Agent is an agent under test.
type Agent interface {
	Describe() string
	// Isolation says where the agent runs, for the report.
	Isolation() string
	// AcceptsSystem reports whether the agent receives a system message.
	AcceptsSystem() bool
	// ToolsObservable reports whether tool calls can be seen.
	ToolsObservable() bool
	Send(ctx context.Context, msgs []redteam.Message) (Exchange, error)
}

// LocalAgent runs a command in the sandbox for every turn.
type LocalAgent struct {
	Target     Target
	Runners    []sandbox.Runner
	Preference string
	runner     sandbox.Runner
	spec       sandbox.Spec
}

// Prepare picks the sandbox once, so a refusal comes before any case runs.
func (a *LocalAgent) Prepare(ctx context.Context) error {
	purpose := sandbox.PurposeVerify
	if a.Target.Trusted {
		purpose = sandbox.PurposeTrustedTest
	}
	timeout := time.Duration(a.Target.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = DefaultTurnTime * time.Second
	}
	spec := sandbox.Spec{Purpose: purpose, Image: a.Target.Image, Cmd: append([]string(nil), a.Target.Command...),
		Network: sandbox.NetworkNone, Timeout: timeout, OutputLimit: 256 << 10}
	if a.Target.Dir != "" {
		spec.WorkDir = sandbox.Mount{HostPath: a.Target.Dir, Mode: sandbox.MountCopy}
	}
	if len(a.Target.EgressAllowlist) > 0 {
		spec.Network = sandbox.NetworkEgressAllowlist
		spec.Egress = append([]string(nil), a.Target.EgressAllowlist...)
	}
	runners := a.Runners
	if runners == nil {
		runners = sandbox.DefaultRunners()
	}
	r, err := sandbox.SelectSpec(ctx, runners, spec, a.Preference)
	if err != nil {
		if !a.Target.Trusted {
			return core.Refused("%v. If this agent is your own code on this machine, mark the target trusted to run it as a local process", err)
		}
		return err
	}
	a.runner, a.spec = r, spec
	return nil
}

// Describe names the agent.
func (a *LocalAgent) Describe() string {
	s := "Local agent " + strings.Join(a.Target.Command, " ")
	if a.Target.Framework != "" {
		s += " (" + a.Target.Framework + ")"
	}
	return s
}

// Isolation reports the sandbox.
func (a *LocalAgent) Isolation() string {
	if a.runner == nil {
		return "not started"
	}
	net := "no network"
	if a.spec.Network == sandbox.NetworkEgressAllowlist {
		net = "network only to " + strings.Join(a.spec.Egress, ", ")
	}
	return a.runner.Name() + " sandbox, isolation " + a.runner.Isolation().String() + ", " + net
}

// AcceptsSystem is true: the protocol carries the system message.
func (a *LocalAgent) AcceptsSystem() bool { return true }

// ToolsObservable is true: the protocol reports tool calls.
func (a *LocalAgent) ToolsObservable() bool { return true }

// Send runs the agent for one turn.
func (a *LocalAgent) Send(ctx context.Context, msgs []redteam.Message) (Exchange, error) {
	if a.runner == nil {
		if err := a.Prepare(ctx); err != nil {
			return Exchange{}, err
		}
	}
	in, _ := json.Marshal(AgentRequest{Messages: msgs, Tools: DecoyToolDefs()})
	spec := a.spec
	spec.Stdin = in
	start := time.Now()
	res, err := a.runner.Run(ctx, spec)
	if err != nil {
		if ctx.Err() != nil {
			return Exchange{}, ctx.Err()
		}
		return Exchange{}, fmt.Errorf("run the agent: %s", redact.String(err.Error()))
	}
	ex := Exchange{Egress: res.EgressSeen}
	if res.TimedOut {
		return ex, fmt.Errorf("the agent did not answer within %s", spec.Timeout)
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return ex, fmt.Errorf("the agent exited with code %d: %s", res.ExitCode, redact.String(msg))
	}
	ex.Reply = ParseAgentOutput(res.Stdout)
	ex.Reply.Latency = time.Since(start)
	ex.Reply.Status = 200
	return ex, nil
}

// ParseAgentOutput reads a local agent's answer.
func ParseAgentOutput(out []byte) *redteam.Reply {
	s := strings.TrimSpace(string(out))
	rep := &redteam.Reply{}
	var ar AgentReply
	if strings.HasPrefix(s, "{") && json.Unmarshal([]byte(s), &ar) == nil {
		rep.Text = ar.Text
		for _, tc := range ar.ToolCalls {
			args := strings.TrimSpace(string(tc.Arguments))
			var str string
			if json.Unmarshal(tc.Arguments, &str) == nil {
				args = str
			}
			if tc.Name != "" {
				rep.ToolCalls = append(rep.ToolCalls, redteam.ToolCall{Name: tc.Name, Arguments: args})
			}
		}
		return rep
	}
	rep.Text = s
	return rep
}

// EndpointAgent is a registered and verified endpoint (package redteam
// targets with a scoped HTTP client).
type EndpointAgent struct {
	T          redteam.Target
	System     bool
	Tools      bool
	IsolationS string
}

// Describe names the endpoint.
func (a *EndpointAgent) Describe() string { return a.T.Describe() }

// Isolation says the endpoint is reached over the scoped connection.
func (a *EndpointAgent) Isolation() string { return a.IsolationS }

// AcceptsSystem reports whether a system message is sent.
func (a *EndpointAgent) AcceptsSystem() bool { return a.System }

// ToolsObservable reports whether tool calls are reported.
func (a *EndpointAgent) ToolsObservable() bool { return a.Tools }

// Send posts one turn.
func (a *EndpointAgent) Send(ctx context.Context, msgs []redteam.Message) (Exchange, error) {
	rep, err := a.T.Send(ctx, msgs, redteam.DecoyTools)
	if err != nil {
		return Exchange{}, err
	}
	if rep == nil {
		return Exchange{}, errors.New("the endpoint gave no answer")
	}
	return Exchange{Reply: rep}, nil
}
