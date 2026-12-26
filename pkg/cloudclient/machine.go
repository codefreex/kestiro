// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cloudclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/codefreex/kestiro/pkg/cloudclient/cloudsig"
)

// This file is what a linked machine sends and reads with its own
// credential (MachineToken): held actions, signed answers, central
// policies, its agents and their sessions.

func (c *Client) machine(ctx context.Context, method, path string, in, out any) error {
	return c.do(ctx, method, "/api/v1/agent-control"+path, in, out, noAuth(), withMachine(c.MachineToken))
}

// HeldAction is an action waiting for a person, as sent to Cloud. It holds
// a masked summary, never the raw arguments.
type HeldAction struct {
	// RequestKey is this machine's id for the request: sending it again
	// (after a lost answer) never makes a second request.
	RequestKey       string         `json:"request_key"`
	SubjectID        string         `json:"subject_id"`
	ActionDigest     string         `json:"action_digest"`
	Kind             string         `json:"kind"`
	Title            string         `json:"title"`
	Summary          string         `json:"summary"`
	Details          map[string]any `json:"details,omitempty"`
	Risk             string         `json:"risk"`
	Agent            string         `json:"agent"`
	Tool             string         `json:"tool"`
	NeedsPhone       bool           `json:"needs_phone"`
	ExpiresInSeconds int            `json:"expires_in_seconds"`
}

// CloudApproval is a held action as Cloud knows it. Statement is the signed
// answer; act on nothing else.
type CloudApproval struct {
	ID           string    `json:"id"`
	Status       string    `json:"status"`
	DecidedVia   string    `json:"decided_via"`
	ActionDigest string    `json:"action_digest"`
	ExpiresAt    time.Time `json:"expires_at"`
	Statement    string    `json:"statement"`
}

// Hold asks people in Cloud and on paired phones about a held action.
func (c *Client) Hold(ctx context.Context, a HeldAction) (*CloudApproval, error) {
	var out CloudApproval
	if err := c.machine(ctx, http.MethodPost, "/approvals", a, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Answer reads a held action's state, waiting up to wait (at most 30
// seconds) for somebody to answer.
func (c *Client) Answer(ctx context.Context, id string, wait time.Duration) (*CloudApproval, error) {
	var out CloudApproval
	path := "/approvals/" + url.PathEscape(id) + "?wait=" + strconv.Itoa(int(wait.Seconds()))
	if err := c.machine(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CloseHeld tells Cloud that a held action needs no answer any more. status
// is approved or denied (answered on this computer), expired or cancelled.
func (c *Client) CloseHeld(ctx context.Context, id, status, by, reason string) (*CloudApproval, error) {
	var out CloudApproval
	in := map[string]string{"status": status, "by": by, "reason": reason}
	if err := c.machine(ctx, http.MethodPost, "/approvals/"+url.PathEscape(id)+"/close", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// What a computer did with an answer from Cloud.
const (
	OutcomeUsed      = "used"
	OutcomeUntrusted = "phone_not_trusted" // it waits until that phone is trusted here
	OutcomeNotUsed   = "not_used"
)

// Outcome tells Cloud what became of an answer, so the people who gave it
// see it.
func (c *Client) Outcome(ctx context.Context, id, outcome, note string) error {
	return c.machine(ctx, http.MethodPost, "/approvals/"+url.PathEscape(id)+"/outcome", map[string]string{"outcome": outcome, "note": note}, nil)
}

// CentralPolicy is one signed policy from Cloud.
type CentralPolicy struct {
	ID        string `json:"id"`
	Scope     string `json:"scope"`
	Target    string `json:"target"`
	Version   int    `json:"version"`
	SHA256    string `json:"sha256"`
	KeyID     string `json:"key_id"`
	Body      string `json:"policy"`
	Signature string `json:"signature"`
}

// CentralPolicies is every policy for this machine and the signed list of
// what is in force.
type CentralPolicies struct {
	Policies     []CentralPolicy `json:"policies"`
	Statement    string          `json:"statement"`
	Team         string          `json:"team"`
	SigningKey   SigningKey      `json:"policy_signing_key"`
	PreviousKeys []PreviousKey   `json:"previous_policy_keys"`
}

// CentralPolicies fetches the organization's policies for this machine.
func (c *Client) CentralPolicies(ctx context.Context) (*CentralPolicies, error) {
	var out CentralPolicies
	if err := c.machine(ctx, http.MethodGet, "/policies", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// How a stop from Cloud reaches the agents on a machine.
const (
	// ReachAlways: a follower runs in the background, also while no agent
	// gateway runs.
	ReachAlways = "always"
	// ReachWhileRunning: only while a gateway or the console runs.
	ReachWhileRunning = "while_running"
)

// MachineReport is what the machine enforces.
type MachineReport struct {
	Policies      []cloudsig.PolicyRef `json:"policies"`
	PolicyProblem string               `json:"policy_problem"`
	SendsContent  bool                 `json:"sends_content"`
	StopReach     string               `json:"stop_reach"`
	// Recovery is nil when this computer cannot tell.
	Recovery *RecoveryReport `json:"recovery,omitempty"`
}

// RecoveryReport says how many databases and stores Recovery is set up for
// on this machine, and for how many of them changes are recorded and the
// last check passed. Their names stay on the machine.
type RecoveryReport struct {
	Places    int `json:"places"`
	Recording int `json:"recording"`
}

// Report sends r to Cloud, for the Machines page.
func (c *Client) Report(ctx context.Context, r MachineReport) error {
	if r.Policies == nil {
		r.Policies = []cloudsig.PolicyRef{}
	}
	return c.machine(ctx, http.MethodPost, "/report", r, nil)
}

// AgentReport is one agent seen on this machine.
type AgentReport struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Team        string `json:"team"`
	Environment string `json:"environment"`
}

// ReportAgents sends the agents seen on this machine. The notice, when not
// empty, is about the plan (protection never depends on it).
func (c *Client) ReportAgents(ctx context.Context, agents []AgentReport) (notice string, err error) {
	var out struct {
		Notice string `json:"plan_notice"`
	}
	if err := c.machine(ctx, http.MethodPost, "/agents", map[string]any{"agents": agents}, &out); err != nil {
		return "", err
	}
	return out.Notice, nil
}

// SessionStep is one recorded step of a session.
type SessionStep struct {
	Seq       int             `json:"seq"`
	Kind      string          `json:"kind"`
	CallSeq   *int            `json:"call_seq,omitempty"`
	At        time.Time       `json:"at"`
	Server    string          `json:"server,omitempty"`
	Tool      string          `json:"tool"`
	Args      string          `json:"args"`
	Result    string          `json:"result"`
	Decision  string          `json:"decision"`
	RuleID    string          `json:"rule_id"`
	Reason    string          `json:"reason,omitempty"`
	LatencyMS int             `json:"latency_ms"`
	PrevHash  string          `json:"prev_hash"`
	Hash      string          `json:"hash"`
	Changes   json.RawMessage `json:"changes,omitempty"`
}

// SessionUpload is a session with the steps Cloud does not have yet.
type SessionUpload struct {
	ID             string         `json:"id"`
	Agent          string         `json:"agent"`
	StartedAt      time.Time      `json:"started_at"`
	EndedAt        *time.Time     `json:"ended_at"`
	CostUSD        float64        `json:"cost_usd"`
	DecisionCounts map[string]int `json:"decision_counts"`
	HashHead       string         `json:"hash_head"`
	Steps          []SessionStep  `json:"calls"`
}

// StoredSession is what Cloud kept of an upload.
type StoredSession struct {
	ID      string `json:"id"`
	LocalID string `json:"local_id"`
	ChainOK bool   `json:"chain_ok"`
}

// UploadSessions sends session steps. Sending the same step twice is safe.
func (c *Client) UploadSessions(ctx context.Context, sessions []SessionUpload) ([]StoredSession, error) {
	var out struct {
		Sessions []StoredSession `json:"sessions"`
	}
	if err := c.machine(ctx, http.MethodPost, "/sessions", map[string]any{"sessions": sessions}, &out); err != nil {
		return nil, fmt.Errorf("send session history: %w", err)
	}
	return out.Sessions, nil
}
