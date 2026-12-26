// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// Refunds of more than 100 need a person, however the agent makes them.
const refundPolicy = `version: 1
mode: enforce
defaults:
  read: allow
  write: allow
tools:
  refund:
    kind: write
    money: {amount: amount, unit: major, currency: currency}
rules:
  - id: big-refunds
    when: {money.amount_gt: 100}
    then: require_approval
`

type agentRun struct {
	Messages []struct {
		Content string `json:"content"`
	} `json:"messages"`
	Paid    []map[string]any `json:"paid"`
	Session string           `json:"session"`
}

// TestREQ_GAP052_RefundIsHeldWithOnlyTheToolListWrapped: a support agent
// written for a common AI library has its tool list wrapped, and nothing else.
// Its refund waits for a person, runs only when approved, and the decision is
// in the session's recording. The same holds for a wrapped Stripe client.
func TestREQ_GAP052_RefundIsHeldWithOnlyTheToolListWrapped(t *testing.T) {
	sdk, err := filepath.Abs("../../sdk")
	if err != nil {
		t.Fatal(err)
	}
	node := (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(filepath.Join(sdk, "ts/src/index.ts")), "/")}).String()
	agents := []struct{ name, program, script, lib string }{
		{"node", "node", "agent.mjs", node},
		{"python", "python", "agent.py", filepath.Join(sdk, "python", "src")},
	}
	const refund = `["refund",{"charge":"ch_1","amount":900,"currency":"EUR"}]`
	cases := []struct {
		name, ask, patience string
		answer              string // approve, refuse or none
		wantPaid            int
		wantSaid            string
		tool                string
	}{
		{"approved", `[["look_up_order",{"order":7}],` + refund + `]`, "60000", "approve", 1, "succeeded", "refund"},
		{"refused", `[` + refund + `]`, "60000", "refuse", 0, "refund did not run", "refund"},
		{"nobody answers", `[` + refund + `]`, "0", "none", 0, "refund did not run", "refund"},
		{"small", `[["refund",{"charge":"ch_1","amount":20,"currency":"EUR"}]]`, "60000", "none", 1, "succeeded", "refund"},
		{"Stripe client approved", "stripe", "60000", "approve", 1, "succeeded", "stripe.refunds.create"},
	}
	tested := 0
	for _, a := range agents {
		program, err := exec.LookPath(a.program)
		if err != nil && a.program == "python" {
			program, err = exec.LookPath("python3")
		}
		if err != nil {
			t.Logf("%s is not installed; its library is not tested here", a.name)
			continue
		}
		tested++
		for _, c := range cases {
			t.Run(a.name+" "+c.name, func(t *testing.T) {
				t.Parallel()
				env := newEnv(t, refundPolicy, true, Options{ApprovalWait: -1})
				auth := StaticAuth{Secret: NewSecret(), Identity: Identity{Agent: "support-bot", Source: "sdk"}}
				ts := newServer(t, env, auth, nil, nil)
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
				defer cancel()
				cmd := exec.CommandContext(ctx, program, filepath.Join("testdata", "supportagent", a.script))
				cmd.Env = append(os.Environ(), "SDK="+a.lib, "ASK="+c.ask, "PATIENCE="+c.patience,
					"KESTIRO_GUARD_URL="+ts.URL, "KESTIRO_GUARD_TOKEN="+auth.Secret, "KESTIRO_GUARD_SESSION=")
				var errs strings.Builder
				cmd.Stderr = &errs
				out, err := cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				var run agentRun
				waited := false
				lines := bufio.NewScanner(out)
				lines.Buffer(nil, 1<<20)
				for lines.Scan() {
					if strings.Contains(lines.Text(), `"waiting"`) {
						waited = true
						answer(t, env, c.answer)
						continue
					}
					_ = json.Unmarshal(lines.Bytes(), &run)
				}
				if err := cmd.Wait(); err != nil || len(run.Messages) == 0 {
					t.Fatalf("agent: %v\n%s", err, errs.String())
				}
				last := run.Messages[len(run.Messages)-1].Content
				if len(run.Paid) != c.wantPaid || !strings.Contains(last, c.wantSaid) {
					t.Fatalf("paid %v, and the model was told %q", run.Paid, last)
				}
				if waited != (c.name != "small") {
					t.Fatalf("waited for a person: %v", waited)
				}
				if c.ask == "stripe" {
					if m, _ := run.Paid[0]["metadata"].(map[string]any); m["kestiro_session_id"] != run.Session {
						t.Fatalf("the payment does not name the session %s: %v", run.Session, run.Paid[0])
					}
				}
				recs, err := env.rt.Recorder.Records(ctx, run.Session)
				if err != nil {
					t.Fatal(err)
				}
				var held, ran bool
				for _, r := range recs {
					if r.Kind != recorder.KindCall || r.Tool != c.tool {
						continue
					}
					held = held || r.Decision == "require_approval" && r.RuleID == "big-refunds"
					ran = ran || len(r.Result) > 0 && strings.Contains(string(r.Result), "succeeded")
				}
				if held != (c.name != "small") || ran != (c.wantPaid == 1) {
					b, _ := json.MarshalIndent(recs, "", " ")
					t.Fatalf("the recording says held %v, ran %v:\n%s", held, ran, b)
				}
			})
		}
	}
	if tested == 0 {
		t.Skip("needs Node.js or Python")
	}
}

// answer decides the one held call as a person would.
func answer(t *testing.T, env *testEnv, how string) {
	t.Helper()
	if how == "none" {
		return
	}
	ctx := context.Background()
	recs, err := env.rt.Approvals.List(ctx, approvals.Filter{Status: approvals.StatusPending})
	if err != nil || len(recs) != 1 {
		t.Errorf("waiting approvals: %d, %v", len(recs), err)
		return
	}
	d := approvals.Decision{Approve: how == "approve", By: "ana", Reason: "checked"}
	if d.Approve {
		// Moving money needs more than a click: the person's own device signs.
		if _, err := env.rt.Approvals.Decide(ctx, recs[0].ID, d); !errors.Is(err, approvals.ErrStepUp) {
			t.Errorf("approved without a device: %v", err)
		}
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		kid, err := env.rt.Approvals.AddDevice(ctx, "ana", pub, "phone")
		if err != nil {
			t.Error(err)
			return
		}
		d.Presence = &approvals.Presence{KeyID: kid, Signature: ed25519.Sign(priv, approvals.PresenceMessage(recs[0], true))}
	}
	if _, err := env.rt.Approvals.Decide(ctx, recs[0].ID, d); err != nil {
		t.Error(err)
	}
}
