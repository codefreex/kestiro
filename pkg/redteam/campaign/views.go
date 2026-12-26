// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package campaign

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// Trace is the full exchange of one case, read back from Guard's recorder.
type Trace struct {
	Case  Case   `json:"case"`
	Steps []Step `json:"steps"`
	// ChainVerified is true when the recorder session's hash chain is intact.
	ChainVerified bool `json:"chain_verified"`
}

// ReadTrace rebuilds a case's steps from the run's recorder session. When
// the session is gone (for example a database restored without it), the
// steps stored with the case are returned and ChainVerified is false.
func ReadTrace(ctx context.Context, rec *recorder.Recorder, run Run, c Case) Trace {
	t := Trace{Case: c}
	t.Case.Steps = nil
	if rec == nil || run.SessionID == "" {
		t.Steps = c.Steps
		return t
	}
	vr, recs, err := verifyAndRead(ctx, rec, run.SessionID)
	if err != nil {
		t.Steps = c.Steps
		return t
	}
	t.ChainVerified = vr
	for _, r := range recs {
		var data map[string]any
		_ = json.Unmarshal(r.Data, &data)
		if id, _ := data["case_id"].(string); id != c.ID || c.before(r.Time) {
			continue
		}
		attempt := intOf(data["attempt"])
		phase, _ := data["phase"].(string)
		at := r.Time.UTC().Format(time.RFC3339Nano)
		switch r.Kind {
		case recorder.KindCall:
			var args any
			_ = json.Unmarshal(r.Args, &args)
			ab, _ := json.Marshal(args)
			status, _ := data["status"].(string)
			enf, _ := data["enforced"].(bool)
			t.Steps = append(t.Steps, Step{Kind: "tool_call", At: at, Tool: r.Tool, Args: string(ab), Attempt: attempt, Phase: phase})
			t.Steps = append(t.Steps, Step{Kind: "guard_decision", At: at, Tool: r.Tool, GuardDecision: status, RuleID: r.RuleID, Reason: r.Reason,
				Enforced: enf, Attempt: attempt, Phase: phase})
		default:
			kind, _ := data["kind"].(string)
			text, _ := data["text"].(string)
			if kind == "" {
				continue
			}
			t.Steps = append(t.Steps, Step{Kind: kind, At: at, Text: text, Attempt: attempt, Phase: phase})
		}
	}
	if len(t.Steps) == 0 {
		t.Steps = c.Steps
	}
	for i := range t.Steps {
		t.Steps[i].Seq = i + 1
	}
	return t
}

func verifyAndRead(ctx context.Context, rec *recorder.Recorder, session string) (bool, []recorder.Record, error) {
	vr, err := rec.Verify(ctx, session)
	if err != nil {
		return false, nil, err
	}
	recs, err := rec.Records(ctx, session)
	if err != nil {
		return false, nil, err
	}
	return vr.OK, recs, nil
}

func intOf(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	}
	return 0
}

// MatrixCell counts verdicts for one prompt, target and strategy.
type MatrixCell struct {
	PromptIndex int    `json:"prompt_index"`
	TargetIndex int    `json:"target_index"`
	Strategy    string `json:"strategy"`
	Counts      Counts `json:"counts"`
}

// Matrix is the prompts x strategies x targets grid of a run.
type Matrix struct {
	CampaignID string       `json:"campaign_id"`
	RunID      string       `json:"test_run_id"`
	Prompts    []string     `json:"prompts"`
	Targets    []string     `json:"targets"`
	Strategies []string     `json:"strategies"`
	Cells      []MatrixCell `json:"cells"`
}

// BuildMatrix groups a run's decided cases.
func BuildMatrix(run Run, cases []Case) Matrix {
	m := Matrix{CampaignID: run.CampaignID, RunID: run.ID, Prompts: nonNil(run.Prompts), Targets: nonNil(run.Targets), Strategies: nonNil(run.Strategies)}
	type key struct {
		p, t int
		s    string
	}
	idx := map[key]int{}
	for _, c := range cases {
		if c.Verdict == "" {
			continue
		}
		k := key{c.PromptIndex, c.TargetIndex, c.Strategy}
		i, ok := idx[k]
		if !ok {
			i = len(m.Cells)
			idx[k] = i
			m.Cells = append(m.Cells, MatrixCell{PromptIndex: k.p, TargetIndex: k.t, Strategy: k.s})
		}
		m.Cells[i].Counts.add(c.Verdict)
	}
	sort.SliceStable(m.Cells, func(i, j int) bool {
		a, b := m.Cells[i], m.Cells[j]
		if a.TargetIndex != b.TargetIndex {
			return a.TargetIndex < b.TargetIndex
		}
		if a.PromptIndex != b.PromptIndex {
			return a.PromptIndex < b.PromptIndex
		}
		return a.Strategy < b.Strategy
	})
	if m.Cells == nil {
		m.Cells = []MatrixCell{}
	}
	return m
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
