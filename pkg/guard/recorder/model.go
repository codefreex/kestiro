// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"context"
	"encoding/json"
	"fmt"
)

// ModelAnswer is one answer of a model, kept so an agent's run can be
// replayed without asking the model again (INT-010).
type ModelAnswer struct {
	// Turn is the turn of the conversation the answer belongs to.
	Turn int `json:"turn,omitempty"`
	// Heard is what people said (and what was looked up for the agent)
	// since the answer before. Tool results are in the calls' records.
	Heard []string `json:"heard,omitempty"`
	// Text is the answer, masked.
	Text string `json:"text"`
	// CallsLeft is how many tool calls the run's budget still allowed.
	CallsLeft    int   `json:"calls_left,omitempty"`
	InputTokens  int64 `json:"input_tokens,omitempty"`
	OutputTokens int64 `json:"output_tokens,omitempty"`

	Model   string  `json:"-"` // the record's tool
	CostUSD float64 `json:"-"`
}

// AppendModel records a model's answer in a session.
func (r *Recorder) AppendModel(ctx context.Context, sessionID string, a ModelAnswer) error {
	data, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("record model answer: %w", err)
	}
	_, err = r.Append(ctx, Record{SessionID: sessionID, Kind: KindModel, Tool: a.Model, Data: data, CostUSD: a.CostUSD})
	return err
}

// ModelAnswerOf reads a model record; false for any other record.
func ModelAnswerOf(rec Record) (ModelAnswer, bool) {
	if rec.Kind != KindModel {
		return ModelAnswer{}, false
	}
	var a ModelAnswer
	if err := json.Unmarshal(rec.Data, &a); err != nil {
		return ModelAnswer{}, false
	}
	a.Model, a.CostUSD = rec.Tool, rec.CostUSD
	return a, true
}
