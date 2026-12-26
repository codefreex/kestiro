// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package autonomy

import (
	"context"
	"encoding/json"

	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// ChainRecorder writes decisions into a Guard session's hash chain, so
// autonomous decisions and agent tool calls share one tamper-evident log.
type ChainRecorder struct {
	R *recorder.Recorder
}

// RecordDecision implements Recorder.
func (c ChainRecorder) RecordDecision(ctx context.Context, sessionID string, d Decision, r Request) error {
	if c.R == nil {
		return ErrNoRecorder
	}
	data, err := json.Marshal(struct {
		Decision Decision `json:"decision"`
		Request  Request  `json:"request"`
	}{d, r})
	if err != nil {
		return err
	}
	reason := ""
	if len(d.Reasons) > 0 {
		reason = d.Reasons[0]
	}
	_, err = c.R.Append(ctx, recorder.Record{
		SessionID: sessionID,
		Kind:      recorder.KindDecision,
		Tool:      "kestiro." + string(d.Action),
		Server:    string(d.Env),
		Decision:  string(d.Outcome),
		RuleID:    "automation-" + d.Effective.slug(),
		Reason:    reason,
		Data:      data,
	})
	return err
}
