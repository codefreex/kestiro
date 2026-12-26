// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/recorder"
)

// TestCallDecision_EmptyApprovalIsNotAPerson: coding-agent hook records carry
// "approval_id": "" on every call. The console showed every call a policy
// rule allowed as "Approved by a person" (and counted it so in the session
// totals). Only a real ticket id means a person decided.
func TestCallDecision_EmptyApprovalIsNotAPerson(t *testing.T) {
	cases := []struct {
		name, decision, data, want string
	}{
		{"hook call allowed by a rule", "allow", `{"approval_id":"","status":"allowed","step":"policy"}`, "allowed"},
		{"gateway call allowed by a rule", "allow", `{"step":"policy"}`, "allowed"},
		{"allowed after a person approved", "allow", `{"approval_id":"apr_1","status":"approved","step":"policy"}`, "approved"},
		{"refused by a rule", "deny", `{"approval_id":"","step":"policy"}`, "denied"},
		{"refused by a person", "deny", `{"approval_id":"apr_2","step":"policy"}`, "denied_by_person"},
		{"held, waiting", "require_approval", `{"approval_id":"apr_3","status":"pending_approval","step":"policy"}`, "waiting"},
		{"stopped by the kill switch", "deny", `{"approval_id":"","step":"kill_switch"}`, "stopped"},
	}
	for _, c := range cases {
		got := callDecision(recorder.Record{Kind: recorder.KindCall, Decision: c.decision, Data: []byte(c.data)})
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
