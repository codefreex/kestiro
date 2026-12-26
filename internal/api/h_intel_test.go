// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/ti"
)

func TestIntelAlertsListAndAck(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()

	// Seed one "Act now" (exploited in the wild) alert via the real store.
	d := ti.Open(e.srv.o.DB)
	ms := []ti.Match{{
		Advisory:  ti.Advisory{ID: "GHSA-aaaa-bbbb-cccc", Summary: "Command injection in lodash"},
		Component: ti.Component{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", File: "package-lock.json"},
		Priority:  "P0", Severity: core.SevCritical,
	}}
	if _, err := d.RaiseAlerts(ctx, "shop", ms, "P3"); err != nil {
		t.Fatal(err)
	}

	var list ItemList[IntelAlert]
	e.get("/api/v1/coverage/intel/alerts").json(t, &list)
	if len(list.Items) != 1 {
		t.Fatalf("listed %d alerts, want 1", len(list.Items))
	}
	a := list.Items[0]
	if a.Priority != "P0" || a.PriorityText != "Act now (exploited in the wild)" {
		t.Errorf("priority %q / %q", a.Priority, a.PriorityText)
	}
	if a.Acknowledged || a.Package != "lodash" {
		t.Errorf("unexpected alert %+v", a)
	}

	// Acknowledging it clears it from the default (unacknowledged) list.
	if r := e.send("POST", "/api/v1/coverage/intel/alerts/"+a.ID+"/ack", nil); r.StatusCode != http.StatusNoContent {
		t.Fatalf("ack status %d", r.StatusCode)
	}
	var afterDefault, afterAll ItemList[IntelAlert]
	e.get("/api/v1/coverage/intel/alerts").json(t, &afterDefault)
	if len(afterDefault.Items) != 0 {
		t.Fatalf("after ack the default list has %d, want 0", len(afterDefault.Items))
	}
	e.get("/api/v1/coverage/intel/alerts?include_acked=true").json(t, &afterAll)
	if len(afterAll.Items) != 1 || !afterAll.Items[0].Acknowledged || afterAll.Items[0].AcknowledgedAt == nil {
		t.Fatalf("include_acked did not show the seen alert: %+v", afterAll.Items)
	}

	// Acknowledging an unknown alert is a clean 4xx, not a crash.
	if r := e.send("POST", "/api/v1/coverage/intel/alerts/alr_absent/ack", nil); r.StatusCode < 400 || r.StatusCode >= 500 {
		t.Fatalf("ack of a missing alert returned %d", r.StatusCode)
	}

	// A bad limit is rejected.
	if r := e.get("/api/v1/coverage/intel/alerts?limit=0"); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("limit=0 returned %d, want 422", r.StatusCode)
	}
}
