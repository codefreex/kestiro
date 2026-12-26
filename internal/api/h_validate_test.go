// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/validate"
)

const validateBase = "/api/v1/protection-tests"

func waitRun(t *testing.T, e *testEnv, id string) validate.Run {
	t.Helper()
	until := time.Now().Add(60 * time.Second)
	for {
		var r validate.Run
		e.get(validateBase+"/runs/"+id).json(t, &r)
		if r.State != validate.RunGoing {
			return r
		}
		if time.Now().After(until) {
			t.Fatalf("the run did not end: %+v", r)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// From the console page: look, plan, run, repeat.
func TestREQ_EID007_ConsolePlansRunsAndRepeats(t *testing.T) {
	e := newTestEnv(t)
	var o ProtectionTestOverview
	e.get(validateBase).json(t, &o)
	if len(o.Tests) != len(validate.Tests) || o.Tests[0].Does == "" {
		t.Fatalf("overview: %d tests", len(o.Tests))
	}
	var p validate.Plan
	e.send("POST", validateBase+"/plans", map[string]any{"tests": []string{"package-known-bad", "recovery"}}).json(t, &p)
	if p.WillRun() == 0 {
		t.Fatalf("plan: %+v", p.Steps)
	}
	var r validate.Run
	res := e.send("POST", validateBase+"/runs", map[string]any{"plan_id": p.ID})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d %s", res.StatusCode, res.body)
	}
	res.json(t, &r)
	r = waitRun(t, e, r.ID)
	if r.State != validate.RunDone || r.SignedRef == "" || len(r.Results) != len(p.Steps) {
		t.Errorf("run: %+v", r)
	}
	if res := e.send("POST", validateBase+"/runs", map[string]any{"plan_id": p.ID}); res.StatusCode < 400 {
		t.Errorf("a plan works once: %d", res.StatusCode)
	}
	e.send("POST", validateBase+"/plans", map[string]any{"tests": []string{"recovery"}}).json(t, &p)
	var s validate.Schedule
	e.send("POST", validateBase+"/schedules", map[string]any{"plan_id": p.ID, "name": "Every night", "every_seconds": 86400}).json(t, &s)
	e.get(validateBase).json(t, &o)
	if len(o.Schedules) != 1 || o.Schedules[0].Name != "Every night" {
		t.Errorf("schedules: %+v", o.Schedules)
	}
	if res := e.send("DELETE", validateBase+"/schedules/"+s.ID, nil); res.StatusCode != http.StatusNoContent {
		t.Errorf("remove: %d %s", res.StatusCode, res.body)
	}
	if e.srv.auditCount(context.Background(), "protection_tests.run") != 1 {
		t.Error("the run is not in the history")
	}
}

// A website that is not registered and verified is never asked anything, and
// a script with the session cannot start tests.
func TestREQ_EID007_ConsoleTestsOnlyOwnSystems(t *testing.T) {
	e := newTestEnv(t)
	for _, web := range []string{"https://example.com", "http://localhost:5173"} {
		if r := e.send("POST", validateBase+"/plans", map[string]any{"web": web}); r.StatusCode != 409 {
			t.Errorf("%s: %d %s", web, r.StatusCode, r.body)
		}
	}
	var o ProtectionTestOverview
	e.get(validateBase).json(t, &o)
	if len(o.Places) != 0 {
		t.Errorf("an unverified address is offered: %+v", o.Places)
	}
	if r := e.do(e.client, "POST", validateBase+"/plans", map[string]any{}, map[string]string{"Sec-Fetch-Site": "none"}); r.StatusCode != 403 {
		t.Errorf("a script made a plan: %d", r.StatusCode)
	}
}

// The address that the console offers can be used for a plan as it is.
func TestREQ_EID007_OfferedAddressesWork(t *testing.T) {
	e := newTestEnv(t)
	site, reg := seedPentestLab(t, e), e.srv.assets
	var o ProtectionTestOverview
	e.get(validateBase).json(t, &o)
	if len(o.Places) != 1 || o.Places[0].Address != site || o.Places[0].Production {
		t.Fatalf("places: %+v, want %s", o.Places, site)
	}
	if r := e.send("POST", validateBase+"/plans", map[string]any{"web": o.Places[0].Address, "tests": []string{"web-sql"}}); r.StatusCode != http.StatusCreated {
		t.Errorf("plan: %d %s", r.StatusCode, r.body)
	}
	for in, want := range map[string]string{"example.com": "https://example.com", "https://shop.example.com:8443/app": "https://shop.example.com:8443/app"} {
		b, err := reg.Add(context.Background(), assets.AddRequest{Target: in, Env: assets.EnvStaging})
		if err != nil {
			t.Fatal(err)
		}
		if got := webAddress(b); got != want {
			t.Errorf("%s is offered as %q", in, got)
		}
	}
	if got := webAddress(assets.Asset{Kind: assets.KindDB, Scheme: "postgres", Host: "db"}); got != "" {
		t.Errorf("a database is offered as a website: %s", got)
	}
}

func (e *testEnv) blockedEvent() string {
	e.t.Helper()
	ev, err := (&shield.EventStore{DB: e.db.DB}).Insert(context.Background(), shield.Event{Source: shield.SourceProxy, Category: shield.CatSQLi, RuleID: "sqli.comment", Title: "x",
		Severity: core.SevHigh, Action: shield.ActionBlocked, Mode: shield.ModeBlock, Path: "/search"})
	if err != nil {
		e.t.Fatal(err)
	}
	return ev.UID
}

// The mark that reaches the limit sets the layer back, tells people, and
// needs the person's own device.
func TestREQ_IRD006_MarksInTheConsoleReturnTheLayer(t *testing.T) {
	e := newTestEnv(t)
	e.send("PUT", "/api/v1/protection/layers/edge", map[string]any{"mode": "block"})
	var st validate.Standing
	const at = "/api/v1/wrong-alarms"
	if r := e.send("PUT", at+"/limits/edge", map[string]any{"on": true, "count": 2, "percent": 100, "at_least": 1000, "hours": 24}); r.StatusCode != 422 || problemOf(t, r).Code != "reason_required" {
		t.Fatalf("a tighter limit needs a reason: %d %s", r.StatusCode, r.body)
	}
	e.sendConfirmed("PUT", at+"/limits/edge", map[string]any{"on": true, "count": 2, "percent": 100, "at_least": 1000, "hours": 24, "reason": "small shop"}).json(t, &st)
	if st.Count != 2 {
		t.Fatalf("limit: %+v", st)
	}
	var m MarkedWrongAlarm
	e.send("POST", at, map[string]any{"ref": e.blockedEvent(), "note": "our own search"}).json(t, &m)
	if m.Layer != shield.LayerEdge || m.Revert != nil {
		t.Fatalf("first mark: %+v", m)
	}
	second := e.blockedEvent()
	if r := e.send("POST", at, map[string]any{"ref": second}); problemOf(t, r).Code != "device_confirmation" {
		t.Fatalf("the mark that switches blocking off needs the device: %d %s", r.StatusCode, r.body)
	}
	m = MarkedWrongAlarm{}
	e.sendConfirmed("POST", at, map[string]any{"ref": second}).json(t, &m)
	if m.Revert == nil || m.Revert.To != shield.ModeMonitor {
		t.Fatalf("second mark: %+v", m)
	}
	var o WrongAlarmOverview
	e.get(at).json(t, &o)
	if len(o.Checks) != 1 || o.Layers[0].Mode != shield.ModeMonitor || len(o.Alarms) != 2 {
		t.Errorf("overview: %+v", o)
	}
	var told int
	if err := e.db.QueryRow(`SELECT COUNT(*) FROM notify_events WHERE title LIKE '%too many wrong alarms%'`).Scan(&told); err != nil {
		t.Logf("alerts are kept elsewhere: %v", err)
	} else if told != 1 {
		t.Errorf("people were told %d times", told)
	}
	if r := e.send("POST", at+"/unmark", map[string]any{"ref": second}); r.StatusCode != http.StatusNoContent {
		t.Errorf("take back: %d", r.StatusCode)
	}
	if r := e.send("POST", at, map[string]any{"ref": "evt_never"}); r.StatusCode != 404 {
		t.Errorf("a record that never happened: %d", r.StatusCode)
	}
}

// Many marks at the same moment do not get around the person's device.
func TestREQ_IRD006_ParallelMarksNeedTheDeviceToo(t *testing.T) {
	e := newTestEnv(t)
	e.send("PUT", "/api/v1/protection/layers/edge", map[string]any{"mode": "block"})
	var refs []string
	for range 16 {
		refs = append(refs, e.blockedEvent())
	}
	codes := make(chan int, len(refs))
	for _, ref := range refs {
		go func() {
			codes <- e.send("POST", "/api/v1/wrong-alarms", map[string]any{"ref": ref}).StatusCode
		}()
	}
	ok := 0
	for range refs {
		if <-codes == http.StatusOK {
			ok++
		}
	}
	var o WrongAlarmOverview
	e.get("/api/v1/wrong-alarms").json(t, &o)
	if ok != 4 || o.Layers[0].Mode != shield.ModeBlock || len(o.Checks) != 0 {
		t.Errorf("%d marks went through without the device, the layer is %s, %d returns", ok, o.Layers[0].Mode, len(o.Checks))
	}
}

// TestValidate_ContractWalk checks every answer against the fragment.
func TestValidate_ContractWalk(t *testing.T) {
	e := newTestEnv(t)
	o := loadMergedOpenAPI(t)
	log := filepath.Join(t.TempDir(), "tool.log")
	if err := os.WriteFile(log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	plan := func() string {
		var p validate.Plan
		e.send("POST", validateBase+"/plans", map[string]any{"tests": []string{"recovery"}}).json(t, &p)
		return p.ID
	}
	var run validate.Run
	e.send("POST", validateBase+"/runs", map[string]any{"plan_id": plan()}).json(t, &run)
	waitRun(t, e, run.ID)
	var sc validate.Schedule
	e.send("POST", validateBase+"/schedules", map[string]any{"plan_id": plan(), "name": "a", "every_seconds": 3600}).json(t, &sc)
	var tool validate.Control
	e.send("POST", validateBase+"/tools", map[string]any{"name": "Sensor", "log_path": log}).json(t, &tool)
	ev := e.blockedEvent()
	e.send("POST", "/api/v1/wrong-alarms", map[string]any{"ref": ev})
	bodies := map[string]any{
		"planProtectionTests":       map[string]any{},
		"runProtectionTests":        map[string]any{"plan_id": plan()},
		"addProtectionTestSchedule": map[string]any{"plan_id": plan(), "name": "b", "every_seconds": 3600},
		"addProtectionTestTool":     map[string]any{"name": "Falco", "log_path": log},
		"markWrongAlarm":            map[string]any{"ref": e.blockedEvent()},
		"unmarkWrongAlarm":          map[string]any{"ref": ev},
		"setWrongAlarmLimit":        map[string]any{"on": true, "count": 50, "percent": 50, "at_least": 100, "hours": 24},
	}
	seen := 0
	for _, last := range []bool{false, true} {
		for _, op := range o.ops() {
			if !strings.HasPrefix(op.Path, "/protection-tests") && !strings.HasPrefix(op.Path, "/wrong-alarms") {
				continue
			}
			if (op.Method == "DELETE" || op.ID == "unmarkWrongAlarm") != last {
				continue
			}
			seen++
			p := strings.NewReplacer("{test_run_id}", run.ID, "{test_schedule_id}", url.PathEscape(sc.ID), "{test_tool_id}", tool.ID, "{layer}", "edge").Replace(op.Path)
			res := e.do(e.client, op.Method, "/api/v1"+p, bodies[op.ID], nil)
			name := op.Method + " " + op.Path
			doc, ok := o.response(op, res.StatusCode)
			if res.StatusCode >= 300 || !ok {
				t.Errorf("%s: %d %s", name, res.StatusCode, res.body)
				continue
			}
			if res.StatusCode == http.StatusNoContent {
				continue
			}
			var v any
			if err := json.Unmarshal(res.body, &v); err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			for _, msg := range o.validate(o.schemaFor(doc, res.Header.Get("Content-Type")), v, "body") {
				t.Errorf("%s: %s", name, msg)
			}
		}
	}
	if seen != 13 {
		t.Errorf("%d operations, want 13", seen)
	}
}

func TestValidate_GoTypesMatchConsoleTypes(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "console", "src", "features", "protection-tests", "api.ts"))
	if err != nil {
		t.Fatal(err)
	}
	src := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), "")
	field := regexp.MustCompile(`(?m)^\s*(\w+)(\?)?\s*:`)
	for name, v := range map[string]any{"ProtectionTest": validate.Test{}, "ProtectionTestPlace": ProtectionTestPlace{}, "ProtectionTestOverview": ProtectionTestOverview{},
		"ProtectionTestSchedule": validate.Schedule{}, "ProtectionTestTool": validate.Control{}, "ProtectionTestPlan": validate.Plan{}, "ProtectionTestResult": validate.Result{},
		"ProtectionTestRun": validate.Run{}, "AttackTechnique": validate.Technique{}, "LayerReturn": validate.Revert{}, "WrongAlarm": validate.Alarm{},
		"WrongAlarmOverview": WrongAlarmOverview{}, "MarkedWrongAlarm": MarkedWrongAlarm{}} {
		m := regexp.MustCompile(`export interface ` + name + ` \{([^}]*)\}`).FindStringSubmatch(src)
		if m == nil {
			t.Errorf("api.ts has no interface %s", name)
			continue
		}
		ts := map[string]bool{}
		for _, f := range field.FindAllStringSubmatch(m[1], -1) {
			ts[f[1]] = f[2] == "?"
		}
		for _, msg := range compareShapes(name, ts, goFields(reflect.TypeOf(v)), false) {
			t.Error(msg)
		}
	}
}
