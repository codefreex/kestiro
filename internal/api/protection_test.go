// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/internal/protection"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/shield"
)

// TestREQ_IRD005_LayersAreSetInOnePlace: the console sets the mode of each
// layer; the engine reads the same setting; protecting less needs a reason
// and the person's device.
func TestREQ_IRD005_LayersAreSetInOnePlace(t *testing.T) {
	e := newTestEnv(t)
	const base = "/api/v1/protection"
	var ls ProtectionLayerList
	e.get(base+"/layers").json(t, &ls)
	if len(ls.Items) != 5 || ls.Items[1].ID != shield.LayerApp || ls.Items[1].Mode != shield.ModeMonitor {
		t.Fatalf("layers: %+v", ls.Items)
	}
	var l protection.Layer
	e.send("PUT", base+"/layers/app", map[string]any{"mode": "block"}).json(t, &l)
	p, err := (&shield.PolicyStore{DB: e.db.DB}).Load(context.Background())
	if err != nil || l.Mode != shield.ModeBlock || p.LayerSetting(shield.LayerApp).Mode != shield.ModeBlock {
		t.Fatalf("app layer: %+v, %v", l, err)
	}
	if r := e.send("PUT", base+"/layers/app", map[string]any{"mode": "monitor"}); r.StatusCode != 422 || problemOf(t, r).Code != "reason_required" {
		t.Fatalf("less protection without a reason: %d %s", r.StatusCode, r.body)
	}
	e.sendConfirmed("PUT", base+"/layers/app", map[string]any{"mode": "monitor", "reason": "wrong alarms on checkout"}).json(t, &l)
	if l.Mode != shield.ModeMonitor {
		t.Fatalf("after the confirmation: %+v", l)
	}
	e.send("PUT", base+"/layers/edge", map[string]any{"when_away": "block"}).json(t, &l)
	if l.WhenAway != shield.AwayBlock {
		t.Fatalf("when away: %+v", l)
	}
	for path, body := range map[string]map[string]any{"/layers/agents": {"mode": "off"}, "/layers/host": {"when_away": "block"}, "/layers/app": {"mode": "loud"}} {
		if r := e.send("PUT", base+path, body); r.StatusCode != 422 {
			t.Errorf("%s %v: %d", path, body, r.StatusCode)
		}
	}
	if r := e.send("PUT", base+"/layers/moon", map[string]any{"mode": "block"}); r.StatusCode != 404 {
		t.Errorf("unknown layer: %d", r.StatusCode)
	}
	// A script with the session, but not the console page, changes nothing.
	if r := e.do(e.client, "PUT", "/api/v1/protection/layers/app", map[string]any{"mode": "block"}, map[string]string{"Sec-Fetch-Site": "none"}); r.StatusCode != 403 {
		t.Errorf("a script changed a layer: %d", r.StatusCode)
	}
}

// TestREQ_MON003_IRD003_ModesPerRouteAndCall: per route and per kind of
// call, from the console, in the policy that running libraries follow.
func TestREQ_MON003_IRD003_ModesPerRouteAndCall(t *testing.T) {
	e := newTestEnv(t)
	const at = "/api/v1/protection/modes"
	set := func(b map[string]any) (m ProtectionModes) {
		t.Helper()
		e.send("PUT", at, b).json(t, &m)
		return m
	}
	set(map[string]any{"call": "sql", "mode": "block"})
	set(map[string]any{"path": "/admin", "mode": "block"})
	m := set(map[string]any{"path": "/pay", "method": "post", "call": "shell", "mode": "block"})
	if m.Calls[0].Mode != "block" || len(m.Routes) != 2 || m.Routes[1].Method != "POST" || m.Routes[1].Calls[1].Mode != "block" {
		t.Fatalf("modes: %+v", m)
	}
	p, err := (&shield.PolicyStore{DB: e.db.DB}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := p.CallModeFor("POST", "/pay/7", "shell", shield.ModeMonitor); got != shield.ModeBlock {
		t.Fatalf("shell on /pay: %s", got)
	}
	// Taking a block away protects less.
	if r := e.send("PUT", at, map[string]any{"path": "/admin", "mode": ""}); r.StatusCode != 422 {
		t.Fatalf("a block went without a reason: %d %s", r.StatusCode, r.body)
	}
	e.sendConfirmed("PUT", at, map[string]any{"path": "/admin", "mode": "", "reason": "moved to another host"}).json(t, &m)
	if len(m.Routes) != 1 {
		t.Fatalf("after the confirmation: %+v", m.Routes)
	}
	for _, b := range []map[string]any{{"mode": "block"}, {"path": "admin", "mode": "block"}, {"method": "GET", "call": "sql", "mode": "block"}, {"call": "dance", "mode": "block"}} {
		if r := e.send("PUT", at, b); r.StatusCode != 422 {
			t.Errorf("%v: %d", b, r.StatusCode)
		}
	}
}

// TestREQ_MON002_AppsAreConnectedOnce: the key of an app is shown once, and
// an app can get a mode of its own.
func TestREQ_MON002_AppsAreConnectedOnce(t *testing.T) {
	e := newTestEnv(t)
	const at = "/api/v1/protection/apps"
	var added AddedProtectedApp
	r := e.send("POST", at, map[string]any{"name": "shop", "kind": "app", "language": "python"})
	r.json(t, &added)
	if r.StatusCode != 201 || !strings.HasPrefix(added.Key, "kapp1.") || added.Setup == nil || added.Setup.ID != "python" {
		t.Fatalf("added: %d %s", r.StatusCode, r.body)
	}
	secret := strings.Split(added.Key, ".")[2]
	if b := e.get(at).body; strings.Contains(string(b), secret) {
		t.Fatal("the key is in the list")
	}
	var n int
	if err := e.db.QueryRow(`SELECT COUNT(*) FROM api_audit WHERE detail LIKE '%' || ? || '%' OR data LIKE '%' || ? || '%'`, secret, secret).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the key is in the history: %d, %v", n, err)
	}
	var a ProtectedApp
	e.send("PATCH", at+"/"+added.App.ID, map[string]any{"mode": "block"}).json(t, &a)
	if a.Mode != "block" {
		t.Fatalf("mode: %+v", a)
	}
	a = ProtectedApp{}
	e.sendConfirmed("PATCH", at+"/"+added.App.ID, map[string]any{"mode": "", "reason": "back to the layer"}).json(t, &a)
	if a.ID != added.App.ID || a.Mode != "" {
		t.Fatalf("follow: %+v", a)
	}
	var logs AddedProtectedApp
	e.send("POST", at, map[string]any{"name": "web logs", "kind": "logs"}).json(t, &logs)
	if r := e.send("PATCH", at+"/"+logs.App.ID, map[string]any{"mode": "block"}); r.StatusCode != 409 {
		t.Fatalf("a log source got a mode: %d", r.StatusCode)
	}
	if r := e.send("POST", at+"/"+logs.App.ID+"/remove", nil); r.StatusCode != 200 {
		t.Fatalf("remove: %d %s", r.StatusCode, r.body)
	}
	var list ProtectedAppList
	e.get(at).json(t, &list)
	if len(list.Items) != 1 || len(list.Setups) == 0 {
		t.Fatalf("list: %+v", list)
	}
}

// TestREQ_MON007_EventsSayWhichProgramAndCredential: an event of an app
// reaches the console with the program and the credential behind it.
func TestREQ_MON007_EventsSayWhichProgramAndCredential(t *testing.T) {
	e := newTestEnv(t)
	time.Sleep(50 * time.Millisecond) // the watcher starts at the newest event
	st := &shield.EventStore{DB: e.db.DB}
	at := time.Now().UTC()
	if _, err := st.Insert(context.Background(), shield.Event{UID: "evt_0123456789abcdef", At: at, Source: shield.SourceApp, Category: shield.CatSQLi, RuleID: "sqli.changed",
		Title: "A request changed a database statement", Severity: core.SevHigh, Action: shield.ActionBlocked, ActorKind: "agent", AgentID: "support-bot", Method: "GET", Path: "/items",
		Sample: "' OR 1=1", Detail: map[string]any{"call": "sql", "app": "shop", "program": "server.js", "process_id": 42, "credential_kind": "api_key", "credential_fingerprint": "ab12"}}); err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[string]string{shield.ActorService: "system", shield.ActorHuman: "human", shield.ActorAgent: "agent", shield.ActorUnknown: "unknown", "": "unknown"} {
		ev := RuntimeEvent{ActorKind: "unknown", Payload: map[string]any{}}
		if validActorKind[kind] {
			ev.ActorKind = kind
		}
		if addRuntimeDetail(&ev, shield.Event{ActorKind: kind}); ev.ActorKind != want {
			t.Errorf("%q is shown as %q, want %q", kind, ev.ActorKind, want)
		}
	}
	until := time.Now().Add(20 * time.Second)
	for {
		var page struct {
			Items []RuntimeEvent `json:"items"`
		}
		e.get("/api/v1/events?limit=50").json(t, &page)
		for _, ev := range page.Items {
			if ev.Kind != "runtime.blocked" {
				continue
			}
			for k, want := range map[string]any{"program": "server.js", "process_id": 42.0, "credential_kind": "api_key", "credential_fingerprint": "ab12", "call": "Database statements", "app": "shop"} {
				if ev.Payload[k] != want {
					t.Errorf("%s: %v, want %v", k, ev.Payload[k], want)
				}
			}
			if ev.Source != "sdk" || ev.ActorKind != "agent" || ev.AgentID != "support-bot" {
				t.Errorf("event: %+v", ev)
			}
			return
		}
		if time.Now().After(until) {
			t.Fatal("the event did not arrive")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestProtection_ContractWalk checks every answer against
// docs/api/fragments/protection.openapi.yaml.
func TestProtection_ContractWalk(t *testing.T) {
	e := newTestEnv(t)
	o := loadMergedOpenAPI(t)
	var added AddedProtectedApp
	e.send("POST", "/api/v1/protection/apps", map[string]any{"name": "shop", "kind": "app"}).json(t, &added)
	if err := (&shield.RunningStore{DB: e.db.DB}).Seen(context.Background(), shield.Running{Layer: shield.LayerApp, Instance: added.App.ID + "/127.0.0.1/7", About: "shop",
		Stats: map[string]any{"library": "node/0.1.0", "requests": 10, "calls": 4, "micros_per_request": 81.5}}); err != nil {
		t.Fatal(err)
	}
	bodies := map[string]any{
		"setProtectionLayer":  map[string]any{"mode": "block"},
		"setProtectionMode":   map[string]any{"path": "/pay", "call": "sql", "mode": "block"},
		"addProtectedApp":     map[string]any{"name": "blog", "kind": "app", "language": "php"},
		"setProtectedAppMode": map[string]any{"mode": "block"},
	}
	var ops []apiOp
	for _, op := range o.ops() {
		if strings.HasPrefix(op.Path, "/protection/") {
			ops = append(ops, op)
		}
	}
	if len(ops) != 8 {
		t.Fatalf("%d operations, want 8", len(ops))
	}
	rank := map[string]int{"PUT": 0, "PATCH": 0, "GET": 1, "POST": 2}
	sort.SliceStable(ops, func(i, j int) bool { return rank[ops[i].Method] < rank[ops[j].Method] })
	for _, op := range ops {
		p := strings.NewReplacer("{app_id}", url.PathEscape(added.App.ID), "{layer}", "app").Replace(op.Path)
		res := e.do(e.client, op.Method, "/api/v1"+p, bodies[op.ID], nil)
		name := op.Method + " " + op.Path
		doc, ok := o.response(op, res.StatusCode)
		if res.StatusCode >= 300 || !ok {
			t.Errorf("%s: %d %s", name, res.StatusCode, res.body)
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
	var list ProtectedAppList
	e.get("/api/v1/protection/apps").json(t, &list)
	for _, a := range list.Items {
		if a.ID == added.App.ID && (a.MicrosPerRequest != 81.5 || a.Library != "node/0.1.0") {
			t.Errorf("reported numbers: %+v", a)
		}
	}
}

func TestProtection_GoTypesMatchConsoleTypes(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "web", "console", "src", "features", "runtime", "api.ts"))
	if err != nil {
		t.Fatal(err)
	}
	src := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), "")
	field := regexp.MustCompile(`(?m)^\s*(\w+)(\?)?\s*:`)
	for name, v := range map[string]any{"ProtectionLayer": protection.Layer{}, "ProtectionChoice": protection.Choice{}, "ProtectionRunning": shield.Running{},
		"ProtectionSetup": protection.Setup{}, "ProtectedApp": ProtectedApp{}, "ProtectedAppList": ProtectedAppList{}, "AddedProtectedApp": AddedProtectedApp{},
		"CallMode": CallMode{}, "RouteProtection": RouteProtection{}, "ProtectionModes": ProtectionModes{}} {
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
