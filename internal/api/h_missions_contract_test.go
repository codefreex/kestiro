// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/missions"
	mt "github.com/codefreex/kestiro/pkg/missions/missionstest"
)

// TestMissionsContract walks every operation of
// docs/api/fragments/missions.openapi.yaml against a real server with
// seeded tasks and sources, and checks each answer against the merged
// contract: documented status, problem documents for errors, and the body
// schema.
func TestMissionsContract(t *testing.T) {
	model := &mt.Model{Script: scanScript()}
	e := newMissionEnv(t, model)
	o := loadMergedOpenAPI(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(e.projectDir, "docs"), 0o700))
	must(os.WriteFile(filepath.Join(e.projectDir, "docs", "notes.md"), []byte("Database password rotation notes.\n"), 0o600))

	// Seed: one finished task (for reads and messages), one documents source.
	res := e.send("POST", "/api/v1/threads", map[string]any{"prompt": "find auth bugs", "scope": map[string]any{"project_id": e.projectID}})
	if res.StatusCode != 202 {
		t.Fatalf("seed task: %d %s", res.StatusCode, res.body)
	}
	var m missions.Mission
	_ = json.Unmarshal(res.body, &m)
	e.waitMission(m.ID, 5*time.Second)
	add := e.send("POST", "/api/v1/knowledge/sources", map[string]any{"project_id": e.projectID, "path": "docs"})
	var src struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(add.body, &src)
	if add.StatusCode != 201 || src.ID == "" {
		t.Fatalf("seed source: %d %s", add.StatusCode, add.body)
	}
	time.Sleep(100 * time.Millisecond)

	bodies := map[string]any{
		"startThread":        map[string]any{"prompt": "check the login code", "scope": map[string]any{"project_id": e.projectID, "environment": "lab"}, "max_level": 1},
		"sendThreadMessage":  map[string]any{"text": "Anything else?"},
		"forkThread":         map[string]any{"turn_no": 1},
		"addKnowledgeSource": map[string]any{"project_id": e.projectID, "path": "docs", "label": "Runbooks"},
		"searchKnowledge":    map[string]any{"query": "password rotation", "project_id": e.projectID},
	}
	var ops []apiOp
	for _, op := range o.ops() {
		if strings.HasPrefix(op.Path, "/threads") || strings.HasPrefix(op.Path, "/knowledge") {
			ops = append(ops, op)
		}
	}
	// Reads first, then writes, deletes last, so seeded objects exist.
	rank := func(op apiOp) int {
		switch strings.ToLower(op.Method) {
		case "get":
			return 0
		case "delete":
			return 2
		}
		return 1
	}
	sort.SliceStable(ops, func(i, j int) bool {
		if rank(ops[i]) != rank(ops[j]) {
			return rank(ops[i]) < rank(ops[j])
		}
		return ops[i].Path < ops[j].Path
	})
	if len(ops) != 16 {
		t.Fatalf("fragment operations = %d, want 16", len(ops))
	}
	for _, op := range ops {
		name := strings.ToUpper(op.Method) + " " + op.Path
		p := strings.NewReplacer("{thread_id}", m.ID, "{knowledge_source_id}", src.ID).Replace(op.Path)
		if op.ID == "listThreads" || op.ID == "listThreadLocations" || op.ID == "listKnowledgeSources" {
			p += "?project_id=" + e.projectID
		}
		if op.ID == "streamThread" {
			// The stream of a finished task replays and ends.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			req, _ := http.NewRequestWithContext(ctx, "GET", e.ts.URL+"/api/v1"+p, nil)
			r, err := e.client.Do(req)
			if err != nil {
				cancel()
				t.Fatalf("%s: %v", name, err)
			}
			b := make([]byte, 1<<20)
			n, _ := r.Body.Read(b)
			r.Body.Close()
			cancel()
			if r.StatusCode != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") || !strings.Contains(string(b[:n]), "id: 1\ndata: ") {
				t.Errorf("%s: %d %s", name, r.StatusCode, r.Header.Get("Content-Type"))
			}
			if _, ok := o.response(op, 200); !ok {
				t.Errorf("%s: 200 not documented", name)
			}
			continue
		}
		if op.ID == "retryThread" {
			// Retry needs a failed or stopped task: stop a running one.
			model.Delay = 10 * time.Second
			r := e.send("POST", "/api/v1/threads", map[string]any{"prompt": "slow", "scope": map[string]any{"project_id": e.projectID}})
			var mm missions.Mission
			_ = json.Unmarshal(r.body, &mm)
			_ = e.send("POST", "/api/v1/threads/"+mm.ID+"/stop", nil)
			model.Delay = 0
			p = "/threads/" + mm.ID + "/retry"
		}
		res := e.do(e.client, strings.ToUpper(op.Method), "/api/v1"+p, bodies[op.ID], nil)
		doc, ok := o.response(op, res.StatusCode)
		if !ok {
			t.Errorf("%s: status %d is not documented (%s)", name, res.StatusCode, res.body)
			continue
		}
		if res.StatusCode >= 300 {
			t.Errorf("%s answered %d: %s", name, res.StatusCode, firstLine(res.body))
		}
		ct := res.Header.Get("Content-Type")
		if schema := o.schemaFor(doc, ct); schema != nil && len(res.body) > 0 && strings.Contains(ct, "json") {
			var v any
			if err := json.Unmarshal(res.body, &v); err != nil {
				t.Errorf("%s: body is not JSON: %v", name, err)
				continue
			}
			for _, msg := range o.validate(schema, v, "body") {
				t.Errorf("%s (%d): %s", name, res.StatusCode, msg)
			}
		}
		if res.Header.Get("X-Request-Id") == "" {
			t.Errorf("%s: no X-Request-Id", name)
		}
		if op.ID == "startThread" || op.ID == "sendThreadMessage" || op.ID == "retryThread" || op.ID == "forkThread" {
			// Let it finish so the next operation starts from a quiet task.
			var mm struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(res.body, &mm)
			if strings.HasPrefix(mm.ID, "thr_") {
				e.waitMission(mm.ID, 5*time.Second)
			} else {
				e.waitMission(m.ID, 5*time.Second)
			}
		}
	}

	// The detail and every stored event match their schemas too.
	detail := e.get("/api/v1/threads/" + m.ID)
	var v any
	_ = json.Unmarshal(detail.body, &v)
	for _, msg := range o.validate(o.component("ThreadDetail"), v, "detail") {
		t.Error(msg)
	}
	evs := e.get("/api/v1/threads/" + m.ID + "/events?limit=200")
	var page struct {
		Items []any `json:"items"`
	}
	_ = json.Unmarshal(evs.body, &page)
	if len(page.Items) < 10 {
		t.Fatalf("events = %d", len(page.Items))
	}
	for i, ev := range page.Items {
		for _, msg := range o.validate(o.component("ThreadEvent"), ev, "event") {
			t.Errorf("event %d: %s", i, msg)
		}
	}
	// Errors are problem documents.
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/v1/threads/msn_nope"}, {"POST", "/api/v1/threads/msn_nope/stop"}, {"DELETE", "/api/v1/knowledge/sources/ks_nope"},
	} {
		r := e.do(e.client, c.method, c.path, nil, nil)
		if r.StatusCode != 404 || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/problem+json") {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.StatusCode, r.Header.Get("Content-Type"))
		}
	}
}
