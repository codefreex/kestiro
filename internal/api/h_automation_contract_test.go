// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/extensions"
)

// TestAutomation_ContractWalk walks every operation of
// docs/api/fragments/automation.openapi.yaml against a server with seeded
// skills, extensions, a connector and scheduled jobs, and checks each
// answer's status and body against the fragment (merged into the main
// contract), then the documented error answers.
func TestAutomation_ContractWalk(t *testing.T) {
	e, _ := automationEnv(t)
	o := loadMergedOpenAPI(t)
	mcp := newFakeMCP(t, "Look up an issue by key.")
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"login":"octo"}`)) }))
	defer gh.Close()
	lin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"viewer":{"name":"Pat"}}}`))
	}))
	defer lin.Close()

	must := func(r resp, want int) resp {
		t.Helper()
		if r.StatusCode != want {
			t.Fatalf("seed %s %s: %d %s", r.Request.Method, r.Request.URL.Path, r.StatusCode, r.body)
		}
		return r
	}
	// Skills: one to read, one to delete.
	must(e.send("POST", "/api/v1/skills", map[string]any{"path": writeSkill(t, "Header review")}), 201)
	must(e.send("POST", "/api/v1/skills", map[string]any{"path": writeSkill(t, "Spare skill")}), 201)

	// Signed registries: one to install from, one to remove.
	reg := newTestRegistry(t)
	reg.publish(t, 1)
	must(e.send("POST", "/api/v1/skill-registries", map[string]any{"name": "team", "location": reg.dir, "keys": reg.public}), 201)
	must(e.send("POST", "/api/v1/skill-registries", map[string]any{"name": "spare", "location": reg.dir, "keys": reg.public}), 201)

	// Extensions: an approved, enabled one from git (for check and update),
	// and one to delete.
	gitDir := writeExtension(t, "Issue tracker", "Look up an issue by key.")
	c1 := gitCommitAll(t, gitDir, "v1")
	var ext ExtensionView
	must(e.send("POST", "/api/v1/extensions", map[string]any{"git": fileURL(gitDir), "commit": c1}), 201).json(t, &ext)
	e.pointAt(ext.ID, mcp.URL)
	var det ExtensionDetailView
	e.get("/api/v1/extensions/"+ext.ID).json(t, &det)
	must(e.send("POST", "/api/v1/extensions/"+ext.ID+"/approve", map[string]any{"tools_digest": det.ToolsDigest}), 200)
	must(e.send("PATCH", "/api/v1/extensions/"+ext.ID, map[string]any{"enabled": true}), 200)
	must(e.send("POST", "/api/v1/connectors/linear/connect", map[string]any{"token": "lin_api_TESTKEY12345", "base_url": lin.URL}), 200)
	var spare ExtensionView
	must(e.send("POST", "/api/v1/extensions", map[string]any{"path": writeExtension(t, "Spare tracker", "Look up.")}), 201).json(t, &spare)
	// The next commit, for the update.
	_ = os.WriteFile(filepath.Join(gitDir, extensions.ManifestFile), []byte(strings.Replace(
		mustRead(t, filepath.Join(gitDir, extensions.ManifestFile)), "Look up an issue by key.", "Look up an issue and its comments.", 1)), 0o600)
	c2 := gitCommitAll(t, gitDir, "v2")

	// Scheduled jobs: a reviewed, active one; one to delete.
	var job, gone ScheduledJobView
	must(e.send("POST", "/api/v1/scheduled-jobs", map[string]any{"preset_id": "dependency-watcher", "project_id": e.projectID}), 201).json(t, &job)
	must(e.send("POST", "/api/v1/scheduled-jobs", map[string]any{"preset_id": "weekly-digest", "project_id": e.projectID}), 201).json(t, &gone)

	var ops []apiOp
	for _, op := range o.ops() {
		for _, pre := range []string{"/skills", "/skill-registries", "/extensions", "/connectors", "/scheduled-jobs"} {
			if strings.HasPrefix(op.Path, pre) {
				ops = append(ops, op)
			}
		}
	}
	if len(ops) != 35 {
		t.Fatalf("the fragment has %d operations, want 35", len(ops))
	}
	// Reads first, then writes in an order that keeps the seeded state
	// usable: review before resume before run, check before update,
	// deletes last.
	order := map[string]int{
		"reviewScheduledJob": 10, "resumeScheduledJob": 11, "runScheduledJobNow": 12, "pauseScheduledJob": 13, "updateScheduledJob": 14,
		"checkExtension": 20, "approveExtension": 19, "updateExtension": 21, "setExtensionEnabled": 18,
		"disconnectConnector": 30,
		"removeSkillRegistry": 40, "removeSkill": 40, "removeExtension": 41, "deleteScheduledJob": 42,
	}
	rank := func(op apiOp) int {
		if op.Method == "GET" {
			return 0
		}
		if n, ok := order[op.ID]; ok {
			return n
		}
		return 5
	}
	sort.SliceStable(ops, func(i, j int) bool { return rank(ops[i]) < rank(ops[j]) })

	var fresh ExtensionDetailView
	bodies := map[string]func() any{
		"addSkillRegistry": func() any {
			return map[string]any{"name": "walk", "location": reg.dir, "keys": reg.public, "need": 2}
		},
		"installRegistryItem": func() any {
			var rv RegistryReviewView
			e.get("/api/v1/skill-registries/team/items/skill/cookie-review").json(t, &rv)
			return map[string]any{"kind": "skill", "id": rv.Item.ID, "version": rv.Item.Version, "digest": rv.Item.Digest}
		},
		"installSkill":        func() any { return map[string]any{"path": writeSkill(t, "Walk skill")} },
		"setSkillEnabled":     func() any { return map[string]any{"enabled": true, "reason": "walk"} },
		"installExtension":    func() any { return map[string]any{"path": writeExtension(t, "Walk tracker", "Look up.")} },
		"setExtensionEnabled": func() any { return map[string]any{"enabled": true} },
		"approveExtension": func() any {
			e.get("/api/v1/extensions/"+ext.ID).json(t, &fresh)
			return map[string]any{"tools_digest": fresh.ToolsDigest, "reason": "walk"}
		},
		"updateExtension": func() any { return map[string]any{"commit": c2} },
		"connectConnector": func() any {
			return map[string]any{"token": "ghp_TESTTOKENabcdef0123456789ABCDEF01", "base_url": gh.URL}
		},
		"createScheduledJob": func() any { return map[string]any{"preset_id": "secret-sweeper", "project_id": e.projectID} },
		"updateScheduledJob": func() any { return map[string]any{"name": "Morning dependency check"} },
		"reviewScheduledJob": func() any {
			return map[string]any{"fingerprint": e.job(job.ID).Fingerprint, "reason": "walk"}
		},
	}
	for _, op := range ops {
		p := op.Path
		vals := map[string]string{"skill_id": "header-review", "extension_id": ext.ID, "connector_id": "github", "scheduled_job_id": job.ID,
			"registry_name": "team", "item_kind": "skill", "item_id": "cookie-review"}
		switch op.ID {
		case "removeSkillRegistry":
			vals["registry_name"] = "spare"
		case "removeSkill":
			vals["skill_id"] = "spare-skill"
		case "removeExtension":
			vals["extension_id"] = spare.ID
		case "deleteScheduledJob":
			vals["scheduled_job_id"] = gone.ID
		}
		for k, v := range vals {
			p = strings.ReplaceAll(p, "{"+k+"}", url.PathEscape(v))
		}
		if strings.Contains(p, "{") {
			t.Errorf("%s %s: no test value for a path parameter", op.Method, op.Path)
			continue
		}
		name := op.Method + " " + op.Path
		if op.Op["x-kestiro-status"] != "implemented" {
			t.Errorf("%s is not marked implemented", name)
		}
		var body any
		if f := bodies[op.ID]; f != nil {
			body = f()
		}
		res := e.do(e.client, op.Method, "/api/v1"+p, body, nil)
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			t.Errorf("%s: %d %s", name, res.StatusCode, res.body)
			continue
		}
		documented := false
		for _, s := range documented2xx(op) {
			if s == res.StatusCode {
				documented = true
			}
		}
		if !documented {
			t.Errorf("%s: success status %d is not one the contract lists (%v)", name, res.StatusCode, documented2xx(op))
		}
		doc, ok := o.response(op, res.StatusCode)
		if !ok {
			t.Errorf("%s: status %d is not documented", name, res.StatusCode)
			continue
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
	}

	// Error answers are problem documents of the documented kinds.
	errs := []struct {
		method, path string
		body         any
		want         int
	}{
		{"GET", "/skills/nope", nil, 404},
		{"POST", "/skills", map[string]any{"git": "https://example.com/x.git", "commit": "main"}, 422},
		{"DELETE", "/skills/dependency-review", nil, 409},
		{"GET", "/skill-registries/kestiro/items", nil, 409},
		{"GET", "/skill-registries/team/items/skill/nope", nil, 404},
		{"POST", "/skill-registries/team/install", map[string]any{"kind": "skill", "id": "cookie-review", "version": "1.0.0", "digest": "sha256:old"}, 409},
		{"POST", "/skill-registries/team/install", map[string]any{"kind": "skill", "id": "cookie-review", "version": "1.0.0"}, 422},
		{"DELETE", "/skill-registries/kestiro", nil, 422},
		{"GET", "/extensions/nope", nil, 404},
		{"POST", "/extensions/" + spare.ID + "/approve", map[string]any{"tools_digest": "sha256:old"}, 404},
		{"PATCH", "/extensions/walk-tracker", map[string]any{"enabled": true}, 409},
		{"POST", "/extensions/walk-tracker/update", map[string]any{"commit": c2}, 409},
		{"POST", "/connectors/nope/connect", map[string]any{"token": "x"}, 404},
		{"POST", "/connectors/jira/connect", map[string]any{"token": "a@b.c:t"}, 422},
		{"GET", "/scheduled-jobs/nope", nil, 404},
		{"POST", "/scheduled-jobs", map[string]any{"name": "x"}, 422},
		{"POST", "/scheduled-jobs/" + job.ID + "/review", map[string]any{"fingerprint": "sha256:old"}, 409},
	}
	for _, c := range errs {
		res := e.do(e.client, c.method, "/api/v1"+c.path, c.body, nil)
		if res.StatusCode != c.want || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/problem+json") {
			t.Errorf("%s %s: %d %s", c.method, c.path, res.StatusCode, res.body)
			continue
		}
		var pr Problem
		_ = json.Unmarshal(res.body, &pr)
		if pr.Title == "" || pr.Status != c.want {
			t.Errorf("%s %s: problem %+v", c.method, c.path, pr)
		}
	}
	// A console started without a terminal cannot install or approve.
	ni, _ := automationEnv(t, func(o *Options) { o.Interactive = false })
	if r := ni.send("POST", "/api/v1/skills", map[string]any{"path": writeSkill(t, "Nope")}); r.StatusCode != 403 {
		t.Fatalf("non-interactive install: %d", r.StatusCode)
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
