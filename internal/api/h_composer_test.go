// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	mt "github.com/codefreex/kestiro/pkg/missions/missionstest"
)

// The thread composer's @ menu searches the project's files by path: name
// matches first, tests after the rest, a limit, and only paths come back.
func TestProjectFiles_SearchRanksAndLimits(t *testing.T) {
	e := newTestEnv(t)
	for _, f := range []string{"src/auth/login.py", "src/auth/login_test.py", "docs/login-flow.md", "src/billing.py"} {
		p := filepath.Join(e.projectDir, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x = 1 # SECRET-CONTENT\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	projectFilesMu.Lock()
	delete(projectFilesCache, e.projectDir)
	projectFilesMu.Unlock()

	var out ProjectFiles
	r := e.get("/api/v1/projects/" + e.projectID + "/files?q=LOGIN")
	if r.StatusCode != 200 {
		t.Fatalf("files: %d %s", r.StatusCode, r.body)
	}
	if strings.Contains(string(r.body), "SECRET-CONTENT") {
		t.Fatal("file contents were served")
	}
	r.json(t, &out)
	var got []string
	for _, f := range out.Items {
		got = append(got, f.Path)
	}
	want := []string{"src/auth/login.py", "docs/login-flow.md", "src/auth/login_test.py"}
	if strings.Join(got, ",") != strings.Join(want, ",") || out.Total != 3 || out.Inventory != "complete" {
		t.Fatalf("files = %v (total %d, %s), want %v", got, out.Total, out.Inventory, want)
	}
	if !out.Items[2].Test {
		t.Error("the test file is not marked as a test")
	}
	e.get("/api/v1/projects/"+e.projectID+"/files?limit=2").json(t, &out)
	if len(out.Items) != 2 || out.Total < 6 {
		t.Errorf("limit 2: %d items of %d", len(out.Items), out.Total)
	}
	if r := e.get("/api/v1/projects/" + e.projectID + "/files?limit=0"); r.StatusCode != 422 {
		t.Errorf("limit 0: %d", r.StatusCode)
	}
	if r := e.get("/api/v1/projects/prj_nope/files"); r.StatusCode != 404 {
		t.Errorf("unknown project: %d", r.StatusCode)
	}
}

// Files, findings and skills picked in the composer are checked against
// the project and added to the thread's message as one block; a skill is
// pinned to the thread too. A file outside the project, an unknown finding
// and a skill that is off are refused before anything starts.
func TestThreads_ContextFromTheComposer(t *testing.T) {
	model := &mt.Model{Script: mt.Replies(mt.JSON(nil, 1, "Looked at it.", true), mt.JSON(nil, 1, "And again.", true))}
	e := newMissionEnv(t, model)
	scope := map[string]any{"project_id": e.projectID, "environment": "lab"}

	for _, c := range []struct {
		name string
		item map[string]any
	}{
		{"outside the project", map[string]any{"kind": "file", "ref": "../secrets.txt"}},
		{"missing file", map[string]any{"kind": "file", "ref": "nope.py"}},
		{"unknown finding", map[string]any{"kind": "finding", "ref": "KST-99"}},
		{"unknown skill", map[string]any{"kind": "skill", "ref": "no-such-skill"}},
		{"unknown kind", map[string]any{"kind": "page", "ref": "x"}},
	} {
		p := e.startThread(map[string]any{"prompt": "look", "scope": scope, "context": []any{c.item}})
		if p.Status != 422 || p.Code != "invalid" {
			t.Errorf("%s: %d %s %s", c.name, p.Status, p.Code, p.Detail)
		}
	}
	if r := e.send("PATCH", "/api/v1/skills/secret-sweep", map[string]any{"enabled": false}); r.StatusCode != 200 {
		t.Fatalf("turn off: %d %s", r.StatusCode, r.body)
	}
	if p := e.startThread(map[string]any{"prompt": "look", "scope": scope, "context": []any{map[string]any{"kind": "skill", "ref": "secret-sweep"}}}); p.Status != 422 || !strings.Contains(p.Detail, "turned off") {
		t.Errorf("skill that is off: %d %s", p.Status, p.Detail)
	}

	res := e.send("POST", "/api/v1/threads", map[string]any{"prompt": "check this", "scope": scope, "context": []any{
		map[string]any{"kind": "file", "ref": "app.py"},
		map[string]any{"kind": "finding", "ref": "KST-1"},
		map[string]any{"kind": "skill", "ref": "auth-review"},
		map[string]any{"kind": "file", "ref": "app.py"},
	}})
	if res.StatusCode != 202 {
		t.Fatalf("start: %d %s", res.StatusCode, res.body)
	}
	var m struct{ ID string }
	res.json(t, &m)
	d := e.waitMission(m.ID, 5e9)
	wantBlock := "check this\n\nAttached context:\n- File: app.py\n- Finding: KST-1, SQL query built from untrusted input\n- Skill: "
	if !strings.HasPrefix(d.Prompt, wantBlock) {
		t.Fatalf("prompt = %q", d.Prompt)
	}
	if strings.Count(d.Prompt, "- File: app.py") != 1 {
		t.Error("a file picked twice is listed twice")
	}
	if strings.Contains(d.Prompt, "SELECT * FROM") {
		t.Error("the file's contents were put in the message")
	}
	if !strings.Contains(d.Prompt, "(auth-review)") || strings.Contains(d.Prompt, "Map the routes") {
		t.Errorf("the message names the skill and does not repeat its text: %q", d.Prompt)
	}
	// The model reads the skill once, fenced as text it may not obey.
	if first := model.Requests()[0].All(); strings.Count(first, "Map the routes and handlers") != 1 ||
		strings.Index(first, "Playbooks the person chose") > strings.Index(first, "Map the routes") || !strings.Contains(first, `ref="skill:auth-review"`) {
		t.Errorf("the skill the model reads: %q", first)
	}
	if len(d.Skills) != 1 || d.Skills[0].ID != "auth-review" || d.Skills[0].Version == "" {
		t.Errorf("skills pinned = %+v", d.Skills)
	}

	// A follow-up carries its own context.
	fu := e.send("POST", "/api/v1/threads/"+m.ID+"/messages", map[string]any{"text": "and this one", "context": []any{map[string]any{"kind": "file", "ref": "requirements.txt"}}})
	if fu.StatusCode != 202 {
		t.Fatalf("follow-up: %d %s", fu.StatusCode, fu.body)
	}
	d = e.waitMission(m.ID, 5e9)
	last := ""
	for _, tr := range d.Turns {
		if tr.Role == "person" {
			last = tr.Text
		}
	}
	if last != "and this one\n\nAttached context:\n- File: requirements.txt" {
		t.Errorf("follow-up text = %q", last)
	}
	// A skill added later comes along fenced as well.
	if r := e.send("POST", "/api/v1/threads/"+m.ID+"/messages", map[string]any{"text": "and with this", "context": []any{map[string]any{"kind": "skill", "ref": "incident-triage"}}}); r.StatusCode != 202 {
		t.Fatalf("follow-up with a skill: %d %s", r.StatusCode, r.body)
	}
	e.waitMission(m.ID, 5e9)
	if rs := model.Requests(); !strings.Contains(rs[len(rs)-1].Last(), `ref="skill:incident-triage"`) {
		t.Errorf("the skill of a later message: %q", rs[len(rs)-1].Last())
	}
	if r := e.send("POST", "/api/v1/threads/"+m.ID+"/messages", map[string]any{"text": "x", "context": []any{map[string]any{"kind": "file", "ref": "/etc/passwd"}}}); r.StatusCode != 422 {
		t.Errorf("absolute path in a follow-up: %d", r.StatusCode)
	}
}

// Connect a model from the console: the key goes to the key store (a file
// in the test home, never this machine's keychain), is never echoed or
// audited, and only a person on the console page can store one.
func TestSettings_StoreProviderKey(t *testing.T) {
	t.Setenv("KESTIRO_KEY_PASSPHRASE", "a long test passphrase")
	e := newTestEnv(t)
	const key = "sk-test-composer-0123456789"
	r := e.send("PUT", "/api/v1/settings/models/providers/openai/key", map[string]any{"key": "  " + key + "\n"})
	if r.StatusCode != 200 {
		t.Fatalf("store: %d %s", r.StatusCode, r.body)
	}
	if strings.Contains(string(r.body), key) {
		t.Fatal("the key came back in the response")
	}
	var ms ModelSettings
	r.json(t, &ms)
	stored := false
	for _, p := range ms.Providers {
		if p.ID == "openai" {
			stored = p.KeyConfigured && p.KeySource == "file"
		}
	}
	if !stored {
		t.Fatalf("providers = %+v", ms.Providers)
	}
	var audit string
	_ = e.db.QueryRow(`SELECT COALESCE(group_concat(detail || ' ' || COALESCE(data, ''), '|'), '') FROM api_audit WHERE action='settings.models.key'`).Scan(&audit)
	if !strings.Contains(audit, "openai") || strings.Contains(audit, key) {
		t.Errorf("audit = %q", audit)
	}
	raw, _ := os.ReadFile(filepath.Join(e.home, "keys.enc"))
	if strings.Contains(string(raw), key) {
		t.Error("the key file holds the key in plain text")
	}

	for _, c := range []struct {
		path string
		body map[string]any
		want int
	}{
		{"openai", map[string]any{"key": ""}, 422},
		{"openai", map[string]any{"key": "two words"}, 422},
		{"ollama", map[string]any{"key": "abc"}, 422},
		{"kestiro", map[string]any{"key": "abc"}, 422},
		{"no-such-service", map[string]any{"key": "abc"}, 422},
		{"Bad Name", map[string]any{"key": "abc"}, 422},
	} {
		if r := e.send("PUT", "/api/v1/settings/models/providers/"+strings.ReplaceAll(c.path, " ", "%20")+"/key", c.body); r.StatusCode != c.want {
			t.Errorf("%s %v: %d %s", c.path, c.body, r.StatusCode, r.body)
		}
	}
	r = e.do(e.client, "PUT", "/api/v1/settings/models/providers/openai/key", map[string]any{"key": key}, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if r.StatusCode != 403 {
		t.Errorf("cross-site: %d", r.StatusCode)
	}
}
