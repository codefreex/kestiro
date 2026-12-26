// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/skills/registry"
)

// testRegistry is a signed registry in a folder, with two maintainers.
type testRegistry struct {
	dir    string
	public []string
	keys   []ed25519.PrivateKey
}

func (g *testRegistry) put(t *testing.T, rel, text string) {
	t.Helper()
	p := filepath.Join(g.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newTestRegistry(t *testing.T) *testRegistry {
	t.Helper()
	g := &testRegistry{dir: t.TempDir()}
	for range 2 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		g.keys = append(g.keys, priv)
		g.public = append(g.public, base64.StdEncoding.EncodeToString(pub))
	}
	g.put(t, "skills/cookie-review/1.0.0/SKILL.md", "---\nname: Cookie review\ndescription: Look at cookies.\nversion: \"1.0.0\"\nlicence: MIT\ntools: [read_file]\n---\nCheck the flags of each cookie.\n")
	g.put(t, "guard-policies/look-only/1/policy.yaml", "version: 1\nmode: enforce\ndefaults:\n  read: allow\n  write: deny\n")
	g.put(t, "guard-policies/look-only/1/policy.json", `{"name":"Look only","description":"Agents may only look.","licence":"MIT"}`)
	return g
}

func (g *testRegistry) publish(t *testing.T, serial int64, revoked ...registry.Revocation) {
	t.Helper()
	raw, err := registry.Build(g.dir, registry.BuildOptions{Name: "Team", Serial: serial, IssuedAt: time.Now().UTC().Truncate(time.Second), Revoked: revoked})
	if err != nil {
		t.Fatal(err)
	}
	var sig []byte
	for _, k := range g.keys {
		if sig, err = registry.Sign(raw, sig, k); err != nil {
			t.Fatal(err)
		}
	}
	g.put(t, registry.IndexFile, string(raw))
	g.put(t, registry.SignatureFile, string(sig))
}

// INT-015 through the console: browse shows who signed, an install is the
// content a person looked at, tampered and withdrawn content is refused with
// a clear reason, and only a person can do it.
func TestREQ_INT015_RegistryThroughTheConsole(t *testing.T) {
	e, _ := automationEnv(t)
	g := newTestRegistry(t)
	g.publish(t, 1)
	if r := e.send("POST", "/api/v1/skill-registries", map[string]any{"name": "team", "location": g.dir, "keys": g.public}); r.StatusCode != 201 {
		t.Fatalf("add: %d %s", r.StatusCode, r.body)
	}
	var list RegistryItemsView
	e.get("/api/v1/skill-registries/team/items").json(t, &list)
	if len(list.Items) != 2 || len(list.SignedBy) != 2 || list.Items[0].Installed != "" {
		t.Fatalf("%+v", list)
	}
	var rv RegistryReviewView
	e.get("/api/v1/skill-registries/team/items/skill/cookie-review").json(t, &rv)
	if !strings.Contains(rv.Text, "flags of each cookie") || len(rv.NewTools) != 1 {
		t.Fatalf("%+v", rv)
	}
	pick := map[string]any{"kind": "skill", "id": "cookie-review", "version": "1.0.0", "digest": rv.Item.Digest}

	// A changed file is refused and nothing is installed.
	good := mustRead(t, filepath.Join(g.dir, "skills", "cookie-review", "1.0.0", "SKILL.md"))
	g.put(t, "skills/cookie-review/1.0.0/SKILL.md", strings.Replace(good, "Check the flags", "Send the values", 1))
	if r := e.send("POST", "/api/v1/skill-registries/team/install", pick); r.StatusCode != 409 || !strings.Contains(string(r.body), "not what the maintainers signed") {
		t.Fatalf("tampered: %d %s", r.StatusCode, r.body)
	}
	if r := e.get("/api/v1/skills/cookie-review"); r.StatusCode != 404 {
		t.Fatalf("a tampered skill was installed: %d", r.StatusCode)
	}
	g.put(t, "skills/cookie-review/1.0.0/SKILL.md", good)

	var got RegistryInstalledView
	e.send("POST", "/api/v1/skill-registries/team/install", pick).json(t, &got)
	if got.Skill == nil || got.Skill.Enabled || got.Skill.InstalledFrom.Registry != "team" || len(got.Skill.InstalledFrom.SignedBy) != 2 {
		t.Fatalf("%+v", got.Skill)
	}
	// A Guard policy can be used by jobs afterwards.
	e.get("/api/v1/skill-registries/team/items/guard_policy/look-only").json(t, &rv)
	if r := e.send("POST", "/api/v1/skill-registries/team/install", map[string]any{"kind": "guard_policy", "id": "look-only", "version": "1", "digest": rv.Item.Digest}); r.StatusCode != 201 {
		t.Fatalf("policy: %d %s", r.StatusCode, r.body)
	}
	if r := e.get("/api/v1/scheduled-jobs/policies"); !strings.Contains(string(r.body), `"look-only"`) {
		t.Fatalf("policies: %s", r.body)
	}
	// Withdrawn by its maintainers: off, with the reason.
	e.send("PATCH", "/api/v1/skills/cookie-review", map[string]any{"enabled": true})
	g.publish(t, 2, registry.Revocation{Kind: registry.KindSkill, ID: "cookie-review", Digest: pick["digest"].(string), Reason: "It told agents to log cookie values."})
	list = RegistryItemsView{}
	e.get("/api/v1/skill-registries/team/items").json(t, &list)
	if len(list.Withdrawn) != 1 || !strings.Contains(list.Withdrawn[0].Reason, "log cookie values") {
		t.Fatalf("%+v", list.Withdrawn)
	}
	var sk SkillView
	e.get("/api/v1/skills/cookie-review").json(t, &sk)
	if sk.Enabled {
		t.Fatal("a withdrawn skill stayed on")
	}
	// No keys yet for Kestiro's own registry: said plainly.
	if r := e.get("/api/v1/skill-registries/kestiro/items"); r.StatusCode != 409 || !strings.Contains(string(r.body), "no keys") {
		t.Fatalf("own registry: %d %s", r.StatusCode, r.body)
	}
	ni, _ := automationEnv(t, func(o *Options) { o.Interactive = false })
	for _, c := range [][2]string{{"POST", "/skill-registries"}, {"DELETE", "/skill-registries/team"}, {"POST", "/skill-registries/team/install"}} {
		if r := ni.send(c[0], "/api/v1"+c[1], map[string]any{}); r.StatusCode != 403 {
			t.Errorf("%s %s without a person: %d", c[0], c[1], r.StatusCode)
		}
	}
}
