// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sbom

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// TestMCPEndpointHidesCredentials: an SBOM is shared, but MCP server
// command lines and URLs were copied into it verbatim, including database
// passwords, API keys passed as options and tokens in URL queries.
func TestMCPEndpointHidesCredentials(t *testing.T) {
	ghp := "ghp_" + strings.Repeat("aB3", 12)
	cfg := `{"mcpServers": {
  "db": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres", "postgresql://app:S3cretPassw0rd@db.internal:5432/prod"]},
  "search": {"command": "search-mcp", "args": ["--api-key", "q7Lr2pXv9KmZ", "--region=eu", "--token=Zq8Wm3Tn6Yp1"]},
  "gh": {"command": "gh-mcp", "args": ["--auth", "` + ghp + `"]},
  "remote": {"url": "https://user:pw123456@mcp.example.com/sse?key=abcd1234efgh"}
}}`
	fsys := fstest.MapFS{".cursor/mcp.json": {Data: []byte(cfg)}}
	ai := FindAI(fsys, []string{".cursor/mcp.json"})
	if len(ai) != 4 {
		t.Fatalf("components = %+v", ai)
	}
	doc := New("demo", "", nil, ai, "1.0.0", time.Now())
	for _, f := range []Format{CycloneDX, SPDX} {
		b, err := doc.Write(f)
		if err != nil {
			t.Fatal(err)
		}
		out := string(b)
		for _, secret := range []string{"S3cretPassw0rd", "q7Lr2pXv9KmZ", "Zq8Wm3Tn6Yp1", ghp, "pw123456", "abcd1234efgh"} {
			if strings.Contains(out, secret) {
				t.Errorf("%s SBOM contains %q", f, secret)
			}
		}
		for _, keep := range []string{"server-postgres", "--region=eu", "mcp.example.com/sse"} {
			if !strings.Contains(out, keep) {
				t.Errorf("%s SBOM lost useful detail %q", f, keep)
			}
		}
	}
}

// TestCycloneDXAIRefsUnique: two AI names that clean to the same text gave
// two components one bom-ref, which the CycloneDX schema forbids.
func TestCycloneDXAIRefsUnique(t *testing.T) {
	ai := []AIComponent{
		{Kind: AIModelRef, Name: "acme model", Where: "a.py"},
		{Kind: AIModelRef, Name: "acme?model", Where: "b.py"},
		{Kind: AIModelRef, Name: "acme-model", Where: "c.py"},
	}
	bom := New("demo", "", nil, ai, "1.0.0", time.Now()).CycloneDX()
	seen := map[string]bool{}
	for _, c := range bom.Components {
		if seen[c.BOMRef] {
			t.Fatalf("duplicate bom-ref %s", c.BOMRef)
		}
		seen[c.BOMRef] = true
	}
	if len(seen) != 3 {
		t.Fatalf("components = %d", len(seen))
	}
}
