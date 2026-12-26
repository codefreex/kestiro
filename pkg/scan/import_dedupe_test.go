// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

// det023SARIF is what Semgrep writes for a SQL injection on the same line
// Kestiro flags, plus one result Kestiro has no rule for.
const det023SARIF = `{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [{
    "tool": {"driver": {"name": "Semgrep OSS", "rules": [
      {"id": "javascript.express.security.injection.tainted-sql-string",
       "shortDescription": {"text": "Tainted SQL string"},
       "properties": {"tags": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')", "OWASP-A03:2021"]}},
      {"id": "javascript.lang.correctness.useless-assign",
       "shortDescription": {"text": "Useless assignment"},
       "properties": {"tags": ["CWE-563: Assignment to Variable without Use"]}}
    ]}},
    "results": [
      {"ruleId": "javascript.express.security.injection.tainted-sql-string", "level": "error",
       "message": {"text": "User input flows into a SQL string."},
       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/routes/items.js"}, "region": {"startLine": 3}}}]},
      {"ruleId": "javascript.lang.correctness.useless-assign", "level": "note",
       "message": {"text": "This value is never read."},
       "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/routes/items.js"}, "region": {"startLine": 5}}}]}
    ]
  }]
}`

// det023Dependabot is the GitHub Dependabot alerts API answer for the same
// vulnerable package Kestiro finds in the lockfile.
const det023Dependabot = `[{
  "number": 7, "state": "open", "html_url": "https://github.com/acme/shop/security/dependabot/7",
  "dependency": {"package": {"ecosystem": "npm", "name": "kestiro-fixture-vulnerable"}, "manifest_path": "package-lock.json"},
  "security_advisory": {"ghsa_id": "GHSA-k3st-f1x7-0001", "cve_id": "CVE-2026-0001", "summary": "Prototype pollution in merge()",
    "description": "merge() copies __proto__.", "severity": "high", "cwes": [{"cwe_id": "CWE-1321"}]},
  "security_vulnerability": {"vulnerable_version_range": "< 1.0.1", "first_patched_version": {"identifier": "1.0.1"}},
  "created_at": "2026-11-02T10:00:00Z"
}]`

// det023CodeScanning is the GitHub code scanning alerts API answer (CodeQL)
// for the same SQL injection.
const det023CodeScanning = `[{
  "number": 3, "state": "open", "html_url": "https://github.com/acme/shop/security/code-scanning/3",
  "rule": {"id": "js/sql-injection", "name": "js/sql-injection", "severity": "error", "security_severity_level": "high",
    "description": "Database query built from user-controlled sources", "tags": ["security", "external/cwe/cwe-089"]},
  "tool": {"name": "CodeQL"},
  "most_recent_instance": {"location": {"path": "src/routes/items.js", "start_line": 3, "end_line": 3},
    "message": {"text": "This query string depends on a user-provided value."}},
  "created_at": "2026-11-03T10:00:00Z"
}]`

// TestREQ_DET023_ImportedFindingsDedupeWithNative: findings imported from
// another scanner (SARIF), from GitHub code scanning and from Dependabot
// meet the native findings for the same flaw instead of being added twice;
// a flaw only the other tool reports is still added.
func TestREQ_DET023_ImportedFindingsDedupeWithNative(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	files := map[string]string{
		"src/routes/items.js": "app.get('/items', (req, res) => {\n  const id = req.query.id;\n  db.query(\"SELECT * FROM items WHERE id = \" + id);\n  let unused = 1;\n  unused = 2;\n});\n",
		"package-lock.json":   `{"lockfileVersion":3,"packages":{"":{"dependencies":{"kestiro-fixture-vulnerable":"1.0.0"}},"node_modules/kestiro-fixture-vulnerable":{"version":"1.0.0"}}}`,
	}
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	res, err := Run(ctx, Options{FS: os.DirFS(dir), Root: dir, Kinds: []Kind{KindCode, KindDeps}, Advisories: fixtureAdvisories(), Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(res.Hits, "code.sql-injection.javascript") || !hasRule(res.Hits, "deps.vulnerable-package") {
		t.Fatalf("native scan missed the seeded flaws: %v", ruleIDs(res.Hits))
	}

	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := findings.New(db, findings.Options{})
	proj, err := st.EnsureProject(ctx, dir, "shop")
	if err != nil {
		t.Fatal(err)
	}
	sc, err := st.StartScan(ctx, proj.ID, findings.ScanStart{Kinds: []string{"code", "deps"}, Source: "cli"})
	if err != nil {
		t.Fatal(err)
	}
	inputs := make([]findings.Input, len(res.Hits))
	for i := range res.Hits {
		inputs[i] = res.Hits[i].Input()
	}
	native, err := st.Ingest(ctx, proj.ID, sc.ID, inputs, findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if native.Created != len(res.Hits) {
		t.Fatalf("native ingest = %+v for %d hits", native, len(res.Hits))
	}
	before, err := st.List(ctx, findings.Filter{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		body        string
		format      findings.ImportFormat
		wantCreated int
		wantSeen    int
	}{
		{"SARIF from another scanner", det023SARIF, findings.FormatSARIF, 1, 1},
		{"Dependabot alerts", det023Dependabot, findings.FormatDependabot, 0, 1},
		{"GitHub code scanning alerts", det023CodeScanning, findings.FormatCodeScan, 0, 1},
	}
	created := 0
	for _, c := range cases {
		got, err := st.Import(ctx, proj.ID, strings.NewReader(c.body), c.format, "tester")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got.Created != c.wantCreated || got.Seen != c.wantSeen {
			t.Errorf("%s: created %d, seen %d; want %d new and %d already known (warnings %v)",
				c.name, got.Created, got.Seen, c.wantCreated, c.wantSeen, got.Warnings)
		}
		created += got.Created
	}

	after, err := st.List(ctx, findings.Filter{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before)+created {
		t.Fatalf("findings went from %d to %d; only %d genuinely new ones were imported", len(before), len(after), created)
	}
	// The SQL injection is still one finding, now reported by two tools.
	sqli := 0
	for _, f := range after {
		if f.CWE == "CWE-89" {
			sqli++
		}
	}
	if sqli != 1 {
		t.Fatalf("SQL injection stored %d times", sqli)
	}
}
