// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings/sarif"
)

// signedProof writes files into a new folder and signs it with the fixture
// key under the given predicate kind.
func (f *fixture) signedProof(t *testing.T, kind string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		writeFile(t, dir, name, body)
	}
	_, err := evidence.Bundle(dir, evidence.Predicate{Kind: kind, ToolVersion: core.Version}, f.signer)
	mustNoErr(t, err)
	return dir
}

func proofResult(rule, file string) string {
	b, _ := json.Marshal(map[string]any{"finding": map[string]any{"id": "KST-9", "rule": rule, "file": file}, "outcome": "reproduced"})
	return string(b)
}

// Regression: any valid signed bundle confirmed any finding, so a proof for
// one finding (or a bundle signed for a fix, a recovery or a benchmark with
// the same local key) could mark a different finding as confirmed.
func TestREQ_DET020_ProofMustBeAboutThisFinding(t *testing.T) {
	f := newFixture(t)
	_, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{sqli(), xss()}, IngestOptions{}) // KST-1 sqli, KST-2 xss
	mustNoErr(t, err)
	xssProof := f.signedProof(t, ProofKind, map[string]string{"result.json": proofResult("kestiro.reflected-xss", "src/web.go")})
	tests := []struct {
		name string
		ref  string
		dir  string
		ok   bool
	}{
		{"fix bundle", "KST-1", f.signedProof(t, "fix-proof", map[string]string{"diff.patch": "x"}), false},
		{"recovery bundle", "KST-1", f.signedProof(t, "recovery", map[string]string{"plan.json": "{}"}), false},
		{"proof for another finding", "KST-1", xssProof, false},
		{"other file, same rule", "KST-1", f.signedProof(t, ProofKind, map[string]string{"result.json": proofResult("kestiro.sql-injection", "src/other.go")}), false},
		{"benchmark bundle", "KST-1", f.signedProof(t, "benchmark-result", map[string]string{"results.json": "{}"}), false},
		{"manual bundle without kind", "KST-1", f.signedProof(t, "", map[string]string{"notes.txt": "repro steps"}), true},
		{"pentest run bundle", "KST-1", f.signedProof(t, "pentest-run", map[string]string{"exchanges.json": "[]"}), true},
		{"proof for this finding", "KST-2", xssProof, true},
		{"same file written differently", "KST-1", f.signedProof(t, ProofKind, map[string]string{"result.json": proofResult("KESTIRO.SQL-INJECTION", "./src//db.go")}), true},
		{"result without a finding", "KST-1", f.signedProof(t, ProofKind, map[string]string{"result.json": `{"outcome":"reproduced"}`}), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Start each case unconfirmed.
			_, err := f.st.db.ExecContext(f.ctx, `UPDATE findings SET label='likely', evidence_ref='', evidence_verified_at=NULL`)
			mustNoErr(t, err)
			g, _, err := f.st.Verify(f.ctx, f.proj.ID, tt.ref, tt.dir, "dev")
			if tt.ok {
				mustNoErr(t, err)
				if g.Label != core.LabelVerified {
					t.Fatalf("label = %s", g.Label)
				}
				return
			}
			if errKind(err) != KindRefused {
				t.Fatalf("Verify = %v, want refused", err)
			}
			if got, _ := f.st.Get(f.ctx, f.proj.ID, tt.ref); got.Label == core.LabelVerified {
				t.Fatal("finding became confirmed")
			}
		})
	}

	// The same check applies when a scanner or an import claims a proof.
	g := newFixture(t)
	in := sqli()
	in.Label = core.LabelVerified
	in.EvidenceRef = g.signedProof(t, ProofKind, map[string]string{"result.json": proofResult("kestiro.reflected-xss", "src/web.go")})
	res, err := g.st.Ingest(g.ctx, g.proj.ID, "", []Input{in}, IngestOptions{})
	mustNoErr(t, err)
	got, _ := g.st.Get(g.ctx, g.proj.ID, "KST-1")
	if res.Downgraded != 1 || got.Label != core.LabelLikely {
		t.Fatalf("mismatched proof kept on ingest: %+v %s", res, got.Label)
	}
}

// Regression: findings that share a rule id were written to SARIF with the
// text and CWE of the first one only, so a round trip retitled the others
// and, with a different CWE, created duplicates when imported back.
func TestSARIFRoundTripKeepsPerFindingText(t *testing.T) {
	src := newFixture(t)
	a := sqli()
	a.Description = "User search builds SQL from the q parameter."
	a.Remediation = "Use a parameterised query."
	a.References = []string{"https://example.com/a"}
	b := sqli()
	b.Title = "SQL injection in order lookup"
	b.CWE = "CWE-564"
	b.Description = "Order lookup concatenates the id."
	b.Remediation = ""
	b.References = []string{"https://example.com/b"}
	b.Location = core.Location{File: "src/web.go", StartLine: 4}
	b.Context = ContextFactors{Reachable: true, InternetExposed: true}
	b.DataFlow = []string{"src/web.go:3", "src/web.go:4"}
	r1, err := src.st.Ingest(src.ctx, src.proj.ID, "", []Input{a, b}, IngestOptions{})
	mustNoErr(t, err)
	if r1.Created != 2 {
		t.Fatalf("%+v", r1)
	}
	list, _ := src.st.List(src.ctx, Filter{ProjectID: src.proj.ID})
	data, err := json.Marshal(ToSARIF(list, SARIFOptions{}))
	mustNoErr(t, err)
	if err := sarif.Validate(data); err != nil {
		t.Fatal(err)
	}

	dst := newFixture(t)
	res, err := dst.st.Import(dst.ctx, dst.proj.ID, strings.NewReader(string(data)), FormatSARIF, "dev")
	mustNoErr(t, err)
	if res.Created != 2 {
		t.Fatalf("%+v", res)
	}
	got, _ := dst.st.List(dst.ctx, Filter{ProjectID: dst.proj.ID})
	for _, want := range []Input{a, b} {
		g := byTitle(got, want.Title)
		if g == nil {
			t.Fatalf("title %q lost after round trip: %+v", want.Title, got)
		}
		if g.Description != want.Description || g.Remediation != want.Remediation || g.CWE != want.CWE ||
			strings.Join(g.References, ",") != strings.Join(want.References, ",") || g.Context != want.Context {
			t.Errorf("%s after round trip: desc=%q fix=%q cwe=%s refs=%v ctx=%+v", want.Title, g.Description, g.Remediation, g.CWE, g.References, g.Context)
		}
	}
	if g := byTitle(got, b.Title); g.DataFlowHash == "" || g.ContextScore != byTitle(list, b.Title).ContextScore {
		t.Errorf("flow %q score %v", g.DataFlowHash, g.ContextScore)
	}

	// Importing the SARIF back into the store it came from adds nothing.
	back, err := src.st.Import(src.ctx, src.proj.ID, strings.NewReader(string(data)), FormatSARIF, "dev")
	mustNoErr(t, err)
	if back.Created != 0 || back.Seen != 2 {
		t.Fatalf("re-import duplicated findings: %+v", back)
	}
}

// Regression: a Dependabot alert never met Kestiro's own finding for the
// same advisory, because one is keyed on the lockfile line and the other has
// no line (DET-023). Both are now keyed on advisory, file and package.
func TestREQ_DET023_DependabotDedupesWithNativeDependencyFinding(t *testing.T) {
	f := newFixture(t)
	lock := "{\n  \"packages\": {\n    \"node_modules/lodash\": {\n      \"version\": \"4.17.20\"\n    }\n  }\n}\n"
	writeFile(t, f.root, "package-lock.json", lock)
	native := Input{Finding: core.Finding{Kind: "deps", RuleID: "GHSA-xxxx-yyyy-zzzz", CWE: "CWE-1321", Title: "lodash 4.17.20: Prototype pollution",
		Severity: core.SevHigh, Label: core.LabelLikely, Location: core.Location{File: "package-lock.json", StartLine: 3, Snippet: "lodash@4.17.20"}}}
	r1, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{native}, IngestOptions{})
	mustNoErr(t, err)
	if r1.Created != 1 {
		t.Fatalf("%+v", r1)
	}
	alert := `[{"number":3,"state":"open","dependency":{"package":{"ecosystem":"npm","name":"lodash"},"manifest_path":"package-lock.json"},
	  "security_advisory":{"ghsa_id":"GHSA-xxxx-yyyy-zzzz","summary":"Prototype pollution","severity":"high","cwes":[{"cwe_id":"CWE-1321"}]}},
	 {"number":4,"state":"open","dependency":{"package":{"ecosystem":"npm","name":"minimist"},"manifest_path":"package-lock.json"},
	  "security_advisory":{"ghsa_id":"GHSA-aaaa-bbbb-cccc","summary":"Prototype pollution","severity":"moderate"}}]`
	res, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader(alert), FormatAuto, "dev")
	mustNoErr(t, err)
	if res.Created != 1 || res.Seen != 1 || res.IDs[0] != "KST-1" {
		t.Fatalf("Dependabot alert did not meet the native finding: %+v", res)
	}
	// A still-vulnerable version bump on another line is the same finding.
	bumped := native
	bumped.Location = core.Location{File: "package-lock.json", StartLine: 5, Snippet: "lodash@4.17.21-beta.rc"}
	r3, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{bumped}, IngestOptions{})
	mustNoErr(t, err)
	if r3.Created != 0 || r3.IDs[0] != "KST-1" {
		t.Fatalf("version bump duplicated: %+v", r3)
	}
	if g, _ := f.st.Get(f.ctx, f.proj.ID, "KST-1"); g.Location.Snippet != "lodash@4.17.21-beta.rc" {
		t.Fatalf("package snippet masked as if it were an e-mail address: %q", g.Location.Snippet)
	}
	// An export imported back adds nothing either.
	doc, err := f.st.Export(f.ctx, Filter{ProjectID: f.proj.ID})
	mustNoErr(t, err)
	b, _ := json.Marshal(doc)
	r4, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader(string(b)), FormatKestiro, "dev")
	mustNoErr(t, err)
	if r4.Created != 0 {
		t.Fatalf("export round trip duplicated: %+v", r4)
	}

	keys := []struct{ class, snippet, want string }{
		{"deps:ghsa-1", "lodash@4.17.20", "lodash"},
		{"deps:ghsa-1", "@babel/core@7.0.0", "@babel/core"},
		{"deps:ghsa-1", "Django_REST.framework@3.0", "django-rest-framework"},
		{"deps:ghsa-1", "minimist", "minimist"},
		{"deps:ghsa-1", "\n  requests@2.0\nmore", "requests"},
		{"deps:ghsa-1", `"lodash": "4.17.20"`, ""},
		{"deps:ghsa-1", "", ""},
		{"CWE-89", "lodash@1.0.0", ""},
	}
	for _, k := range keys {
		if got := depsPackageKey(k.class, k.snippet); got != k.want {
			t.Errorf("depsPackageKey(%q, %q) = %q want %q", k.class, k.snippet, got, k.want)
		}
	}
	snips := []struct {
		raw, want string
		ok        bool
	}{
		{"lodash@4.17.21-beta.rc", "lodash@4.17.21-beta.rc", true},
		{"@scope/pkg@v2.0.0-alpha.beta", "@scope/pkg@v2.0.0-alpha.beta", true},
		{"alice@example.com", "", false}, // not a version: normal redaction applies
		{"lodash", "", false},
		{"a@1\nb@2", "", false},
	}
	for _, s := range snips {
		if got, ok := depsSnippet(s.raw); got != s.want || ok != s.ok {
			t.Errorf("depsSnippet(%q) = %q,%v want %q,%v", s.raw, got, ok, s.want, s.ok)
		}
	}
	// A dependency finding whose snippet is really an e-mail address is
	// still masked when stored.
	mail := native
	mail.RuleID = "GHSA-mail-mail-mail"
	mail.Location.Snippet = "alice@example.com"
	_, err = f.st.Ingest(f.ctx, f.proj.ID, "", []Input{mail}, IngestOptions{})
	mustNoErr(t, err)
	all, _ := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID})
	for _, g := range all {
		if strings.Contains(g.Location.Snippet, "alice@example.com") {
			t.Fatalf("e-mail address stored in clear: %q", g.Location.Snippet)
		}
	}
}

// Regression: a symbolic link inside the project that points outside it was
// followed when reading source lines for fingerprints, although the reader
// promises never to read outside the project folder.
func TestSourceLinesDoNotFollowLinksOutOfProject(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	mustNoErr(t, os.WriteFile(outside, []byte("outside line\n"), 0o600))
	writeFile(t, root, "src/inside.go", "inside line\n")
	link := filepath.Join(root, "src", "link.go")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("cannot create symbolic links here: %v", err)
	}
	if err := os.Symlink(filepath.Join(root, "src", "inside.go"), filepath.Join(root, "src", "alias.go")); err != nil {
		t.Skipf("cannot create symbolic links here: %v", err)
	}
	src := &sourceLines{root: root}
	if got := src.line("src/link.go", 1); got != "" {
		t.Fatalf("read through a link out of the project: %q", got)
	}
	if got := src.line("src/alias.go", 1); got != "inside line" {
		t.Fatalf("link inside the project: %q", got)
	}
	if got := src.line("src/inside.go", 1); got != "inside line" {
		t.Fatalf("plain file: %q", got)
	}
}
