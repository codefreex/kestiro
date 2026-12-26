// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// fixtureAdvisories answers advisory lookups for the dependency fixtures.
func fixtureAdvisories() deps.Static {
	return deps.Static{
		"npm|kestiro-fixture-vulnerable|1.0.0":             {{ID: "GHSA-k3st-f1x7-0001", Aliases: []string{"CVE-2026-0001"}, Summary: "Prototype pollution in merge()", Severity: core.SevHigh, Fixed: []string{"1.0.1"}}},
		"Alpine:v3.99|kestiro-fixture-vulnerable|1.0.0-r0": {{ID: "ALPINE-CVE-2026-0003", Aliases: []string{"CVE-2026-0003"}, Severity: core.SevHigh, Fixed: []string{"1.0.1-r0"}}},
		"Alpine:v3.99|kestiro-fixture-unfixed|2.0.0-r0":    {{ID: "ALPINE-CVE-2026-0004", Aliases: []string{"CVE-2026-0004"}, Severity: core.SevHigh}},
		"Go|stdlib|1.21.0": {
			{ID: "GO-2026-0001", Aliases: []string{"CVE-2026-0006"}, Summary: "Endless loop in net/http", Severity: core.SevHigh, Fixed: []string{"1.21.9", "1.22.2"}, Imports: []deps.Import{{Path: "net/http", Symbols: []string{"ListenAndServe"}}}},
			{ID: "GO-2026-0002", Aliases: []string{"CVE-2026-0007"}, Summary: "Wrong result of html/template", Severity: core.SevMedium, Fixed: []string{"1.21.11"}, Imports: []deps.Import{{Path: "html/template", Symbols: []string{"Template.Execute"}}}},
			{ID: "GO-2026-0008", Aliases: []string{"CVE-2026-0008"}, Summary: "Memory use of encoding/gob", Severity: core.SevHigh, Fixed: []string{"1.21.10"}, Imports: []deps.Import{{Path: "encoding/gob", Symbols: []string{"Decoder.Decode"}}}}},
		"npm|kestiro-fixture-malicious|2.0.0": {{ID: "MAL-2026-0001", Summary: "Malicious code in kestiro-fixture-malicious", Severity: core.SevCritical, Malicious: true}},
	}
}

// fixtureSites answers for the parts of WordPress, Drupal and Joomla.
func fixtureSites() deps.CMSSource {
	return deps.StaticCMS{
		"WordPress|plugin|kestiro-fixture-forms|1.0.0":  {Advisories: []deps.Advisory{{ID: "CVE-2026-0005", Summary: "Upload of any file without a login", Severity: core.SevCritical, Fixed: []string{"1.0.1"}, CWEs: []string{"CWE-434"}}}},
		"WordPress|plugin|kestiro-fixture-closed|1.0.0": {Closed: "Security Issue", ClosedForSecurity: true},
	}
}

// fixtureRegistry answers which package names exist.
func fixtureRegistry() deps.Registry { return fixtureNames{} }

type fixtureNames struct{}

func (fixtureNames) Info(_ context.Context, _ deps.Ecosystem, name string) (deps.Info, error) {
	switch {
	case strings.HasPrefix(name, "kestiro-fixture-invented"):
		return deps.Info{}, nil
	case strings.HasPrefix(name, "kestiro-fixture-new"):
		return deps.Info{Exists: true, First: time.Now().Add(-72 * time.Hour), Versions: 1}, nil
	}
	return deps.Info{Exists: true, First: time.Now().Add(-90 * 24 * time.Hour), Versions: 9}, nil
}

// scanFiles runs every analyzer over in-memory files and returns the hits
// before de-duplication.
func scanFiles(t *testing.T, files map[string]string, kinds ...Kind) []Hit {
	t.Helper()
	fsys := fstest.MapFS{}
	for p, c := range files {
		fsys[p] = &fstest.MapFile{Data: []byte(c)}
	}
	res, err := Run(context.Background(), Options{FS: fsys, Kinds: kinds, Advisories: fixtureAdvisories(), Registry: fixtureRegistry(), Sites: fixtureSites(), Offline: true, keepAll: true})
	if err != nil {
		t.Fatal(err)
	}
	return res.Hits
}

func hasRule(hs []Hit, id string) bool {
	for _, h := range hs {
		if h.Rule != nil && h.Rule.ID == id {
			return true
		}
	}
	return false
}

func ruleIDs(hs []Hit) []string {
	var out []string
	for _, h := range hs {
		if h.Rule != nil {
			out = append(out, h.Rule.ID+"@"+h.File+":"+itoa(h.Line))
		}
	}
	return out
}

// rulesWithoutFixture are produced from data (model answers), not patterns.
var rulesWithoutFixture = map[string]bool{"review.model-finding": true}

// checkFixtures runs each selected rule's true positive and near-miss
// negative. Every rule must carry an ID, a CWE, a severity, a description,
// a remediation and a fixture.
func checkFixtures(t *testing.T, want func(*Rule) bool) int {
	t.Helper()
	n := 0
	for _, r := range Rules() {
		r := r
		if !want(r) {
			continue
		}
		n++
		t.Run(r.ID, func(t *testing.T) {
			if findings.NormalizeCWE(r.CWE) == "" || r.Description == "" || r.Remediation == "" || r.Severity.Rank() < 0 {
				t.Fatalf("rule %s is missing metadata", r.ID)
			}
			if r.Fixture == nil {
				if !rulesWithoutFixture[r.ID] {
					t.Fatalf("rule %s has no fixture", r.ID)
				}
				return
			}
			if r.CVSS != "" {
				if err := findings.ValidateCVSS4(r.CVSS); err != nil {
					t.Fatalf("bad CVSS vector: %v", err)
				}
			}
			fx := r.Fixture
			pos := scanFiles(t, map[string]string{fx.Path: fx.Positive})
			if !hasRule(pos, r.ID) {
				t.Errorf("positive fixture did not trigger %s; got %v", r.ID, ruleIDs(pos))
			}
			np := fx.NegativePath
			if np == "" {
				np = fx.Path
			}
			neg := scanFiles(t, map[string]string{np: fx.Negative})
			if hasRule(neg, r.ID) {
				t.Errorf("near-miss negative triggered %s; got %v", r.ID, ruleIDs(neg))
			}
		})
	}
	return n
}

func prefix(p ...string) func(*Rule) bool {
	return func(r *Rule) bool {
		for _, x := range p {
			if strings.HasPrefix(r.ID, x) {
				return true
			}
		}
		return false
	}
}

// TestREQ_DET001_RuleFixtures: every rule in the catalogue passes its
// fixture, and each of the six required languages has broad coverage.
func TestREQ_DET001_RuleFixtures(t *testing.T) {
	rules := Rules()
	if len(rules) < 150 {
		t.Fatalf("only %d rules registered", len(rules))
	}
	perLang := map[Lang]int{}
	for _, r := range rules {
		if r.Kind == KindCode {
			for _, l := range r.Languages {
				perLang[l]++
			}
		}
	}
	for _, l := range []Lang{LangJS, LangPython, LangGo, LangPHP, LangJava, LangRuby} {
		if perLang[l] < 10 {
			t.Errorf("%s has only %d code rules", l, perLang[l])
		}
	}
	checkFixtures(t, func(*Rule) bool { return true })
}

func TestREQ_DET004_SecretRuleFixtures(t *testing.T) {
	if n := checkFixtures(t, prefix("secrets.")); n < 260 {
		t.Fatalf("only %d secret patterns", n)
	}
}

func TestREQ_DET007_SupplyChainRuleFixtures(t *testing.T) {
	checkFixtures(t, prefix("deps.malicious-package", "deps.look-alike-name", "deps.install-script"))
}

func TestREQ_DET005_VulnerableDependencyFixture(t *testing.T) {
	checkFixtures(t, prefix("deps.vulnerable-package"))
}

func TestREQ_DET008_ConfigRuleFixtures(t *testing.T) {
	if n := checkFixtures(t, prefix("config.", "code.cors-any-origin.", "code.insecure-cookie.")); n < 30 {
		t.Fatalf("only %d configuration rules", n)
	}
}

func TestREQ_DET009_CIRuleFixtures(t *testing.T) {
	checkFixtures(t, prefix("ci."))
}

func TestREQ_DET010_AIStyleCodeRuleFixtures(t *testing.T) {
	// Unsafe eval, SQL string building, permissive CORS, disabled TLS checks, hard-coded keys.
	checkFixtures(t, prefix("code.code-eval.", "code.sql-injection.", "code.cors-any-origin.", "code.tls-verification-disabled.", "code.hardcoded-password"))
}

func TestREQ_DET011_AIAppRuleFixtures(t *testing.T) {
	checkFixtures(t, prefix("ai.model-output-executed.", "ai.prompt-injection.", "ai.agent-tool-unrestricted.", "ai.trust-remote-code."))
}

func TestREQ_DET014_ModelFileRuleFixtures(t *testing.T) {
	if n := checkFixtures(t, prefix("ai.model-file-")); n != 4 {
		t.Fatalf("expected 4 model file rules, got %d", n)
	}
}

func TestREQ_DET015_FrontEndRuleFixtures(t *testing.T) {
	checkFixtures(t, prefix("frontend."))
}

func TestREQ_DET019_CMSRuleFixtures(t *testing.T) {
	checkFixtures(t, prefix("cms."))
}

// TestREQ_DET020_NeverConfirmed checks that the scanner labels findings
// likely or unconfirmed (lead), never confirmed.
func TestREQ_DET020_NeverConfirmed(t *testing.T) {
	files := map[string]string{}
	for _, r := range Rules() {
		if r.Fixture != nil && !strings.Contains(r.Fixture.Path, "package-lock") {
			files[r.ID+"/"+r.Fixture.Path] = r.Fixture.Positive
		}
	}
	hs := scanFiles(t, files)
	if len(hs) < 100 {
		t.Fatalf("expected many hits, got %d", len(hs))
	}
	labels := map[core.ProofLabel]int{}
	for _, h := range hs {
		h.finish()
		labels[h.Label]++
		if h.Label == core.LabelVerified {
			t.Fatalf("%s was labelled verified", h.RuleID)
		}
	}
	if labels[core.LabelLikely] == 0 || labels[core.LabelLead] == 0 {
		t.Fatalf("expected both likely and lead labels, got %v", labels)
	}
}
