// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"slices"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func pkgFlaw(rule, pkg, file, title, fix string, aliases []string, refs ...string) Input {
	return Input{Aliases: aliases, Finding: core.Finding{Kind: "deps", RuleID: rule, Title: title, Description: "affected by " + rule,
		Severity: core.SevCritical, Label: core.LabelLikely, Location: core.Location{File: file, StartLine: 4, Snippet: pkg},
		Remediation: "Upgrade it to " + fix + " or later.", References: refs}}
}

const log4jCore = "org.apache.logging.log4j:log4j-core@2.14.1"

// The second Log4j advisory links to the first one, and one of lodash links
// to another one.
var (
	log4jPair = []Input{
		pkgFlaw("GHSA-7rjr-3q55-vv33", log4jCore, "pom.xml", "Incomplete fix for Apache Log4j", "2.16.0", []string{"CVE-2021-45046"},
			"https://github.com/advisories/GHSA-jfh8-c2jp-5v3q", "https://nvd.nist.gov/vuln/detail/CVE-2021-45046"),
		pkgFlaw("GHSA-jfh8-c2jp-5v3q", log4jCore, "pom.xml", "Remote code injection in Log4j", "2.15.0", []string{"CVE-2021-44228"},
			"https://github.com/advisories/GHSA-7rjr-3q55-vv33", "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"),
	}
	lodashPair = []Input{
		pkgFlaw("GHSA-35jh-r3h4-6jhm", "lodash@4.17.15", "package-lock.json", "Command Injection in lodash", "4.17.21", []string{"CVE-2021-23337"},
			"https://nvd.nist.gov/vuln/detail/CVE-2021-23337"),
		pkgFlaw("GHSA-r5fr-rjxr-66jc", "lodash@4.17.15", "package-lock.json", "Code injection through _.template", "4.18.0", []string{"CVE-2026-4800"},
			"https://github.com/advisories/GHSA-35jh-r3h4-6jhm"),
	}
)

func TestREQ_DET023_TwoAdvisoriesOfOnePackageStayTwo(t *testing.T) {
	for name, pair := range map[string][]Input{"log4j": log4jPair, "lodash": lodashPair} {
		for _, order := range []string{"as listed", "reversed"} {
			t.Run(name+" "+order, func(t *testing.T) {
				f := newFixture(t)
				in := slices.Clone(pair)
				if order == "reversed" {
					slices.Reverse(in)
				}
				for round := range 2 {
					res, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, in, IngestOptions{})
					mustNoErr(t, err)
					if round == 0 && (res.Created != 2 || res.Seen != 0) || round == 1 && (res.Created != 0 || res.Seen != 2) {
						t.Fatalf("scan %d: %+v", round+1, res)
					}
				}
				list, err := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID})
				mustNoErr(t, err)
				if len(list) != 2 {
					t.Fatalf("%d findings", len(list))
				}
				for _, g := range list {
					if g.Description != "affected by "+g.RuleID {
						t.Errorf("%s has the text of another advisory: %s", g.RuleID, g.Description)
					}
				}
			})
		}
	}
}

// A second scan that reports only one of the two must not take the other.
func TestREQ_DET023_LinkToAnotherAdvisoryIsNotAName(t *testing.T) {
	f := newFixture(t)
	for i, in := range log4jPair {
		res, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{in}, IngestOptions{})
		mustNoErr(t, err)
		if res.Created != 1 {
			t.Fatalf("advisory %d: %+v", i+1, res)
		}
	}
}

// A scan that reports two flaws gets two findings, also when the second one
// is new and the two records share a name.
func TestREQ_DET023_OneScanNeverJoinsTwoOfItsFindings(t *testing.T) {
	old := pkgFlaw("GHSA-35jh-r3h4-6jhm", "lodash@4.17.15", "package-lock.json", "Known one", "4.17.21", []string{"CVE-2021-23337"})
	added := pkgFlaw("GHSA-r5fr-rjxr-66jc", "lodash@4.17.15", "package-lock.json", "New one", "4.18.0", []string{"CVE-2021-23337"})

	for _, in := range [][]Input{{added, old}, {old, added}} {
		f := newFixture(t)
		_, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, []Input{old}, IngestOptions{})
		mustNoErr(t, err)
		res, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, in, IngestOptions{})
		mustNoErr(t, err)
		if res.IDs[0] == res.IDs[1] {
			t.Errorf("joined: %+v", res)
		}
	}

	t.Run("without a scan record", func(t *testing.T) {
		f := newFixture(t)
		res, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{added, old}, IngestOptions{})
		mustNoErr(t, err)
		if res.Created != 2 {
			t.Errorf("%+v", res)
		}
	})
	t.Run("in parts", func(t *testing.T) {
		f := newFixture(t)
		sc := f.scan(t).ID
		for _, in := range []Input{added, old} {
			res, err := f.st.Ingest(f.ctx, f.proj.ID, sc, []Input{in}, IngestOptions{})
			mustNoErr(t, err)
			if res.Created != 1 {
				t.Errorf("%+v", res)
			}
		}
	})
	t.Run("preview", func(t *testing.T) {
		f := newFixture(t)
		_, err := f.st.Ingest(f.ctx, f.proj.ID, "", []Input{old}, IngestOptions{})
		mustNoErr(t, err)
		list, err := f.st.Preview(f.ctx, f.root, nil, []Input{added, old})
		mustNoErr(t, err)
		if len(list) != 2 || list[0] == nil || list[1] == nil || list[0].RuleID == list[1].RuleID {
			t.Errorf("%+v", list)
		}
	})
}

// One advisory reported by two tools stays one finding, whichever name each
// tool uses for it.
func TestREQ_DET023_SameAdvisoryFromTwoToolsIsOneFinding(t *testing.T) {
	trivy := `{"SchemaVersion":2,"ArtifactName":"shop","Results":[{"Target":"pom.xml","Class":"lang-pkgs","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2021-45046","PkgName":"org.apache.logging.log4j:log4j-core","InstalledVersion":"2.14.1","FixedVersion":"2.16.0","Title":"log4j-core: incomplete fix","Severity":"CRITICAL",
	   "References":["https://github.com/advisories/GHSA-jfh8-c2jp-5v3q","https://github.com/advisories/GHSA-7rjr-3q55-vv33"]},
	  {"VulnerabilityID":"CVE-2021-44228","PkgName":"org.apache.logging.log4j:log4j-core","InstalledVersion":"2.14.1","FixedVersion":"2.15.0","Title":"log4j-core: remote code execution","Severity":"CRITICAL",
	   "References":["https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"]}]}]}`
	dependabot := `[{"number":2,"state":"open","dependency":{"package":{"ecosystem":"maven","name":"org.apache.logging.log4j:log4j-core"},"manifest_path":"pom.xml"},
	  "security_advisory":{"ghsa_id":"GHSA-7rjr-3q55-vv33","cve_id":"CVE-2021-45046","summary":"Incomplete fix for Apache Log4j","severity":"critical","references":[{"url":"https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"}]}},
	 {"number":1,"state":"open","dependency":{"package":{"ecosystem":"maven","name":"org.apache.logging.log4j:log4j-core"},"manifest_path":"pom.xml"},
	  "security_advisory":{"ghsa_id":"GHSA-jfh8-c2jp-5v3q","cve_id":"CVE-2021-44228","summary":"Remote code injection in Log4j","severity":"critical","references":[{"url":"https://github.com/advisories/GHSA-7rjr-3q55-vv33"}]}}]`
	steps := map[string]func(t *testing.T, f *fixture) *IngestResult{
		"scan": func(t *testing.T, f *fixture) *IngestResult {
			res, err := f.st.Ingest(f.ctx, f.proj.ID, f.scan(t).ID, log4jPair, IngestOptions{})
			mustNoErr(t, err)
			return res
		},
	}
	for name, doc := range map[string]string{"trivy": trivy, "dependabot": dependabot} {
		steps[name] = func(t *testing.T, f *fixture) *IngestResult {
			res, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader(doc), FormatAuto, "dev")
			mustNoErr(t, err)
			return &res.IngestResult
		}
	}
	for _, order := range [][]string{{"scan", "trivy", "dependabot"}, {"trivy", "scan", "dependabot"}, {"dependabot", "trivy", "scan"}, {"trivy", "dependabot", "scan"}} {
		t.Run(strings.Join(order, ", "), func(t *testing.T) {
			f := newFixture(t)
			var first []string
			for i, s := range order {
				res := steps[s](t, f)
				if i == 0 {
					first = res.IDs
				}
				if i == 0 && res.Created != 2 || i > 0 && (res.Created != 0 || res.Seen != 2) || !slices.Equal(res.IDs, first) {
					t.Errorf("%s: %+v", s, res)
				}
			}
			list, err := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID})
			mustNoErr(t, err)
			if len(list) != 2 {
				t.Errorf("%d findings", len(list))
			}
		})
	}
}
