// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_DET005_AdviceFixesEveryFlawOfThePackage: whoever does what one
// finding says does not end up on a version with another known flaw.
func TestREQ_DET005_AdviceFixesEveryFlawOfThePackage(t *testing.T) {
	for _, c := range []struct {
		name, file, text, key string
		early, all            string // the fix of the first advisory alone, and of both
		adv                   []deps.Advisory
	}{
		{"log4j", "pom.xml", "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>",
			"Maven|org.apache.logging.log4j:log4j-core|2.14.1", "2.15.0", "2.16.0", []deps.Advisory{
				{ID: "GHSA-jfh8-c2jp-5v3q", Aliases: []string{"CVE-2021-44228"}, Summary: "Remote code injection in Log4j", Severity: core.SevCritical, Fixed: []string{"2.3.1", "2.12.2", "2.15.0"}},
				{ID: "GHSA-7rjr-3q55-vv33", Aliases: []string{"CVE-2021-45046"}, Summary: "Incomplete fix for Apache Log4j", Severity: core.SevCritical, Fixed: []string{"2.12.2", "2.16.0"}, References: []string{"https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"}}}},
		{"lodash", "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.15"}}}`,
			"npm|lodash|4.17.15", "4.17.21", "4.18.0", []deps.Advisory{
				{ID: "GHSA-35jh-r3h4-6jhm", Aliases: []string{"CVE-2021-23337"}, Summary: "Command Injection in lodash", Severity: core.SevHigh, Fixed: []string{"4.17.21"}},
				{ID: "GHSA-r5fr-rjxr-66jc", Aliases: []string{"CVE-2026-4800"}, Summary: "Code injection through _.template", Severity: core.SevHigh, Fixed: []string{"4.18.0"}, References: []string{"https://github.com/advisories/GHSA-35jh-r3h4-6jhm"}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := scanDeps(t, map[string]string{c.file: c.text}, Options{Advisories: deps.Static{c.key: c.adv}})
			if len(res.Hits) != 2 {
				t.Fatalf("hits %v", ruleIDs(res.Hits))
			}
			cves := map[string]string{c.adv[0].ID: c.adv[0].Aliases[0], c.adv[1].ID: c.adv[1].Aliases[0]}
			var in []findings.Input
			for i := range res.Hits {
				h := &res.Hits[i]
				if !strings.Contains(h.Remediation, " to "+c.all+" or later") {
					t.Errorf("%s: %s", h.RuleID, h.Remediation)
				}
				if own := strings.Contains(h.Remediation, "This flaw alone is fixed in "+c.early+","); own != (h.RuleID == c.adv[0].ID) {
					t.Errorf("%s: %s", h.RuleID, h.Remediation)
				}
				in = append(in, h.Input())
			}

			db, err := store.Open(t.Context(), ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			st := findings.New(db, findings.Options{})
			p, err := st.EnsureProject(t.Context(), t.TempDir(), "")
			if err != nil {
				t.Fatal(err)
			}
			got, err := st.Ingest(t.Context(), p.ID, "", in, findings.IngestOptions{})
			if err != nil || got.Created != 2 || got.Seen != 0 {
				t.Fatalf("%+v %v", got, err)
			}
			// Another tool that only knows the CVE number meets the finding.
			for i := range in {
				other := in[i]
				other.RuleID, other.Source, other.References, other.Aliases = cves[in[i].RuleID], "other", nil, nil
				again, err := st.Ingest(t.Context(), p.ID, "", []findings.Input{other}, findings.IngestOptions{Import: true})
				if err != nil || again.IDs[0] != got.IDs[i] {
					t.Errorf("%s: %+v %v, want %s", other.RuleID, again, err, got.IDs[i])
				}
			}
		})
	}
}
