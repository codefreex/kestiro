// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"context"
	"strings"
	"testing"
)

const secondLog4jFeed = `[{"schema_version":"1.6.0","id":"GHSA-7rjr-3q55-vv33","aliases":["CVE-2021-45046"],"published":"2021-12-14T18:01:28Z","modified":"2021-12-14T18:01:28Z",
"summary":"Incomplete fix for Apache Log4j vulnerability","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
"references":[{"type":"WEB","url":"https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"}],
"affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},{"fixed":"2.16.0"}]}]}]}]`

// TestREQ_TI006_UpgradeFixesEveryFlawOfThePackage: 2.15.0 has the fix of the
// first Log4j flaw and still has the second one.
func TestREQ_TI006_UpgradeFixesEveryFlawOfThePackage(t *testing.T) {
	d, _ := openTestDB(t)
	ingest(t, d, SourceOSV, mavenFeed)
	ingest(t, d, SourceOSV, secondLog4jFeed)
	ms, err := d.Match(context.Background(), []Component{{Ecosystem: EcoMaven, Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", Direct: true, File: "pom.xml"}}, MatchOptions{})
	if err != nil || len(ms) != 2 {
		t.Fatal(ms, err)
	}
	own := map[string]string{"GHSA-jfh8-c2jp-5v3q": "2.15.0", "GHSA-7rjr-3q55-vv33": "2.16.0"}
	cve := map[string]string{"GHSA-jfh8-c2jp-5v3q": "CVE-2021-44228", "GHSA-7rjr-3q55-vv33": "CVE-2021-45046"}
	for i, in := range FindingInputs(ms) {
		if ms[i].FixedVersion != own[in.RuleID] || !strings.Contains(ms[i].Upgrade, " to 2.16.0 ") {
			t.Errorf("%s: fixed in %s, command %q", in.RuleID, ms[i].FixedVersion, ms[i].Upgrade)
		}
		if !strings.Contains(in.Remediation, " to 2.16.0 or later") || strings.Contains(in.Remediation, "This flaw alone is fixed in 2.15.0,") != (own[in.RuleID] == "2.15.0") {
			t.Errorf("%s: %s", in.RuleID, in.Remediation)
		}
		if len(in.Aliases) != 1 || in.Aliases[0] != cve[in.RuleID] {
			t.Errorf("%s: other names %v", in.RuleID, in.Aliases)
		}
	}
}
