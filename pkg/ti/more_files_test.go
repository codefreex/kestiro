// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"context"
	"testing"
)

const mavenFeed = `[{"schema_version":"1.6.0","id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],"published":"2021-12-10T00:40:56Z","modified":"2021-12-10T00:40:56Z",
"summary":"Remote code injection in Log4j","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
"affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},{"fixed":"2.15.0"}]}]}]}]`

// TestREQ_MON010_TheWatchReadsWhatAScanReads: a Maven project has no lock
// file, and its pom.xml is watched all the same.
func TestREQ_MON010_TheWatchReadsWhatAScanReads(t *testing.T) {
	d, _ := openTestDB(t)
	ingest(t, d, SourceOSV, mavenFeed)
	dir := t.TempDir()
	writeFile(t, dir, "api/pom.xml", `<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>api</artifactId><version>1.0</version>
<properties><log4j.version>2.14.1</log4j.version></properties>
<dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency></dependencies></project>
`)
	writeFile(t, dir, "go.sum", "golang.org/x/text v0.3.0 h1:x\n")
	comps, warns, err := FindComponents(dir)
	if err != nil || len(warns) > 0 {
		t.Fatal(err, warns)
	}
	ms, err := d.Match(context.Background(), comps, MatchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(comps) != 1 || len(ms) != 1 || ms[0].Component.File != "api/pom.xml" || ms[0].Component.Version != "2.14.1" || ms[0].FixedVersion != "2.15.0" {
		t.Fatalf("components %+v, matches %+v", comps, ms)
	}
	in := FindingInputs(ms)[0]
	if in.Location.Snippet != "org.apache.logging.log4j:log4j-core@2.14.1" {
		t.Fatalf("snippet %q", in.Location.Snippet)
	}
}
