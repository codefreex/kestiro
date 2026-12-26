// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

func openTestDB(t *testing.T) (*DB, *store.DB) {
	t.Helper()
	sdb, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sdb.Close() })
	d := Open(sdb)
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	d.Now = func() time.Time { return now }
	return d, sdb
}

func ingest(t *testing.T, d *DB, source, data string) *IngestStats {
	t.Helper()
	f, err := ParseFeed(source, []byte(data))
	if err != nil {
		t.Fatalf("parse %s: %v", source, err)
	}
	st, err := d.Ingest(context.Background(), f)
	if err != nil {
		t.Fatalf("ingest %s: %v", source, err)
	}
	return st
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		eco, a, b string
		want      int
	}{
		{EcoNPM, "1.2.3", "1.2.3", 0},
		{EcoNPM, "1.2.3", "1.2.10", -1},
		{EcoNPM, "1.2.3-beta.1", "1.2.3", -1},
		{EcoNPM, "1.2.3-alpha", "1.2.3-beta", -1},
		{EcoNPM, "1.2.3-beta.2", "1.2.3-beta.11", -1},
		{EcoNPM, "v2.0.0", "2.0.0", 0},
		{EcoNPM, "1.0.0+build.5", "1.0.0", 0},
		{EcoPyPI, "1.0rc1", "1.0", -1},
		{EcoPyPI, "1.0.dev1", "1.0a1", -1},
		{EcoPyPI, "1.0.post1", "1.0", 1},
		{EcoPyPI, "2!1.0", "3.0", 1},
		{EcoPyPI, "2.4", "2.4.0", 0},
		{EcoGo, "v0.0.0-20210101000000-abcdef", "v0.0.1", -1},
		{EcoGo, "v1.10.0", "v1.9.9", 1},
		{EcoMaven, "1.0-SNAPSHOT", "1.0", -1},
		{EcoMaven, "2.17.1", "2.15.0", 1},
		{EcoRubyGems, "1.15.4", "1.15.10", -1},
		{EcoNuGet, "13.0.3", "13.0.1", 1},
		{EcoNPM, "12345678901234567890.0.0", "12345678901234567891.0.0", -1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.eco, c.a, c.b); got != c.want {
			t.Errorf("Compare(%s, %q, %q) = %d, want %d", c.eco, c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.eco, c.b, c.a); got != -c.want {
			t.Errorf("Compare(%s, %q, %q) not antisymmetric: %d", c.eco, c.b, c.a, got)
		}
	}
}

func TestRangeEvaluation(t *testing.T) {
	osvRange := Range{Type: RangeSemver, Events: []Event{{Introduced: "1.0.0"}, {Fixed: "1.2.0"}, {Introduced: "2.0.0"}, {LastAffected: "2.1.0"}}}
	cases := []struct {
		r       Range
		v       string
		want    bool
		wantFix string
	}{
		{osvRange, "0.9.0", false, ""},
		{osvRange, "1.0.0", true, "1.2.0"},
		{osvRange, "1.1.9", true, "1.2.0"},
		{osvRange, "1.2.0", false, ""},
		{osvRange, "2.1.0", true, ""},
		{osvRange, "2.1.1", false, ""},
		{Range{Type: RangeConstraint, Expr: ">= 1.0.0, < 1.3.2", Fixed: "1.3.2"}, "1.3.1", true, "1.3.2"},
		{Range{Type: RangeConstraint, Expr: ">= 1.0.0, < 1.3.2", Fixed: "1.3.2"}, "1.3.2", false, ""},
		{Range{Type: RangeConstraint, Expr: "= 0.5.0"}, "0.5.0", true, ""},
		{Range{Type: RangeGit, Events: []Event{{Introduced: "0"}}}, "1.0.0", false, ""},
	}
	for _, c := range cases {
		got, fix := rangeAffects(EcoNPM, c.r, c.v)
		if got != c.want || fix != c.wantFix {
			t.Errorf("range %+v at %s: got (%v,%q) want (%v,%q)", c.r, c.v, got, fix, c.want, c.wantFix)
		}
	}
}

func TestCVSS3BaseScore(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H": 7.2,
		"CVSS:3.0/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N": 0,
	}
	for v, want := range cases {
		got, err := CVSS3BaseScore(v)
		if err != nil || got != want {
			t.Errorf("%s: got %v (%v), want %v", v, got, err, want)
		}
	}
	if _, err := CVSS3BaseScore("CVSS:4.0/AV:N"); err == nil {
		t.Error("CVSS 4 vector accepted by the CVSS 3 calculator")
	}
}

// TI-001: a replayed feed from five sources yields one record per real
// advisory, with every source credited on the merged record.
func TestREQ_TI001_FiveSourcesOneRecordPerAdvisory(t *testing.T) {
	ctx := context.Background()
	d, _ := openTestDB(t)
	for _, f := range []struct{ src, data string }{
		{SourceNVD, nvdFeed}, {SourceOSV, osvFeed}, {SourceGHSA, ghsaFeed}, {SourceKEV, kevFeed}, {SourceEPSS, epssFeed},
	} {
		// Detection must recognise every format without a hint.
		if got := DetectFeed([]byte(f.data)); got != f.src {
			t.Errorf("DetectFeed for %s returned %q", f.src, got)
		}
		ingest(t, d, "", f.data)
	}
	// Real advisories: lodash (CVE-2021-23337), demo-orm, tiny-merge, log4shell.
	n, err := d.Count(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		all, _ := d.All(ctx)
		for _, a := range all {
			t.Logf("record %s aliases %v sources %v", a.ID, a.Aliases, a.Sources)
		}
		t.Fatalf("want 4 records, got %d", n)
	}
	byCVE, err := d.Get(ctx, "cve-2021-23337")
	if err != nil {
		t.Fatal(err)
	}
	byGHSA, err := d.Get(ctx, "GHSA-35JH-R3H4-6JHM")
	if err != nil {
		t.Fatal(err)
	}
	if byCVE.ID != byGHSA.ID {
		t.Fatalf("one advisory has two records: %s and %s", byCVE.ID, byGHSA.ID)
	}
	// The NVD record came first, so its key is kept and the GitHub ID is an alias.
	if byCVE.ID != "CVE-2021-23337" {
		t.Errorf("record key changed to %s; it must stay stable", byCVE.ID)
	}
	for _, s := range []string{SourceNVD, SourceOSV, SourceGHSA} {
		if !containsS(byCVE.Sources, s) {
			t.Errorf("lodash record lacks source %s: %v", s, byCVE.Sources)
		}
	}
	if byCVE.EPSS == nil || byCVE.EPSS.Score != 0.01234 {
		t.Errorf("EPSS not attached: %+v", byCVE.EPSS)
	}
	if byCVE.Severity != "high" || byCVE.CVSSScore != 7.2 {
		t.Errorf("severity/score %q %.1f", byCVE.Severity, byCVE.CVSSScore)
	}
	log4j, err := d.Get(ctx, "CVE-2021-44228")
	if err != nil {
		t.Fatal(err)
	}
	if log4j.KEV == nil || !log4j.KEV.KnownRansomware || !containsS(log4j.Sources, SourceKEV) {
		t.Errorf("KEV not merged into the NVD record: %+v", log4j)
	}
	// Re-importing the same feeds changes nothing.
	st := ingest(t, d, SourceOSV, osvFeed)
	if st.New != 0 || st.Merged != 0 {
		t.Errorf("re-import created records: %+v", st)
	}
	if n2, _ := d.Count(ctx); n2 != 4 {
		t.Errorf("count after re-import %d", n2)
	}
}

// Two records learned separately are merged when a later advisory names
// both, and the older key wins (TI-009 reconcile, no duplicate).
func TestAliasBridgeMergesExistingRecords(t *testing.T) {
	ctx := context.Background()
	d, _ := openTestDB(t)
	if err := d.Upsert(ctx, Advisory{ID: "GHSA-xxxx-yyyy-zzzz", Summary: "pre-advisory", Sources: []string{SourceGHSA}}); err != nil {
		t.Fatal(err)
	}
	if err := d.Upsert(ctx, Advisory{ID: "CVE-2026-1111", Details: "official record", Sources: []string{SourceNVD}}); err != nil {
		t.Fatal(err)
	}
	if n, _ := d.Count(ctx); n != 2 {
		t.Fatalf("setup: %d records", n)
	}
	if err := d.Upsert(ctx, Advisory{ID: "OSV-2026-1", Aliases: []string{"CVE-2026-1111", "GHSA-xxxx-yyyy-zzzz"}, Sources: []string{SourceOSV}}); err != nil {
		t.Fatal(err)
	}
	if n, _ := d.Count(ctx); n != 1 {
		t.Fatalf("bridge did not merge: %d records", n)
	}
	a, err := d.Get(ctx, "CVE-2026-1111")
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != "GHSA-xxxx-yyyy-zzzz" || a.Details != "official record" || len(a.Sources) != 3 {
		t.Fatalf("merged record wrong: %+v", a)
	}
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// seedProject writes a small project: two affected and three unaffected
// dependencies across npm, PyPI and Go.
func seedProject(t *testing.T) string {
	dir := t.TempDir()
	writeFile(t, dir, "package-lock.json", `{
  "name": "shop", "lockfileVersion": 3,
  "packages": {
    "": {"name": "shop", "dependencies": {"lodash": "^4.17.0", "express": "^4.18.0"}},
    "node_modules/lodash": {"version": "4.17.20"},
    "node_modules/express": {"version": "4.18.2"},
    "node_modules/tiny-merge": {"version": "1.3.2"}
  }
}`)
	writeFile(t, dir, "requirements.txt", "Demo-ORM==2.3.0\nrequests==2.31.0  # http\nflask>=2.0\n")
	writeFile(t, dir, "go.mod", "module example.com/shop\n\ngo 1.22\n\nrequire (\n\tgithub.com/acme/lib v1.2.0\n\tgolang.org/x/text v0.3.0 // indirect\n)\n")
	writeFile(t, dir, "src/app.js", "const _ = require('lodash');\nimport express from \"express\";\n")
	writeFile(t, dir, "node_modules/lodash/package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"0.0.1"}}}`)
	return dir
}

// TI-002: every affected dependency gets a finding, unaffected ones none,
// within the 15-minute objective (measured here on a replayed feed).
func TestREQ_TI002_AffectedDependenciesGetFindings(t *testing.T) {
	ctx := context.Background()
	d, sdb := openTestDB(t)
	dir := seedProject(t)
	start := time.Now()
	ingest(t, d, SourceOSV, osvFeed)
	ingest(t, d, SourceGHSA, ghsaFeed)

	comps, warns, err := FindComponents(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) > 0 {
		t.Logf("warnings: %v", warns)
	}
	for _, c := range comps {
		if c.Name == "evil" {
			t.Fatal("a lockfile inside node_modules was read")
		}
	}
	ms, err := d.Match(ctx, comps, MatchOptions{Reach: BuildImportIndex(dir).Reach})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, m := range ms {
		got[m.Component.Name+"@"+m.Component.Version] = m.Advisory.ID
	}
	want := map[string]string{"lodash@4.17.20": "GHSA-35jh-r3h4-6jhm", "Demo-ORM@2.3.0": "PYSEC-2023-0001"}
	if len(got) != len(want) {
		t.Fatalf("matches %v, want %v", got, want)
	}
	for k, id := range want {
		if got[k] == "" {
			t.Errorf("%s not matched", k)
		}
		_ = id
	}
	fs := findings.New(sdb, findings.Options{})
	proj, err := fs.EnsureProject(ctx, dir, "shop")
	if err != nil {
		t.Fatal(err)
	}
	scan, err := fs.StartScan(ctx, proj.ID, findings.ScanStart{Kinds: []string{"deps"}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := fs.Ingest(ctx, proj.ID, scan.ID, FindingInputs(ms), findings.IngestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Created != 2 {
		t.Fatalf("created %d findings (%v)", res.Created, res.Warnings)
	}
	list, err := fs.List(ctx, findings.Filter{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		if f.Kind != "deps" || f.Label != core.LabelLikely {
			t.Errorf("finding %s kind %s label %s", f.Title, f.Kind, f.Label)
		}
		if f.Location.File != "package-lock.json" && f.Location.File != "requirements.txt" {
			t.Errorf("finding points at %q", f.Location.File)
		}
		if f.Location.StartLine == 0 {
			t.Errorf("finding %s has no line", f.Title)
		}
	}
	// Running again reports the same findings, not new ones.
	res2, err := fs.Ingest(ctx, proj.ID, scan.ID, FindingInputs(ms), findings.IngestOptions{})
	if err != nil || res2.Created != 0 || res2.Seen != 2 {
		t.Fatalf("second run %+v %v", res2, err)
	}
	if el := time.Since(start); el > 15*time.Minute {
		t.Fatalf("matching took %s", el)
	}
}

// TI-003: a reachable, internet-exposed match ranks above a dormant one.
func TestREQ_TI003_ReachableExposedRanksAboveDormant(t *testing.T) {
	adv := Advisory{ID: "GHSA-test", Severity: "high", CVSSScore: 7.5, Sources: []string{SourceGHSA}}
	direct := Component{Ecosystem: EcoNPM, Name: "a", Version: "1.0.0", Direct: true}
	indirect := Component{Ecosystem: EcoNPM, Name: "b", Version: "1.0.0"}
	hot, hotF := ExposureScore(adv, direct, ReachImported, Exposure{InternetExposed: true, HandlesMoneyOrPII: true})
	cold, _ := ExposureScore(adv, indirect, ReachNotImported, Exposure{})
	unknown, _ := ExposureScore(adv, indirect, ReachUnknown, Exposure{})
	if !(hot > unknown && unknown > cold) {
		t.Fatalf("ranking wrong: hot %.1f unknown %.1f dormant %.1f", hot, unknown, cold)
	}
	if len(hotF) < 3 {
		t.Fatalf("score is not explained: %+v", hotF)
	}
	// Ranking through Match follows the same rule.
	ctx := context.Background()
	d, _ := openTestDB(t)
	ingest(t, d, SourceGHSA, `[{"ghsa_id":"GHSA-1111-2222-3333","severity":"high","cvss":{"vector_string":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","score":7.5},
	  "vulnerabilities":[{"package":{"ecosystem":"npm","name":"a"},"vulnerable_version_range":"< 2.0.0","first_patched_version":"2.0.0"},
	                     {"package":{"ecosystem":"npm","name":"b"},"vulnerable_version_range":"< 2.0.0","first_patched_version":"2.0.0"}]}]`)
	reach := func(c Component) Reach {
		if c.Name == "a" {
			return ReachImported
		}
		return ReachNotImported
	}
	ms, err := d.Match(ctx, []Component{indirect, direct}, MatchOptions{Reach: reach, Exposure: Exposure{InternetExposed: true}})
	if err != nil || len(ms) != 2 {
		t.Fatalf("matches %v %v", ms, err)
	}
	if ms[0].Component.Name != "a" || ms[0].Score <= ms[1].Score {
		t.Fatalf("reachable match not first: %+v", ms)
	}
}

// TI-006: when a patched version exists, Kestiro drafts the upgrade.
func TestREQ_TI006_UpgradeDraftedWhenPatchExists(t *testing.T) {
	ctx := context.Background()
	d, _ := openTestDB(t)
	ingest(t, d, SourceGHSA, ghsaFeed)
	cases := []struct {
		c    Component
		want string
	}{
		{Component{Ecosystem: EcoNPM, Name: "lodash", Version: "4.17.20", Direct: true, File: "package-lock.json"}, "npm install lodash@4.17.21"},
		{Component{Ecosystem: EcoNPM, Name: "tiny-merge", Version: "1.0.5", File: "app/yarn.lock"}, "yarn up tiny-merge@1.3.2"},
	}
	for _, c := range cases {
		ms, err := d.Match(ctx, []Component{c.c}, MatchOptions{})
		if err != nil || len(ms) != 1 {
			t.Fatalf("%s: %v %v", c.c.Name, ms, err)
		}
		if ms[0].Upgrade != c.want {
			t.Errorf("%s: upgrade %q, want %q", c.c.Name, ms[0].Upgrade, c.want)
		}
		in := FindingInputs(ms)[0]
		if !strings.Contains(in.Remediation, c.want) {
			t.Errorf("remediation lacks the command: %q", in.Remediation)
		}
	}
	// Go modules get a v prefix.
	if got := UpgradeCommand(Component{Ecosystem: EcoGo, Name: "github.com/acme/lib"}, "1.2.3"); got != "go get github.com/acme/lib@v1.2.3 && go mod tidy" {
		t.Errorf("go upgrade %q", got)
	}
	if UpgradeCommand(Component{Ecosystem: EcoNPM, Name: "x"}, "") != "" {
		t.Error("an upgrade was drafted with no fixed version")
	}
}

// TI-007: a KEV entry raises severity to critical and routes a P0 alert
// well inside five minutes of the signal.
func TestREQ_TI007_KEVEntryRaisesP0Alert(t *testing.T) {
	ctx := context.Background()
	d, _ := openTestDB(t)
	ingest(t, d, SourceGHSA, ghsaFeed)
	comps := []Component{{Ecosystem: EcoNPM, Name: "lodash", Version: "4.17.20", Direct: true, File: "package-lock.json"}}
	ms, err := d.Match(ctx, comps, MatchOptions{})
	if err != nil || len(ms) != 1 {
		t.Fatal(ms, err)
	}
	if ms[0].Priority == "P0" || ms[0].Severity == core.SevCritical {
		t.Fatalf("not exploited yet but %s/%s", ms[0].Priority, ms[0].Severity)
	}
	first, err := d.RaiseAlerts(ctx, "shop", ms, "P3")
	if err != nil || len(first) != 1 {
		t.Fatalf("first alert %v %v", first, err)
	}
	// The same match does not alert twice.
	again, _ := d.RaiseAlerts(ctx, "shop", ms, "P3")
	if len(again) != 0 {
		t.Fatalf("duplicate alert %v", again)
	}
	signal := time.Now()
	ingest(t, d, SourceKEV, kevLodash)
	ms, err = d.Match(ctx, comps, MatchOptions{})
	if err != nil || len(ms) != 1 {
		t.Fatal(ms, err)
	}
	if ms[0].Priority != "P0" || ms[0].Severity != core.SevCritical {
		t.Fatalf("KEV did not raise: %s/%s", ms[0].Priority, ms[0].Severity)
	}
	alerts, err := d.RaiseAlerts(ctx, "shop", ms, "P1")
	if err != nil || len(alerts) != 1 || alerts[0].Priority != "P0" {
		t.Fatalf("P0 alert %v %v", alerts, err)
	}
	if !strings.Contains(alerts[0].Reason, "exploited") {
		t.Errorf("reason %q", alerts[0].Reason)
	}
	if el := time.Since(signal); el > 5*time.Minute {
		t.Fatalf("P0 alert after %s", el)
	}
	if in := FindingInputs(ms)[0]; in.Severity != core.SevCritical || !strings.Contains(in.Description, "known exploited") {
		t.Errorf("finding not raised: %s %q", in.Severity, in.Description)
	}
	list, _ := d.Alerts(ctx, "shop", false, 10)
	if len(list) != 2 {
		t.Fatalf("alert list %d", len(list))
	}
	if err := d.AckAlert(ctx, alerts[0].ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := d.Alerts(ctx, "shop", false, 10); len(list) != 1 {
		t.Fatalf("acknowledged alert still open")
	}
}

// TI-011: every source is on the data-flow page, can be turned off, and a
// disallowed source type can never be registered.
func TestREQ_TI011_SourceGovernance(t *testing.T) {
	ctx := context.Background()
	page := DataFlow(nil)
	for _, s := range Sources() {
		if err := ValidateSource(s); err != nil {
			t.Errorf("built-in source %s invalid: %v", s.Name, err)
		}
		if !strings.Contains(page, s.Title) || !strings.Contains(page, s.URL) {
			t.Errorf("data-flow page lacks %s", s.Name)
		}
	}
	bad := []Source{
		{Name: "broker", Title: "Exploit broker feed", Kind: "paid_exploit", URL: "https://x.example", Sends: "x"},
		{Name: "dump", Title: "Breach dump search", Kind: KindPublicVulnDB, URL: "https://x.example", Sends: "emails"},
		{Name: "scan", Title: "Internet scanner", Kind: "active_scanning", URL: "https://x.example", Sends: "x"},
		{Name: "market", Title: "Zero-day market", Kind: KindPublicAdvisoryDB, URL: "https://x.example", Sends: "x"},
		{Name: "plain", Title: "Plain HTTP feed", Kind: KindPublicAdvisoryDB, URL: "http://x.example", Sends: "x"},
		{Name: "silent", Title: "Feed that hides what it gets", Kind: KindPublicAdvisoryDB, URL: "https://x.example"},
	}
	for _, s := range bad {
		if err := RegisterSource(s); err == nil {
			t.Errorf("disallowed source %q was registered", s.Name)
		}
	}
	if err := RegisterSource(Source{Name: SourceOSV, Title: "dup", Kind: KindPublicAdvisoryDB, URL: "https://x", Sends: "x"}); err == nil {
		t.Error("duplicate source registered")
	}
	d, _ := openTestDB(t)
	if err := d.SetSourceEnabled(ctx, SourceGHSA, false); err != nil {
		t.Fatal(err)
	}
	f, _ := ParseFeed(SourceGHSA, []byte(ghsaFeed))
	if _, err := d.Ingest(ctx, f); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("disabled source accepted: %v", err)
	}
	states, err := d.SourceStates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	enabled := map[string]bool{}
	for _, s := range states {
		enabled[s.Name] = s.Enabled
	}
	if enabled[SourceGHSA] || !enabled[SourceOSV] {
		t.Fatalf("states %v", enabled)
	}
	if !strings.Contains(DataFlow(enabled), "| no |") {
		t.Error("data-flow page does not show the switched-off source")
	}
	if err := d.SetSourceEnabled(ctx, "darkweb", true); core.CodeOf(err) != core.ExitUsage {
		t.Errorf("unknown source toggled: %v", err)
	}
}

// TI-010: offline bundles are signed; only a trusted, untouched bundle imports.
func TestREQ_TI010_SignedOfflineBundle(t *testing.T) {
	ctx := context.Background()
	src, _ := openTestDB(t)
	ingest(t, src, SourceOSV, osvFeed)
	ingest(t, src, SourceKEV, kevFeed)
	ingest(t, src, SourceEPSS, epssFeed)
	signer, _ := evidence.NewSigner()
	dir := filepath.Join(t.TempDir(), "bundle")
	m, err := src.ExportBundle(ctx, dir, signer)
	if err != nil {
		t.Fatal(err)
	}
	if m.Advisories != 3 || m.KEV != 1 || m.EPSS != 2 {
		t.Fatalf("manifest %+v", m)
	}
	dst, _ := openTestDB(t)
	if _, _, err := dst.ImportBundle(ctx, dir, nil); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("bundle without trusted key imported: %v", err)
	}
	if _, _, err := dst.ImportBundle(ctx, dir, []ed25519.PublicKey{signer.Pub}); err != nil {
		t.Fatal(err)
	}
	n, _ := dst.Count(ctx)
	if n != 3 {
		t.Fatalf("imported %d records", n)
	}
	a, _ := dst.Get(ctx, "CVE-2021-44228")
	if a == nil || a.KEV == nil || a.EPSS == nil {
		t.Fatalf("KEV/EPSS lost in bundle: %+v", a)
	}
	// Tampering is refused.
	p := filepath.Join(dir, bundleAdvisories)
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), "lodash", "lodasx", 1)), 0o600)
	dst2, _ := openTestDB(t)
	if _, _, err := dst2.ImportBundle(ctx, dir, []ed25519.PublicKey{signer.Pub}); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("tampered bundle imported: %v", err)
	}
}

func TestLockfileParsers(t *testing.T) {
	cases := []struct {
		file, content string
		want          []string // name@version
	}{
		{"package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}`, []string{"a@1.0.0", "b@2.0.0"}},
		{"yarn.lock", "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.2.0\"\n  resolved \"x\"\n\nleft-pad@^1.0.0:\n  version \"1.3.0\"\n", []string{"@babel/core@7.2.0", "left-pad@1.3.0"}},
		{"yarn.lock", "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.0\":\n  version: 4.17.20\n  resolution: \"lodash@npm:4.17.20\"\n", []string{"lodash@4.17.20"}},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      ms:\n        specifier: ^2.1.0\n        version: 2.1.3\npackages:\n  ms@2.1.3:\n    resolution: {integrity: sha512-x}\n  '@types/node@20.1.0':\n    resolution: {integrity: sha512-y}\n", []string{"ms@2.1.3", "@types/node@20.1.0"}},
		{"Pipfile.lock", `{"default":{"django":{"version":"==3.2.1"}},"develop":{"pytest":{"version":"==7.0.0"}}}`, []string{"django@3.2.1", "pytest@7.0.0"}},
		{"poetry.lock", "[[package]]\nname = \"urllib3\"\nversion = \"1.26.5\"\n\n[package.dependencies]\nx = \"*\"\n\n[[package]]\nname = \"idna\"\nversion = \"3.4\"\n", []string{"urllib3@1.26.5", "idna@3.4"}},
		{"Cargo.lock", "version = 3\n\n[[package]]\nname = \"time\"\nversion = \"0.1.43\"\nsource = \"registry\"\n", []string{"time@0.1.43"}},
		{"composer.lock", `{"packages":[{"name":"guzzlehttp/guzzle","version":"v7.4.0"}],"packages-dev":[]}`, []string{"guzzlehttp/guzzle@7.4.0"}},
		{"Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.15.4-x86_64-linux)\n      racc (~> 1.4)\n    rack (2.2.3)\n\nPLATFORMS\n  ruby\n", []string{"nokogiri@1.15.4", "rack@2.2.3"}},
		{"packages.lock.json", `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.1"}}}}`, []string{"Newtonsoft.Json@13.0.1"}},
		{"gradle.lockfile", "# comment\norg.apache.logging.log4j:log4j-core:2.14.1=compileClasspath\nempty=\n", []string{"org.apache.logging.log4j:log4j-core@2.14.1"}},
		{"requirements.txt", "-r base.txt\nPyYAML[c]==5.3 ; python_version > '3'\nflask\n", []string{"PyYAML@5.3"}},
	}
	for _, c := range cases {
		dir := t.TempDir()
		writeFile(t, dir, c.file, c.content)
		comps, warns, err := FindComponents(dir)
		if err != nil || len(warns) > 0 {
			t.Fatalf("%s: %v %v", c.file, err, warns)
		}
		var got []string
		for _, x := range comps {
			got = append(got, x.Name+"@"+x.Version)
		}
		for _, w := range c.want {
			if !containsS(got, w) {
				t.Errorf("%s: missing %s in %v", c.file, w, got)
			}
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v want %v", c.file, got, c.want)
		}
	}
}

func TestImportReach(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.py", "import yaml, os\nfrom demo_orm.models import X\n")
	writeFile(t, dir, "main.go", "import (\n\t\"github.com/acme/lib/sub\"\n)\n")
	writeFile(t, dir, "web/x.ts", "import { a } from '@scope/pkg/deep';\n")
	ix := BuildImportIndex(dir)
	cases := []struct {
		c    Component
		want Reach
	}{
		{Component{Ecosystem: EcoPyPI, Name: "PyYAML"}, ReachImported},
		{Component{Ecosystem: EcoPyPI, Name: "Demo-ORM"}, ReachImported},
		{Component{Ecosystem: EcoPyPI, Name: "requests"}, ReachNotImported},
		{Component{Ecosystem: EcoGo, Name: "github.com/acme/lib"}, ReachImported},
		{Component{Ecosystem: EcoGo, Name: "github.com/acme/li"}, ReachNotImported},
		{Component{Ecosystem: EcoNPM, Name: "@scope/pkg"}, ReachImported},
		{Component{Ecosystem: EcoPackagist, Name: "a/b"}, ReachUnknown},
	}
	for _, c := range cases {
		if got := ix.Reach(c.c); got != c.want {
			t.Errorf("%s: %s, want %s", c.c.Name, got, c.want)
		}
	}
}

// The live fetchers against stand-in servers: OSV batch query and record
// download, GitHub pagination (the token never leaves GitHub), KEV, EPSS.
func TestFetchersAndSync(t *testing.T) {
	ctx := context.Background()
	var ghAuth []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/osv/v1/querybatch":
			body, _ := io.ReadAll(r.Body)
			var q struct {
				Queries []struct {
					Package struct{ Name string } `json:"package"`
				} `json:"queries"`
			}
			json.Unmarshal(body, &q)
			var res []map[string]any
			for _, x := range q.Queries {
				if x.Package.Name == "lodash" {
					res = append(res, map[string]any{"vulns": []map[string]string{{"id": "GHSA-35jh-r3h4-6jhm"}}})
				} else {
					res = append(res, map[string]any{})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"results": res})
		case strings.HasPrefix(r.URL.Path, "/osv/v1/vulns/"):
			var list []json.RawMessage
			json.Unmarshal([]byte(osvFeed), &list)
			w.Write(list[0])
		case r.URL.Path == "/gh/advisories":
			ghAuth = append(ghAuth, r.Header.Get("Authorization"))
			if r.URL.Query().Get("page") == "" {
				w.Header().Set("Link", fmt.Sprintf(`<%s/gh/advisories?page=2>; rel="next"`, srv.URL))
				var list []json.RawMessage
				json.Unmarshal([]byte(ghsaFeed), &list)
				fmt.Fprintf(w, "[%s]", list[0])
				return
			}
			w.Header().Set("Link", `<https://evil.example/steal?page=3>; rel="next"`)
			var list []json.RawMessage
			json.Unmarshal([]byte(ghsaFeed), &list)
			fmt.Fprintf(w, "[%s]", list[1])
		case r.URL.Path == "/kev":
			io.WriteString(w, kevFeed)
		case r.URL.Path == "/epss":
			fmt.Fprintf(w, `{"status":"OK","data":[{"cve":"CVE-2021-23337","epss":"0.5","percentile":"0.9","date":"2026-12-19"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := NewFetcher()
	f.OSVURL, f.GitHubURL, f.KEVURL, f.EPSSURL = srv.URL+"/osv", srv.URL+"/gh", srv.URL+"/kev", srv.URL+"/epss"
	f.GitHubToken = "test-token"
	d, _ := openTestDB(t)
	comps := []Component{{Ecosystem: EcoNPM, Name: "lodash", Version: "4.17.20", Direct: true}, {Ecosystem: EcoNPM, Name: "tiny-merge", Version: "1.1.0"}}
	res := d.Sync(ctx, f, comps, SyncOptions{})
	for _, r := range res {
		if r.Error != "" {
			t.Fatalf("%s failed: %s", r.Source, r.Error)
		}
	}
	if len(ghAuth) != 2 {
		t.Fatalf("GitHub pages fetched %d (the off-host link must not be followed)", len(ghAuth))
	}
	for _, a := range ghAuth {
		if a != "Bearer test-token" {
			t.Errorf("auth header %q", a)
		}
	}
	ms, err := d.Match(ctx, comps, MatchOptions{})
	if err != nil || len(ms) != 2 {
		t.Fatalf("matches after sync: %d %v", len(ms), err)
	}
	a, _ := d.Get(ctx, "CVE-2021-23337")
	if a.EPSS == nil || a.EPSS.Score != 0.5 {
		t.Errorf("EPSS not synced: %+v", a.EPSS)
	}
	f.Offline = true
	res = d.Sync(ctx, f, comps, SyncOptions{})
	for _, r := range res {
		if r.Source == SourceKEV && !strings.Contains(r.Error, "offline") {
			t.Errorf("offline sync contacted KEV: %+v", r)
		}
	}
}

func containsS(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
