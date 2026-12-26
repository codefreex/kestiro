// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestREQ_CMP004_RankingAndReasons: the same flaws in one project come out in
// the order a person would fix them, and every number has its reason.
func TestREQ_CMP004_RankingAndReasons(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	d, st := Open(db), findings.New(db, findings.Options{})
	p, err := st.EnsureProject(ctx, t.TempDir(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	const all = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	in := func(title, file, code string, sev core.Severity, vector string, reach bool, cves ...string) findings.Input {
		return findings.Input{Kind: "deps", RuleID: "deps." + title, Title: title, Severity: sev, Label: core.LabelLikely, Source: "kestiro", CVSSVector: vector,
			Description: strings.Join(cves, " "), Location: core.Location{File: file, StartLine: 1, Snippet: code}, Context: findings.ContextFactors{Reachable: reach}}
	}
	code := in("Payments can be changed", "src/checkout/pay.js", "charge(payment.amount)", core.SevHigh,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N", true)
	code.Kind = "code"
	if _, err := st.Ingest(ctx, p.ID, "", []findings.Input{
		in("unused and quiet", "a.lock", "a", core.SevCritical, all, false, "CVE-2024-0001"),
		in("attacked", "b.lock", "b", core.SevHigh, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", true, "CVE-2024-0002"),
		in("likely", "c.lock", "c", core.SevHigh, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", true, "GHSA-aaaa-bbbb-cccc"),
		code,
	}, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	order := func() []findings.Finding {
		fs, err := st.List(ctx, findings.Filter{ProjectID: p.ID})
		if err != nil {
			t.Fatal(err)
		}
		for i := range fs { // by priority, as the lists in the app are
			for j := i; j > 0 && fs[j].ContextScore > fs[j-1].ContextScore; j-- {
				fs[j], fs[j-1] = fs[j-1], fs[j]
			}
		}
		return fs
	}
	feeds := []*Feed{
		{Source: SourceKEV, KEV: []KEV{{CVE: "CVE-2024-0002", DateAdded: "2024-05-01", KnownRansomware: true}}},
		{Source: SourceOSV, Advisories: []Advisory{{ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2024-0003"}, Summary: "x"}}},
		{Source: SourceEPSS, EPSS: []EPSS{{CVE: "CVE-2024-0003", Score: 0.62, Percentile: 0.98, Date: "2026-12-20"}, {CVE: "CVE-2024-0001", Score: 0.0004}}},
	}
	for _, f := range feeds {
		if _, err := d.Ingest(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	d.rescore(ctx)
	fs := order()
	var got []string
	for _, f := range fs {
		got = append(got, f.Title)
		sum := 0.0
		for _, s := range f.ScoreParts() {
			if s.Detail == "" {
				t.Errorf("%s: %s has no reason", f.Title, s.Name)
			}
			sum += s.Effect
		}
		if sum > 10 {
			sum = 10
		}
		if d := sum - f.ContextScore; d > 0.06 || d < -0.06 {
			t.Errorf("%s: the steps add up to %.2f, the score is %.1f", f.Title, sum, f.ContextScore)
		}
	}
	if want := "attacked, likely, Payments can be changed, unused and quiet"; strings.Join(got, ", ") != want {
		t.Fatalf("order = %v", got)
	}
	text := ""
	for _, s := range fs[0].ScoreParts() {
		text += s.Detail + "\n"
	}
	if !strings.Contains(text, "CISA list since 2024-05-01, also for ransomware") {
		t.Errorf("reasons: %s", text)
	}

	// Without the customer's numbers there is no amount; with them the sum
	// is shown.
	for _, f := range fs {
		if f.Context.Money != 0 {
			t.Fatalf("an amount nobody entered: %+v", f.Context)
		}
	}
	im := &findings.Impact{Currency: "EUR", Records: 20000, CostPerRecord: 12.5, OutageHours: 8, OutageCostPerHour: 1500, PaymentsPerDay: 40000, SeriousLoss: 200000}
	if _, err := st.SetImpact(ctx, p.ID, im, "ana"); err != nil {
		t.Fatal(err)
	}
	for _, f := range order() {
		want := map[string]float64{"attacked": 250000, "likely": 250000, "Payments can be changed": 40000, "unused and quiet": 262000}[f.Title]
		if f.Context.Money != want {
			t.Errorf("%s: %v %s", f.Title, f.Context.Money, f.Context.MoneyHow)
		}
	}
	if f := order()[3]; !f.Context.MoneySerious || f.ScoreParts()[6].Effect != 0.5 {
		t.Errorf("last = %s %+v", f.Title, f.ScoreParts())
	}
	if _, err := st.SetImpact(ctx, p.ID, &findings.Impact{Currency: "euro"}, "ana"); err == nil {
		t.Error("a bad currency was accepted")
	}
	if _, err := st.SetImpact(ctx, p.ID, nil, "ana"); err != nil {
		t.Fatal(err)
	}
	if order()[0].Context.Money != 0 {
		t.Error("the amount stays after the numbers were removed")
	}
}

// TestREQ_DET022_EveryFindingHasBothScores: with, without and with an older
// vector there is a CVSS 4.0 number that agrees with the severity.
func TestREQ_DET022_EveryFindingHasBothScores(t *testing.T) {
	for _, sev := range []core.Severity{core.SevCritical, core.SevHigh, core.SevMedium, core.SevLow, core.SevInfo} {
		for _, cwe := range []string{"", "CWE-79", "CWE-89", "CWE-352", "CWE-400"} {
			c := findings.CVSSOf("", cwe, sev)
			if c.Version != "4.0" || !c.Estimated || !(c.Rating == string(sev) || sev == core.SevInfo && c.Score == 0) {
				t.Errorf("%s %s: %+v", sev, cwe, c)
			}
		}
	}
	c := findings.CVSSOf("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-502", core.SevCritical)
	if c.Version != "4.0" || c.Score != 9.3 || c.Published == nil || c.Published.Score != 9.8 {
		t.Errorf("%+v", c)
	}
}
