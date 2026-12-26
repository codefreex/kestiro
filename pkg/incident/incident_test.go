// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package incident

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

func newStore(t *testing.T, now *time.Time) *Store {
	t.Helper()
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := New(db)
	s.Now = func() time.Time { return *now }
	return s
}

func clockOf(t *testing.T, cs []Clock, regime, report string) Clock {
	t.Helper()
	for _, c := range cs {
		if c.Regime == regime && c.Report == report {
			return c
		}
	}
	t.Fatalf("no clock %s/%s", regime, report)
	return Clock{}
}

// EID-011: opening a seeded incident starts the right clocks for the
// declared regimes.
func TestREQ_EID011_SeededIncidentStartsTheRightClocks(t *testing.T) {
	ctx := context.Background()
	aware := time.Date(2026, 11, 24, 8, 0, 0, 0, time.UTC) // Tuesday
	now := aware.Add(30 * time.Minute)
	s := newStore(t, &now)
	inc, err := s.Open(ctx, OpenRequest{Title: "Customer database exported by a compromised agent", Severity: core.SevCritical,
		Regimes: []string{"gdpr,nis2", "cert-in", "sec-8k", "dora", "cra"}, AwareAt: aware, Actor: "dana"})
	if err != nil {
		t.Fatal(err)
	}
	cs := Clocks(inc, nil, now)
	cases := []struct {
		regime, report string
		due            time.Time
		state          string
	}{
		{"gdpr", "notification", aware.Add(72 * time.Hour), ClockRunning},
		{"nis2", "early_warning", aware.Add(24 * time.Hour), ClockRunning},
		{"nis2", "notification", aware.Add(72 * time.Hour), ClockRunning},
		{"nis2", "final_report", aware.Add(72*time.Hour).AddDate(0, 1, 0), ClockRunning},
		{"cert-in", "report", aware.Add(6 * time.Hour), ClockDueSoon},
		{"dora", "initial", aware.Add(24 * time.Hour), ClockRunning},
		{"cra", "early_warning", aware.Add(24 * time.Hour), ClockRunning},
	}
	for _, c := range cases {
		got := clockOf(t, cs, c.regime, c.report)
		if !got.DueAt.Equal(c.due) || got.State != c.state {
			t.Errorf("%s/%s: due %s state %s, want %s %s", c.regime, c.report, got.DueAt, got.State, c.due, c.state)
		}
	}
	for _, w := range []struct{ regime, report, waits string }{
		{"sec-8k", "form_8k", "decided it is material"},
		{"cra", "final_report", "fix available"},
	} {
		got := clockOf(t, cs, w.regime, w.report)
		if got.State != ClockWaiting || !strings.Contains(got.WaitingFor, w.waits) {
			t.Errorf("%s/%s should wait for %q: %+v", w.regime, w.report, w.waits, got)
		}
	}
	// No clock for a regime that was not declared.
	for _, c := range cs {
		if c.Regime == "cra-incident" {
			t.Error("undeclared regime has a clock")
		}
	}

	// Materiality decided on the Wednesday before Thanksgiving: four
	// business days skip Thursday 26 November (holiday) and the weekend.
	now = time.Date(2026, 11, 25, 15, 0, 0, 0, time.UTC)
	inc, err = s.SetMilestone(ctx, "1", MilestoneMateriality, now, "dana")
	if err != nil {
		t.Fatal(err)
	}
	// DORA: classified major two hours after awareness: due 4 hours later.
	if inc, err = s.SetMilestone(ctx, inc.ID, MilestoneMajor, aware.Add(2*time.Hour), "dana"); err != nil {
		t.Fatal(err)
	}
	cs = Clocks(inc, nil, now)
	sec := clockOf(t, cs, "sec-8k", "form_8k")
	wantSEC := time.Date(2026, 12, 2, 22, 30, 0, 0, time.UTC) // 17:30 EST
	if !sec.DueAt.Equal(wantSEC) {
		t.Errorf("8-K due %s, want %s", sec.DueAt, wantSEC)
	}
	dora := clockOf(t, cs, "dora", "initial")
	if !dora.DueAt.Equal(aware.Add(6*time.Hour)) || dora.State != ClockOverdue {
		t.Errorf("DORA initial %s %s", dora.DueAt, dora.State)
	}
	// Filing the DORA initial report moves the intermediate clock to 72 h after the filing.
	filedAt := aware.Add(5 * time.Hour)
	if _, err := s.RecordFiling(ctx, "Incident 1", "dora", "initial", "Dana Lee", "DORA-REF-1", filedAt); err != nil {
		t.Fatal(err)
	}
	fs, _ := s.Filings(ctx, inc.ID)
	cs = Clocks(inc, fs, now)
	if c := clockOf(t, cs, "dora", "initial"); c.State != ClockFiled {
		t.Errorf("filed clock state %s", c.State)
	}
	if c := clockOf(t, cs, "dora", "intermediate"); !c.DueAt.Equal(filedAt.Add(72 * time.Hour)) {
		t.Errorf("intermediate due %s", c.DueAt)
	}
	// GDPR at 73 hours is overdue.
	if c := clockOf(t, Clocks(inc, fs, aware.Add(73*time.Hour)), "gdpr", "notification"); c.State != ClockOverdue {
		t.Errorf("GDPR state at 73h %s", c.State)
	}
	if got := FormatRemaining(-90 * time.Minute); got != "1h 30m late" {
		t.Errorf("FormatRemaining %q", got)
	}
}

// EID-011: drafts only; there is no way to file without a named person.
func TestREQ_EID011_NoSubmitPathWithoutAPerson(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	s := newStore(t, &now)
	inc, err := s.Open(ctx, OpenRequest{Title: "Leaked API key used", Regimes: []string{"gdpr"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"", "  ", "kestiro", "System", "agent", "local user"} {
		if _, err := s.RecordFiling(ctx, inc.ID, "gdpr", "notification", who, "", time.Time{}); core.CodeOf(err) != core.ExitRefused {
			t.Errorf("filing by %q was not refused: %v", who, err)
		}
	}
	tl, _ := s.Timeline(ctx, inc.ID)
	c := clockOf(t, Clocks(inc, nil, now), "gdpr", "notification")
	d := Draft(inc, c, tl, now)
	for _, want := range []string{"Kestiro does not send this", "A person must", "not legal advice", "Article 33", "You need to add", "kestiro incident file 1 gdpr notification"} {
		if !strings.Contains(d, want) {
			t.Errorf("draft lacks %q", want)
		}
	}
	// The store has no method that sends or submits anything.
	ty := reflect.TypeOf(s)
	for i := 0; i < ty.NumMethod(); i++ {
		n := strings.ToLower(ty.Method(i).Name)
		for _, bad := range []string{"submit", "send", "notify", "upload", "post"} {
			if strings.Contains(n, bad) {
				t.Errorf("incident store has a %s method: %s", bad, ty.Method(i).Name)
			}
		}
	}
	if _, err := s.RecordFiling(ctx, inc.ID, "gdpr", "notification", "Dana Lee", "ICO-123", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordFiling(ctx, inc.ID, "nis2", "early_warning", "Dana Lee", "", time.Time{}); core.CodeOf(err) != core.ExitUsage {
		t.Errorf("filing for an undeclared rule accepted: %v", err)
	}
}

func TestTimelineIsHashChained(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	s := newStore(t, &now)
	inc, err := s.Open(ctx, OpenRequest{Title: "Test incident", Note: "token sk-live-abcdefghijklmnopqrstuvwx found"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddNote(ctx, inc.ID, "containment", "guard", "", "Stopped agents"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddNote(ctx, inc.ID, "bogus", "", "", "x"); core.CodeOf(err) != core.ExitUsage {
		t.Errorf("unknown kind accepted: %v", err)
	}
	tl, _ := s.Timeline(ctx, inc.ID)
	if n, err := VerifyTimeline(inc.ID, tl); n != 0 || err != nil {
		t.Fatalf("fresh chain broken at %d: %v", n, err)
	}
	if strings.Contains(tl[0].Text, "abcdefghijklmnop") {
		t.Errorf("secret stored in timeline: %q", tl[0].Text)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE incident_events SET text='edited' WHERE incident_id=? AND seq=2`, inc.ID); err != nil {
		t.Fatal(err)
	}
	tl, _ = s.Timeline(ctx, inc.ID)
	if n, _ := VerifyTimeline(inc.ID, tl); n != 2 {
		t.Fatalf("tampering not detected (got %d)", n)
	}
	if _, err := s.Close(ctx, inc.ID, "", "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddNote(ctx, inc.ID, "note", "", "", "late"); core.CodeOf(err) != core.ExitRefused {
		t.Errorf("note on a closed incident: %v", err)
	}
	if _, err := s.Reopen(ctx, inc.ID, "", "new evidence"); err != nil {
		t.Fatal(err)
	}
	list, _ := s.List(ctx, false)
	if len(list) != 1 || list[0].Status != StatusOpen {
		t.Fatalf("list %+v", list)
	}
}

func TestUSFederalHolidays(t *testing.T) {
	h := usFederalHolidays(2026, time.UTC)
	for _, d := range []string{"2026-01-01", "2026-01-19", "2026-02-16", "2026-05-25", "2026-06-19", "2026-07-03", "2026-09-07", "2026-10-12", "2026-11-11", "2026-11-26", "2026-12-25"} {
		if !h[d] {
			t.Errorf("%s missing", d)
		}
	}
	if len(h) != 11 {
		t.Errorf("2026 has %d holidays", len(h))
	}
	// 1 January 2028 is a Saturday: observed on Friday 31 December 2027.
	if !usFederalHolidays(2027, time.UTC)["2027-12-31"] {
		t.Error("observed New Year's Day missing")
	}
}

func TestRegimeCatalogue(t *testing.T) {
	want := []string{"cert-in", "cra", "cra-incident", "dora", "gdpr", "nis2", "sec-8k"}
	var got []string
	for _, r := range Regimes() {
		got = append(got, r.Key)
		if err := validateRegime(r); err != nil {
			t.Error(err)
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("regimes %v", got)
	}
	if _, err := normalizeRegimes([]string{"hipaa"}); core.CodeOf(err) != core.ExitUsage {
		t.Errorf("unknown regime accepted: %v", err)
	}
}
