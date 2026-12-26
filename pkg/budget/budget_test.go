// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package budget

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

func spend(t *testing.T, l *Ledger, s Scope, est, actual float64) ([]Alert, error) {
	t.Helper()
	r, err := l.Reserve(context.Background(), s, est)
	if err != nil {
		return nil, err
	}
	return r.Commit(context.Background(), Charge{Provider: "anthropic", Model: "m", InputTokens: 10, OutputTokens: 10, CostUSD: actual, PriceKnown: true})
}

// TestREQ_INT003_CapsPerJobDayMonthTeam checks each window refuses a call
// that would pass its cap, before spending.
func TestREQ_INT003_CapsPerJobDayMonthTeam(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		limits  Limits
		scope   Scope
		window  Window
		spentOK []float64 // calls that must succeed
		refused float64   // next call estimate that must be refused
	}{
		{"job", Limits{PerJobUSD: 1}, Scope{JobID: "j1"}, WindowJob, []float64{0.4, 0.4}, 0.3},
		{"day", Limits{PerDayUSD: 2}, Scope{JobID: "j2"}, WindowDay, []float64{1, 0.9}, 0.2},
		{"month", Limits{PerMonthUSD: 3}, Scope{JobID: "j3"}, WindowMonth, []float64{2, 0.5}, 0.6},
		{"team", Limits{Teams: map[string]float64{"payments": 1.5}}, Scope{JobID: "j4", Team: "payments"}, WindowTeam, []float64{1, 0.5}, 0.01},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := New(openDB(t), c.limits)
			for _, amt := range c.spentOK {
				if _, err := spend(t, l, c.scope, amt, amt); err != nil {
					t.Fatalf("spend %v: %v", amt, err)
				}
			}
			_, err := l.Reserve(ctx, c.scope, c.refused)
			var ee *ExceededError
			if !errors.As(err, &ee) || ee.Window != c.window {
				t.Fatalf("err = %v, want %s cap", err, c.window)
			}
			// The job has spent already, so this is a partial stop (exit 4).
			if c.window == WindowJob && core.CodeOf(err) != core.ExitPartial {
				t.Errorf("code = %d, want 4", core.CodeOf(err))
			}
			st, err := l.Status(ctx, c.scope)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range st {
				if w.SpentUSD > w.LimitUSD+1e-9 {
					t.Errorf("%s spent %v over cap %v", w.Window, w.SpentUSD, w.LimitUSD)
				}
			}
		})
	}
}

func TestREQ_INT003_RefusedBeforeAnySpendIsExit3(t *testing.T) {
	l := New(openDB(t), Limits{PerJobUSD: 0.01})
	_, err := l.Reserve(context.Background(), Scope{JobID: "fresh"}, 0.5)
	if core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("code = %d, want 3 (nothing done yet): %v", core.CodeOf(err), err)
	}
	if !strings.Contains(err.Error(), "Not started") || !strings.Contains(err.Error(), "--budget") {
		t.Errorf("message = %q", err.Error())
	}
}

// TestREQ_INT003_AlertAt80Percent raises one alert per window and period.
func TestREQ_INT003_AlertAt80Percent(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	l := New(openDB(t), Limits{PerDayUSD: 10}, WithClock(c.now), WithLocation(time.UTC))
	s := Scope{JobID: "a"}
	steps := []struct {
		amt       float64
		wantAlert bool
	}{
		{5, false},   // 50%
		{2.9, false}, // 79%
		{0.2, true},  // 81%: alert
		{1, false},   // 91%: already alerted today
	}
	for i, st := range steps {
		alerts, err := spend(t, l, s, st.amt, st.amt)
		if err != nil {
			t.Fatal(err)
		}
		if (len(alerts) > 0) != st.wantAlert {
			t.Fatalf("step %d: alerts = %v, want alert=%v", i, alerts, st.wantAlert)
		}
		if st.wantAlert {
			a := alerts[0]
			if a.Window != WindowDay || math.Abs(a.Ratio-0.81) > 1e-6 || !strings.Contains(a.Message(), "81% of today's budget") {
				t.Errorf("alert = %+v %q", a, a.Message())
			}
		}
	}
	// Next day: fresh budget, fresh alert.
	c.set(c.now().Add(24 * time.Hour))
	alerts, err := spend(t, l, s, 8.5, 8.5)
	if err != nil || len(alerts) != 1 {
		t.Fatalf("next day alerts = %v err = %v", alerts, err)
	}
}

func TestDayAndMonthBoundariesUseLocation(t *testing.T) {
	loc := time.FixedZone("UTC+10", 10*3600)
	c := &clock{t: time.Date(2026, 12, 31, 23, 0, 0, 0, loc)}
	l := New(openDB(t), Limits{PerDayUSD: 1, PerMonthUSD: 1}, WithClock(c.now), WithLocation(loc))
	if _, err := spend(t, l, Scope{}, 0.9, 0.9); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Reserve(context.Background(), Scope{}, 0.2); err == nil {
		t.Fatal("same day should be capped")
	}
	c.set(time.Date(2027, 1, 1, 0, 30, 0, 0, loc)) // new day and month in that zone
	if _, err := spend(t, l, Scope{}, 0.9, 0.9); err != nil {
		t.Fatalf("new period should be open: %v", err)
	}
}

func TestReservationsHoldConcurrentCalls(t *testing.T) {
	l := New(openDB(t), Limits{PerJobUSD: 1})
	s := Scope{JobID: "par"}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := l.Reserve(context.Background(), s, 0.3)
			if err != nil {
				return
			}
			mu.Lock()
			ok++
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			r.Release()
		}()
	}
	wg.Wait()
	if ok > 3 {
		t.Fatalf("%d concurrent reservations of $0.30 passed a $1 cap", ok)
	}
	// Released holds free the budget again.
	if _, err := l.Reserve(context.Background(), s, 0.9); err != nil {
		t.Fatalf("after release: %v", err)
	}
}

func TestCommitTwiceFails(t *testing.T) {
	l := New(openDB(t), Limits{})
	r, err := l.Reserve(context.Background(), Scope{}, 0.1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit(context.Background(), Charge{Provider: "p", Model: "m", CostUSD: 0.1}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Commit(context.Background(), Charge{Provider: "p", Model: "m", CostUSD: 0.1}); err == nil {
		t.Fatal("second commit should fail")
	}
	u, err := l.UsageSince(context.Background(), time.Now().Add(-time.Hour))
	if err != nil || len(u) != 1 || u[0].Calls != 1 || math.Abs(u[0].CostUSD-0.1) > 1e-6 {
		t.Fatalf("usage = %+v err = %v", u, err)
	}
}

func TestREQ_INT003_PlanReportsRangeAndFit(t *testing.T) {
	l := New(openDB(t), Limits{PerJobUSD: 0.5})
	s := Scope{JobID: "p"}
	items := []PlanItem{
		{Label: "review", Model: "anthropic:m", Calls: 10, InputTokens: 10_000, MaxOutputTokens: 2_000, Price: Price{InputPerMTok: 3, OutputPerMTok: 15, Known: true}},
		{Label: "verify", Model: "openai:v", Calls: 2, InputTokens: 5_000, MaxOutputTokens: 1_000, Price: Price{InputPerMTok: 15, OutputPerMTok: 75}},
	}
	p, err := l.Plan(context.Background(), s, items)
	if err != nil {
		t.Fatal(err)
	}
	// review low: 10 x (10000x3 + 300x15)/1e6 = 0.345 ; high is the router's
	// reservation per call (input x InputMargin): 10 x (13000x3 + 2000x15)/1e6 = 0.69
	if math.Abs(p.Lines[0].LowUSD-0.345) > 1e-9 || math.Abs(p.Lines[0].HighUSD-0.69) > 1e-9 {
		t.Errorf("review line = %+v", p.Lines[0])
	}
	if p.Fits || p.RemainingUSD != 0.5 {
		t.Errorf("fits=%v remaining=%v", p.Fits, p.RemainingUSD)
	}
	if len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "openai:v") {
		t.Errorf("notes = %v", p.Notes)
	}
	u, _ := l.UsageSince(context.Background(), time.Time{})
	if len(u) != 0 {
		t.Error("planning recorded spend")
	}
}

func TestRunStopsAtBudgetKeepsResults(t *testing.T) {
	l := New(openDB(t), Limits{PerJobUSD: 1})
	s := Scope{JobID: "run"}
	items := []float64{0.4, 0.4, 0.4, 0.4}
	part, err := Run(context.Background(), items, func(ctx context.Context, amt float64) (float64, error) {
		if _, err := spend(t, l, s, amt, amt); err != nil {
			return 0, err
		}
		return amt, nil
	})
	if core.CodeOf(err) != core.ExitPartial || len(part.Done) != 2 || part.Skipped != 2 || part.Stopped == nil {
		t.Fatalf("part=%+v err=%v code=%d", part, err, core.CodeOf(err))
	}
	if !strings.Contains(err.Error(), "2 of 4 steps finished") {
		t.Errorf("message = %q", err.Error())
	}
	// Other errors pass through unchanged.
	boom := errors.New("boom")
	_, err = Run(context.Background(), []int{1}, func(context.Context, int) (int, error) { return 0, boom })
	if !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
}

// TestRunKeepsPartialWhenJobAlreadySpent: a job whose first step spent money
// and then failed, and whose next step is stopped by the budget, has spent
// money, so the stop is partial (exit 4), not "Not started" (exit 3).
func TestRunKeepsPartialWhenJobAlreadySpent(t *testing.T) {
	l := New(openDB(t), Limits{PerJobUSD: 1})
	s := Scope{JobID: "spent-then-stopped"}
	if _, err := spend(t, l, s, 0.9, 0.9); err != nil {
		t.Fatal(err)
	}
	part, err := Run(context.Background(), []float64{0.5}, func(ctx context.Context, amt float64) (float64, error) {
		if _, err := spend(t, l, s, amt, amt); err != nil {
			return 0, err
		}
		return amt, nil
	})
	if core.CodeOf(err) != core.ExitPartial || part.Stopped == nil || len(part.Done) != 0 {
		t.Fatalf("part=%+v err=%v code=%d, want exit 4", part, err, core.CodeOf(err))
	}
	if strings.Contains(err.Error(), "Not started") {
		t.Errorf("message = %q; money was already spent", err.Error())
	}
}

// TestPlanHighIsTheReservation: the plan's high end per call is exactly what
// the router reserves (Worst), so a budget that fits the plan fits the run.
func TestPlanHighIsTheReservation(t *testing.T) {
	cases := []struct {
		in, out int64
		price   Price
	}{
		{10_000, 2_000, Price{InputPerMTok: 3, OutputPerMTok: 15}},
		{7, 16, Price{InputPerMTok: 15, OutputPerMTok: 75}},
		{123_457, 4_096, Price{InputPerMTok: 1.25, OutputPerMTok: 10}},
	}
	for _, c := range cases {
		p, err := (*Ledger)(nil).Plan(context.Background(), Scope{}, []PlanItem{{Calls: 1, InputTokens: c.in, MaxOutputTokens: c.out, Price: c.price}})
		if err != nil {
			t.Fatal(err)
		}
		if w := Worst(c.price, c.in, c.out); p.HighUSD != w {
			t.Errorf("in=%d out=%d: plan high %v, reservation %v", c.in, c.out, p.HighUSD, w)
		}
		// A cap equal to the plan's high end admits the reservation.
		l := New(openDB(t), Limits{PerJobUSD: p.HighUSD})
		r, err := l.Reserve(context.Background(), Scope{JobID: "j"}, Worst(c.price, c.in, c.out))
		if err != nil {
			t.Errorf("in=%d out=%d: reservation refused under a cap equal to the plan: %v", c.in, c.out, err)
			continue
		}
		r.Release()
	}
}

// openFileDB opens the same database file twice, as two kestiro processes would.
func openFileDB(t *testing.T) (*store.DB, *store.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kestiro.db")
	a, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// TestREQ_INT003_CapHoldsAcrossProcesses: two processes sharing one ledger
// must not each pass a check and together spend past a cap. Holds used to
// live in each process's memory, so the second process could not see the
// first one's in-flight call.
func TestREQ_INT003_CapHoldsAcrossProcesses(t *testing.T) {
	dbA, dbB := openFileDB(t)
	limits := Limits{PerDayUSD: 1}
	a, b := New(dbA, limits), New(dbB, limits)
	ctx := context.Background()

	ra, err := a.Reserve(ctx, Scope{JobID: "a"}, 0.7)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Reserve(ctx, Scope{JobID: "b"}, 0.5); !IsExceeded(err) {
		t.Fatalf("second process passed the daily cap while the first held $0.70: err = %v", err)
	}
	st, err := b.Status(ctx, Scope{})
	if err != nil || len(st) != 1 || math.Abs(st[0].SpentUSD-0.7) > 1e-6 {
		t.Fatalf("other process's status = %+v err = %v, want the $0.70 hold counted", st, err)
	}
	// Committing turns the hold into spend in one step.
	if _, err := ra.Commit(ctx, Charge{Provider: "p", Model: "m", CostUSD: 0.6}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Reserve(ctx, Scope{JobID: "b"}, 0.5); !IsExceeded(err) {
		t.Fatalf("$0.60 spent + $0.50 must not fit $1: err = %v", err)
	}
	rb, err := b.Reserve(ctx, Scope{JobID: "b"}, 0.4)
	if err != nil {
		t.Fatalf("$0.60 spent + $0.40 fits $1: %v", err)
	}
	rb.Release()
	if _, err := a.Reserve(ctx, Scope{JobID: "a"}, 0.4); err != nil {
		t.Fatalf("a released hold must free the budget for every process: %v", err)
	}
}

// TestREQ_INT003_ConcurrentProcessesNeverOverspend races two ledgers on one
// file: whatever the interleaving, holds plus spend never pass the cap.
func TestREQ_INT003_ConcurrentProcessesNeverOverspend(t *testing.T) {
	dbA, dbB := openFileDB(t)
	limits := Limits{PerMonthUSD: 1}
	ledgers := []*Ledger{New(dbA, limits), New(dbB, limits)}
	var wg sync.WaitGroup
	var mu sync.Mutex
	committed := 0
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(l *Ledger) {
			defer wg.Done()
			r, err := l.Reserve(context.Background(), Scope{}, 0.25)
			if err != nil {
				if !IsExceeded(err) {
					t.Errorf("reserve: %v", err)
				}
				return
			}
			if _, err := r.Commit(context.Background(), Charge{Provider: "p", Model: "m", CostUSD: 0.25}); err != nil {
				t.Errorf("commit: %v", err)
				return
			}
			mu.Lock()
			committed++
			mu.Unlock()
		}(ledgers[i%2])
	}
	wg.Wait()
	if committed != 4 {
		t.Errorf("%d calls of $0.25 were allowed under a $1 cap, want exactly 4", committed)
	}
	st, _ := ledgers[0].Status(context.Background(), Scope{})
	if len(st) != 1 || st[0].SpentUSD > 1+1e-9 {
		t.Errorf("status = %+v", st)
	}
}

// TestHoldFromCrashedProcessExpires: a process that dies mid-call leaves a
// hold; it blocks the budget only until it expires.
func TestHoldFromCrashedProcessExpires(t *testing.T) {
	dbA, dbB := openFileDB(t)
	c := &clock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	limits := Limits{PerDayUSD: 1}
	crashed := New(dbA, limits, WithClock(c.now), WithLocation(time.UTC), WithHoldTTL(10*time.Minute))
	other := New(dbB, limits, WithClock(c.now), WithLocation(time.UTC))
	if _, err := crashed.Reserve(context.Background(), Scope{}, 0.9); err != nil {
		t.Fatal(err)
	} // never committed or released
	if _, err := other.Reserve(context.Background(), Scope{}, 0.5); !IsExceeded(err) {
		t.Fatalf("live hold must count: %v", err)
	}
	c.set(c.now().Add(11 * time.Minute))
	if _, err := other.Reserve(context.Background(), Scope{}, 0.5); err != nil {
		t.Fatalf("expired hold still blocks the budget: %v", err)
	}
}
