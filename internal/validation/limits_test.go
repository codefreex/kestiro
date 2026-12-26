// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validation

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/validate"
)

func (l *lab) blocked(source string) string {
	l.t.Helper()
	e, err := l.events.Insert(l.ctx, shield.Event{Source: source, Category: shield.CatSQLi, RuleID: "sqli.comment", Title: "x", Severity: core.SevHigh, Action: shield.ActionBlocked, Mode: shield.ModeBlock, Path: "/search"})
	l.must(err)
	return e.UID
}

func (l *lab) mode(id shield.Layer) shield.Mode {
	l.t.Helper()
	ls, err := l.layers.Layers(l.ctx)
	l.must(err)
	for _, x := range ls {
		if x.ID == id {
			return x.Mode
		}
	}
	l.t.Fatalf("no layer %s", id)
	return ""
}

func (l *lab) standing(id shield.Layer) validate.Standing {
	l.t.Helper()
	ss, err := l.e.Limits(l.ctx)
	l.must(err)
	for _, s := range ss {
		if s.Layer == id {
			return s
		}
	}
	l.t.Fatalf("no layer %s", id)
	return validate.Standing{}
}

// The acceptance test of IRD-006: a seeded rise of wrong alarms sets the
// layer back to record only by itself, and people are told.
func TestREQ_IRD006_WrongAlarmsReturnTheLayerToMonitor(t *testing.T) {
	l := newLab(t)
	l.set(shield.LayerEdge, shield.ModeBlock)
	l.set(shield.LayerApp, shield.ModeBlock)
	for i := range 4 {
		if _, r, err := l.e.MarkWrong(l.ctx, l.blocked(shield.SourceProxy), "our own search page"); err != nil || r != nil {
			t.Fatalf("mark %d is under the limit: %+v %v", i, r, err)
		}
	}
	if m := l.mode(shield.LayerEdge); m != shield.ModeBlock {
		t.Fatalf("under the limit the layer blocks, it is %s", m)
	}
	layer, r, err := l.e.MarkWrong(l.ctx, l.blocked(shield.SourceProxy), "")
	l.must(err)
	if r == nil || layer != shield.LayerEdge || r.To != shield.ModeMonitor || r.Wrong != 5 {
		t.Fatalf("the fifth wrong alarm is over the limit: %+v", r)
	}
	if m := l.mode(shield.LayerEdge); m != shield.ModeMonitor {
		t.Errorf("the layer should only record, it is %s", m)
	}
	if m := l.mode(shield.LayerApp); m != shield.ModeBlock {
		t.Errorf("another layer must not change, it is %s", m)
	}
	if len(l.tells) != 1 || !l.tells[0].Urgent || !strings.Contains(l.tells[0].Title, "too many wrong alarms") {
		t.Errorf("people should be told once: %+v", l.tells)
	}
	p, err := (&shield.PolicyStore{DB: l.db.DB}).Load(l.ctx)
	l.must(err)
	if p.LayerSetting(shield.LayerEdge).Mode != shield.ModeMonitor {
		t.Error("the setting that running programs read did not change")
	}

	// A person sets it back. The old wrong alarms do not count again.
	l.set(shield.LayerEdge, shield.ModeBlock)
	l.must(l.e.CheckLimits(l.ctx))
	if m := l.mode(shield.LayerEdge); m != shield.ModeBlock {
		t.Errorf("the person's choice must hold, the layer is %s", m)
	}
}

func TestREQ_IRD006_ShareOfWhatWasStopped(t *testing.T) {
	l := newLab(t)
	l.set(shield.LayerApp, shield.ModeBlock)
	lim := validate.DefaultLimit(shield.LayerApp)
	lim.Count, lim.Percent, lim.AtLeast = 50, 10, 20
	l.must(l.e.SetLimit(l.ctx, lim))
	var refs []string
	for range 20 {
		refs = append(refs, l.blocked(shield.SourceApp))
	}
	for i, ref := range refs[:3] {
		_, r, err := l.e.MarkWrong(l.ctx, ref, "")
		l.must(err)
		if over := i == 2; (r != nil) != over {
			t.Fatalf("mark %d of 20 with a limit of 10 percent: %+v", i+1, r)
		}
	}
	if s := l.standing(shield.LayerApp); s.Revert == nil || !strings.Contains(s.Revert.Reason, "15.0 percent of the 20") {
		t.Errorf("the reason should name the share: %+v", s.Revert)
	}
}

// Nobody outside can switch protection off by causing many blocks, and the
// same record counts once.
func TestREQ_IRD006_AttackersCannotReachTheLimit(t *testing.T) {
	l := newLab(t)
	l.set(shield.LayerEdge, shield.ModeBlock)
	var ref string
	for range 500 {
		ref = l.blocked(shield.SourceProxy)
	}
	for range 10 {
		_, r, err := l.e.MarkWrong(l.ctx, ref, "")
		l.must(err)
		if r != nil {
			t.Fatalf("one record counts once: %+v", r)
		}
	}
	l.must(l.e.CheckLimits(l.ctx))
	if m := l.mode(shield.LayerEdge); m != shield.ModeBlock {
		t.Errorf("the layer must keep blocking, it is %s", m)
	}
	if s := l.standing(shield.LayerEdge); s.Wrong != 1 || s.Stopped != 500 {
		t.Errorf("want 1 of 500, got %d of %d", s.Wrong, s.Stopped)
	}
	if _, _, err := l.e.MarkWrong(l.ctx, "evt_never_happened", ""); err == nil {
		t.Error("a record that does not exist must not count")
	}
	l.must(l.e.UnmarkWrong(l.ctx, ref))
	if s := l.standing(shield.LayerEdge); s.Wrong != 0 {
		t.Errorf("the mark was taken back, %d still count", s.Wrong)
	}
}

func TestREQ_IRD006_OldWrongAlarmsAreForgotten(t *testing.T) {
	l := newLab(t)
	l.set(shield.LayerHost, shield.ModeBlock)
	for range 4 {
		_, _, err := l.e.MarkWrong(l.ctx, l.blocked(shield.SourceSensor), "")
		l.must(err)
	}
	l.offset.Add(int64(25 * time.Hour))
	_, r, err := l.e.MarkWrong(l.ctx, l.blocked(shield.SourceSensor), "")
	l.must(err)
	if s := l.standing(shield.LayerHost); r != nil || s.Wrong != 1 {
		t.Errorf("wrong alarms of yesterday must not count: %+v %+v", s, r)
	}
}

// Kestiro's own ordinary-use test finds a rule that is too strict, and the
// limit acts on it without a person.
func TestREQ_IRD006_OwnTestsCount(t *testing.T) {
	l := newLab(t)
	l.web()
	l.set(shield.LayerEdge, shield.ModeBlock)
	l.running(shield.LayerEdge, true)
	lim := validate.DefaultLimit(shield.LayerEdge)
	lim.Count = 1
	l.must(l.e.SetLimit(l.ctx, lim))
	// A rule of the customer that is too strict.
	l.eng.SetRules([]shield.TempRule{{ID: "too-strict", Title: "Only small letters", Attack: shield.AttackAll, Path: "/kestiro-protection-test", PathMatch: "prefix", Param: "q", AllowPattern: "^[a-z]+$", Mode: shield.ModeBlock}})
	r := l.run(validate.Options{Tests: []string{"web-normal"}, Web: l.front.URL})
	if x := result(t, r, "web-normal"); x.Outcome != validate.WrongAlarm || x.Good {
		t.Fatalf("ordinary use was stopped, so this is a wrong alarm: %s", dump(r))
	}
	if m := l.mode(shield.LayerEdge); m != shield.ModeMonitor {
		t.Errorf("the layer should only record now, it is %s", m)
	}
}

// ordinary sends a search with ordinary words through the proxy, with the
// rules and settings that a running proxy would have, and returns the answer
// and the event, if there was one.
func (l *lab) ordinary(path string) (int, string) {
	l.t.Helper()
	rs, err := (&shield.RuleStore{DB: l.db.DB}).Active(l.ctx)
	l.must(err)
	l.eng.SetRules(rs)
	before, err := l.events.LastID(l.ctx)
	l.must(err)
	resp, err := http.Get(l.front.URL + path)
	l.must(err)
	resp.Body.Close()
	evs, err := l.events.List(l.ctx, shield.EventFilter{AfterID: before, Limit: 1})
	l.must(err)
	if len(evs) == 0 {
		return resp.StatusCode, ""
	}
	return resp.StatusCode, evs[0].UID
}

// The return has to reach the people who were stopped: a rule with "block"
// of its own is what stops them, so it only records too. Rules that caused
// no wrong alarm, and the library inside the app, go on blocking.
func TestREQ_IRD006_TheReturnReachesOrdinaryVisitors(t *testing.T) {
	for name, tc := range map[string]struct {
		mode shield.Mode
		rule func(l *lab)
		path string
	}{
		"a temporary rule": {shield.ModeBlock, func(l *lab) {
			_, err := (&shield.RuleStore{DB: l.db.DB}).Add(l.ctx, shield.TempRule{Title: "Only small letters", Attack: shield.AttackAll, Path: "/search", Param: "q", AllowPattern: "^[a-z]+$", Mode: shield.ModeBlock})
			l.must(err)
		}, "/search?q=Lamp"},
		"a temporary rule while the layer only records": {shield.ModeMonitor, func(l *lab) {
			_, err := (&shield.RuleStore{DB: l.db.DB}).Add(l.ctx, shield.TempRule{Title: "Only small letters", Attack: shield.AttackAll, Path: "/search", Param: "q", AllowPattern: "^[a-z]+$", Mode: shield.ModeBlock})
			l.must(err)
		}, "/search?q=Lamp"},
		"a page of its own": {shield.ModeBlock, func(l *lab) {
			_, err := (&shield.PolicyStore{DB: l.db.DB}).Update(l.ctx, "tester", func(p *shield.Policy) error {
				return errors.Join(shield.SetMode(p, "/", "", shield.ModeBlock), shield.SetMode(p, "/search", "", shield.ModeBlock))
			})
			l.must(err)
		}, "/search?q=1%27%20OR%20%271%27=%271%20--"},
		"a kind of attack of its own": {shield.ModeBlock, func(l *lab) {
			_, err := (&shield.PolicyStore{DB: l.db.DB}).Update(l.ctx, "tester", func(p *shield.Policy) error { return shield.SetMode(p, "sqli", "", shield.ModeBlock) })
			l.must(err)
		}, "/search?q=1%27%20OR%20%271%27=%271%20--"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			l.web()
			l.set(shield.LayerEdge, tc.mode)
			tc.rule(l)
			_, err := (&shield.RuleStore{DB: l.db.DB}).Add(l.ctx, shield.TempRule{Title: "Known hole in the basket", Attack: shield.CatSQLi, Path: "/basket", Mode: shield.ModeBlock})
			l.must(err)
			app := l.mode(shield.LayerApp)
			var r *validate.Revert
			for i := range 5 {
				code, ev := l.ordinary(tc.path)
				if code != http.StatusForbidden || ev == "" {
					t.Fatalf("visit %d should be stopped and recorded: %d %q", i, code, ev)
				}
				if _, r, err = l.e.MarkWrong(l.ctx, ev, ""); err != nil {
					t.Fatal(err)
				}
				if (r != nil) != (i == 4) {
					t.Fatalf("mark %d: %+v", i, r)
				}
			}
			if code, ev := l.ordinary(tc.path); code != http.StatusNotFound || ev == "" {
				t.Errorf("after the return the visitor must get through and be recorded: %d %q", code, ev)
			}
			if code, _ := l.ordinary("/basket?id=1%27%20OR%20%271%27=%271%20--"); code != http.StatusForbidden {
				t.Errorf("the rule for a known hole had no wrong alarm and must go on blocking: %d", code)
			}
			if !strings.Contains(r.Note, `go on blocking, because no wrong alarm came from them`) || !strings.Contains(r.Note, "Known hole in the basket") {
				t.Errorf("people should read what still blocks: %q", r.Note)
			}
			if !strings.Contains(r.Note, "only record now too") {
				t.Errorf("people should read what changed with the layer: %q", r.Note)
			}
			if now := l.mode(shield.LayerApp); now != app {
				t.Errorf("the library inside the app had no wrong alarm and went from %s to %s", app, now)
			}
			if len(l.tells) != 1 || !strings.Contains(l.tells[0].Summary, "Known hole in the basket") {
				t.Errorf("alert: %+v", l.tells)
			}
		})
	}
}

// Marks sent at the same moment cannot take blocking away without the
// person's yes, and one return is told once.
func TestREQ_IRD006_ManyMarksAtOnce(t *testing.T) {
	l := newLab(t)
	l.set(shield.LayerEdge, shield.ModeBlock)
	var refs []string
	for range 24 {
		refs = append(refs, l.blocked(shield.SourceProxy))
	}
	var wg sync.WaitGroup
	var asked atomic.Int64
	for _, ref := range refs {
		wg.Go(func() {
			_, st, err := l.e.TryMarkWrong(l.ctx, ref, "")
			if err != nil {
				t.Error(err)
			}
			if st != nil {
				asked.Add(1)
			}
		})
	}
	wg.Wait()
	l.must(l.e.CheckLimits(l.ctx))
	if m := l.mode(shield.LayerEdge); m != shield.ModeBlock || asked.Load() != 20 {
		t.Fatalf("four marks fit under the limit of five, the other 20 need a yes: %d asked, the layer is %s", asked.Load(), m)
	}
	for _, ref := range refs[:8] {
		wg.Go(func() {
			if _, _, err := l.e.MarkWrong(l.ctx, ref, ""); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if err := l.e.CheckLimits(l.ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	rs, err := l.e.Reverts(l.ctx, shield.LayerEdge, 10)
	l.must(err)
	if l.mode(shield.LayerEdge) != shield.ModeMonitor || len(rs) != 1 || len(l.tells) != 1 {
		t.Errorf("want one return and one alert, got %d and %d", len(rs), len(l.tells))
	}
}

// Marks collected while a layer only records must not switch blocking off
// again as soon as a person switches it on.
func TestREQ_IRD006_MarksCollectedBeforehandDoNotCount(t *testing.T) {
	l := newLab(t)
	l.set(shield.LayerEdge, shield.ModeMonitor)
	for range 9 {
		e, err := l.events.Insert(l.ctx, shield.Event{Source: shield.SourceProxy, Category: shield.CatSQLi, RuleID: "sqli.comment", Title: "x", Severity: core.SevHigh, Action: shield.ActionLogged, Mode: shield.ModeMonitor, Path: "/search"})
		l.must(err)
		if _, st, err := l.e.TryMarkWrong(l.ctx, e.UID, ""); err != nil || st != nil {
			t.Fatalf("nothing blocks, so nothing has to be confirmed: %+v %v", st, err)
		}
	}
	if s := l.standing(shield.LayerEdge); s.Wrong != 9 || s.Over {
		t.Errorf("the marks are shown and change nothing: %+v", s)
	}
	l.set(shield.LayerEdge, shield.ModeBlock)
	l.must(l.e.CheckLimits(l.ctx))
	if m := l.mode(shield.LayerEdge); m != shield.ModeBlock {
		t.Errorf("the person's choice must hold, the layer is %s", m)
	}
	if s := l.standing(shield.LayerEdge); s.Wrong != 0 {
		t.Errorf("the count starts when the layer blocks: %+v", s)
	}
}

// A step that Guard simply let through was no alarm.
func TestREQ_IRD006_OnlyAnAlarmCanBeWrong(t *testing.T) {
	l := newLab(t)
	l.set(shield.LayerAgents, shield.ModeBlock)
	if _, err := l.db.ExecContext(l.ctx, `INSERT INTO guard_sessions(id, agent, started_at, head_hash) VALUES('ses_x','coder','2026-12-25T00:00:00Z','')`); err != nil {
		t.Fatal(err)
	}
	for seq, d := range []string{"allow", "deny"} {
		if _, err := l.db.ExecContext(l.ctx, `INSERT INTO guard_records(session_id, seq, kind, ts, decision, prev_hash, hash) VALUES('ses_x', ?, 'call', ?, ?, '', '')`, seq+1, time.Now().UTC().Format(time.RFC3339Nano), d); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := l.e.MarkWrong(l.ctx, "ses_x/1", ""); core.CodeOf(err) != core.ExitUsage {
		t.Errorf("an allowed step: %v", err)
	}
	if id, _, err := l.e.MarkWrong(l.ctx, "ses_x/2", ""); err != nil || id != shield.LayerAgents {
		t.Errorf("a refused step: %s %v", id, err)
	}
}

// Alerts of this package go through the real alert queue. A channel that was
// added with the usual choice has to hear that protection stopped blocking,
// and every channel hears it once.
func TestREQ_IRD006_TheReturnIsToldToEveryChannel(t *testing.T) {
	l := newLab(t)
	t.Setenv("LAB_ALERT_SECRET", "whsec_"+strings.Repeat("bGFi", 11))
	center := &notify.Center{Channels: &notify.ChannelStore{DB: l.db}}
	for id, cats := range map[string][]notify.Category{"usual": nil, "protection only": {notify.CatProtection}, "all": {notify.CatProtection, notify.CatAttacks, notify.CatJobs}, "budget only": {notify.CatBudget}} {
		c, err := center.Channels.Save(l.ctx, notify.Channel{Kind: notify.KindWebhook, ID: strings.ReplaceAll(id, " ", "-"), Enabled: true, Categories: cats,
			Settings: notify.ChannelSettings{URL: "http://127.0.0.1:9/alerts", Env: map[string]string{"secret": "LAB_ALERT_SECRET"}}}, nil, "tester")
		if err != nil {
			t.Fatal(err)
		}
		if len(cats) == 0 && slices.Contains(c.Categories, notify.CatProtection) {
			t.Log("new channels get protection changes now, so the second offer is not needed any more")
		}
	}
	tell := ToPeople(center.Publish)
	for key, want := range map[string]int{"wrong-alarms:edge:1": 3, "protection-schedule:s:2026-12-25": 3, "protection-scheduled-test:t": 3, "protection-test:t": 2} {
		for range 2 {
			l.must(tell(l.ctx, key, notify.Event{ID: "x", Type: notify.EventControlUnhealthy, Severity: core.SevHigh, Time: time.Now(), Title: "In front of your app now only records"}))
		}
		var n int
		l.must(l.db.QueryRowContext(l.ctx, `SELECT COUNT(*) FROM notify_queue WHERE key = ?`, key).Scan(&n))
		if n != want {
			t.Errorf("%s: %d channels were told, want %d", key, n, want)
		}
	}
}
