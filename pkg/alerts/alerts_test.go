// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package alerts

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/incident"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/ti"
	"github.com/codefreex/kestiro/pkg/watchers"
)

func hold(what string) approvals.Request {
	return approvals.Request{Source: "guard", Kind: "tool_call", What: what, Target: "orders database (production)", Who: "support-bot",
		Undo: "Yes, from Recovery", Timeout: 20 * time.Minute, Data: map[string]any{"severity": "high"}}
}

// mailText is the readable part of a mail, whatever its encoding.
func mailText(g got) string {
	out := g.body
	for _, part := range strings.Split(g.body, "\r\n\r\n") {
		clean := strings.ReplaceAll(strings.ReplaceAll(part, "\r\n", ""), "\n", "")
		if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.Split(clean, "--")[0])); err == nil && len(b) > 20 {
			out += "\n" + string(b)
		}
	}
	return strings.ReplaceAll(out, "=\r\n", "")
}

func (w *world) text(g got) string {
	if g.place == "email" {
		return mailText(g)
	}
	var v any
	if json.Unmarshal([]byte(g.body), &v) == nil {
		var b strings.Builder
		var walk func(any)
		walk = func(x any) {
			switch x := x.(type) {
			case map[string]any:
				for _, k := range x {
					walk(k)
				}
			case []any:
				for _, k := range x {
					walk(k)
				}
			case string:
				b.WriteString(x + "\n")
			}
		}
		walk(v)
		return b.String()
	}
	return g.body
}

// MON-012: an action that Guard holds reaches every channel at once, again
// before the time runs out, and once more when nobody answered.
func TestREQ_MON012_HeldActionReachesEveryChannelWithReminderAndTimeout(t *testing.T) {
	w := newWorld(t)
	w.everywhere()
	w.settings(func(s *notify.Settings) { s.ReminderMinutes = 5 })
	if err := ConsoleAt(w.ctx, w.ch, "http://localhost:7621/?token=never-this", w.clk.now()); err != nil {
		t.Fatal(err)
	}
	const secret = "AKIAIOSFODNN7EXAMPLE"
	req := hold("Delete 1,204 orders older than 2020 with key " + secret + " and password=hunter2hunter2")
	r, err := w.appr.Request(w.ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if n := w.step(); n != 1 {
		t.Fatalf("%d open", n)
	}
	for _, place := range everyPlace {
		l := w.p.of(place)
		if len(l) != 1 {
			t.Fatalf("%s got %d messages", place, len(l))
		}
		text := w.text(l[0])
		for _, want := range []string{"Delete 1,204 orders"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s does not say %q: %s", place, want, text)
			}
		}
		if place != "desktop" {
			for _, want := range []string{"support-bot", "http://localhost:7621/approvals/" + r.ID, "20 minutes"} {
				if !strings.Contains(text, want) && !(place == "webhook" && want == "20 minutes") {
					t.Errorf("%s does not say %q: %s", place, want, text)
				}
			}
		}
		if strings.Contains(l[0].body, secret) || strings.Contains(text, "hunter2") || strings.Contains(text, "never-this") {
			t.Errorf("%s was sent a secret: %s", place, text)
		}
	}
	// The webhook says when the time ends, for the program that reads it.
	if !strings.Contains(w.p.of("webhook")[0].body, r.ExpiresAt.Format("2006-01-02T15:04")) {
		t.Errorf("webhook: %s", w.p.of("webhook")[0].body)
	}
	// Looking again sends nothing twice.
	w.step()
	if n := len(w.p.all()); n != len(everyPlace) {
		t.Fatalf("%d messages after a second look", n)
	}

	w.p.clear()
	w.clk.add(15*time.Minute + time.Second)
	w.step()
	for _, place := range everyPlace {
		l := w.p.of(place)
		if len(l) != 1 || !strings.Contains(w.text(l[0]), "Reminder, 5 minutes left") {
			t.Fatalf("reminder on %s: %+v", place, l)
		}
	}

	w.p.clear()
	w.clk.add(5 * time.Minute)
	if n := w.step(); n != 0 {
		t.Fatalf("%d still open", n)
	}
	for _, place := range everyPlace {
		l := w.p.of(place)
		if len(l) == 0 || !strings.Contains(w.text(l[len(l)-1]), "Timed out, denied") && place != "pagerduty" && place != "slackapi" {
			t.Fatalf("end on %s: %+v", place, l)
		}
	}
	if pd := w.p.of("pagerduty"); !strings.Contains(pd[len(pd)-1].body, `"resolve"`) {
		t.Fatalf("the page was not closed: %+v", pd)
	}
	// The Slack app takes the buttons off the messages it sent and says how
	// it ended.
	updates := 0
	for _, g := range w.p.of("slackapi") {
		if strings.HasSuffix(g.path, "/chat.update") {
			updates++
			if strings.Contains(g.body, notify.SlackApprove) {
				t.Errorf("a timed-out request can still be approved: %s", g.body)
			}
		}
	}
	if updates != 2 {
		t.Errorf("%d Slack messages were changed, want the alert and the reminder", updates)
	}
	if got, _ := w.appr.Get(w.ctx, r.ID); got.Status != approvals.StatusExpired {
		t.Fatalf("status %s", got.Status)
	}
}

// CON-002: the signature is checked with the reference library of the
// Standard Webhooks project, and a changed body or an old message fails.
func TestREQ_CON002_ReferenceLibraryVerifiesTheWebhook(t *testing.T) {
	w := newWorld(t)
	w.everywhere()
	if _, err := w.appr.Request(w.ctx, hold("Send 1,500 mails")); err != nil {
		t.Fatal(err)
	}
	w.step()
	for _, place := range []string{"slack", "email", "webhook"} {
		if len(w.p.of(place)) != 1 {
			t.Fatalf("%s got nothing", place)
		}
	}
	g := w.p.of("webhook")[0]
	ref, err := standardwebhooks.NewWebhook(hookSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.Verify([]byte(g.body), g.header); err != nil {
		t.Fatalf("the reference library refused the webhook: %v (%v)", err, g.header)
	}
	if err := ref.Verify([]byte(strings.Replace(g.body, "1,500", "9,500", 1)), g.header); err == nil {
		t.Fatal("a changed body passed")
	}
	other, _ := standardwebhooks.NewWebhook("whsec_" + base64.StdEncoding.EncodeToString([]byte("another secret of 24 byte")))
	if err := other.Verify([]byte(g.body), g.header); err == nil {
		t.Fatal("another secret passed")
	}
	old := g.header.Clone()
	old.Set("webhook-timestamp", fmt.Sprint(time.Now().Add(-time.Hour).Unix()))
	if err := ref.Verify([]byte(g.body), old); err == nil {
		t.Fatal("a changed time passed")
	}
}

// Everyone who may approve is told by name: their address is on the mail and
// their Slack name in the message. Somebody who may not approve is left out.
func TestREQ_MON012_EveryoneWhoMayApproveIsTold(t *testing.T) {
	w := newWorld(t)
	w.everywhere()
	for _, p := range []approvals.Person{
		{Name: "ana", Email: "ana@example.com", SlackTeam: "T0001", SlackUser: "U0ANA0001", Roles: []string{"dba"}},
		{Name: "ben", Email: "ben@example.com", SlackTeam: "T0001", SlackUser: "U0BEN0001", Roles: []string{"finance"}},
	} {
		if _, err := w.appr.SavePerson(w.ctx, p, "pat"); err != nil {
			t.Fatal(err)
		}
	}
	req := hold("Drop the old index")
	req.Approvers = []string{"role:dba"}
	if _, err := w.appr.Request(w.ctx, req); err != nil {
		t.Fatal(err)
	}
	w.step()
	mail := w.p.of("email")
	if len(mail) != 1 || !slices.Contains(mail[0].to, "ana@example.com") || !slices.Contains(mail[0].to, "security@example.com") || slices.Contains(mail[0].to, "ben@example.com") {
		t.Fatalf("mail went to %+v", mail)
	}
	if s := w.p.of("slackapi")[0].body; !strings.Contains(s, "U0ANA0001") || strings.Contains(s, "U0BEN0001") {
		t.Fatalf("Slack names: %s", s)
	}
}

func TestREQ_MON012_QuietHoursGroupingAndChoices(t *testing.T) {
	w := newWorld(t)
	w.clk.t = time.Date(2026, 12, 24, 23, 0, 0, 0, time.UTC)
	u := w.p.http.URL
	w.channel(notify.Channel{Kind: notify.KindTeams}, map[string]string{"url": u + "/teams/x"})
	w.channel(notify.Channel{Kind: notify.KindDiscord, Categories: []notify.Category{notify.CatBudget}, IgnoreQuiet: true}, map[string]string{"url": u + "/discord/x"})
	w.settings(func(s *notify.Settings) {
		s.Quiet = notify.Quiet{Enabled: true, From: "22:00", To: "07:00", Zone: "UTC"}
	})
	c := w.hub.Center()
	for i := 0; i < 30; i++ {
		if _, err := c.Publish(w.ctx, fmt.Sprintf("f%d", i), notify.Event{Type: notify.EventFindingCreated, Title: fmt.Sprintf("New: problem %d", i), Severity: core.SevHigh}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Publish(w.ctx, "b", notify.Event{Type: notify.EventBudgetWarning, Title: "80% of the month is used", Severity: core.SevMedium}); err != nil {
		t.Fatal(err)
	}
	w.clk.add(2 * time.Minute)
	w.step()
	if n := len(w.p.of("teams")); n != 0 {
		t.Fatalf("%d messages in quiet hours", n)
	}
	if l := w.p.of("discord"); len(l) != 1 || !strings.Contains(l[0].body, "80% of the month") || strings.Contains(l[0].body, "problem") {
		t.Fatalf("Discord takes only budgets, at any time: %+v", l)
	}
	// A held action does not wait for the morning: its time would run out.
	if _, err := w.appr.Request(w.ctx, hold("Refund 40 euros")); err != nil {
		t.Fatal(err)
	}
	w.step()
	if l := w.p.of("teams"); len(l) != 1 || !strings.Contains(l[0].body, "Refund 40 euros") {
		t.Fatalf("held action at night: %+v", l)
	}
	w.p.clear()
	w.clk.t = time.Date(2026, 12, 25, 7, 0, 1, 0, time.UTC)
	w.step()
	l := w.p.of("teams")
	mornings := 0
	for _, g := range l {
		if strings.Contains(g.body, "problem 0") {
			mornings++
		}
	}
	if mornings != 1 || len(l) > 2 {
		t.Fatalf("30 findings came as %d messages in the morning", len(l))
	}
}

func TestREQ_MON012_AChannelThatIsDownGetsTheAlertLater(t *testing.T) {
	w := newWorld(t)
	w.channel(notify.Channel{Kind: notify.KindWebhook, Settings: notify.ChannelSettings{URL: w.p.http.URL + "/hook"}}, map[string]string{"secret": hookSecret})
	w.p.mu.Lock()
	w.p.down = true
	w.p.mu.Unlock()
	if _, err := w.hub.Center().Publish(w.ctx, "x", notify.Event{Type: notify.EventIncidentOpened, Title: "Incident INC-1 opened", Severity: core.SevHigh, Urgent: true}); err != nil {
		t.Fatal(err)
	}
	w.step()
	if n, next, err := w.hub.Center().Waiting(w.ctx); err != nil || n != 1 || !next.After(w.clk.now()) {
		t.Fatalf("waiting %d until %v: %v", n, next, err)
	}
	w.p.mu.Lock()
	w.p.down = false
	w.p.mu.Unlock()
	w.clk.add(time.Minute)
	w.step()
	if l := w.p.of("webhook"); len(l) != 1 {
		t.Fatalf("got %d", len(l))
	}
	log, err := (&notify.DeliveryLog{DB: w.db.DB}).Recent(w.ctx, 10)
	if err != nil || len(log) != 2 || !log[0].OK && !log[1].OK {
		t.Fatalf("history %+v %v", log, err)
	}
}

// A place that takes the message and never answers may not hold up the others:
// a held action has only minutes to be answered.
func TestREQ_MON012_AChannelThatHangsHoldsUpNobody(t *testing.T) {
	w := newWorld(t)
	free := make(chan struct{})
	var once sync.Once
	reached := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		once.Do(func() { close(reached) })
		<-free
	}))
	t.Cleanup(slow.Close)
	w.channel(notify.Channel{Kind: notify.KindWebhook, Settings: notify.ChannelSettings{URL: slow.URL + "/hook"}}, map[string]string{"secret": hookSecret})
	w.channel(notify.Channel{Kind: notify.KindTeams}, map[string]string{"url": w.p.http.URL + "/teams/workflows/x"})
	ctx, stop := context.WithCancel(w.ctx)
	ended := make(chan error, 1)
	go func() { ended <- w.hub.Run(ctx) }()
	t.Cleanup(func() {
		close(free)
		stop()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	})
	if _, err := w.appr.Request(w.ctx, hold("Refund 40 euros")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reached:
	case <-time.After(20 * time.Second):
		t.Fatal("the slow place was never tried")
	}
	if _, err := w.appr.Request(w.ctx, hold("Refund 900 euros")); err != nil {
		t.Fatal(err)
	}
	asked := time.Now()
	for {
		n := 0
		for _, m := range w.p.of("teams") {
			if strings.Contains(m.body, "Refund 900 euros") {
				n++
			}
		}
		if n == 1 {
			break
		}
		if time.Since(asked) > 8*time.Second {
			t.Fatalf("nobody was told of the second action after %s", time.Since(asked))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

const (
	lodashAdvisory = `[{"ghsa_id":"GHSA-35jh-r3h4-6jhm","cve_id":"CVE-2021-23337","summary":"Command Injection in lodash","severity":"high",
 "identifiers":[{"type":"GHSA","value":"GHSA-35jh-r3h4-6jhm"},{"type":"CVE","value":"CVE-2021-23337"}],"published_at":"2021-05-06T16:05:51Z","updated_at":"2024-03-02T00:00:00Z","withdrawn_at":null,
 "vulnerabilities":[{"package":{"ecosystem":"npm","name":"lodash"},"vulnerable_version_range":"< 4.17.21","first_patched_version":"4.17.21"}],
 "cvss":{"vector_string":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H","score":7.2},"cwes":[{"cwe_id":"CWE-94","name":"Code Injection"}]}]`
	lodashExploited = `{"catalogVersion":"2026.12.24","vulnerabilities":[{"cveID":"CVE-2021-23337","vendorProject":"lodash","product":"lodash","vulnerabilityName":"lodash command injection",
 "dateAdded":"2026-12-24","shortDescription":"Seeded test entry.","requiredAction":"Upgrade.","dueDate":"2027-01-10","knownRansomwareCampaignUse":"Unknown"}]}`
)

func (w *world) ingest(source, data string) {
	w.t.Helper()
	f, err := ti.ParseFeed(source, []byte(data))
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := ti.Open(w.db).Ingest(w.ctx, f); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) project() (*findings.Store, *findings.Project) {
	w.t.Helper()
	root := filepath.Join(w.dir, "shop")
	if err := os.MkdirAll(root, 0o700); err != nil {
		w.t.Fatal(err)
	}
	lock := `{"name":"shop","lockfileVersion":3,"packages":{"":{"name":"shop","dependencies":{"lodash":"^4.17.0"}},"node_modules/lodash":{"version":"4.17.20"}}}`
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(lock), 0o600); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"name":"shop","dependencies":{"lodash":"^4.17.0"}}`), 0o600); err != nil {
		w.t.Fatal(err)
	}
	fs := findings.New(w.db, findings.Options{})
	p, err := fs.EnsureProject(w.ctx, root, "shop")
	if err != nil {
		w.t.Fatal(err)
	}
	return fs, p
}

// TI-007: an entry on the list of exploited flaws reaches people as urgent
// within five minutes, on its own, while Kestiro runs.
func TestREQ_TI007_ExploitedAdvisoryReachesPeopleWithinFiveMinutes(t *testing.T) {
	w := newWorld(t)
	w.everywhere()
	fs, p := w.project()
	w.hub.Advisories = &AdvisoryWatch{DB: w.db, Findings: fs, Now: w.clk.now, Logf: t.Logf}
	w.ingest(ti.SourceGHSA, lodashAdvisory)
	look := func() {
		w.step()
		w.hub.Advisories.Wait()
		w.step()
	}
	look()
	w.clk.add(2 * time.Minute)
	look()
	w.p.clear()

	signal := w.clk.now()
	w.ingest(ti.SourceKEV, lodashExploited)
	var at time.Time
	for w.clk.now().Sub(signal) < 5*time.Minute && at.IsZero() {
		w.clk.add(30 * time.Second)
		look()
		if len(w.p.of("slack")) > 0 {
			at = w.clk.now()
		}
	}
	if at.IsZero() {
		t.Fatal("nobody was told within five minutes")
	}
	for _, place := range everyPlace {
		l := w.p.of(place)
		if len(l) == 0 || !strings.Contains(w.text(l[0]), "Act now") {
			t.Fatalf("%s: %+v", place, l)
		}
	}
	// There is a finding to open, raised to critical.
	list, err := fs.List(w.ctx, findings.Filter{ProjectID: p.ID})
	if err != nil || len(list) != 1 || list[0].Severity != core.SevCritical {
		t.Fatalf("finding %+v %v", list, err)
	}
	// The job that waits for this has its signal.
	var kind, project string
	if err := w.db.QueryRowContext(w.ctx, `SELECT kind, project_id FROM scheduled_job_signals WHERE kind=?`, watchers.TriggerAdvisoryExploited).Scan(&kind, &project); err != nil || project != p.ID {
		t.Fatalf("signal %q for %q: %v", kind, project, err)
	}
	t.Logf("told %s after the entry", at.Sub(signal))
}

// Everything people asked to hear about arrives, each once.
func TestREQ_MON012_EveryKindOfNewsArrives(t *testing.T) {
	w := newWorld(t)
	w.channel(notify.Channel{Kind: notify.KindWebhook, Settings: notify.ChannelSettings{URL: w.p.http.URL + "/hook"}}, map[string]string{"secret": hookSecret})
	if err := w.hub.Prime(w.ctx); err != nil {
		t.Fatal(err)
	}
	fs, p := w.project()
	now := w.clk.now().Format(time.RFC3339Nano)

	// A serious finding, and one that is only a lead.
	sc, err := fs.StartScan(w.ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Ingest(w.ctx, p.ID, sc.ID, []findings.Input{
		{Finding: core.Finding{Kind: "code", RuleID: "r1", Title: "SQL injection in login", Severity: core.SevCritical, Label: core.LabelLikely, Location: core.Location{File: "a.js", StartLine: 3}}},
		{Finding: core.Finding{Kind: "code", RuleID: "r2", Title: "Maybe something", Severity: core.SevHigh, Label: core.LabelLead, Location: core.Location{File: "b.js", StartLine: 4}}},
		{Finding: core.Finding{Kind: "code", RuleID: "r3", Title: "Small thing", Severity: core.SevLow, Label: core.LabelLikely, Location: core.Location{File: "c.js", StartLine: 5}}},
	}, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	// Forty blocked requests of one attack, a bot and a request that passed.
	for i := 0; i < 40; i++ {
		w.exec(`INSERT INTO shield_events(uid,at,source,category,rule_id,title,severity,action,host,path,client_ip) VALUES(?,?,'proxy','sqli','r','SQL injection','high','blocked','shop.example','/login',?)`,
			fmt.Sprintf("e%d", i), now, fmt.Sprintf("203.0.113.%d", i%5))
	}
	w.exec(`INSERT INTO shield_events(uid,at,source,category,rule_id,title,severity,action) VALUES('b1',?,'proxy','bot','r','Bot','low','blocked')`, now)
	w.exec(`INSERT INTO shield_events(uid,at,source,category,rule_id,title,severity,action) VALUES('m1',?,'proxy','xss','r','Script','high','monitored')`, now)
	// A tripwire, an incident, an emergency stop, a budget and a recovery.
	w.exec(`INSERT INTO canaries(id,kind,name,beacon,created_at) VALUES('c1','aws_key','Old deploy key','b',?)`, now)
	w.exec(`INSERT INTO canary_triggers(canary_id,at,source,how,client_ip) VALUES('c1',?,'cloudtrail','The key was used.','198.51.100.7')`, now)
	inc := incident.New(w.db)
	inc.Now = w.clk.now
	opened, err := inc.Open(w.ctx, incident.OpenRequest{Title: "Leaked key", Severity: core.SevCritical, Actor: "pat"})
	if err != nil {
		t.Fatal(err)
	}
	w.exec(`INSERT INTO guard_kill_audit(scope,target,action,reason,actor,at,prev_hash,hash) VALUES('global','*','stop','Something is off','pat',?,'','')`, now)
	led := budget.New(w.db, budget.Limits{PerMonthUSD: 10}, budget.WithClock(w.clk.now))
	for _, usd := range []float64{8.5, 1.5} {
		if _, err := led.Record(w.ctx, budget.Charge{Scope: budget.Scope{JobID: "j" + fmt.Sprint(usd)}, CostUSD: usd, PriceKnown: true}); err != nil {
			t.Fatal(err)
		}
	}
	w.exec(`INSERT INTO rewind_store_recoveries(id,source,sessions,status,digest,plan_sealed,steps_sealed,reasons,created_at,updated_at) VALUES('rec1','orders','[]','failed','d','p','s','["The copy does not open"]',?,?)`, now, now)

	w.step()
	w.step()
	text := ""
	count := map[string]int{}
	for _, g := range w.p.of("webhook") {
		var m struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal([]byte(g.body), &m)
		count[m.Type]++
		text += w.text(g) + "\n"
	}
	want := map[string]int{notify.EventFindingCreated: 1, notify.EventShieldAttackBlocked: 1, notify.EventCanaryTriggered: 1, notify.EventIncidentOpened: 1,
		notify.EventGuardKillSwitch: 1, notify.EventBudgetWarning: 1, notify.EventBudgetReached: 1, notify.EventRestoreFailed: 1}
	for k, n := range want {
		if count[k] != n {
			t.Errorf("%s: %d messages, want %d", k, count[k], n)
		}
	}
	for _, s := range []string{"SQL injection in login", "40 attacks blocked", "Tripwire touched: Old deploy key", "Leaked key", "All agents stopped by pat", "85% of", "Limit reached", "Recovery of orders failed"} {
		if !strings.Contains(text, s) {
			t.Errorf("nobody was told %q in:\n%s", s, text)
		}
	}
	for _, s := range []string{"Maybe something", "Small thing", "Bot\n"} {
		if strings.Contains(text, s) {
			t.Errorf("people were bothered with %q", s)
		}
	}
	// The scheduled jobs that wait for an incident and a failed restore can
	// start.
	for kind, id := range map[string]string{watchers.TriggerIncident: opened.ID, watchers.TriggerRestoreFailed: "rec1"} {
		var src string
		if err := w.db.QueryRowContext(w.ctx, `SELECT source_id FROM scheduled_job_signals WHERE kind=?`, kind).Scan(&src); err != nil || src != id {
			t.Errorf("%s: %q %v", kind, src, err)
		}
	}
	n := len(w.p.all())
	w.clk.add(time.Minute)
	w.step()
	if len(w.p.all()) != n {
		t.Fatal("something was told twice")
	}
	// More of the same attack waits for a quarter of an hour.
	w.exec(`INSERT INTO shield_events(uid,at,source,category,rule_id,title,severity,action) VALUES('e99',?,'proxy','sqli','r','SQL injection','high','blocked')`, w.clk.now().Format(time.RFC3339Nano))
	w.step()
	if len(w.p.all()) != n {
		t.Fatal("an attacker can flood the channel")
	}
	w.clk.add(15 * time.Minute)
	w.step()
	if len(w.p.all()) != n+1 {
		t.Fatalf("%d messages, want one more", len(w.p.all())-n)
	}
}

func TestREQ_UIP061_HeldActionAndDueDateGiveTheirSignal(t *testing.T) {
	w := newWorld(t)
	fs, p := w.project()
	w.step()
	r, err := w.appr.Request(w.ctx, hold("Refund 900 euros"))
	if err != nil {
		t.Fatal(err)
	}
	own := hold("Open a pull request")
	own.Who = watchers.AgentID("sj_1")
	if _, err := w.appr.Request(w.ctx, own); err != nil {
		t.Fatal(err)
	}
	// What the thread of a job asks for through a connector carries the name
	// of Kestiro's own agent. It must not start the job again.
	own = hold("Comment on a pull request")
	own.Who = missions.AgentName
	if _, err := w.appr.Request(w.ctx, own); err != nil {
		t.Fatal(err)
	}
	sc, err := fs.StartScan(w.ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Ingest(w.ctx, p.ID, sc.ID, []findings.Input{
		{Finding: core.Finding{Kind: "code", RuleID: "r1", Title: "Old problem", Severity: core.SevCritical, Label: core.LabelLikely, Location: core.Location{File: "a.js", StartLine: 3}}},
		{Finding: core.Finding{Kind: "code", RuleID: "r2", Title: "Very old problem", Severity: core.SevCritical, Label: core.LabelLikely, Location: core.Location{File: "b.js", StartLine: 3}}},
		{Finding: core.Finding{Kind: "code", RuleID: "r3", Title: "New problem", Severity: core.SevCritical, Label: core.LabelLikely, Location: core.Location{File: "c.js", StartLine: 3}}},
	}, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	// Seven days are allowed; 80% of that is 5.6 days.
	w.exec(`UPDATE findings SET first_seen=? WHERE title='Old problem'`, w.clk.now().Add(-6*24*time.Hour).Format(time.RFC3339Nano))
	w.exec(`UPDATE findings SET first_seen=? WHERE title='Very old problem'`, w.clk.now().Add(-90*24*time.Hour).Format(time.RFC3339Nano))
	w.clk.add(dueEvery)
	w.step()
	rows, err := w.db.QueryContext(w.ctx, `SELECT kind,source_id,project_id,detail FROM scheduled_job_signals ORDER BY kind`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var list []string
	for rows.Next() {
		var k, s, pr, d string
		if err := rows.Scan(&k, &s, &pr, &d); err != nil {
			t.Fatal(err)
		}
		list = append(list, k)
		switch k {
		case watchers.TriggerGuardHold:
			if s != r.ID || !strings.Contains(d, "Refund 900 euros") {
				t.Errorf("held action: %s %s", s, d)
			}
		case watchers.TriggerDueSoon:
			if pr != p.ID || !strings.Contains(d, "Old problem") || strings.Contains(d, "Very old") {
				t.Errorf("due soon: %s %s", pr, d)
			}
		}
	}
	if len(list) != 2 {
		t.Fatalf("signals %v", list)
	}
}

// A person who adds the first channel does not get the past as a flood.
func TestFirstChannelStartsAtThePresent(t *testing.T) {
	w := newWorld(t)
	inc := incident.New(w.db)
	inc.Now = w.clk.now
	if _, err := inc.Open(w.ctx, incident.OpenRequest{Title: "Last hour", Actor: "pat"}); err != nil {
		t.Fatal(err)
	}
	w.clk.add(time.Hour)
	w.channel(notify.Channel{Kind: notify.KindDesktop}, nil)
	if err := w.hub.Prime(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.step()
	if n := len(w.p.all()); n != 0 {
		t.Fatalf("%d old alerts", n)
	}
	if _, err := inc.Open(w.ctx, incident.OpenRequest{Title: "Just now", Actor: "pat"}); err != nil {
		t.Fatal(err)
	}
	w.step()
	if l := w.p.of("desktop"); len(l) != 1 || !strings.Contains(l[0].body, "Just now") {
		t.Fatalf("%+v", l)
	}
}

func TestOnlyOneHubSends(t *testing.T) {
	w := newWorld(t)
	w.channel(notify.Channel{Kind: notify.KindDesktop}, nil)
	other := &Hub{DB: w.db, Channels: w.channels(), Approvals: w.appr, Now: w.clk.now}
	other.init()
	w.hub.init()
	a, err1 := w.hub.lease(w.ctx)
	b, err2 := other.lease(w.ctx)
	if err1 != nil || err2 != nil || !a || b {
		t.Fatalf("leases %v %v (%v %v)", a, b, err1, err2)
	}
	if !WorkerAlive(w.ctx, w.ch, w.clk.now()) {
		t.Fatal("the worker does not count as alive")
	}
	w.clk.add(leaseTTL + time.Second)
	if WorkerAlive(w.ctx, w.ch, w.clk.now()) {
		t.Fatal("a worker that ended counts as alive")
	}
	if b, _ := other.lease(w.ctx); !b {
		t.Fatal("nobody took over")
	}
}

// A hook or a gateway leaves the alert and goes on: it starts one helper,
// and none when a console already sends.
func TestREQ_MON012_AShortProgramStartsOneHelper(t *testing.T) {
	w := newWorld(t)
	w.channel(notify.Channel{Kind: notify.KindDesktop}, nil)
	var started [][]string
	tell := &Teller{Hub: w.hub, Home: w.dir, Exe: "/usr/local/bin/kestiro", Args: []string{"--config", "c.yaml"},
		started: func(cmd *exec.Cmd) error { started = append(started, cmd.Args); return nil }}
	svc := approvals.New(w.db, approvals.Options{Now: w.clk.now, Notifiers: []approvals.Notifier{tell}})
	for i := 0; i < 5; i++ {
		if _, err := svc.Request(w.ctx, hold(fmt.Sprintf("Action %d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if len(started) != 1 || strings.Join(started[0][1:], " ") != "--config c.yaml alerts run --until-idle" {
		t.Fatalf("started %v", started)
	}
	w.clk.add(startAgain + time.Second)
	w.hub.init()
	if ok, err := w.hub.lease(w.ctx); !ok || err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Request(w.ctx, hold("One more")); err != nil {
		t.Fatal(err)
	}
	if len(started) != 1 {
		t.Fatal("a helper was started while another program sends")
	}
	// Nothing to send, nothing to start.
	w.hub.release()
	if err := w.ch.Remove(w.ctx, "desktop"); err != nil {
		t.Fatal(err)
	}
	w.clk.add(time.Minute)
	if err := tell.Wake(w.ctx); err != nil || len(started) != 1 {
		t.Fatalf("started %v %v", started, err)
	}
	// A build that cannot start itself sends in place.
	w.channel(notify.Channel{Kind: notify.KindDesktop}, nil)
	w.p.clear()
	here := &Teller{Hub: w.hub, Home: w.dir, Exe: ""}
	if n, err := here.Tell(w.ctx, "k", notify.Event{Type: notify.EventIncidentOpened, Title: "Incident INC-9 opened", Severity: core.SevHigh, Urgent: true}); err != nil || n != 1 || len(w.p.of("desktop")) != 1 {
		t.Fatalf("%d %v %+v", n, err, w.p.all())
	}
}

func TestOfflineOnlyShowsNotificationsOnThisComputer(t *testing.T) {
	w := newWorld(t)
	w.everywhere()
	w.ch.Offline = true
	if _, err := w.appr.Request(w.ctx, hold("Delete a file")); err != nil {
		t.Fatal(err)
	}
	w.step()
	if all := w.p.all(); len(all) != 1 || all[0].place != "desktop" {
		t.Fatalf("offline: %+v", all)
	}
}

func TestSecretsOfChannelsAreNotInTheDatabase(t *testing.T) {
	w := newWorld(t)
	w.everywhere()
	if _, err := w.appr.Request(w.ctx, hold("Delete a file")); err != nil {
		t.Fatal(err)
	}
	w.step()
	if _, err := w.db.ExecContext(w.ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(w.dir, "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"xoxb-test-bot", testKey, strings.TrimPrefix(hookSecret, "whsec_"), "/slack/services/T0/B0/hook", "/teams/workflows/x"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("%q is in the database", s)
		}
	}
}

// How far the news was read is written down now and then, so that an open
// console does not disturb the writes of a scan. A program that takes over
// from an old note repeats nothing.
func TestReadingTheNewsSeldomWrites(t *testing.T) {
	w := newWorld(t)
	w.everywhere()
	st, p := w.project()
	w.step()
	mark := func() string {
		t.Helper()
		v, _, err := w.hub.Channels.Mark(w.ctx, "tail:findings")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := mark()
	sc, err := st.StartScan(w.ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Ingest(w.ctx, p.ID, sc.ID, []findings.Input{
		{Finding: core.Finding{Kind: "code", RuleID: "r1", Title: "SQL injection in login", Severity: core.SevCritical, Label: core.LabelLikely, Location: core.Location{File: "a.js", StartLine: 3}}},
	}, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	w.step()
	if mark() != before {
		t.Fatal("the place was written down at once")
	}
	w.clk.add(2 * time.Minute)
	w.step()
	told := len(w.p.of("webhook"))
	if told == 0 {
		t.Fatal("nobody was told")
	}
	if mark() == before {
		t.Fatal("the place was never written down")
	}
	// Another program starts from the old note.
	if err := w.hub.Channels.SetMark(w.ctx, "tail:findings", before); err != nil {
		t.Fatal(err)
	}
	other := &Hub{DB: w.db, Channels: w.hub.Channels, Now: w.clk.now}
	for range 3 {
		if _, err := other.Step(w.ctx); err != nil {
			t.Fatal(err)
		}
		w.clk.add(2 * time.Minute)
	}
	if n := len(w.p.of("webhook")); n != told {
		t.Fatalf("%d messages, then %d", told, n)
	}
}

// Every link in an alert opens a page the console has.
func TestLinksOpenConsolePages(t *testing.T) {
	meta, err := os.ReadFile("../../web/console/src/app/routeMeta.ts")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("sources.go")
	if err != nil {
		t.Fatal(err)
	}
	links := regexp.MustCompile(`h\.page\(ctx, "/([a-z-]+)`).FindAllSubmatch(src, -1)
	if len(links) < 8 {
		t.Fatalf("%d links", len(links))
	}
	for _, l := range links {
		if !strings.Contains(string(meta), `path: "`+string(l[1])+`"`) {
			t.Errorf("the console has no page /%s", l[1])
		}
	}
}

// A Slack app whose key is refused says so on its channel, until it is changed.
func TestSlackThatCannotAnswerIsShown(t *testing.T) {
	w := newWorld(t)
	ch := w.channel(notify.Channel{Kind: notify.KindSlackApp, Settings: notify.ChannelSettings{SlackChannel: "#security", SlackAPI: w.p.http.URL + "/api"}},
		map[string]string{"bot_token": "xoxb-test-bot", "app_token": "xapp-test-app"})
	w.hub.Listen = func(context.Context, notify.Channel) error {
		return errors.New("Slack refused the token (invalid_auth)")
	}
	w.hub.init()
	w.hub.listen(w.ctx)
	<-w.hub.listens[ch.ID].done
	if got := ListenProblem(w.ctx, w.ch, ch); !strings.Contains(got, "Nobody can answer from Slack") || !strings.Contains(got, "invalid_auth") {
		t.Fatalf("problem = %q", got)
	}
	w.clk.add(time.Minute)
	ch, err := w.ch.Save(w.ctx, ch, map[string]string{"app_token": "xapp-test-new"}, "pat")
	if err != nil {
		t.Fatal(err)
	}
	if got := ListenProblem(w.ctx, w.ch, ch); got != "" {
		t.Fatalf("after a change: %q", got)
	}
}

// A due date that came close while this computer was off is told when it is
// on again, as long as the date has not passed.
func TestREQ_UIP061_ADueDateIsNotMissedOverTheWeekend(t *testing.T) {
	w := newWorld(t)
	fs, p := w.project()
	sc, err := fs.StartScan(w.ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Ingest(w.ctx, p.ID, sc.ID, []findings.Input{
		{Finding: core.Finding{Kind: "code", RuleID: "r1", Title: "Due today", Severity: core.SevHigh, Label: core.LabelLikely, Location: core.Location{File: "a.js", StartLine: 3}}},
		{Finding: core.Finding{Kind: "code", RuleID: "r2", Title: "Long late", Severity: core.SevHigh, Label: core.LabelLikely, Location: core.Location{File: "b.js", StartLine: 3}}},
	}, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	w.exec(`UPDATE findings SET first_seen=? WHERE title='Due today'`, w.clk.now().Add(-(30*24-3)*time.Hour).Format(time.RFC3339Nano))
	w.exec(`UPDATE findings SET first_seen=? WHERE title='Long late'`, w.clk.now().Add(-40*24*time.Hour).Format(time.RFC3339Nano))
	w.step()
	var n int
	var detail string
	if err := w.db.QueryRowContext(w.ctx, `SELECT COUNT(*), COALESCE(MAX(detail),'') FROM scheduled_job_signals WHERE kind=?`, watchers.TriggerDueSoon).Scan(&n, &detail); err != nil || n != 1 || !strings.Contains(detail, "Due today") {
		t.Fatalf("%d signals, %q, %v", n, detail, err)
	}
}
