// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/internal/protection"
	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/hooks"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/pkgfw"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/validate"
)

// lab is a small company on one computer: an app with the Kestiro proxy in
// front of it.
type lab struct {
	t        *testing.T
	ctx      context.Context
	db       *store.DB
	home     string
	userHome string
	e        *validate.Engine
	kill     *killswitch.Switch
	fnd      *findings.Store
	reg      *assets.Registry
	layers   protection.Store
	events   *shield.EventStore
	app      *httptest.Server
	requests atomic.Int64
	front    *httptest.Server
	eng      *shield.Engine
	tells    []notify.Event
	proof    atomic.Value // what the ownership file says
	offset   atomic.Int64 // moves the clock
	onEvent  func(shield.Event)
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t, ctx: t.Context(), home: t.TempDir(), userHome: t.TempDir()}
	t.Setenv("KESTIRO_HOME", l.home)
	db, err := store.Open(l.ctx, filepath.Join(l.home, "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	l.db = db
	gp, err := guard.DefaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	if l.kill, err = killswitch.Open(l.ctx, db, killswitch.Options{SignalPath: gp.KillSignal}); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(l.home, "keys")
	l.fnd = findings.New(db, findings.Options{})
	l.reg = assets.New(db)
	l.layers = protection.Store{DB: db.DB, Home: l.home, Actor: "tester"}
	l.events = &shield.EventStore{DB: db.DB}
	l.e, err = New(Setup{DB: db, Home: l.home, UserHome: l.userHome, Actor: "tester", Version: "test", Kill: l.kill, Findings: l.fnd, Registry: l.reg,
		Signer: func() (*evidence.Signer, error) { return evidence.LoadOrCreateSigner(keys) },
		Tell:   func(_ context.Context, _ string, e notify.Event) error { l.tells = append(l.tells, e); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	l.e.Wait = 1500 * time.Millisecond
	l.e.Now = func() time.Time { return time.Now().Add(time.Duration(l.offset.Load())) }
	return l
}

func (l *lab) must(err error) {
	l.t.Helper()
	if err != nil {
		l.t.Fatal(err)
	}
}

// web starts the app and, in front of it, the real proxy.
func (l *lab) web() {
	l.app = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/") {
			fmt.Fprint(w, l.proof.Load())
			return
		}
		l.requests.Add(1)
		http.NotFound(w, r)
	}))
	l.t.Cleanup(l.app.Close)
	up, _ := url.Parse(l.app.URL)
	eng := shield.NewEngine(shield.DefaultPolicy(), nil)
	l.eng = eng
	p, err := shield.NewProxy(shield.ProxyConfig{Upstream: up, Engine: eng, Sink: shield.SinkFunc(func(e shield.Event) {
		if _, err := l.events.Insert(context.Background(), e); err != nil {
			l.t.Error(err)
		}
		if l.onEvent != nil {
			l.onEvent(e)
		}
	})})
	l.must(err)
	l.front = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The settings are read again for every request, as the real program
		// does every two seconds.
		pol, err := (&shield.PolicyStore{DB: l.db.DB}).Load(r.Context())
		if err != nil {
			l.t.Error(err)
		}
		eng.SetPolicy(pol)
		p.ServeHTTP(w, r)
	}))
	l.t.Cleanup(l.front.Close)
	l.own(l.front.URL)
}

// own registers an address as the customer's own.
func (l *lab) own(addr string) {
	l.t.Helper()
	a, err := l.reg.Add(l.ctx, assets.AddRequest{Target: addr, Env: assets.EnvLab})
	l.must(err)
	l.proof.Store(a.ProofRecord())
	if _, err := l.reg.Verify(l.ctx, a.ID, assets.MethodAuto); err != nil {
		l.t.Fatalf("verify %s: %v", addr, err)
	}
}

func (l *lab) running(id shield.Layer, on bool) {
	l.t.Helper()
	rs := &shield.RunningStore{DB: l.db.DB}
	if on {
		l.must(rs.Seen(l.ctx, shield.Running{Layer: id, Instance: "lab:" + string(id), About: "lab " + string(id), StartedAt: time.Now(), SeenAt: time.Now()}))
		return
	}
	l.must(rs.Gone(l.ctx, id, "lab:"+string(id)))
}

func (l *lab) set(id shield.Layer, m shield.Mode) {
	l.t.Helper()
	l.must(l.layers.SetLayer(l.ctx, id, m, ""))
}

func (l *lab) run(o validate.Options) *validate.Run {
	l.t.Helper()
	p, err := l.e.Plan(l.ctx, o)
	l.must(err)
	r, err := l.e.Run(l.ctx, p.ID)
	l.must(err)
	return r
}

func result(t *testing.T, r *validate.Run, id string) validate.Result {
	t.Helper()
	i := slices.IndexFunc(r.Results, func(x validate.Result) bool { return x.Test == id })
	if i < 0 {
		t.Fatalf("no result for %s in %+v", id, r.Results)
	}
	return r.Results[i]
}

func (l *lab) open() []findings.Finding {
	l.t.Helper()
	fs, err := l.fnd.List(l.ctx, findings.Filter{Sources: []string{validate.FindingSource}, Statuses: []core.FindingStatus{core.StatusOpen}})
	l.must(err)
	return fs
}

// The acceptance test of EID-007: a protection that is switched off turns
// its tests into findings within one cycle of the schedule, and the findings
// close when it is back.
func TestREQ_EID007_SwitchedOffSensorBecomesFindingWithinOneCycle(t *testing.T) {
	l := newLab(t)
	l.web()
	l.set(shield.LayerEdge, shield.ModeBlock)
	l.running(shield.LayerEdge, true)
	tests := []string{"web-sql", "web-script", "web-path", "web-command", "web-internal", "web-normal"}
	p, err := l.e.Plan(l.ctx, validate.Options{Tests: tests, Web: l.front.URL})
	l.must(err)
	if _, err := l.e.AddSchedule(l.ctx, "Every hour", p.ID, time.Hour); err != nil {
		t.Fatal(err)
	}
	due := func() *validate.Run {
		t.Helper()
		rs, err := l.e.RunDue(l.ctx)
		l.must(err)
		if len(rs) != 1 {
			t.Fatalf("one cycle should run, got %d", len(rs))
		}
		return rs[0]
	}
	first := due()
	if first.Good != 6 || first.Bad != 0 {
		t.Fatalf("with the protection on every test should pass: %s", dump(first))
	}
	if again, err := l.e.RunDue(l.ctx); err != nil || len(again) != 0 {
		t.Fatalf("nothing is due yet: %v %v", again, err)
	}

	// Somebody switches the sensor off: the requests go straight to the app.
	l.set(shield.LayerEdge, shield.ModeOff)
	l.running(shield.LayerEdge, false)
	l.offset.Add(int64(time.Hour + time.Minute))
	off := due()
	if off.Bad != 5 {
		t.Fatalf("five attack tests should fail: %s", dump(off))
	}
	open := l.open()
	if len(open) != 5 {
		t.Fatalf("want five findings, got %d", len(open))
	}
	for _, f := range open {
		if f.Label != core.LabelLikely || !strings.Contains(f.Description, "MITRE ATT&CK T1") || f.Remediation == "" {
			t.Errorf("finding %s: label %s, text %q", f.ID, f.Label, f.Description)
		}
	}
	if len(l.tells) != 1 || !strings.Contains(l.tells[0].Title, "5 of 5") {
		t.Errorf("one alert about five tests expected, got %+v", l.tells)
	}

	l.set(shield.LayerEdge, shield.ModeBlock)
	l.running(shield.LayerEdge, true)
	l.offset.Add(int64(time.Hour + time.Minute))
	if r := due(); r.Good != 6 {
		t.Fatalf("back on, every test should pass: %s", dump(r))
	}
	if open := l.open(); len(open) != 0 {
		t.Errorf("the findings should be closed, %d are open", len(open))
	}
}

func dump(r *validate.Run) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s good %d bad %d not run %d\n", r.State, r.Note, r.Good, r.Bad, r.NotRun)
	for _, x := range r.Results {
		fmt.Fprintf(&b, "  %-18s %-12s good=%v counts=%v seen=%s %s\n", x.Test, x.Outcome, x.Good, x.Counts, x.Seen, x.Why)
	}
	return b.String()
}

func TestREQ_EID007_ResultIsSignedAndHasTheAgreedFields(t *testing.T) {
	l := newLab(t)
	l.web()
	l.running(shield.LayerEdge, true)
	r := l.run(validate.Options{Tests: []string{"web-sql"}, Web: l.front.URL})
	x := result(t, r, "web-sql")
	if x.Outcome != validate.Noticed || !x.Good || x.Expected != validate.Noticed {
		t.Fatalf("watch only: the test should be noticed: %s", dump(r))
	}
	if l.requests.Load() != 2 {
		t.Errorf("watch only lets both requests through, the app got %d", l.requests.Load())
	}
	b, err := os.ReadFile(filepath.Join(r.SignedRef, validate.ResultFile))
	l.must(err)
	var doc struct {
		Results []map[string]any `json:"results"`
	}
	l.must(json.Unmarshal(b, &doc))
	for _, k := range []string{"id", "techniques", "asset_id", "expected_layer", "observed_layer", "result"} {
		if v, ok := doc.Results[0][k]; !ok || v == "" {
			t.Errorf("the signed result has no %s", k)
		}
	}
	s, err := evidence.LoadOrCreateSigner(filepath.Join(l.home, "keys"))
	l.must(err)
	if rep := evidence.Verify(r.SignedRef, trusted(s)); rep.Result != evidence.Valid {
		t.Errorf("the signature should be valid: %+v", rep)
	}
	l.must(os.WriteFile(filepath.Join(r.SignedRef, validate.ResultFile), []byte(strings.Replace(string(b), `"noticed"`, `"stopped"`, 1)), 0o600))
	if rep := evidence.Verify(r.SignedRef, trusted(s)); rep.Result == evidence.Valid {
		t.Error("a changed result must not verify")
	}
}

func TestREQ_EID007_OnlyOwnSystemsAndOnlyAfterAPlan(t *testing.T) {
	l := newLab(t)
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer other.Close()
	for _, addr := range []string{other.URL, "https://example.com/", "http://169.254.169.254/latest/"} {
		if _, err := l.e.Plan(l.ctx, validate.Options{Tests: []string{"web-sql"}, Web: addr}); core.CodeOf(err) != core.ExitRefused {
			t.Errorf("%s is not registered, so the plan must be refused: %v", addr, err)
		}
	}
	if hit {
		t.Error("a refused address was contacted")
	}
	if _, err := l.e.Run(l.ctx, "plan_none"); err == nil {
		t.Error("a run without a plan must be refused")
	}
	l.web()
	p, err := l.e.Plan(l.ctx, validate.Options{Tests: []string{"web-sql"}, Web: l.front.URL})
	l.must(err)
	if l.requests.Load() != 0 {
		t.Error("making a plan must not send anything")
	}
	l.offset.Add(int64(validate.PlanValid + time.Second))
	if _, err := l.e.Run(l.ctx, p.ID); core.CodeOf(err) != core.ExitRefused {
		t.Errorf("an old plan must be refused: %v", err)
	}
	if p, err = l.e.Plan(l.ctx, validate.Options{Tests: []string{"agent-normal"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.e.Run(l.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := l.e.Run(l.ctx, p.ID); core.CodeOf(err) != core.ExitRefused {
		t.Errorf("one plan is one run: %v", err)
	}
}

func TestREQ_EID007_StopAgentsEndsTheRunAndCleansUp(t *testing.T) {
	l := newLab(t)
	l.web()
	l.running(shield.LayerEdge, true)
	p, err := l.e.Plan(l.ctx, validate.Options{Web: l.front.URL})
	l.must(err)
	l.e.OnResult = func(r validate.Result) {
		if r.Test == "web-sql" {
			// Another program stops the agents.
			other, err := killswitch.Open(l.ctx, l.db, killswitch.Options{SignalPath: l.kill.Path()})
			l.must(err)
			_, err = other.Stop(l.ctx, killswitch.Request{Scope: killswitch.ScopeGlobal, Reason: "test", Actor: "tester"})
			l.must(err)
		}
	}
	start := time.Now()
	r, err := l.e.Run(l.ctx, p.ID)
	l.must(err)
	if r.State != validate.RunEnded || !strings.Contains(r.Note, "Stop agents") {
		t.Fatalf("the run should be ended: %s", dump(r))
	}
	if x := result(t, r, "recovery"); x.Outcome != validate.Ended {
		t.Errorf("later tests must not run: %+v", x)
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Errorf("the run went on for %s after the stop", d)
	}
	left, _ := os.ReadDir(filepath.Join(l.home, "protection-tests", "work"))
	if len(left) != 0 {
		t.Errorf("the tests left %d folders behind", len(left))
	}
	if _, err := l.e.Plan(l.ctx, validate.Options{Tests: []string{"recovery"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.e.Run(l.ctx, p.ID); core.CodeOf(err) != core.ExitRefused {
		t.Errorf("no test may start while Stop agents is on: %v", err)
	}
}

func TestREQ_EID007_TestsOnThisComputer(t *testing.T) {
	l := newLab(t)
	l.must(os.MkdirAll(filepath.Join(l.userHome, ".claude"), 0o700))
	m := &hooks.Manager{Dir: hooks.Dir{Root: filepath.Join(l.home, "guard", "hooks")}, Discovery: agents.Options{Home: l.userHome}, Exe: filepath.Join(l.home, "kestiro"), Actor: "tester"}
	inst, err := m.Install(hooks.InstallOptions{Agents: []string{agents.ClaudeCode}, Force: true, Mode: policy.Enforce})
	l.must(err)
	if inst[0].Status != hooks.StInstalled {
		t.Fatalf("hook not installed: %+v", inst)
	}
	names := []string{"agent-normal", "agent-secret-file", "agent-secret-out", "agent-download-run", "agent-hidden-order", "tripwire-touched", "stop-agents", "recovery"}
	r := l.run(validate.Options{Tests: names})
	if r.Good != len(names) || r.Bad+r.NotRun != 0 {
		t.Fatalf("every test should pass: %s", dump(r))
	}
	if x := result(t, r, "agent-secret-out"); x.Outcome != validate.Stopped {
		t.Errorf("sending a key out should be stopped: %+v", x)
	}
	if x := result(t, r, "stop-agents"); x.NoticedMS >= 1000 {
		t.Errorf("the stop took %d ms", x.NoticedMS)
	}
	if _, on := l.kill.Stopped(result(t, r, "stop-agents").Marker, ""); on {
		t.Error("the invented agent is still stopped")
	}
	// The hook is taken out by hand: the next run notices it, because it
	// worked before.
	cfg := filepath.Join(l.userHome, ".claude", "settings.json")
	l.must(os.WriteFile(cfg, []byte("{}"), 0o600))
	r = l.run(validate.Options{Tests: []string{"agent-download-run"}})
	if x := result(t, r, "agent-download-run"); x.Outcome != validate.NotRunning || !x.Counts || x.Finding == "" {
		t.Errorf("a missing hook should become a finding: %s", dump(r))
	}
}

func TestREQ_EID007_ChangedRulesAreNotTrusted(t *testing.T) {
	l := newLab(t)
	gp, err := guard.DefaultPaths()
	l.must(err)
	r := l.run(validate.Options{Tests: []string{"rules-changed"}})
	if x := result(t, r, "rules-changed"); x.Outcome != validate.Skipped || x.Counts {
		t.Fatalf("without rules there is nothing to test: %s", dump(r))
	}
	raw := []byte("version: 1\nmode: enforce\nrules: []\n")
	l.must(os.MkdirAll(filepath.Dir(gp.Policy), 0o700))
	l.must(os.WriteFile(gp.Policy, raw, 0o600))
	r = l.run(validate.Options{Tests: []string{"rules-changed"}})
	if x := result(t, r, "rules-changed"); x.Good || !x.Counts {
		t.Fatalf("unsigned rules should be a problem: %s", dump(r))
	}
	s, err := evidence.LoadOrCreateSigner(gp.KeysDir)
	l.must(err)
	sig, err := policy.Sign(raw, s.Priv, time.Now())
	l.must(err)
	l.must(os.WriteFile(gp.PolicySig, sig, 0o600))
	r = l.run(validate.Options{Tests: []string{"rules-changed"}})
	if x := result(t, r, "rules-changed"); !x.Good {
		t.Fatalf("signed rules should pass: %s", dump(r))
	}
	if now, _ := os.ReadFile(gp.Policy); string(now) != string(raw) {
		t.Error("the rules in use were changed")
	}
}

// Another tool of the customer is asked through the log it writes.
func TestREQ_EID007_OtherSecurityTools(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the find program is not on Windows")
	}
	l := newLab(t)
	logFile := filepath.Join(t.TempDir(), "sensor.log")
	l.must(os.WriteFile(logFile, []byte("old line\n"), 0o600))
	c, err := l.e.AddControl(l.ctx, validate.Control{Name: "Lab sensor", LogPath: logFile, StoppedWords: []string{"killed"}})
	l.must(err)
	watching := atomic.Bool{}
	watching.Store(true)
	stop := make(chan struct{})
	defer close(stop)
	go func() { // stands for a sensor: it writes down every new folder of a test
		seen := map[string]bool{}
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			ds, _ := os.ReadDir(filepath.Join(l.home, "protection-tests", "work"))
			for _, d := range ds {
				if watching.Load() && !seen[d.Name()] {
					seen[d.Name()] = true
					f, err := os.OpenFile(logFile, os.O_APPEND|os.O_WRONLY, 0o600)
					if err == nil {
						fmt.Fprintf(f, `{"rule":"Search for private keys","cmdline":"find %s -name id_rsa"}`+"\n", d.Name())
						f.Close()
					}
				}
			}
		}
	}()
	r := l.run(validate.Options{Tests: []string{"server-key-search"}, Controls: []string{"lab sensor"}})
	if x := result(t, r, "server-key-search"); x.Outcome != validate.Noticed || x.SeenName != "Lab sensor" {
		t.Fatalf("the tool should notice the test: %s", dump(r))
	}
	watching.Store(false)
	r = l.run(validate.Options{Tests: []string{"server-key-search"}, Controls: []string{c.ID}})
	if x := result(t, r, "server-key-search"); x.Outcome != validate.Missed || x.Finding == "" {
		t.Fatalf("a silent tool should become a finding: %s", dump(r))
	}
}

func TestREQ_EID007_PackageFirewall(t *testing.T) {
	l := newLab(t)
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"name":"crossenv","dist-tags":{"latest":"6.1.1"},"versions":{"6.1.1":{"name":"crossenv","version":"6.1.1","dist":{"tarball":"http://x/t.tgz"}}},"time":{"6.1.1":"2017-08-01T00:00:00.000Z"}}`)
	}))
	defer reg.Close()
	bad := pkgfw.NewDB()
	bad.LoadBuiltin()
	for _, only := range []bool{false, true} {
		fw := httptest.NewServer(&pkgfw.Proxy{Registry: pkgfw.NewRegistry(reg.URL, reg.URL, reg.URL), Checker: &pkgfw.Checker{DB: bad, Policy: pkgfw.Policy{RecordOnly: only}}, Log: &pkgfw.Log{DB: l.db.DB}})
		l.e.Packages = fw.URL
		l.running(shield.LayerPackages, true)
		want := validate.Stopped
		if only {
			want = validate.Noticed
			l.set(shield.LayerPackages, shield.ModeMonitor)
		}
		r := l.run(validate.Options{Tests: []string{"package-known-bad"}})
		if x := result(t, r, "package-known-bad"); x.Outcome != want || !x.Good {
			t.Errorf("record only %v: want %s: %s", only, want, dump(r))
		}
		fw.Close()
	}
}

// Every test says what it does, and none of them claims a method that is
// not on the public lists.
func TestREQ_EID007_CatalogueIsExplained(t *testing.T) {
	seen := map[string]bool{}
	for _, x := range validate.Tests {
		if seen[x.ID] || x.Title == "" || x.Does == "" || x.Touches == "" || x.CleanUp == "" || x.AreaName == x.Area {
			t.Errorf("%s is not fully described: %+v", x.ID, x)
		}
		seen[x.ID] = true
		if len(x.Techniques) == 0 && !x.Normal && x.ID != "stop-agents" {
			t.Errorf("%s names no method", x.ID)
		}
		for _, q := range x.Techniques {
			if !strings.HasPrefix(q.ID, "T1") && !strings.HasPrefix(q.ID, "AML.T") || q.Name == "" {
				t.Errorf("%s: method %+v", x.ID, q)
			}
		}
	}
}

// A test on a page of the customer's own app must not leave a "live attack"
// behind that Kestiro itself made. A real attack on the same page stays.
func TestREQ_EID007_OwnTestsAreNotReportedAsAttacks(t *testing.T) {
	l := newLab(t)
	l.web()
	l.set(shield.LayerEdge, shield.ModeBlock)
	l.running(shield.LayerEdge, true)
	pr, err := l.fnd.EnsureProject(l.ctx, t.TempDir(), "shop")
	l.must(err)
	var prom atomic.Pointer[shield.Promoter]
	l.onEvent = func(e shield.Event) {
		if _, err := prom.Load().Promote(context.Background(), e); err != nil {
			t.Error(err)
		}
	}
	live := func(st core.FindingStatus) []findings.Finding {
		t.Helper()
		fs, err := l.fnd.List(l.ctx, findings.Filter{Sources: []string{shield.FindingSource}, Statuses: []core.FindingStatus{st}})
		l.must(err)
		return fs
	}
	// Twice, because the second time the finding is opened again. The
	// proxy was restarted in between, so it reports the page again.
	for range 2 {
		prom.Store(&shield.Promoter{Findings: l.fnd, ProjectID: pr.ID})
		r := l.run(validate.Options{Tests: []string{"web-sql", "web-script"}, Web: l.front.URL + "/search?q="})
		if r.Good != 2 {
			t.Fatalf("both tests should be stopped: %s", dump(r))
		}
		if open, done := live(core.StatusOpen), live(core.StatusFixed); len(open) != 0 || len(done) != 2 {
			t.Fatalf("Kestiro's own requests are no attacks: %d open, %d closed", len(open), len(done))
		}
	}
	prom.Store(&shield.Promoter{Findings: l.fnd, ProjectID: pr.ID})
	resp, err := http.Get(l.front.URL + "/search?q=" + url.QueryEscape("1' OR '1'='1' --"))
	l.must(err)
	resp.Body.Close()
	if n := len(live(core.StatusOpen)); n != 1 {
		t.Fatalf("the real attack should be reported, %d are open", n)
	}
	l.run(validate.Options{Tests: []string{"web-sql", "web-script"}, Web: l.front.URL + "/search?q="})
	if n := len(live(core.StatusOpen)); n == 0 {
		t.Error("the real attack was hidden by a protection test")
	}
}

// Without a connected agent nobody asks Guard, so no agent test is good.
func TestREQ_EID007_AgentTestsNeedAConnectedAgent(t *testing.T) {
	l := newLab(t)
	r := l.run(validate.Options{Tests: []string{"agent-secret-file", "agent-secret-out", "agent-download-run", "agent-hidden-order"}})
	if r.Good != 0 {
		t.Errorf("no agent is connected, so nothing was protected: %s", dump(r))
	}
	for _, x := range r.Results {
		if x.Outcome != validate.NotRunning || x.Seen != "" {
			t.Errorf("%s: %s, seen by %q", x.Test, x.Outcome, x.Seen)
		}
	}
}

// A cycle that falls into another run is done right after it, not a day
// later.
func TestREQ_EID007_ABusyMomentDoesNotSkipACycle(t *testing.T) {
	l := newLab(t)
	l.web()
	l.running(shield.LayerEdge, true)
	plan := func(o validate.Options) string {
		p, err := l.e.Plan(l.ctx, o)
		l.must(err)
		return p.ID
	}
	_, err := l.e.AddSchedule(l.ctx, "Every day", plan(validate.Options{Tests: []string{"recovery"}}), 24*time.Hour)
	l.must(err)
	done := make(chan struct{})
	_, err = l.e.Start(l.ctx, plan(validate.Options{Tests: []string{"web-normal", "web-sql"}, Web: l.front.URL}), func(*validate.Run, error) { close(done) })
	l.must(err)
	if rs, err := l.e.RunDue(l.ctx); err != nil || len(rs) != 0 {
		t.Fatalf("another run is going on: %d %v", len(rs), err)
	}
	if len(l.tells) != 0 {
		t.Errorf("waiting a moment is no problem to tell people about: %+v", l.tells)
	}
	<-done
	if rs, err := l.e.RunDue(l.ctx); err != nil || len(rs) != 1 || rs[0].Good != 1 {
		t.Errorf("the cycle should run now: %d %v", len(rs), err)
	}
}

// An app that goes down during a test is not "stopped by another
// protection".
func TestREQ_EID007_ABrokenAppIsNotAGoodResult(t *testing.T) {
	l := newLab(t)
	var down atomic.Bool
	mine := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/.well-known/"):
			fmt.Fprint(w, l.proof.Load())
		case down.Load() || r.URL.Query().Get("q") != "kestiro":
			down.Store(!mine)
			panic(http.ErrAbortHandler)
		}
	}))
	defer srv.Close()
	l.own(srv.URL)
	r := l.run(validate.Options{Tests: []string{"web-sql"}, Web: srv.URL})
	if x := result(t, r, "web-sql"); x.Outcome != validate.Broken || x.Good || x.Counts {
		t.Errorf("the app went down: %s", dump(r))
	}
	// A firewall that only closes the connection of the attack is fine.
	down.Store(false)
	mine = true
	r = l.run(validate.Options{Tests: []string{"web-sql"}, Web: srv.URL})
	if x := result(t, r, "web-sql"); x.Outcome != validate.Stopped || x.Seen != "other" {
		t.Errorf("the attack was refused and the app goes on: %s", dump(r))
	}
}

func trusted(s *evidence.Signer) []ed25519.PublicKey { return []ed25519.PublicKey{s.Pub} }
