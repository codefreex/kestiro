// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

type appsBench struct {
	db       *store.DB
	policies *PolicyStore
	rules    *RuleStore
	apps     *AppStore
	events   *EventStore
	recv     *AppReceiver
	srv      *httptest.Server
	key      ed25519.PrivateKey
	stop     StopState
	wake     chan struct{}
}

func newAppsBench(t *testing.T) *appsBench {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	_, key, _ := ed25519.GenerateKey(nil)
	b := &appsBench{db: db, policies: &PolicyStore{DB: db.DB}, rules: &RuleStore{DB: db.DB}, apps: &AppStore{DB: db.DB},
		events: &EventStore{DB: db.DB}, key: key, wake: make(chan struct{}, 1)}
	rec := NewRecorder(b.events, 1000, nil)
	b.recv = &AppReceiver{Policies: b.policies, Rules: b.rules, Apps: b.apps, Running: &RunningStore{DB: db.DB}, Sink: rec, Key: key,
		Every: 50 * time.Millisecond, Stops: func() StopState { return b.stop }, ErrorLog: func(err error) { t.Log(err) }}
	if err := b.recv.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { b.recv.Run(ctx, b.wake); close(done) }()
	b.srv = httptest.NewServer(b.recv.Handler())
	t.Cleanup(func() { b.srv.CloseClientConnections(); b.srv.Close(); cancel(); <-done; rec.Close() })
	return b
}

func (b *appsBench) add(t *testing.T, name string) (App, string) {
	t.Helper()
	a, token, err := b.apps.Add(t.Context(), name, "tester", b.key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.recv.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return a, token
}

func (b *appsBench) update(t *testing.T, change func(*Policy) error) {
	t.Helper()
	if _, err := b.policies.Update(t.Context(), "tester", change); err != nil {
		t.Fatal(err)
	}
}

func bearer(token string) string {
	p := strings.Split(token, ".")
	return "Bearer " + p[1] + "." + p[2]
}

func (b *appsBench) config(t *testing.T, token string, after int64, wait int) (int, *appConfig) {
	t.Helper()
	r, _ := http.NewRequest("GET", fmt.Sprintf("%s/v1/app/config?after=%d&rules_after=1&wait=%d", b.srv.URL, after, wait), nil)
	r.Header.Set("Authorization", bearer(token))
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return res.StatusCode, nil
	}
	var answer struct{ Config, Rules *Envelope }
	if err := json.NewDecoder(res.Body).Decode(&answer); err != nil {
		t.Fatal(err)
	}
	if answer.Config == nil {
		return res.StatusCode, nil
	}
	body, err := answer.Config.open(AppConfigFormat, b.key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	var c appConfig
	if err := json.Unmarshal(body, &c); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, &c
}

func TestAppRulesAreTheSharedFile(t *testing.T) {
	shared, err := os.ReadFile("../../../sdks/spec/rules.json")
	if err != nil {
		t.Skip("the libraries are not next to this module")
	}
	if !bytes.Equal(shared, appRulesFile) {
		t.Fatal("pkg/shield/apprules.json differs from sdks/spec/rules.json: copy it again")
	}
	for _, c := range appRules().Calls {
		if !knownRule(c.ID) {
			t.Errorf("rule %s cannot be set", c.ID)
		}
	}
}

func TestREQ_MON003_ModePerRouteAndPerCallReachesTheAppAtOnce(t *testing.T) {
	b := newAppsBench(t)
	_, token := b.add(t, "shop")
	code, c := b.config(t, token, 0, 0)
	if code != 200 || c.Mode != ModeMonitor || c.OnLoss != AwayKeep || c.LossAfter != 60 {
		t.Fatalf("first settings: %d %+v", code, c)
	}
	first := c.Version
	if code, _ := b.config(t, token, first, 0); code != http.StatusNoContent {
		t.Fatalf("nothing changed, want 204, got %d", code)
	}
	type got struct {
		c  *appConfig
		at time.Time
	}
	ch := make(chan got, 1)
	go func() { _, c := b.config(t, token, first, 20); ch <- got{c, time.Now()} }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	b.update(t, func(p *Policy) error { return SetCallMode(p, "sql", "/checkout", "POST", ModeBlock) })
	g := <-ch
	if d := g.at.Sub(start); d > time.Second {
		t.Fatalf("the change took %s", d)
	}
	if g.c == nil || g.c.Version <= first || len(g.c.Routes) != 1 || g.c.Routes[0].Calls["sql"] != ModeBlock || g.c.Routes[0].Mode != "" {
		t.Fatalf("changed settings: %+v", g.c)
	}
	// The proxy must not read the entry as a mode for the whole route.
	p, _ := b.policies.Load(t.Context())
	if m := p.ModeFor("POST", "/checkout", "sqli.union", CatSQLi); m != ModeMonitor {
		t.Fatalf("a mode for one kind of call changed the proxy to %s", m)
	}
	if !ClearCallMode(&p, "sql", "/checkout", "POST") || len(p.Routes) != 0 {
		t.Fatalf("clearing left %+v", p.Routes)
	}
}

func TestREQ_IRD005_OneSettingPerLayerDrivesEachLayer(t *testing.T) {
	b := newAppsBench(t)
	_, token := b.add(t, "shop")
	b.update(t, func(p *Policy) error {
		return errors2(SetLayer(p, LayerApp, ModeBlock, AwayMonitor), SetLayer(p, LayerEdge, ModeMonitor, AwayBlock))
	})
	if err := b.recv.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, c := b.config(t, token, 0, 0); c.Mode != ModeBlock || c.OnLoss != AwayMonitor || c.Off {
		t.Fatalf("in-app settings: %+v", c)
	}
	p, _ := b.policies.Load(t.Context())
	if p.Mode != ModeMonitor {
		t.Fatalf("the proxy follows its own layer, got %s", p.Mode)
	}
	b.update(t, func(p *Policy) error { return SetLayer(p, LayerApp, ModeOff, "") })
	if err := b.recv.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, c := b.config(t, token, 0, 0); !c.Off || c.OnLoss != AwayMonitor {
		t.Fatalf("off for the layer: %+v", c)
	}
	if err := SetLayer(&p, LayerAgents, "", AwayMonitor); err == nil {
		t.Fatal("Guard must never let changes through while it cannot decide")
	}
}

func errors2(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func TestREQ_IRD005_ProxyAppliesTheChoiceWhenItsSettingsAreAway(t *testing.T) {
	for _, tc := range []struct {
		away string
		want bool // the attack is blocked
	}{{AwayBlock, true}, {AwayMonitor, false}, {AwayKeep, false}} {
		t.Run(tc.away, func(t *testing.T) {
			db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "kestiro.db"))
			if err != nil {
				t.Fatal(err)
			}
			ps := &PolicyStore{DB: db.DB}
			p, err := ps.Update(t.Context(), "tester", func(p *Policy) error { return SetLayer(p, LayerEdge, ModeMonitor, tc.away) })
			if err != nil {
				t.Fatal(err)
			}
			eng := NewEngine(p, nil)
			live := &Live{Engine: eng, Policies: ps, Every: 10 * time.Millisecond, AwayAfter: 60 * time.Millisecond}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go live.Run(ctx, nil)
			blocked := func() bool {
				r := httptest.NewRequest("GET", "/items?id=1%27%20UNION%20SELECT%20password%20FROM%20users--", nil)
				return eng.Inspect(Request{R: r, ClientIP: "192.0.2.1"}).Block
			}
			if blocked() {
				t.Fatal("monitor mode blocked")
			}
			db.Close() // the settings are gone
			time.Sleep(300 * time.Millisecond)
			if got := blocked(); got != tc.want {
				t.Fatalf("blocked = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEdgeLayerOffChecksNothing(t *testing.T) {
	p := DefaultPolicy()
	if err := SetLayer(&p, LayerEdge, ModeOff, ""); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(p, nil)
	r := httptest.NewRequest("GET", "/?q=%27%20or%201=1--", nil)
	if v := eng.Inspect(Request{R: r}); len(v.Decisions) != 0 {
		t.Fatalf("off still found %+v", v.Decisions)
	}
	if err := SetLayer(&p, LayerEdge, ModeBlock, ""); err != nil || p.LayerSetting(LayerEdge).Mode != ModeBlock {
		t.Fatalf("switching on again: %v %+v", err, p.Layers)
	}
}

func TestReceiverRefusesUnknownAndDisconnectedApps(t *testing.T) {
	b := newAppsBench(t)
	a, token := b.add(t, "shop")
	if code, _ := b.config(t, "kapp1."+a.ID+".wrong.00", 0, 0); code != 401 {
		t.Fatalf("wrong secret: %d", code)
	}
	if code, _ := b.config(t, "kapp1.app_000000.x.00", 0, 0); code != 401 {
		t.Fatalf("unknown app: %d", code)
	}
	var hash string
	if err := b.db.QueryRow(`SELECT secret_hash FROM shield_apps`).Scan(&hash); err != nil || strings.Contains(token, hash) {
		t.Fatalf("the secret itself is stored: %v", err)
	}
	if _, _, err := b.apps.Add(t.Context(), "shop", "", b.key.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("two apps with one name")
	}
	if _, err := b.apps.Revoke(t.Context(), "shop", "tester"); err != nil {
		t.Fatal(err)
	}
	if err := b.recv.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code, _ := b.config(t, token, 0, 0); code != 401 {
		t.Fatalf("disconnected app: %d", code)
	}
}

func TestReceiverChecksWhatALibraryReports(t *testing.T) {
	b := newAppsBench(t)
	_, token := b.add(t, "shop")
	send := func(body string) int {
		r, _ := http.NewRequest("POST", b.srv.URL+"/v1/app/events", strings.NewReader(body))
		r.Header.Set("Authorization", bearer(token))
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res.StatusCode
	}
	good := `{"id":"evt_0123456789abcdef01","at":"2020-01-01T00:00:00Z","rule":"app.sql","category":"sql_injection","severity":"critical","title":"t","action":"blocked","mode":"block","call":"sql","path":"/x","agent_id":"agt_1","credential":{"kind":"bearer","fingerprint":"abc"}}`
	bad := []string{`{"id":"../../x","category":"sql_injection","severity":"high","action":"blocked"}`,
		`{"id":"evt_0123456789abcdef02","category":"made_up","severity":"high","action":"blocked"}`,
		`{"id":"evt_0123456789abcdef03","category":"sql_injection","severity":"high","action":"deleted"}`}
	if code := send(`{"library":"node/0.1.0","pid":7,"requests":10,"micros":500,"events":[` + good + "," + strings.Join(bad, ",") + `]}`); code != 204 {
		t.Fatalf("report: %d", code)
	}
	if code := send(`{"events":[` + strings.Repeat(`{"title":"`+strings.Repeat("x", 5000)+`"},`, 600) + `{}]}`); code != 400 {
		t.Fatalf("huge report: %d", code)
	}
	waitFor(t, "the event", func() bool { l, _ := b.events.List(t.Context(), EventFilter{}); return len(l) == 1 })
	l, _ := b.events.List(t.Context(), EventFilter{})
	e := l[0]
	if e.Source != SourceApp || e.ActorKind != ActorAgent || e.AgentID != "agt_1" || e.Detail["credential_fingerprint"] != "abc" || time.Since(e.At) > time.Hour {
		t.Fatalf("event: %+v", e)
	}
	b.recv.saveStats(t.Context())
	run, err := b.recv.Running.List(t.Context())
	if err != nil || len(run) != 1 || run[0].Stats["micros_per_request"] != 50.0 {
		t.Fatalf("running: %+v %v", run, err)
	}
}

func TestSignedRulesReachTheApps(t *testing.T) {
	b := newAppsBench(t)
	_, token := b.add(t, "shop")
	pub, release, _ := ed25519.GenerateKey(nil)
	next := bytes.Replace(appRulesFile, []byte(`"version": 1`), []byte(`"version": 7`), 1)
	if bytes.Equal(next, appRulesFile) {
		next = bytes.Replace(appRulesFile, []byte(`"version":1`), []byte(`"version":7`), 1)
	}
	file, _ := json.Marshal(SealAppFile(AppRulesFormat, next, release))
	if _, err := b.apps.AddRules(t.Context(), file, b.key.Public().(ed25519.PublicKey), ""); err == nil {
		t.Fatal("rules that Kestiro did not sign were taken")
	}
	other, _ := json.Marshal(SealAppFile(AppConfigFormat, next, release))
	if _, err := b.apps.AddRules(t.Context(), other, pub, ""); err == nil {
		t.Fatal("a file signed for another purpose was taken")
	}
	if v, err := b.apps.AddRules(t.Context(), file, pub, "tester"); err != nil || v != 7 {
		t.Fatalf("add rules: %d %v", v, err)
	}
	if _, err := b.apps.AddRules(t.Context(), file, pub, "tester"); err == nil {
		t.Fatal("the same version was taken twice")
	}
	if err := b.recv.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest("GET", b.srv.URL+"/v1/app/config?after=0&rules_after=1&wait=0", nil)
	r.Header.Set("Authorization", bearer(token))
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var answer struct{ Rules *Envelope }
	if json.NewDecoder(res.Body).Decode(&answer); answer.Rules == nil {
		t.Fatal("the new rules were not sent")
	}
	if _, err := answer.Rules.open(AppRulesFormat, pub); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, what string, ok func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > 15*time.Second {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return time.Since(start)
}

// The next test runs the real libraries against the real receiver.
var libraryApps = map[string]struct {
	probe []string
	run   func(root, port string) []string
	code  string
	file  string
}{
	"node": {probe: []string{"node", "--version"}, file: "app.js", code: `
const { protect, express } = require(process.env.SDK + '/node')
protect()
const http = require('node:http'), fs = require('node:fs')
http.createServer((q, s) => {
  const u = new URL(q.url, 'http://x')
  try { s.end(fs.readFileSync(__dirname + '/' + u.searchParams.get('f'))) } catch (e) { s.statusCode = e.statusCode || 404; s.end(String(e.message)) }
}).listen(process.env.PORT, '127.0.0.1')`},
	"python": {probe: []string{"python", "--version"}, file: "app.py", code: `
import os, socket, sys
sys.path.insert(0, os.environ["SDK"] + "/python")
import kestiro_protect
kestiro_protect.protect()
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server
def app(environ, start):
    f = parse_qs(environ["QUERY_STRING"])["f"][0]
    try:
        body = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), f), "rb").read()
        start("200 OK", [])
        return [body]
    except OSError:
        start("404 Not Found", [])
        return [b""]
# The server of Python asks the name service for the name of 127.0.0.1 before
# it listens. That takes many seconds on some computers, most of all on macOS.
socket.getfqdn = lambda name="": name
make_server("127.0.0.1", int(os.environ["PORT"]), kestiro_protect.wsgi(app)).serve_forever()`},
}

func TestREQ_MON002_RealLibrariesTalkToTheReceiver(t *testing.T) {
	sdk, err := filepath.Abs("../../../sdks")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sdk); err != nil {
		t.Skip("the libraries are not next to this module")
	}
	for name, lib := range libraryApps {
		t.Run(name, func(t *testing.T) {
			if err := exec.Command(lib.probe[0], lib.probe[1:]...).Run(); err != nil {
				t.Skipf("%s is not installed", name)
			}
			b := newAppsBench(t)
			_, token := b.add(t, name)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, lib.file), []byte(lib.code), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("fine"), 0o600); err != nil {
				t.Fatal(err)
			}
			l := httptest.NewServer(http.NotFoundHandler())
			port := l.URL[strings.LastIndexByte(l.URL, ':')+1:]
			l.Close()
			var out bytes.Buffer
			cmd := exec.Command(lib.probe[0], filepath.Join(dir, lib.file))
			cmd.Env = append(os.Environ(), "SDK="+filepath.ToSlash(sdk), "PORT="+port, "KESTIRO_APP_URL="+b.srv.URL, "KESTIRO_APP_TOKEN="+token,
				"KESTIRO_APP_CACHE="+filepath.Join(dir, "kestiro.json"), "KESTIRO_APP_MODE=monitor")
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			ended := make(chan struct{})
			go func() { _ = cmd.Wait(); close(ended) }()
			defer func() {
				_ = cmd.Process.Kill()
				<-ended
				if t.Failed() {
					t.Log(out.String())
				}
			}()
			get := func(f, agent string) int {
				r, _ := http.NewRequest("GET", "http://127.0.0.1:"+port+"/read?f="+f, nil)
				r.Header.Set("User-Agent", "Mozilla/5.0 test")
				if agent != "" {
					r.Header.Set(AgentHeader, agent)
				}
				res, err := http.DefaultClient.Do(r)
				if err != nil {
					return 0
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				return res.StatusCode
			}
			const attack = "../../../../../../../../etc/hosts-kestiro"
			// How long a program takes to start says nothing about the library:
			// wait until it answers or ends.
			for start := time.Now(); get("ok.txt", "") != 200; {
				select {
				case <-ended:
					t.Fatal("the app ended before it answered")
				case <-time.After(20 * time.Millisecond):
				}
				if time.Since(start) > time.Minute {
					t.Fatal("the app did not answer within a minute")
				}
			}
			if c := get(attack, ""); c != 404 {
				t.Fatalf("monitor mode answered %d", c)
			}
			b.update(t, func(p *Policy) error { return SetCallMode(p, "file", "/read", "", ModeBlock) })
			if d := waitFor(t, "block mode", func() bool { return get(attack, "") == 403 }); d > 3*time.Second {
				t.Fatalf("the change took %s", d)
			}
			if get("ok.txt", "") != 200 {
				t.Fatal("a normal request was refused")
			}
			waitFor(t, "a blocked event", func() bool {
				l, _ := b.events.List(t.Context(), EventFilter{Source: SourceApp, Action: ActionBlocked, RuleID: "app.file"})
				return len(l) > 0 && l[0].Detail["app"] == name && strings.HasPrefix(l[0].Detail["library"].(string), name+"/")
			})
			b.stop = StopState{Agents: []string{"agt_9"}}
			b.wake <- struct{}{}
			if d := waitFor(t, "the agent to stop", func() bool { return get("ok.txt", "agt_9") == 403 }); d > time.Second {
				t.Fatalf("stopping took %s", d)
			}
			if get("ok.txt", "agt_1") != 200 || get("ok.txt", "") != 200 {
				t.Fatal("stopping one agent stopped others")
			}
		})
	}
}
