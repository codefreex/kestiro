// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protect

import (
	"context"
	"crypto/ed25519"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeKestiro answers like the receiver in the Kestiro program.
type fakeKestiro struct {
	*httptest.Server
	key    ed25519.PrivateKey
	mu     sync.Mutex
	cfg    Config
	change chan struct{}
	rules  *Envelope
	events []Event
}

func newFake(t *testing.T, c Config) *fakeKestiro {
	f := &fakeKestiro{key: ed25519.NewKeyFromSeed(testSeed), change: make(chan struct{})}
	c.Format, c.Version = configFormat, 1
	f.cfg = c
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/app/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer app_test.s3" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
		f.mu.Lock()
		if f.cfg.Version <= after && wait > 0 {
			ch := f.change
			f.mu.Unlock()
			select {
			case <-ch:
			case <-r.Context().Done():
				return
			case <-time.After(time.Duration(wait) * time.Second):
				w.WriteHeader(http.StatusNoContent)
				return
			}
			f.mu.Lock()
		}
		defer f.mu.Unlock()
		b, _ := json.Marshal(f.cfg)
		_ = json.NewEncoder(w).Encode(configAnswer{Config: seal(configFormat, b, f.key), Rules: f.rules})
	})
	mux.HandleFunc("POST /v1/app/events", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Events []Event }
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.mu.Lock()
		f.events = append(f.events, b.Events...)
		f.mu.Unlock()
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeKestiro) set(change func(*Config)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.cfg)
	f.cfg.Version++
	close(f.change)
	f.change = make(chan struct{})
}

func (f *fakeKestiro) token() string {
	return "kapp1.app_test.s3." + hex.EncodeToString(f.key.Public().(ed25519.PublicKey))
}

func (f *fakeKestiro) seen() []Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Event(nil), f.events...)
}

func waitFor(t *testing.T, what string, ok func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > 5*time.Second {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

// recorder is a database driver that remembers what really ran.
type recorder struct {
	mu  sync.Mutex
	ran []string
}

func (r *recorder) Connect(context.Context) (driver.Conn, error) { return &recConn{r}, nil }
func (r *recorder) Driver() driver.Driver                        { return nil }

type recConn struct{ r *recorder }

func (c *recConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not used") }
func (c *recConn) Close() error                        { return nil }
func (c *recConn) Begin() (driver.Tx, error)           { return nil, errors.New("not used") }
func (c *recConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	c.r.mu.Lock()
	defer c.r.mu.Unlock()
	c.r.ran = append(c.r.ran, q)
	return driver.RowsAffected(1), nil
}

type app struct {
	*httptest.Server
	p   *Protector
	rec *recorder
	dir string
}

func newApp(t *testing.T, o Options) *app {
	t.Helper()
	p, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	a := &app{p: p, rec: &recorder{}, dir: t.TempDir()}
	if err := os.WriteFile(filepath.Join(a.dir, "ok.txt"), []byte("fine"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := p.OpenDB(a.rec, "postgres")
	t.Cleanup(func() { _ = db.Close() })
	hc := &http.Client{Transport: p.Transport(nil)}
	fail := func(w http.ResponseWriter, r *http.Request, err error) bool {
		if err == nil {
			return false
		}
		if b := IsBlocked(err); b != nil {
			WriteBlocked(w, r, b)
			return true
		}
		http.Error(w, err.Error(), 500)
		return true
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/users", func(w http.ResponseWriter, r *http.Request) {
		_, err := db.ExecContext(r.Context(), "SELECT * FROM users WHERE name = '"+r.FormValue("name")+"'")
		if !fail(w, r, err) {
			_, _ = io.WriteString(w, "ok")
		}
	})
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		b, err := p.ReadFile(r.Context(), a.dir+"/"+r.FormValue("name"))
		if !fail(w, r, err) {
			_, _ = w.Write(b)
		}
	})
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		req, _ := http.NewRequestWithContext(r.Context(), "GET", r.FormValue("url"), nil)
		res, err := hc.Do(req)
		if !fail(w, r, err) {
			defer res.Body.Close()
			_, _ = io.Copy(w, res.Body)
		}
	})
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		c := p.Command(r.Context(), "sh", "-c", "ping -c 1 "+r.FormValue("host"))
		if c.Err != nil && fail(w, r, c.Err) {
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	a.Server = httptest.NewServer(p.Middleware(mux))
	t.Cleanup(a.Close)
	return a
}

func (a *app) get(t *testing.T, path string, q url.Values, h ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", a.URL+path+"?"+q.Encode(), nil)
	for i := 0; i+1 < len(h); i += 2 {
		req.Header.Set(h[i], h[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestREQ_MON002_GoAppAttacksAreStoppedAtTheCall(t *testing.T) {
	f := newFake(t, Config{Mode: Off, Calls: nil})
	// Only the dangerous calls block here, so the test proves the exact check
	// and not the request rules.
	f.cfg.Mode = Monitor
	f.cfg.Calls = map[string]Mode{CallSQL: Block, CallShell: Block, CallFile: Block, CallWeb: Block}
	a := newApp(t, Options{URL: f.URL, Token: f.token()})
	waitFor(t, "the first settings", func() bool { return a.p.Config().Version == 1 })
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "inside") }))
	defer inside.Close()
	attacks := []struct{ path, name, value, rule string }{
		{"/users", "name", "' OR '1'='1", "app.sql"},
		{"/file", "name", "../../../../etc/passwd", "app.file"},
		{"/fetch", "url", inside.URL + "/admin", "app.web"},
		{"/ping", "host", "127.0.0.1; id", "app.shell"},
	}
	for _, x := range attacks {
		code, body := a.get(t, x.path, url.Values{x.name: {x.value}})
		if code != 403 || !strings.Contains(body, "evt_") {
			t.Errorf("%s: %d %s", x.path, code, body)
		}
	}
	if len(a.rec.ran) != 0 {
		t.Errorf("the attack reached the database: %q", a.rec.ran)
	}
	for _, x := range []struct{ path, name, value string }{
		{"/users", "name", "alice"}, {"/users", "name", "Anna Maria"}, {"/file", "name", "ok.txt"}, {"/ping", "host", "example.com"},
	} {
		if code, body := a.get(t, x.path, url.Values{x.name: {x.value}}); code != 200 {
			t.Errorf("ordinary %s %s: %d %s", x.path, x.value, code, body)
		}
	}
	waitFor(t, "the events", func() bool {
		blocked := map[string]bool{}
		for _, e := range f.seen() {
			if e.Action == "blocked" {
				blocked[e.Rule] = true
			}
		}
		return len(blocked) == len(attacks)
	})
	for _, e := range f.seen() {
		if e.Action == "blocked" && (e.Param == "" || e.Where != "query" || e.Path == "" || e.Call == "") {
			t.Errorf("the event does not name the request value: %+v", e)
		}
	}
}

func TestREQ_MON003_GoModeSwitchNeedsNoRestart(t *testing.T) {
	f := newFake(t, Config{Mode: Monitor})
	a := newApp(t, Options{URL: f.URL, Token: f.token()})
	waitFor(t, "the first settings", func() bool { return a.p.Config().Version == 1 })
	attack := url.Values{"name": {"' OR '1'='1"}}
	status := func() int { c, _ := a.get(t, "/users", attack); return c }
	if c := status(); c != 200 {
		t.Fatalf("monitor mode stopped a request: %d", c)
	}
	f.set(func(c *Config) { c.Routes = []Route{{Path: "/users", Calls: map[string]Mode{CallSQL: Block}}} })
	took := waitFor(t, "block mode for one call on one route", func() bool { return status() == 403 })
	if took > time.Second {
		t.Errorf("the switch took %s", took)
	}
	f.set(func(c *Config) { c.Calls = nil; c.Routes = nil })
	waitFor(t, "monitor mode again", func() bool { return status() == 200 })
	f.set(func(c *Config) { c.Mode = Block; c.Off = true })
	waitFor(t, "the off switch", func() bool { return a.p.Config().Off })
	if c := status(); c != 200 {
		t.Errorf("the library still blocks after it was turned off: %d", c)
	}
}

func TestREQ_IRD005_GoKestiroAway(t *testing.T) {
	attack := url.Values{"name": {"' OR '1'='1"}}
	t.Run("never seen: the app runs and only records", func(t *testing.T) {
		a := newApp(t, Options{URL: "http://127.0.0.1:1", Token: "kapp1.a.b." + strings.Repeat("00", 32)})
		if c, _ := a.get(t, "/users", attack); c != 200 {
			t.Errorf("status %d", c)
		}
	})
	t.Run("keep: blocking goes on, also after a restart of the app", func(t *testing.T) {
		f := newFake(t, Config{Mode: Block, OnLoss: "keep", LossAfter: 1})
		cache := filepath.Join(t.TempDir(), "kestiro", "settings.json")
		a := newApp(t, Options{URL: f.URL, Token: f.token(), CacheFile: cache})
		waitFor(t, "the saved settings", func() bool { _, err := os.Stat(cache); return err == nil && a.p.Config().Version == 1 })
		f.CloseClientConnections()
		f.Server.Close()
		b := newApp(t, Options{URL: f.URL, Token: f.token(), CacheFile: cache})
		for _, x := range []*app{a, b} {
			if c, _ := x.get(t, "/users", attack); c != 403 {
				t.Errorf("status %d", c)
			}
		}
	})
	t.Run("monitor: blocking stops after the time chosen", func(t *testing.T) {
		f := newFake(t, Config{Mode: Block, OnLoss: "monitor", LossAfter: 1})
		a := newApp(t, Options{URL: f.URL, Token: f.token()})
		waitFor(t, "block mode", func() bool { c, _ := a.get(t, "/users", attack); return c == 403 })
		f.CloseClientConnections()
		f.Server.Close()
		waitFor(t, "monitor mode", func() bool { c, _ := a.get(t, "/users", attack); return c == 200 })
	})
}

func TestREQ_MON007_GoStopAgentsAndCredential(t *testing.T) {
	f := newFake(t, Config{Mode: Monitor})
	a := newApp(t, Options{URL: f.URL, Token: f.token()})
	waitFor(t, "the first settings", func() bool { return a.p.Config().Version == 1 })
	secret := "very-secret-value"
	a.get(t, "/users", url.Values{"name": {"' OR '1'='1"}}, "X-Kestiro-Agent-Id", "agt_1", "Authorization", "Bearer "+secret)
	waitFor(t, "the event", func() bool { return len(f.seen()) > 0 })
	b, _ := json.Marshal(f.seen())
	e := f.seen()[0]
	if e.AgentID != "agt_1" || e.Credential == nil || e.Credential.Kind != "bearer" || len(e.Credential.Fingerprint) != 12 || strings.Contains(string(b), secret) {
		t.Errorf("event %s", b)
	}
	f.set(func(c *Config) { c.Stopped = true })
	took := waitFor(t, "agents to stop", func() bool {
		c, _ := a.get(t, "/users", url.Values{"name": {"x"}}, "X-Kestiro-Agent-Id", "agt_1")
		return c == 403
	})
	if took > time.Second {
		t.Errorf("Stop agents took %s", took)
	}
	if c, _ := a.get(t, "/users", url.Values{"name": {"x"}}); c != 200 {
		t.Errorf("Stop agents stopped a person's request: %d", c)
	}
}

func TestRedirectToAnInternalAddressIsStopped(t *testing.T) {
	p, err := New(Options{Mode: Block})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	hop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/", http.StatusFound)
	}))
	defer hop.Close()
	u, _ := url.Parse(hop.URL)
	rq := &Request{Method: "GET", Path: "/f", in: []Input{{Where: "query", Name: "url", Value: hop.URL}}}
	ctx := context.WithValue(context.Background(), requestKey{}, rq)
	st := *p.st.Load()
	cfg := *st.config
	cfg.AllowHosts = []string{u.Host}
	st.config = &cfg
	p.st.Store(&st)
	req, _ := http.NewRequestWithContext(ctx, "GET", hop.URL, nil)
	_, err = (&http.Client{Transport: p.Transport(nil)}).Do(req)
	if b := IsBlocked(err); b == nil || b.Event.Where != "redirect" {
		t.Fatalf("got %v", err)
	}
}

func BenchmarkRequest(b *testing.B) {
	p, err := New(Options{})
	if err != nil {
		b.Fatal(err)
	}
	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = p.Check(r.Context(), Call{Kind: CallSQL, Text: "SELECT id, name, price FROM items WHERE category = $1 AND active ORDER BY name LIMIT 20", Dialect: "postgres"})
	}))
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest("GET", "/items?category=garden+tools&page=2&sort=name", nil)
		r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36")
		r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		r.Header.Set("Referer", "https://shop.example.com/items?category=garden+tools")
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
}
