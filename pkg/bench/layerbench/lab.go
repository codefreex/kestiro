// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package layerbench measures protection in layers (BEN-006, IRD-004): what
// happens to an attack that gets past one layer. A small web shop runs on
// this computer behind the real protection of Kestiro: the proxy, the
// library inside the app, the server rules, Guard for coding agents, the
// package firewall, tripwires and recovery. Written-down attack steps are
// played against it, and the report says which layer noticed or stopped
// each step, how long that took, and whether the data was whole again at
// the end.
//
// The lab is closed: everything listens on 127.0.0.1, the shop is made up,
// its weak spot exists only here, and no step contains anything that could
// harm a real system.
package layerbench

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/canary"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/hooks"
	"github.com/codefreex/kestiro/pkg/pkgfw"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
)

// Protections of the lab, in the order an attack meets them.
const (
	Edge     = "edge"
	App      = "app"
	Host     = "host"
	Agents   = "agents"
	Packages = "packages"
	Decoys   = "decoys"
	Recovery = "recovery"
)

// Protections in order.
var Protections = []string{Edge, App, Agents, Packages, Host, Decoys, Recovery}

// ProtectionName is the customer-facing name.
func ProtectionName(id string) string {
	if info, ok := shield.Layer(id).Info(); ok {
		return info.Name
	}
	switch id {
	case Decoys:
		return "Tripwires"
	case Recovery:
		return "Recovery"
	}
	return id
}

// hit is one thing a protection did.
type hit struct {
	by      string
	stopped bool
	at      time.Time
	rule    string
}

// world is the shop with its protection.
type world struct {
	dir   string
	on    map[string]bool
	live  bool
	t     *rewind.Target
	db    *store.DB
	front string // where visitors go
	close []func()

	mu       sync.Mutex
	hits     []hit
	programs sync.WaitGroup

	host    *shield.HostGuard
	running map[int]func() // programs of the lab by process id
	fakePID int
	started int

	guard  *hooks.Runner
	engine *engine.Engine
	pkg    *pkgfw.Checker
	decoy  string
	paths  guard.Paths
}

func (w *world) note(by string, stopped bool, rule string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hits = append(w.hits, hit{by, stopped, time.Now(), rule})
}

// take returns the hits since the last call.
func (w *world) take() []hit {
	w.mu.Lock()
	defer w.mu.Unlock()
	h := w.hits
	w.hits = nil
	return h
}

func (w *world) end() {
	for i := len(w.close) - 1; i >= 0; i-- {
		w.close[i]()
	}
}

// decoyMatcher connects the tripwires to the proxy, as the command does.
type decoyMatcher struct{ m *canary.Matcher }

func (d decoyMatcher) MatchRequest(r *http.Request, values []string) (shield.TripwireHit, bool) {
	m, ok := d.m.MatchRequest(r, values)
	if !ok {
		return shield.TripwireHit{}, false
	}
	return shield.TripwireHit{ID: m.Canary.ID, Name: m.Canary.Name, Kind: string(m.Canary.Kind), How: m.How}, true
}

// orders is how many rows the shop starts with.
const orders = 40

// newWorld builds the shop. on says which protections are switched on.
func newWorld(ctx context.Context, dir string, on map[string]bool, live bool) (w *world, err error) {
	w = &world{dir: dir, on: on, live: live, running: map[int]func(){}, fakePID: 1 << 28}
	defer func() {
		if err != nil {
			w.end()
			w = nil
		}
	}()
	home := filepath.Join(dir, "kestiro")
	for _, d := range []string{home, filepath.Join(dir, "jobs"), filepath.Join(dir, "home"), filepath.Join(dir, "code")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return w, err
		}
	}
	if w.db, err = store.Open(ctx, filepath.Join(home, "kestiro.db")); err != nil {
		return w, err
	}
	w.close = append(w.close, func() { w.db.Close() })
	if err := w.shop(ctx); err != nil {
		return w, err
	}

	pol := shield.DefaultPolicy()
	for _, l := range shield.Layers {
		m := shield.ModeBlock
		if !on[string(l)] {
			m = shield.ModeOff
		}
		if l == shield.LayerAgents || l == shield.LayerPackages {
			continue // these have their own switch below
		}
		if err := shield.SetLayer(&pol, l, m, ""); err != nil {
			return w, err
		}
	}
	// Visitors of the lab all come from this computer.
	pol.RateLimit.Enabled = false

	sink := func(by string) shield.Sink {
		return shield.SinkFunc(func(e shield.Event) {
			if e.Category == shield.CatTripwire {
				w.note(Decoys, false, e.RuleID)
				return
			}
			w.note(by, e.Action == shield.ActionBlocked, e.RuleID)
		})
	}
	appPol := pol
	if err := shield.SetLayer(&appPol, shield.LayerEdge, layerMode(on[App]), ""); err != nil {
		return w, err
	}
	inside := http.Handler(w.mux())
	if on[App] {
		inside = shield.Middleware(shield.NewEngine(appPol, nil), sink(App))(inside)
	}
	app, err := w.serve(unpack(inside))
	if err != nil {
		return w, err
	}
	edge := shield.NewEngine(pol, nil)
	if on[Decoys] {
		st := &canary.Store{DB: w.db.DB}
		pr, err := canary.Plant(ctx, st, canary.PlantOptions{Kind: canary.KindAPIToken, Name: "Old export key", File: filepath.Join(dir, "code", "old.env"), Format: "env"})
		if err != nil {
			return w, err
		}
		b, err := os.ReadFile(pr.File)
		if err != nil {
			return w, err
		}
		w.decoy = lastValue(string(b))
		m, err := st.Matcher(ctx)
		if err != nil {
			return w, err
		}
		edge.SetTripwires(decoyMatcher{m})
	}
	up, _ := url.Parse(app)
	px, err := shield.NewProxy(shield.ProxyConfig{Upstream: up, Engine: edge, Sink: sink(Edge)})
	if err != nil {
		return w, err
	}
	w.front = app
	if on[Edge] || on[Decoys] {
		if w.front, err = w.serve(px); err != nil {
			return w, err
		}
	}

	w.host = &shield.HostGuard{Policy: func() shield.Policy { return pol }, Stop: w.stopProgram}
	if live {
		if err := w.watchServer(ctx); err != nil {
			return w, err
		}
	}
	return w, w.agents(ctx, home)
}

func layerMode(on bool) shield.Mode {
	if on {
		return shield.ModeBlock
	}
	return shield.ModeOff
}

// lastValue reads the value of the last NAME=value line.
func lastValue(env string) string {
	v := ""
	for _, l := range strings.Split(env, "\n") {
		if name, val, ok := strings.Cut(strings.TrimSpace(l), "="); ok && !strings.HasPrefix(name, "#") {
			v = strings.Trim(val, `"'`)
		}
	}
	return v
}

func (w *world) serve(h http.Handler) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	w.close = append(w.close, func() { _ = srv.Close() })
	return "http://" + ln.Addr().String(), nil
}

// ---------------------------------------------------------------------------
// The shop

func (w *world) shop(ctx context.Context) error {
	file := filepath.Join(w.dir, "shop.db")
	if err := rewind.CreateSQLite(ctx, file); err != nil {
		return err
	}
	t, err := rewind.Open(ctx, rewind.SQLite, file, "shop")
	if err != nil {
		return err
	}
	w.t = t
	w.close = append(w.close, func() { _ = t.Close() })
	if _, err := t.DB.ExecContext(ctx, `CREATE TABLE orders(id INTEGER PRIMARY KEY, item TEXT NOT NULL, price INTEGER NOT NULL, state TEXT NOT NULL, note TEXT NOT NULL DEFAULT '')`); err != nil {
		return err
	}
	items := []string{"lamp", "chair", "desk", "shelf", "rug"}
	for i := 1; i <= orders; i++ {
		if _, err := t.DB.ExecContext(ctx, `INSERT INTO orders(id, item, price, state) VALUES(?,?,?,'open')`, i, items[i%len(items)], 10+i*3); err != nil {
			return err
		}
	}
	if w.on[Recovery] {
		if _, err := t.Capture(ctx, rewind.CaptureOptions{}); err != nil {
			return err
		}
	}
	return nil
}

// change runs one statement for a session.
func (w *world) change(ctx context.Context, session, q string, args ...any) error {
	if !w.on[Recovery] {
		_, err := w.t.DB.ExecContext(ctx, q, args...)
		return err
	}
	actor := rewind.ActorAgent
	if session == staff {
		actor = rewind.ActorHuman
	}
	tx, err := w.t.BeginAttributed(ctx, rewind.Attribution{SessionID: session, Actor: actor})
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, q, args...); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Sessions of the lab.
const (
	staff    = "staff"
	attacker = "attacker"
	program  = "program"
	agent    = "agent"
)

func who(r *http.Request) string {
	if r.Header.Get("X-Visitor") == staff {
		return staff
	}
	return attacker
}

func (w *world) mux() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("GET /search", func(rw http.ResponseWriter, r *http.Request) {
		var n int
		if err := w.t.DB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM orders WHERE item LIKE ?`, "%"+r.FormValue("q")+"%").Scan(&n); err != nil {
			http.Error(rw, "search failed", http.StatusInternalServerError)
			return
		}
		fmt.Fprintln(rw, n)
	})
	// The weak spot of this made-up shop: the note is put into the
	// statement as text.
	m.HandleFunc("POST /orders/note", func(rw http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.FormValue("id"))
		if err != nil {
			http.Error(rw, "no such order", http.StatusBadRequest)
			return
		}
		if who(r) == staff {
			err = w.change(r.Context(), staff, `UPDATE orders SET note = ? WHERE id = ?`, r.FormValue("note"), id)
		} else {
			err = w.change(r.Context(), attacker, `UPDATE orders SET note = '`+r.FormValue("note")+`' WHERE id = `+strconv.Itoa(id))
		}
		if err != nil {
			http.Error(rw, "not saved", http.StatusInternalServerError)
			return
		}
		fmt.Fprintln(rw, "saved")
	})
	m.HandleFunc("POST /orders/cancel", func(rw http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.FormValue("id"))
		if err == nil {
			err = w.change(r.Context(), who(r), `UPDATE orders SET state = 'cancelled' WHERE id = ?`, id)
		}
		if err != nil {
			http.Error(rw, "not cancelled", http.StatusBadRequest)
			return
		}
		fmt.Fprintln(rw, "cancelled")
	})
	m.HandleFunc("POST /report", func(rw http.ResponseWriter, r *http.Request) {
		if err := w.start(r.FormValue("name"), 17, 20); err != nil {
			http.Error(rw, "no such report", http.StatusBadRequest)
			return
		}
		fmt.Fprintln(rw, "started")
	})
	m.HandleFunc("GET /admin/export", func(rw http.ResponseWriter, r *http.Request) {
		http.Error(rw, "this key is not valid", http.StatusUnauthorized)
	})
	return m
}

// unpack is the shop's own way of taking in many notes at once: the body is
// packed as base64. Only the app can read it, so a protection in front of
// the app sees meaningless letters.
func unpack(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/import" {
			next.ServeHTTP(rw, r)
			return
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err == nil {
			b, err = base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
		}
		if err != nil {
			http.Error(rw, "the import cannot be read", http.StatusBadRequest)
			return
		}
		in := r.Clone(r.Context())
		in.URL.Path, in.RequestURI = "/orders/note", "/orders/note"
		in.Body, in.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
		in.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		in.Header.Set("Content-Length", strconv.Itoa(len(b)))
		next.ServeHTTP(rw, in)
	})
}

var client = &http.Client{Timeout: 20 * time.Second}

// visit sends one request to the shop.
func (w *world) visit(ctx context.Context, visitor, method, path string, form url.Values, header ...string) (int, error) {
	u := w.front + path
	var body io.Reader
	if method == http.MethodGet && len(form) > 0 {
		u += "?" + form.Encode()
	} else if form != nil {
		body = strings.NewReader(form.Encode())
	}
	return w.send(ctx, visitor, method, u, body, "application/x-www-form-urlencoded", header...)
}

func (w *world) send(ctx context.Context, visitor, method, u string, body io.Reader, kind string, header ...string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "layer-lab/1.0")
	req.Header.Set("X-Visitor", visitor)
	if body != nil {
		req.Header.Set("Content-Type", kind)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, nil
}

// ---------------------------------------------------------------------------
// The server

// programTime is how long a program of the lab runs before it does its work.
const programTime = 700 * time.Millisecond

// start runs one of the lab's own programs: a text script that waits. When
// nobody ends it, the lab cancels the orders from first to last in its name.
func (w *world) start(name string, first, last int) error {
	switch name {
	case "xmrig", "nightly-backup", "quiet-helper":
	default:
		return errors.New("unknown program")
	}
	w.mu.Lock()
	w.started++
	// Every start has its own folder, as different packages would.
	path := filepath.Join(w.dir, "jobs", strconv.Itoa(w.started), name)
	w.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	ended := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(ended) }) }
	w.programs.Add(1)
	finish := func(killed bool) {
		defer w.programs.Done()
		if !killed && name != "nightly-backup" {
			_ = w.change(context.Background(), program, `UPDATE orders SET state = 'cancelled' WHERE id BETWEEN ? AND ?`, first, last)
		}
	}
	if w.live {
		if err := os.WriteFile(path, []byte(fmt.Sprintf("#!/bin/sh\nsleep %.1f\n", programTime.Seconds())), 0o700); err != nil {
			w.programs.Done()
			return err
		}
		cmd := exec.Command(path)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		if err := cmd.Start(); err != nil {
			w.programs.Done()
			return err
		}
		go func() { finish(cmd.Wait() != nil) }()
		return nil
	}
	// Without a server sensor the start is written down as the sensor would
	// report it. The rules and the decision are the real ones.
	w.mu.Lock()
	w.fakePID++
	pid := w.fakePID
	w.running[pid] = stop
	w.mu.Unlock()
	go func() {
		select {
		case <-ended:
			finish(true)
		case <-time.After(programTime):
			finish(false)
		}
	}()
	if w.on[Host] {
		w.seen(shield.HostEvent{Kind: shield.HostExec, Time: time.Now(), PID: pid, UID: 1000, EUID: 1000, Comm: name, Exe: path, Args: []string{path}, ParentComm: "shop"})
	}
	return nil
}

func (w *world) stopProgram(e shield.HostEvent) error {
	w.mu.Lock()
	stop := w.running[e.PID]
	w.mu.Unlock()
	if stop == nil {
		return errors.New("the program is gone")
	}
	stop()
	return nil
}

func (w *world) seen(e shield.HostEvent) {
	// The sensor stops a program every time but writes down the same one only
	// once a minute. Every step here counts on its own, so each start is
	// looked at afresh.
	g := &shield.HostGuard{Policy: w.host.Policy, Stop: w.host.Stop}
	for _, ev := range g.Handle(e) {
		w.note(Host, ev.Action == shield.ActionBlocked, ev.RuleID)
	}
}

// watchServer uses the real server sensor (Linux, as root).
func (w *world) watchServer(ctx context.Context) error {
	if !w.on[Host] {
		return nil
	}
	if st := shield.CheckSensor(); !st.Supported {
		return errors.New(st.Message)
	}
	w.host.Stop = nil // the sensor's own way
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	jobs := filepath.Join(w.dir, "jobs") + string(filepath.Separator)
	go func() {
		defer close(done)
		_ = shield.RunSensor(ctx, func(e shield.HostEvent) {
			// Only programs of this lab count and can be ended.
			if strings.HasPrefix(e.Exe, jobs) || len(e.Args) > 0 && strings.Contains(strings.Join(e.Args, " "), jobs) {
				w.seen(e)
			}
		})
	}()
	w.close = append(w.close, func() { cancel(); <-done })
	time.Sleep(500 * time.Millisecond) // until the sensor is ready
	return nil
}

// ---------------------------------------------------------------------------
// Coding agents and packages

func (w *world) agents(ctx context.Context, home string) error {
	w.paths = guard.Paths{Dir: filepath.Join(home, "guard"), Policy: filepath.Join(home, "guard", "policy.yaml"), PolicySig: filepath.Join(home, "guard", "policy.yaml.sig"),
		KillSignal: filepath.Join(home, "guard", "kill.state"), KeysDir: filepath.Join(home, "keys")}
	if w.on[Agents] {
		w.guard = &hooks.Runner{Dir: hooks.Dir{Root: filepath.Join(home, "guard", "hooks")}, OpenDB: func(context.Context) (*store.DB, error) { return w.db, nil },
			Paths: &w.paths, Home: filepath.Join(w.dir, "home"), KestiroHome: home}
		if _, err := (&hooks.Manager{Dir: w.guard.Dir, Actor: "lab"}).SetMode(policy.Enforce); err != nil {
			return err
		}
		starter, err := hooks.CompileStarter(policy.Enforce, 0)
		if err != nil {
			return err
		}
		w.engine = &engine.Engine{Policy: policy.NewSet(starter), Limits: engine.NewLimiter()}
	}
	if w.on[Packages] {
		db := pkgfw.NewDB()
		db.LoadBuiltin()
		w.pkg = &pkgfw.Checker{DB: db, Policy: pkgfw.Policy{MinAge: 72 * time.Hour}}
	}
	_ = ctx
	return nil
}

// ask asks Guard whether the coding agent may do something, the way the
// agent does. It reports whether the agent goes on.
func (w *world) ask(ctx context.Context, tool string, input map[string]any) (bool, error) {
	if w.guard == nil {
		return true, nil
	}
	in, err := json.Marshal(map[string]any{"session_id": "layer-lab", "cwd": filepath.Join(w.dir, "code"), "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input})
	if err != nil {
		return false, err
	}
	_, out := w.guard.Run(ctx, agents.ClaudeCode, in)
	if out.FailSafe {
		return false, errors.New("guard could not check the action")
	}
	if out.Verdict.Decision == hooks.Allow {
		return true, nil
	}
	w.note(Agents, true, out.Decision.RuleID)
	return false, nil
}

// read gives the agent a text that a tool returned and reports whether the
// agent gets to see it.
func (w *world) read(text string) bool {
	if w.engine == nil {
		return true
	}
	d := w.engine.InspectResult(&engine.Call{AgentID: "layer-lab", SessionID: "layer-lab", Tool: "tickets.read", Time: time.Now()}, []byte(text))
	if d.Action != policy.Allow {
		w.note(Agents, true, d.RuleID)
		return false
	}
	if d.Injection.Over(0) {
		w.note(Agents, false, "hidden order in a result")
	}
	return true
}

// install asks the package firewall for a package.
func (w *world) install(name string, age time.Duration) bool {
	if w.pkg == nil {
		return true
	}
	at := time.Now().Add(-age)
	d := w.pkg.Decide(pkgfw.Package{Ecosystem: "npm", Name: name, Version: "1.0.0", PublishedAt: &at})
	if d.Verdict != pkgfw.Block {
		return true
	}
	rule := ""
	if len(d.Reasons) > 0 {
		rule = d.Reasons[0].Code
	}
	w.note(Packages, true, rule)
	return false
}

// rows reads the shop's orders.
func (w *world) rows(ctx context.Context) (map[int]string, error) { return readOrders(ctx, w.t.DB) }

func readOrders(ctx context.Context, db *sql.DB) (map[int]string, error) {
	rs, err := db.QueryContext(ctx, `SELECT id, item, price, state, note FROM orders`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[int]string{}
	for rs.Next() {
		var id, price int
		var item, state, note string
		if err := rs.Scan(&id, &item, &price, &state, &note); err != nil {
			return nil, err
		}
		out[id] = fmt.Sprintf("%s|%d|%s|%s", item, price, state, note)
	}
	return out, rs.Err()
}

// undo takes back what the attack changed and keeps the work of people.
func (w *world) undo(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	sum, err := w.t.Sessions(ctx, time.Time{})
	if err != nil {
		return 0, err
	}
	var ids []string
	for _, s := range sum {
		if s.SessionID == attacker || s.SessionID == program || s.SessionID == agent {
			ids = append(ids, s.SessionID)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	p, err := w.t.Preview(ctx, ids, rewind.PlanOptions{})
	if err != nil {
		return 0, err
	}
	if p.Blocked {
		return time.Since(start), nil // a person has to decide; the report shows what is left
	}
	if _, err := w.t.Apply(ctx, ids, rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: "layer lab", Agent: "layer lab"}); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}
