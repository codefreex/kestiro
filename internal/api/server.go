// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package api is the local REST API (/api/v1) that `kestiro ui` serves on
// 127.0.0.1 for the open-source console. The contract is
// docs/api/local-api.openapi.yaml; docs/api/local-api.md explains auth,
// errors, paging and the event stream.
//
// The handlers sit on the real engines in cli/pkg (findings, guard, approvals,
// assets, rewind, evidence, report, incident, dome, shield, router config and
// budget). When an engine has nothing, lists are empty; when a feature cannot
// run on this machine, /status says so and the endpoint answers 503
// engine_unavailable. Nothing here invents data.
package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/incident"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/rotate"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan/profile"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// ScanJob is one scan the console asked for.
type ScanJob struct {
	ProjectID   string
	ProjectRoot string
	Kinds       []string // empty: every kind
	BudgetUSD   *float64 // nil: the per-command cap from the config
	DiffBase    string
	// Profile is the plan of the scan profile that was chosen, if any.
	Profile *profile.Plan
	// Verify reproduces the serious findings after the scan; OnVerify hears
	// how far that is, with the stored scan's id.
	Verify   bool
	OnVerify func(scanID string, p verify.AutoProgress)
}

// ScanOutcome is what a scan runner reports back.
type ScanOutcome struct {
	ScanID  string   // the findings store scan id (empty when nothing was stored)
	Partial bool     // budget or time ran out
	Notes   []string // plain-language notes
}

// Runners run the model-backed and sandboxed engines. `kestiro ui` wires them
// to the same code the CLI commands use; a nil runner makes its endpoints
// answer 503 engine_unavailable.
type Runners struct {
	Scan func(ctx context.Context, job ScanJob) (*ScanOutcome, error)
	// VerifyScan reproduces the serious findings of a stored scan.
	VerifyScan func(ctx context.Context, job ScanVerifyJob) (*verify.AutoResult, error)
	Verify     func(ctx context.Context, projectRoot, ref string) (*verify.Result, error)
	// KeyReach asks the service that issued a leaked key what it opens, and
	// keeps the answer with the finding.
	KeyReach func(ctx context.Context, projectRoot string, f *findings.Finding) (*rotate.Reach, error)
	Fix      func(ctx context.Context, projectRoot, ref string, candidates int, budgetUSD *float64) (*fix.Result, error)
	// Deployed runs the proofs again after a deploy.
	Deployed func(ctx context.Context, svc *deliver.Service, run deliver.DeployRun) ([]*deliver.DeployCheck, error)
	// FixAlert and DeployAlert tell the team's channel what happened to a fix
	// and what a check after a deploy showed.
	FixAlert    func(context.Context, *deliver.Record, deliver.Event)
	DeployAlert func(context.Context, *deliver.DeployCheck)
	// Upgrade opens pull requests for scheduled jobs that upgrade vulnerable
	// packages, and OpenPulls counts how many of a job's are still open.
	Upgrade   watchers.UpgradeFunc
	OpenPulls func(ctx context.Context, fixIDs []string) (int, error)
}

// Options configure a Server.
type Options struct {
	// DB is the opened local database (store.OpenDefault).
	DB *store.DB
	// Home is the Kestiro folder (store.Home()).
	Home string
	// ConfigPath is the user config file (config.Path("")).
	ConfigPath string
	// Actor is the local person's name, used in audit entries.
	Actor string
	// Runners run scans, verification and fixes.
	Runners Runners
	// Disclosure is the service behind the Disclosure pages; nil when it
	// could not be opened.
	Disclosure *Disclosure
	// Alerts tune the alerts this console sends.
	Alerts AlertOptions
	// Now returns the current time (tests).
	Now func() time.Time
	// Logf receives operational log lines. Lines never contain tokens.
	Logf func(format string, args ...any)
	// SandboxProbe reports which sandboxes work here. Default: sandbox.Probe.
	SandboxProbe func(ctx context.Context) []sandbox.Status
	// PingInterval is how often the event stream sends a keep-alive (15 s).
	PingInterval time.Duration
	// WatchInterval is how often records written by other processes
	// (Guard gateways, runtime monitoring) are read into the stream (1 s).
	WatchInterval time.Duration
	// TokenTTL is how long the one-time login token is valid (10 min).
	TokenTTL time.Duration
	// Static serves the console. When nil, only /api is served.
	Static fs.FS
	// Interactive is true when kestiro ui was started from a person's own
	// terminal. Without it the console can read, triage and stop agents,
	// but the actions only a person may take (approving agent calls,
	// lifting a stop, changing or signing policies, raising automation,
	// writing recoveries) are refused: the same rule the CLI applies to
	// those commands, so an agent cannot start a console of its own and
	// answer its own approvals.
	Interactive bool
}

// Server is the local API plus the embedded console.
type Server struct {
	o   Options
	now func() time.Time

	api     *http.ServeMux
	handler http.Handler
	static  http.Handler

	mu    sync.RWMutex
	hosts map[string]bool // allowed Host header values
	orig  map[string]bool // allowed Origin values

	auth *authState
	bus  *Bus
	jobs *jobRegistry

	fnd       *findings.Store
	kill      *killswitch.Switch
	rec       *recorder.Recorder
	appr      *approvals.Service
	assets    *assets.Registry
	incidents *incident.Store
	rules     *shield.RuleStore
	gpaths    guard.Paths

	sandboxMu      sync.Mutex
	sandboxAt      time.Time
	sandboxRes     []sandbox.Status
	sandboxProbing bool
	sandboxDone    chan struct{}

	bulkMu   sync.Mutex
	bulkUndo map[string]*bulkUndo

	// answeredHere holds requests answered through this console, so the
	// watcher does not announce them a second time.
	answeredHere sync.Map

	alerts     alertState
	scansReg   *scanRegistry
	fixes      *fixesAPI
	desk       *deskAPI
	posture    *postureAPI
	resilience *resilienceAPI
	changed    changedSessions

	challenges challenges // for new confirmation devices

	// runCtx ends when Close is called. Feature mount hooks (routes_*.go)
	// start their background work with it and track it in wg, so Close
	// waits for it.
	runCtx context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New builds a Server over the engines in o.DB.
func New(ctx context.Context, o Options) (*Server, error) {
	if o.DB == nil {
		return nil, errors.New("api: a database is required")
	}
	if o.Home == "" {
		h, err := store.Home()
		if err != nil {
			return nil, err
		}
		o.Home = h
	}
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().UTC() }
	}
	if o.Actor == "" {
		o.Actor = localActor()
	}
	if o.PingInterval <= 0 {
		o.PingInterval = 15 * time.Second
	}
	if o.WatchInterval <= 0 {
		o.WatchInterval = time.Second
	}
	if o.TokenTTL <= 0 {
		o.TokenTTL = 10 * time.Minute
	}
	if o.SandboxProbe == nil {
		o.SandboxProbe = func(ctx context.Context) []sandbox.Status { return sandbox.Probe(ctx, sandbox.DefaultRunners()) }
	}
	s := &Server{o: o, now: o.Now, hosts: map[string]bool{}, orig: map[string]bool{}, bulkUndo: map[string]*bulkUndo{}}
	gp, err := guard.DefaultPaths()
	if err != nil {
		return nil, fmt.Errorf("find the guard folder: %w", err)
	}
	s.gpaths = gp
	keys, err := trustedProofKeys(o.Home)
	if err != nil {
		return nil, err
	}
	s.fnd = findings.New(o.DB, findings.Options{Trusted: keys, Now: o.Now})
	s.rec = recorder.New(o.DB)
	s.appr = approvals.New(o.DB, approvals.Options{})
	s.assets = assets.New(o.DB)
	s.incidents = incident.New(o.DB)
	s.rules = &shield.RuleStore{DB: o.DB.DB}

	runCtx, cancel := context.WithCancel(context.Background())
	s.runCtx, s.cancel = runCtx, cancel
	s.bus = newBus(o.DB, o.Now)
	s.jobs = newJobRegistry(o.Now, o.DB)
	s.auth = newAuthState(o.Now, o.TokenTTL)

	ks, err := killswitch.Open(ctx, o.DB, killswitch.Options{SignalPath: gp.KillSignal, Now: o.Now})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("open the kill switch: %w", err)
	}
	s.kill = ks

	s.api = http.NewServeMux()
	s.routes()
	if o.Static != nil {
		s.static = newStaticHandler(o.Static)
	}
	s.handler = s.deskDoor(http.HandlerFunc(s.serve))

	// Background work: kill switch sync with other processes, approval
	// expiry and announcements, sandbox probe.
	// What finished while no console was open (scans, Guard decisions) is
	// recorded first, so Recent activity shows it.
	fmark := s.findingsStart(runCtx)
	s.recordMissedScans(runCtx, fmark.scan)
	guardSeen := s.recordMissedGuard(runCtx)
	s.wg.Add(6)
	go func() { defer s.wg.Done(); ks.Watch(runCtx, 0) }()
	go func() { defer s.wg.Done(); s.watchKill(runCtx) }()
	go func() { defer s.wg.Done(); s.watchApprovals(runCtx) }()
	go func() { defer s.wg.Done(); s.watchGuard(runCtx, o.WatchInterval, guardSeen) }()
	go func() { defer s.wg.Done(); s.watchRuntime(runCtx, o.WatchInterval) }()
	go func() { defer s.wg.Done(); s.watchFindings(runCtx, o.WatchInterval, fmark) }()
	s.startRecoveryUpkeep(runCtx)
	s.sandboxStatus(runCtx) // starts the first probe in the background
	setCurrentBus(s.bus)
	return s, nil
}

// Close stops background work and running jobs.
func (s *Server) Close() {
	setCurrentBus(nil)
	s.cancel()
	s.jobs.cancelAll()
	s.bus.closeAll()
	s.wg.Wait()
}

// Handler returns the HTTP handler (API, event stream and console).
func (s *Server) Handler() http.Handler { return s.handler }

// SetAddr records the address the server listens on. Only requests whose
// Host is 127.0.0.1:<port>, localhost:<port> or [::1]:<port> are served
// (DNS-rebinding defence), and writes must come from that origin.
func (s *Server) SetAddr(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return fmt.Errorf("listen port %q is not a number", port)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts.addr = "localhost:" + port
	s.hosts = map[string]bool{}
	s.orig = map[string]bool{}
	for _, h := range []string{"127.0.0.1", "localhost", "[::1]"} {
		s.hosts[h+":"+port] = true
		s.orig["http://"+h+":"+port] = true
	}
	s.auth.setCookieName(SessionCookie + "_" + port)
	return nil
}

// IssueLoginToken makes the one-time login token (32 random bytes,
// base64url) that the printed link carries in its fragment. Any earlier
// unused token stops working.
func (s *Server) IssueLoginToken() string { return s.auth.issue() }

// LoginURL is the link `kestiro ui` prints and opens.
func LoginURL(addr, token string) string {
	return "http://" + addr + "/auth#token=" + token
}

func (s *Server) logf(format string, a ...any) {
	if s.o.Logf != nil {
		s.o.Logf("%s", redact.String(fmt.Sprintf(format, a...)))
	}
}

// ---------------------------------------------------------------- request plumbing

type ctxKey int

const (
	keyRequestID ctxKey = iota
)

func requestID(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v, ok := r.Context().Value(keyRequestID).(string); ok {
		return v
	}
	return ""
}

func newRequestID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "req_" + hex.EncodeToString(b)
}

func isWrite(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// middleware applies the checks every request goes through, in order:
// request id, Host check, security headers, then for /api the cache rule,
// Origin and write-header checks and the session.
func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := newRequestID()
		r = r.WithContext(context.WithValue(r.Context(), keyRequestID, id))
		h := w.Header()
		h.Set("X-Request-Id", id)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		defer func() {
			if v := recover(); v != nil {
				s.logf("request %s panicked: %v", id, v)
				writeProblem(w, r, problemf("internal", "Kestiro could not finish this request. The request id helps when reporting it."))
			}
		}()

		if !s.hostAllowed(r.Host) {
			writeProblem(w, r, problemf("forbidden", "This address is not served. Open the link that kestiro ui printed."))
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api" {
			if isWrite(r.Method) {
				writeProblem(w, r, problemf("method_not_allowed", "Only reading is allowed here."))
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		h.Set("Cache-Control", "no-store")
		if isWrite(r.Method) || r.Method == http.MethodOptions {
			if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
				writeProblem(w, r, problemf("forbidden", "Requests from other sites are refused."))
				return
			}
			if o := r.Header.Get("Origin"); o != "" && !s.originAllowed(o) {
				writeProblem(w, r, problemf("forbidden", "Requests from other sites are refused."))
				return
			}
			if r.Method == http.MethodOptions {
				// No CORS: a preflight is never approved.
				writeProblem(w, r, problemf("forbidden", "Requests from other sites are refused."))
				return
			}
			if r.Header.Get("X-Kestiro-Request") != "1" {
				writeProblem(w, r, problemf("missing_request_header", "Every change needs the header X-Kestiro-Request: 1."))
				return
			}
		}
		if !(r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/session") {
			// The event stream is opened by EventSource, which cannot add
			// the session header; it only reads.
			stream := r.Method == http.MethodGet && r.URL.Path == "/api/v1/events/stream"
			if !s.auth.valid(r, stream) {
				writeProblem(w, r, problemf("unauthorized", "Run kestiro ui and open the link it prints."))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// personOnly guards the actions only a person may take. They need a console
// started from an interactive terminal, and a request the browser made from
// the console page itself (Sec-Fetch-Site: same-origin and a matching
// Origin, which browsers always send on these requests). The header check is
// defence in depth: it stops plain scripts, not a client that forges headers.
func (s *Server) personOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.o.Interactive {
			writeProblem(w, r, problemf("forbidden", "This console was started without a terminal, so it cannot approve agent calls, lift a stop, change policies or automation, or write recoveries. Stop it and run kestiro ui from your own terminal."))
			return
		}
		if r.Header.Get("Sec-Fetch-Site") != "same-origin" || r.Header.Get("Origin") == "" {
			writeProblem(w, r, problemf("forbidden", "Do this from the Kestiro console page in your browser."))
			return
		}
		next(w, r)
	}
}

func (s *Server) hostAllowed(host string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hosts[strings.ToLower(host)]
}

func (s *Server) originAllowed(o string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.orig[strings.ToLower(o)]
}

// serve dispatches to the API mux or the console.
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		s.api.ServeHTTP(w, r)
		return
	}
	if s.static == nil {
		writeProblem(w, r, problemf("not_found", "The console is not part of this server."))
		return
	}
	s.static.ServeHTTP(w, r)
}

// notFoundAPI answers unknown /api paths, or 405 when the path exists for
// another method.
func (s *Server) notFoundAPI(w http.ResponseWriter, r *http.Request) {
	var allow []string
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if m == r.Method {
			continue
		}
		r2 := r.Clone(r.Context())
		r2.Method = m
		if _, pat := s.api.Handler(r2); pat != "" && pat != "/api/" {
			allow = append(allow, m)
		}
	}
	if len(allow) > 0 {
		w.Header().Set("Allow", strings.Join(allow, ", "))
		writeProblem(w, r, problemf("method_not_allowed", "Use %s for this address.", strings.Join(allow, " or ")))
		return
	}
	writeProblem(w, r, problemf("not_found", "There is no such API address."))
}

// ---------------------------------------------------------------- JSON helpers

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// decode reads a JSON body into v. An empty body is allowed when optional.
func decode(r *http.Request, v any, optional bool) *Problem {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return problemf("bad_request", "The request body could not be read.")
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		if optional {
			return nil
		}
		return problemf("bad_request", "The request needs a JSON body.")
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	if err := dec.Decode(v); err != nil {
		return problemf("bad_request", "The request body is not valid JSON for this action.")
	}
	return nil
}

// ---------------------------------------------------------------- paging

type cursorState struct {
	Offset int `json:"o"`
}

func encodeCursor(off int) *string {
	b, _ := json.Marshal(cursorState{Offset: off})
	s := base64.RawURLEncoding.EncodeToString(b)
	return &s
}

// pageParams reads cursor and limit (1 to 200, default 50).
func pageParams(r *http.Request) (offset, limit int, p *Problem) {
	limit = 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return 0, 0, invalidField("limit", "limit must be a whole number from 1 to 200.")
		}
		limit = n
	}
	if c := r.URL.Query().Get("cursor"); c != "" {
		raw, err := base64.RawURLEncoding.DecodeString(c)
		var st cursorState
		if err != nil || json.Unmarshal(raw, &st) != nil || st.Offset < 0 {
			return 0, 0, invalidField("cursor", "The cursor is not valid; start from the first page.")
		}
		offset = st.Offset
	}
	return offset, limit, nil
}

// paginate cuts one page out of all.
func paginate[T any](all []T, offset, limit int, withTotal bool) Page[T] {
	out := Page[T]{Items: []T{}}
	if offset < len(all) {
		end := offset + limit
		if end > len(all) {
			end = len(all)
		}
		out.Items = append(out.Items, all[offset:end]...)
		if end < len(all) {
			out.NextCursor = encodeCursor(end)
		}
	}
	if withTotal {
		n := len(all)
		out.Total = &n
	}
	return out
}

// listPage writes a page or the paging problem.
func listPage[T any](w http.ResponseWriter, r *http.Request, all []T, withTotal bool) {
	off, lim, p := pageParams(r)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	writeJSON(w, http.StatusOK, paginate(all, off, lim, withTotal))
}

// ---------------------------------------------------------------- misc

func localActor() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		name := u.Username
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		return name
	}
	return "local user"
}

func (s *Server) human() Actor { return Actor{Kind: "human", Name: s.o.Actor} }

func ptr[T any](v T) *T { return &v }

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func keysDir(home string) string { return filepath.Join(home, "keys") }
