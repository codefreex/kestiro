// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// AgentHeader lets a local Guard-routed agent say who it is, so events can
// be attributed to that agent (MON-007). It is believed only from this
// machine or a trusted proxy.
const AgentHeader = "X-Kestiro-Agent-Id"

// RequestIDHeader carries the proxy's request reference.
const RequestIDHeader = "X-Kestiro-Request-Id"

// ProxyConfig configures a reverse proxy.
type ProxyConfig struct {
	// Upstream is the application, e.g. http://127.0.0.1:3000.
	Upstream *url.URL
	Engine   *Engine
	// Sink receives events (normally a Recorder). May be nil.
	Sink Sink
	// OnTripwire is called when a request touches a tripwire.
	OnTripwire func(hit TripwireHit, r *http.Request, clientIP string)
	// Transport overrides the upstream transport (tests).
	Transport http.RoundTripper
	// Now overrides the clock (tests).
	Now func() time.Time
	// UpstreamHost sends the app's own host name instead of the one the
	// client asked for (needed for hosted apps behind HTTPS).
	UpstreamHost bool
	// ErrorLog receives proxy errors. Messages never contain request data.
	ErrorLog func(msg string)
}

// Proxy is a filtering reverse proxy (MON-004 edge protection).
type Proxy struct {
	cfg      ProxyConfig
	rp       *httputil.ReverseProxy
	rateNote *throttle
	now      func() time.Time
}

// NewProxy builds a proxy for cfg.
func NewProxy(cfg ProxyConfig) (*Proxy, error) {
	if cfg.Upstream == nil || cfg.Upstream.Host == "" {
		return nil, errors.New("the app address (upstream) is missing")
	}
	if cfg.Upstream.Scheme != "http" && cfg.Upstream.Scheme != "https" {
		return nil, fmt.Errorf("the app address must start with http:// or https://, not %q", cfg.Upstream.Scheme)
	}
	if cfg.Engine == nil {
		return nil, errors.New("no rule engine")
	}
	p := &Proxy{cfg: cfg, rateNote: newThrottle(10 * time.Second), now: cfg.Now}
	if p.now == nil {
		p.now = time.Now
	}
	up := cfg.Upstream
	p.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(up)
			pr.SetXForwarded()
			if pr.In.TLS == nil && connTLS(pr.In.Context()) {
				// The client spoke HTTPS to the proxy; tell the app so it
				// does not redirect to https in a loop or mark cookies wrongly.
				pr.Out.Header.Set("X-Forwarded-Proto", "https")
			}
			if !cfg.UpstreamHost {
				pr.Out.Host = pr.In.Host
			}
		},
		Transport: cfg.Transport,
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode == http.StatusSwitchingProtocols && resp.Request != nil {
				stopFraming(resp.Request.Context())
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if cfg.ErrorLog != nil && !errors.Is(err, context.Canceled) {
				cfg.ErrorLog("the app did not answer: " + scrubErr(err))
			}
			writePage(w, http.StatusBadGateway, "The app is not answering",
				"Runtime monitoring could not reach the app behind it. Try again in a moment.",
				r.Header.Get(RequestIDHeader))
		},
	}
	return p, nil
}

func scrubErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Op + ": " + ue.Err.Error()
	}
	return err.Error()
}

func newRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isLocal(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

// readBody reads up to limit bytes for inspection and puts the body back
// so the whole of it is still sent upstream.
func readBody(r *http.Request, limit int64) ([]byte, bool, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, false, nil
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, false, err
	}
	truncated := int64(len(buf)) > limit
	orig := r.Body
	r.Body = readCloser{Reader: io.MultiReader(bytes.NewReader(buf), orig), Closer: orig}
	if truncated {
		buf = buf[:limit]
	}
	return buf, truncated, nil
}

type readCloser struct {
	io.Reader
	io.Closer
}

// ServeHTTP inspects a request, records what was found and either refuses
// it or passes it to the app.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	r.Header.Set(RequestIDHeader, reqID)
	w.Header().Set(RequestIDHeader, reqID)
	e := p.cfg.Engine
	pol := e.Policy()
	client := e.ClientIP(r)

	problems := framingProblems(r.Context())
	body, truncated, err := readBody(r, pol.MaxBodyInspect)
	if err != nil {
		writePage(w, http.StatusBadRequest, "Request could not be read", "The request body could not be read.", reqID)
		return
	}
	v := p.inspect(Request{R: r, Body: body, Truncated: truncated, ClientIP: client, Smuggling: problems})

	// Finding out who made a request costs time, so it happens only for
	// requests that are recorded.
	var who Identity
	if v.Tripwire != nil || len(v.Decisions) > 0 {
		who = Identify(r, client)
	}
	r.Header.Del(AgentHeader)

	if v.Tripwire != nil {
		ev := Event{Source: SourceProxy, Category: CatTripwire, RuleID: "tripwire." + v.Tripwire.Kind,
			Title: "Tripwire touched: " + v.Tripwire.Name, Severity: core.SevCritical, Action: ActionAlert,
			Mode: pol.Mode, Method: r.Method, Host: r.Host, Path: r.URL.Path, ClientIP: client,
			UserAgent: r.UserAgent(), RequestID: reqID,
			Detail: map[string]any{"tripwire_id": v.Tripwire.ID, "how": v.Tripwire.How}}
		who.apply(&ev)
		p.record(ev)
		if p.cfg.OnTripwire != nil {
			p.cfg.OnTripwire(*v.Tripwire, r, client)
		}
		if v.Tripwire.How == "route" {
			// The decoy route belongs to Kestiro: answer like a real sign-in wall.
			writeDecoy(w)
			return
		}
	}

	if prim := v.Primary(); prim != nil {
		ev := p.eventFor(r, v, prim, client, reqID, who)
		if prim.Category != CatRate || p.rateNote.allow(client, p.now()) {
			p.record(ev)
		}
	}
	if v.Block {
		if v.Status == http.StatusTooManyRequests && v.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(v.RetryAfter/time.Second)+1))
		}
		title, msg := "Request blocked", "This request was blocked by Kestiro runtime monitoring."
		switch v.Status {
		case http.StatusTooManyRequests:
			title, msg = "Too many requests", "Too many requests came from your address. Wait a moment and try again."
		case http.StatusRequestEntityTooLarge:
			title, msg = "Request too large", "The request body is too large to be checked."
		case http.StatusBadRequest:
			title, msg = "Bad request", "The request framing is ambiguous and was refused."
		}
		writePage(w, v.Status, title, msg, reqID)
		return
	}
	p.rp.ServeHTTP(w, r)
}

func (p *Proxy) inspect(req Request) (v Verdict) {
	defer func() {
		if rec := recover(); rec != nil {
			// Fail open on an inspection bug: the app keeps working and the
			// problem is reported.
			if p.cfg.ErrorLog != nil {
				p.cfg.ErrorLog(fmt.Sprintf("inspection failed and the request was let through: %v", rec))
			}
			v = Verdict{}
		}
	}()
	return p.cfg.Engine.Inspect(req)
}

func hostOnly(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

func (p *Proxy) eventFor(r *http.Request, v Verdict, prim *Decision, client, reqID string, who Identity) Event {
	action := ActionLogged
	if v.Block {
		action = ActionBlocked
	}
	var rules []string
	for _, d := range v.Decisions {
		rules = append(rules, d.RuleID)
	}
	detail := map[string]any{"rules": rules}
	if v.Incomplete {
		detail["body_inspected_partly"] = true
	}
	if v.Tripwire != nil {
		detail["tripwire_id"] = v.Tripwire.ID
	}
	ev := Event{Source: SourceProxy, Category: prim.Category, RuleID: prim.RuleID, Title: prim.Title,
		Severity: prim.Severity, Action: action, Mode: prim.Mode, Method: r.Method, Host: r.Host,
		Path: r.URL.Path, Location: prim.Where, Param: prim.Name, Sample: prim.Sample, ClientIP: client,
		UserAgent: r.UserAgent(), RequestID: reqID,
		TempRuleID: prim.TempRuleID, Detail: detail}
	who.apply(&ev)
	if prim.TempRuleID != "" {
		for _, t := range p.cfg.Engine.Rules() {
			if t.ID == prim.TempRuleID {
				ev.FindingRef = t.FindingRef
			}
		}
	}
	return ev
}

func (p *Proxy) record(e Event) {
	if p.cfg.Sink != nil {
		e.At = p.now().UTC()
		p.cfg.Sink.Record(e)
	}
}

func writePage(w http.ResponseWriter, status int, title, msg, ref string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	refLine := ""
	if ref != "" {
		refLine = `<p class="ref">Reference: ` + html.EscapeString(ref) + `</p>`
	}
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>%s</title>
<style>body{font-family:system-ui,sans-serif;max-width:36rem;margin:15vh auto;padding:0 1rem;color:#1b1f2a}
h1{font-size:1.4rem}.ref{color:#555;font-family:monospace}</style></head>
<body><h1>%s</h1><p>%s</p>%s<p>If you think this is a mistake, contact the site owner and quote the reference.</p></body></html>`,
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(msg), refLine)
}

func writeDecoy(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
	w.WriteHeader(http.StatusUnauthorized)
	fmt.Fprint(w, `<!DOCTYPE html><html><head><title>Sign in</title></head><body><h1>Sign in required</h1>
<form method="post"><input name="username" placeholder="Username"><input name="password" type="password" placeholder="Password"><button>Sign in</button></form></body></html>`)
}

// ---------------------------------------------------------------------------
// Server

// Server runs a proxy on an address.
type Server struct {
	Addr    string
	Handler http.Handler
	// TLSCertFile and TLSKeyFile turn on HTTPS.
	TLSCertFile string
	TLSKeyFile  string
	// OnMalformed is called when the connection parser sees a request the
	// server will refuse (for example two different Content-Length values).
	OnMalformed func(remote string, problems []string)
	// Ready, when set, receives the bound address once listening.
	Ready func(addr net.Addr)
}

// ListenAndServe serves until ctx ends, then shuts down gracefully.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.Addr, err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	var tcfg *tls.Config
	if s.TLSCertFile != "" || s.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(s.TLSCertFile, s.TLSKeyFile)
		if err != nil {
			ln.Close()
			return fmt.Errorf("load TLS certificate: %w", err)
		}
		tcfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"}}
	}
	sl := &sniffListener{Listener: ln, tls: tcfg, onMalformed: s.OnMalformed}
	hs := &http.Server{
		Handler:           s.Handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ConnContext:       connContext,
		// HTTP/2 needs the TLS connection type, which the parser wraps;
		// HTTP/1.1 only is deliberate here.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:     nil,
	}
	if s.Ready != nil {
		s.Ready(ln.Addr())
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(sl) }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
		return nil
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// MalformedEvent builds the event recorded for a refused connection.
func MalformedEvent(remote string, problems []string, mode Mode) Event {
	action := ActionBlocked // the server refuses these in every mode
	return Event{Source: SourceProxy, Category: CatSmuggling, RuleID: ruleSmugglingConn.ID,
		Title: ruleSmugglingConn.Title, Severity: ruleSmugglingConn.Severity, Action: action, Mode: mode,
		ClientIP: hostOnly(remote), Location: "framing", Sample: strings.Join(problems, "; ")}
}
