// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/pins"
)

// maxBody bounds request and response bodies the gateway reads to check.
const maxBody = 16 << 20

// Headers that belong to one hop and are never forwarded.
var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// Headers the gateway reads itself and never forwards.
const (
	HeaderAgentToken    = "Kestiro-Agent-Token"
	HeaderUpstreamAuth  = "Kestiro-Upstream-Authorization"
	HeaderApproval      = "Kestiro-Approval"
	HeaderSession       = "Kestiro-Session"
	HeaderUser          = "Kestiro-User" // the person the agent works for
	HeaderStatus        = "Kestiro-Status"
	headerKestiroPrefix = "Kestiro-"
)

type ctxKey int

const (
	identityKey ctxKey = iota
	usedAuthHeaderKey
)

// WithIdentity attaches the caller's identity to a request context.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey, id)
}

// IdentityFrom returns the identity attached by WithIdentity.
func IdentityFrom(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey).(Identity)
	return id, ok
}

// upstreamHeaders copies the client's headers for the upstream request,
// minus hop-by-hop headers, Kestiro's own headers and (when the Kestiro
// credential travelled in it) Authorization.
func upstreamHeaders(r *http.Request, extra http.Header) http.Header {
	h := r.Header.Clone()
	for _, k := range hopHeaders {
		h.Del(k)
	}
	if v := r.Header.Get("Connection"); v != "" {
		for _, f := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(f))
		}
	}
	if used, _ := r.Context().Value(usedAuthHeaderKey).(bool); used {
		h.Del("Authorization")
	}
	if v := r.Header.Get(HeaderUpstreamAuth); v != "" {
		h.Set("Authorization", v)
	}
	for k := range h {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), headerKestiroPrefix) {
			h.Del(k)
		}
	}
	h.Del("Host")
	h.Del("Content-Length")
	h.Del("Accept-Encoding") // the gateway reads bodies; let Go handle compression
	for k, vs := range extra {
		h.Del(k)
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	return h
}

func copyResponseHeaders(w http.ResponseWriter, from http.Header, keepLength bool) {
	for k, vs := range from {
		ck := http.CanonicalHeaderKey(k)
		skip := false
		for _, h := range hopHeaders {
			if ck == h {
				skip = true
			}
		}
		if skip || (!keepLength && ck == "Content-Length") {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
}

func mediaType(h http.Header) string {
	mt, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	return strings.ToLower(mt)
}

// joinURL appends a sub-path and query to a base URL.
func joinURL(base *url.URL, sub, rawQuery string) *url.URL {
	u := *base
	if sub != "" {
		u.Path = strings.TrimSuffix(base.Path, "/") + "/" + strings.TrimPrefix(sub, "/")
		u.RawPath = ""
	}
	switch {
	case rawQuery != "" && u.RawQuery != "":
		u.RawQuery += "&" + rawQuery
	case rawQuery != "":
		u.RawQuery = rawQuery
	}
	return &u
}

// MCPUpstream is a Streamable HTTP MCP server reached through the gateway.
type MCPUpstream struct {
	Name string
	URL  *url.URL
	// Header is added to every upstream request (for example a credential
	// the gateway holds so the agent never sees it).
	Header http.Header
}

// MCPHandler proxies one Streamable HTTP MCP server (MCP 2025-03-26 and
// later): POST carries JSON-RPC messages and is answered with JSON or a
// server-sent event stream; GET opens a stream of server messages; DELETE
// ends the MCP session. tools/list and tools/call are checked through Guard;
// everything else streams through unchanged.
type MCPHandler struct {
	Backend Backend
	Up      *MCPUpstream
	Client  *http.Client
	Logf    func(format string, args ...any)
	// SessionFor optionally maps a request to a Guard session id.
	SessionFor func(r *http.Request) string

	mu  sync.Mutex
	acc map[string][]pins.ToolDef // MCP session -> accumulated tool pages
}

func (h *MCPHandler) logf(format string, args ...any) {
	if h.Logf != nil {
		h.Logf(format, args...)
	}
}

func (h *MCPHandler) client() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	return http.DefaultClient
}

func (h *MCPHandler) session(r *http.Request) string {
	if h.SessionFor != nil {
		return h.SessionFor(r)
	}
	return r.Header.Get(HeaderSession)
}

// ServeHTTP implements http.Handler.
func (h *MCPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFrom(r.Context())
	id = withUser(id, r)
	ctx, release := h.track(r.Context(), id)
	defer release()
	r = r.WithContext(ctx)
	defer abortOnHardStop(ctx)
	if r.Method != http.MethodPost {
		if r.Method == http.MethodGet {
			if msg, stopped := h.Backend.Stopped(id); stopped {
				writeProblem(w, http.StatusForbidden, "Agent stopped", msg, "stopped")
				return
			}
		}
		h.passthrough(w, r, nil)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Could not read the request", err.Error(), "bad_request")
		return
	}
	if len(body) > maxBody {
		writeProblem(w, http.StatusRequestEntityTooLarge, "Request too large", "Kestiro checks requests up to 16 MB.", "too_large")
		return
	}
	if isBatch(body) {
		h.batch(w, r, body, id)
		return
	}
	m, err := parseMessage(body)
	if err != nil || !m.isRequest() {
		h.passthrough(w, r, body)
		return
	}
	if !mayPassWhileStopped(m.Method) {
		if msg, stopped := h.Backend.Stopped(id); stopped {
			writeJSON(w, http.StatusOK, json.RawMessage(stoppedReply(m.ID, msg)))
			return
		}
	}
	switch m.Method {
	case "tools/call":
		h.call(w, r, body, m, id)
	case "tools/list":
		h.list(w, r, body, m, id)
	default:
		h.passthrough(w, r, body)
	}
}

// track ties the request to the agent so a hard stop can cut it.
func (h *MCPHandler) track(ctx context.Context, id Identity) (context.Context, func()) {
	if g, ok := h.Backend.(interface {
		Track(context.Context, Identity) (context.Context, func())
	}); ok {
		return g.Track(ctx, id)
	}
	return ctx, func() {}
}

// abortOnHardStop drops the client connection when a hard stop cut the
// request (08 A4: --hard closes connections).
func abortOnHardStop(ctx context.Context) {
	if _, ok := HardStopCause(ctx); ok {
		panic(http.ErrAbortHandler)
	}
}

func (h *MCPHandler) newUpstream(ctx context.Context, r *http.Request, body []byte) (*http.Request, error) {
	u := joinURL(h.Up.URL, "", r.URL.RawQuery)
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	} else if r.Method != http.MethodGet && r.Method != http.MethodHead {
		rd = r.Body
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), rd)
	if err != nil {
		return nil, err
	}
	req.Header = upstreamHeaders(r, h.Up.Header)
	if body != nil {
		req.ContentLength = int64(len(body))
	}
	return req, nil
}

// passthrough streams one request and its response unchanged.
func (h *MCPHandler) passthrough(w http.ResponseWriter, r *http.Request, body []byte) {
	req, err := h.newUpstream(r.Context(), r, body)
	if err != nil {
		writeProblem(w, http.StatusBadGateway, "Could not reach the tool server", err.Error(), "upstream")
		return
	}
	resp, err := h.client().Do(req)
	if err != nil {
		abortOnHardStop(r.Context())
		writeProblem(w, http.StatusBadGateway, "Could not reach the tool server", redactErr(err), "upstream")
		return
	}
	defer resp.Body.Close()
	copyResponseHeaders(w, resp.Header, mediaType(resp.Header) != "text/event-stream")
	w.WriteHeader(resp.StatusCode)
	streamCopy(w, resp.Body)
}

func streamCopy(w http.ResponseWriter, r io.Reader) {
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			flush(w)
		}
		if err != nil {
			return
		}
	}
}

// upstreamExchange is the outcome of sending one request upstream when the
// gateway needs the answer to a specific request id.
type upstreamExchange struct {
	header    http.Header
	status    int
	answer    *rpcMessage
	sse       bool
	lastID    string
	direct    bool // the response was already written to the client
	passBody  []byte
	streaming bool // SSE headers already sent to the client
}

// exchange posts body upstream and returns the answer to wantID. With an
// SSE answer, other events (progress, server requests) are relayed to w as
// they arrive when relay is set.
func (h *MCPHandler) exchange(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, wantID json.RawMessage, relay bool) (*upstreamExchange, error) {
	req, err := h.newUpstream(ctx, r, body)
	if err != nil {
		return nil, err
	}
	resp, err := h.client().Do(req)
	if err != nil {
		return nil, errors.New(redactErr(err))
	}
	defer resp.Body.Close()
	ex := &upstreamExchange{header: resp.Header, status: resp.StatusCode}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		ex.passBody = b
		return ex, fmt.Errorf("the tool server answered %s", resp.Status)
	}
	switch mediaType(resp.Header) {
	case "text/event-stream":
		ex.sse = true
		sr := newSSEReader(resp.Body)
		for {
			ev, err := sr.Next()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return ex, errors.New("the tool server closed the stream without answering")
				}
				return ex, err
			}
			if len(ev.Data) > 0 {
				if m, perr := parseMessage(ev.Data); perr == nil && m.isResponse() && bytes.Equal(m.ID, wantID) {
					ex.answer, ex.lastID = m, ev.ID
					return ex, nil
				}
			}
			if relay && w != nil {
				if !ex.streaming {
					copyResponseHeaders(w, resp.Header, false)
					w.WriteHeader(http.StatusOK)
					ex.streaming = true
				}
				_, _ = w.Write(ev.raw)
				flush(w)
			}
		}
	default:
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		if err != nil {
			return ex, err
		}
		if isBatch(b) {
			var arr []json.RawMessage
			_ = json.Unmarshal(b, &arr)
			for _, e := range arr {
				if m, err := parseMessage(e); err == nil && m.isResponse() && bytes.Equal(m.ID, wantID) {
					ex.answer = m
					return ex, nil
				}
			}
		} else if m, err := parseMessage(b); err == nil && m.isResponse() && bytes.Equal(m.ID, wantID) {
			ex.answer = m
			return ex, nil
		}
		return ex, errors.New("the tool server's answer did not match the request")
	}
}

// respond writes a JSON-RPC message to the client, as an SSE event when a
// stream was already started.
func (h *MCPHandler) respond(w http.ResponseWriter, ex *upstreamExchange, msg []byte) {
	if ex != nil && ex.streaming {
		_ = writeSSE(w, ex.lastID, "message", msg)
		return
	}
	if ex != nil && ex.header != nil {
		copyResponseHeaders(w, ex.header, false)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(msg)
}

func writeDirect(w http.ResponseWriter, ex *upstreamExchange) {
	copyResponseHeaders(w, ex.header, false)
	w.WriteHeader(ex.status)
	_, _ = w.Write(ex.passBody)
}

func (h *MCPHandler) call(w http.ResponseWriter, r *http.Request, body []byte, m *rpcMessage, id Identity) {
	var params toolCallParams
	if err := json.Unmarshal(m.Params, &params); err != nil || params.Name == "" {
		writeJSON(w, http.StatusOK, json.RawMessage(errorResponse(m.ID, codeInvalidParams, "tools/call needs a tool name.", nil)))
		return
	}
	args, err := decodeArgs(params.Arguments)
	if err != nil {
		writeJSON(w, http.StatusOK, json.RawMessage(errorResponse(m.ID, codeInvalidParams, "The tool arguments are not a JSON object.", nil)))
		return
	}
	approval := params.approvalID()
	if approval == "" {
		approval = r.Header.Get(HeaderApproval)
	}
	var ex *upstreamExchange
	var upstreamErr *rpcError
	req := CallRequest{Identity: id, SessionID: h.session(r), Server: h.Up.Name, Tool: params.Name, Args: args,
		RawArgs: params.Arguments, ApprovalID: approval, CanMask: true}
	res, err := h.Backend.Call(r.Context(), req, func(ctx context.Context, call *engine.Call) ([]byte, error) {
		send, err := maskedBody(body, m.Params, call)
		if err != nil {
			return nil, err
		}
		ex, err = h.exchange(ctx, w, r, send, m.ID, true)
		if err != nil {
			return nil, err
		}
		if ex.answer.Error != nil {
			upstreamErr = ex.answer.Error
			return nil, fmt.Errorf("%s", ex.answer.Error.Message)
		}
		return ex.answer.Result, nil
	})
	if ex != nil && ex.passBody != nil && !ex.streaming {
		// The server refused the request itself (for example 401 asking the
		// client to sign in): pass that answer on unchanged.
		writeDirect(w, ex)
		return
	}
	abortOnHardStop(r.Context())
	if err != nil {
		h.logf("Kestiro could not record or check a call to %s: %v", params.Name, err)
		if res.Status == "" || (res.Status == engine.StatusOK && len(res.Output) == 0) {
			h.respond(w, ex, failClosedReply(m.ID, err))
			return
		}
	}
	h.respond(w, ex, callReply(m.ID, res, upstreamErr))
}

func (h *MCPHandler) list(w http.ResponseWriter, r *http.Request, body []byte, m *rpcMessage, id Identity) {
	ex, err := h.exchange(r.Context(), w, r, body, m.ID, true)
	if err != nil {
		if ex != nil && ex.passBody != nil && !ex.streaming {
			writeDirect(w, ex)
			return
		}
		abortOnHardStop(r.Context())
		h.respond(w, ex, errorResponse(m.ID, codeInternal, "The tool server did not answer: "+err.Error(), nil))
		return
	}
	if ex.answer.Error != nil {
		h.respond(w, ex, encode(&rpcMessage{ID: m.ID, Error: ex.answer.Error}))
		return
	}
	page, err := parseToolsPage(ex.answer.Result)
	if err != nil {
		h.logf("Kestiro could not read the tool list of %s: %v", h.Up.Name, err)
		h.respond(w, ex, listFailClosedReply(m.ID, h.Up.Name, err))
		return
	}
	var cursor struct {
		Cursor string `json:"cursor"`
	}
	_ = json.Unmarshal(m.Params, &cursor)
	key := r.Header.Get("Mcp-Session-Id") + "\x00" + id.key()
	h.mu.Lock()
	if h.acc == nil {
		h.acc = map[string][]pins.ToolDef{}
	}
	if cursor.Cursor == "" {
		h.acc[key] = nil
	}
	h.acc[key] = append(h.acc[key], page.defs...)
	acc := append([]pins.ToolDef(nil), h.acc[key]...)
	if page.nextCursor == "" {
		delete(h.acc, key)
	}
	h.mu.Unlock()
	rep, err := h.Backend.ToolsListed(r.Context(), ToolsRequest{Identity: id, SessionID: h.session(r), Server: h.Up.Name, Tools: acc})
	if err != nil {
		h.logf("Kestiro could not check the tool list of %s: %v", h.Up.Name, err)
		h.respond(w, ex, listFailClosedReply(m.ID, h.Up.Name, err))
		return
	}
	h.respond(w, ex, resultResponse(m.ID, page.filtered(rep)))
}

// batch handles a JSON array of messages (MCP 2025-03-26 allowed batches).
// Without tool calls or lists it streams through; otherwise each message
// is sent on its own and the answers are returned as one JSON array.
func (h *MCPHandler) batch(w http.ResponseWriter, r *http.Request, body []byte, id Identity) {
	var elems []json.RawMessage
	if err := json.Unmarshal(body, &elems); err != nil {
		h.passthrough(w, r, body)
		return
	}
	intercept := false
	for _, e := range elems {
		if m, err := parseMessage(e); err == nil && m.isRequest() && (m.Method == "tools/call" || m.Method == "tools/list") {
			intercept = true
		}
	}
	if !intercept {
		h.passthrough(w, r, body)
		return
	}
	var answers []json.RawMessage
	var header http.Header
	for _, e := range elems {
		m, err := parseMessage(e)
		if err != nil || !m.isRequest() {
			// Notifications and responses: send on, no answer expected.
			if req, rerr := h.newUpstream(r.Context(), r, e); rerr == nil {
				if resp, derr := h.client().Do(req); derr == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
					resp.Body.Close()
				}
			}
			continue
		}
		rec := &captureWriter{header: http.Header{}}
		h.serveOne(rec, r, e, m, id)
		if header == nil && rec.header != nil {
			header = rec.header
		}
		answers = append(answers, rec.answer())
	}
	if header != nil {
		copyResponseHeaders(w, header, false)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	b, _ := json.Marshal(answers)
	_, _ = w.Write(b)
}

func (h *MCPHandler) serveOne(w http.ResponseWriter, r *http.Request, body []byte, m *rpcMessage, id Identity) {
	if !mayPassWhileStopped(m.Method) {
		if msg, stopped := h.Backend.Stopped(id); stopped {
			writeJSON(w, http.StatusOK, json.RawMessage(stoppedReply(m.ID, msg)))
			return
		}
	}
	switch m.Method {
	case "tools/call":
		h.call(w, r, body, m, id)
	case "tools/list":
		h.list(w, r, body, m, id)
	default:
		ex, err := h.exchange(r.Context(), nil, r, body, m.ID, false)
		switch {
		case err != nil:
			writeJSON(w, http.StatusOK, json.RawMessage(errorResponse(m.ID, codeInternal, "The tool server did not answer: "+err.Error(), nil)))
		default:
			h.respond(w, &upstreamExchange{header: ex.header}, encode(ex.answer))
		}
	}
}

// captureWriter collects one JSON-RPC answer written by the handlers,
// whether as JSON or as the last SSE event.
type captureWriter struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func (c *captureWriter) Header() http.Header         { return c.header }
func (c *captureWriter) WriteHeader(code int)        { c.status = code }
func (c *captureWriter) Write(b []byte) (int, error) { return c.buf.Write(b) }

func (c *captureWriter) answer() json.RawMessage {
	b := c.buf.Bytes()
	if mediaType(c.header) == "text/event-stream" || bytes.HasPrefix(bytes.TrimSpace(b), []byte("data:")) || bytes.HasPrefix(bytes.TrimSpace(b), []byte("id:")) {
		sr := newSSEReader(bytes.NewReader(b))
		var last []byte
		for {
			ev, err := sr.Next()
			if err != nil {
				break
			}
			if m, perr := parseMessage(ev.Data); perr == nil && m.isResponse() {
				last = ev.Data
			}
		}
		return last
	}
	return append(json.RawMessage(nil), bytes.TrimSpace(b)...)
}

// ---------------------------------------------------------------------------
// Shared HTTP helpers

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type problem struct {
	Type   string `json:"type,omitempty"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
	Code   string `json:"code,omitempty"`
}

func writeProblem(w http.ResponseWriter, status int, title, detail, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem{Title: title, Status: status, Detail: detail, Code: code})
}

// redactErr renders a transport error without query strings or user info.
func redactErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		u, perr := url.Parse(ue.URL)
		if perr == nil {
			u.User, u.RawQuery = nil, ""
			return fmt.Sprintf("%s %s: %v", ue.Op, u.String(), ue.Err)
		}
		return ue.Err.Error()
	}
	return err.Error()
}
