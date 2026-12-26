// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package extensions

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/redact"
)

// ProtocolVersion is the MCP version Kestiro asks for.
const ProtocolVersion = "2025-06-18"

// SecretFunc returns a stored credential by name (package keys, through
// the connector store). Values never reach logs or prompts.
type SecretFunc func(ctx context.Context, name string) (string, error)

// ConnectOptions say how to reach one server of an extension.
type ConnectOptions struct {
	// Server is the server's name in the manifest.
	Server string
	// Guard decides every tool call (a *gateway.Gateway in process). It is
	// required: there is no way to call an extension's tool around Guard.
	Guard gateway.Backend
	// Identity is who is calling, for policies and the kill switch.
	Identity gateway.Identity
	// SessionID is the Guard session to record in ("" starts one).
	SessionID string
	Secret    SecretFunc
	// Stderr receives a local server's log (default discarded).
	Stderr io.Writer
	// HTTP is the client for remote servers (tests).
	HTTP *http.Client
	// Timeout bounds each request (default 60 s).
	Timeout time.Duration
	// AllowLoopbackURL lets tests reach an httptest server. People's remote
	// servers are always public https addresses.
	AllowLoopbackURL bool
}

// Session is a live connection to one MCP server of an approved, enabled
// extension.
type Session struct {
	st      *Store
	ext     Extension
	server  Server
	o       ConnectOptions
	t       transport
	nextID  atomic.Int64
	mu      sync.Mutex
	listed  map[string]pins.ToolDef // tool name -> definition from the last tools/list
	blocked error
}

type transport interface {
	call(ctx context.Context, method string, id int64, params any) (json.RawMessage, error)
	notify(ctx context.Context, method string, params any) error
	close() error
}

// Connect starts (or reaches) a server of an extension. The extension must
// be enabled and approved; the session lists the server's tools at once and
// refuses to go on if any differs from what was approved.
func (st *Store) Connect(ctx context.Context, id string, o ConnectOptions) (*Session, error) {
	if o.Guard == nil {
		return nil, errors.New("extension tools run only through Guard; no gateway was given")
	}
	e, err := st.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := e.Usable(); err != nil {
		return nil, err
	}
	var srv *Server
	for i := range e.Manifest.Servers {
		if e.Manifest.Servers[i].Name == o.Server {
			srv = &e.Manifest.Servers[i]
		}
	}
	if srv == nil {
		return nil, fmt.Errorf("%w: %s has no server named %q", ErrNotFound, e.Manifest.Name, o.Server)
	}
	if why, stopped := o.Guard.Stopped(o.Identity); stopped {
		return nil, errors.New(why)
	}
	if o.Timeout <= 0 {
		o.Timeout = 60 * time.Second
	}
	s := &Session{st: st, ext: e, server: *srv, o: o, listed: map[string]pins.ToolDef{}}
	if srv.URL != "" {
		if err := CheckRemoteURL(srv.URL); err != nil && !(o.AllowLoopbackURL && loopbackURL(srv.URL)) {
			return nil, err
		}
		headers := map[string]string{}
		for k, v := range srv.Headers {
			val, err := expand(ctx, v, o.Secret)
			if err != nil {
				return nil, err
			}
			headers[k] = val
		}
		hc := o.HTTP
		if hc == nil {
			hc = &http.Client{Timeout: o.Timeout, Transport: publicOnlyTransport()}
		}
		s.t = &httpTransport{url: srv.URL, headers: headers, hc: hc}
	} else {
		t, err := startStdio(ctx, e, *srv, o)
		if err != nil {
			return nil, err
		}
		s.t = t
	}
	if err := s.initialize(ctx); err != nil {
		s.Close()
		return nil, err
	}
	if _, err := s.ListTools(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close ends the session.
func (s *Session) Close() error {
	if s.t == nil {
		return nil
	}
	return s.t.close()
}

func (s *Session) rpc(ctx context.Context, method string, params any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, s.o.Timeout)
	defer cancel()
	return s.t.call(ctx, method, s.nextID.Add(1), params)
}

func (s *Session) initialize(ctx context.Context) error {
	_, err := s.rpc(ctx, "initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "kestiro", "version": "1"},
	})
	if err != nil {
		return fmt.Errorf("start talking to %s: %w", s.ext.Manifest.Name, err)
	}
	return s.t.notify(ctx, "notifications/initialized", map[string]any{})
}

// ListTools asks the server for its tools, records their hashes and checks
// them against the approval and through Guard. A tool that changed blocks
// the whole extension (ErrChanged) until a person approves again.
func (s *Session) ListTools(ctx context.Context) ([]pins.ToolDef, error) {
	raw, err := s.rpc(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("list the tools of %s: %w", s.ext.Manifest.Name, err)
	}
	var res struct {
		Tools []struct {
			Name        string         `json:"name"`
			Title       string         `json:"title,omitempty"`
			Description string         `json:"description,omitempty"`
			InputSchema map[string]any `json:"inputSchema,omitempty"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("read the tool list of %s: %w", s.ext.Manifest.Name, err)
	}
	key := ServerKey(s.ext.ID, s.server.Name)
	defs := make([]pins.ToolDef, 0, len(res.Tools))
	hashes := map[string]string{}
	listed := map[string]pins.ToolDef{}
	for _, t := range res.Tools {
		// The hash covers what the model would see, as declared tools do.
		d := pins.ToolDef{Server: key, Name: t.Name, Description: t.Description, InputSchema: t.InputSchema}
		h := pins.DefinitionHash(pins.ToolDef{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema})
		hashes[t.Name] = h
		defs = append(defs, d)
		listed[t.Name] = d
	}
	e, obsErr := s.st.Observe(ctx, s.ext.ID, s.server.Name, hashes)
	s.mu.Lock()
	s.listed = listed
	if obsErr == nil {
		s.ext = e
		s.blocked = nil
	} else {
		s.blocked = obsErr
	}
	s.mu.Unlock()
	if obsErr != nil {
		return nil, obsErr
	}
	rep, err := s.o.Guard.ToolsListed(ctx, gateway.ToolsRequest{SessionID: s.o.SessionID, Server: key, Tools: defs, Identity: s.o.Identity})
	if err != nil {
		return nil, fmt.Errorf("Guard could not check the tools of %s: %w", s.ext.Manifest.Name, err)
	}
	out := defs[:0]
	for _, d := range defs {
		if !rep.Hidden(d.Name) {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// CallTool runs one tool through Guard. The result is Guard's outcome: a
// refusal, a held call waiting for a person, or the tool's output.
func (s *Session) CallTool(ctx context.Context, name string, args map[string]any) (gateway.Result, error) {
	s.mu.Lock()
	def, ok := s.listed[name]
	blocked := s.blocked
	approved := s.ext.approved[s.server.Name+"/"+name]
	s.mu.Unlock()
	switch {
	case blocked != nil:
		return gateway.Result{}, blocked
	case !ok:
		return gateway.Result{}, fmt.Errorf("%w: %s does not offer a tool named %q", ErrNotFound, s.ext.Manifest.Name, name)
	}
	hash := pins.DefinitionHash(pins.ToolDef{Name: def.Name, Description: def.Description, InputSchema: def.InputSchema})
	if approved != hash {
		return gateway.Result{}, fmt.Errorf("%w: %s on %s", ErrChanged, name, s.ext.Manifest.Name)
	}
	if args == nil {
		args = map[string]any{}
	}
	raw, _ := json.Marshal(args)
	req := gateway.CallRequest{Identity: s.o.Identity, SessionID: s.o.SessionID, Server: def.Server, Tool: name,
		Kind: policy.ToolKind("mcp"), Args: args, RawArgs: raw, DefinitionHash: pins.DefinitionHash(def)}
	fwd := func(ctx context.Context, c *engine.Call) ([]byte, error) {
		return s.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": c.Args})
	}
	return s.o.Guard.Call(ctx, req, fwd)
}

// expand replaces {credential:name} (or a whole "credential:name") with
// the stored value.
func expand(ctx context.Context, v string, secret SecretFunc) (string, error) {
	get := func(name string) (string, error) {
		if secret == nil {
			return "", fmt.Errorf("the credential %s is not available here", name)
		}
		val, err := secret(ctx, name)
		if err != nil {
			return "", fmt.Errorf("the credential %s is not set: connect it first (%v)", name, redact.String(err.Error()))
		}
		return val, nil
	}
	if strings.HasPrefix(v, "credential:") {
		return get(strings.TrimPrefix(v, "credential:"))
	}
	var firstErr error
	out := credRef.ReplaceAllStringFunc(v, func(m string) string {
		name := credRef.FindStringSubmatch(m)[1]
		val, err := get(name)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return val
	})
	return out, firstErr
}

func loopbackURL(raw string) bool {
	host := raw
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	host, _, _ = strings.Cut(host, "/")
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		h = host
	}
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}

// publicOnlyTransport refuses connections to private addresses even when a
// public name resolves to one (DNS rebinding).
func publicOnlyTransport() http.RoundTripper {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if privateIP(ip) {
					return nil, fmt.Errorf("the server address resolves to a private address; Kestiro does not connect extensions to it")
				}
			}
			return d.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		TLSHandshakeTimeout: 10 * time.Second,
	}
}

// ---------------------------------------------------------------- stdio

type rpcResponse struct {
	ID     *int64          `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Method string `json:"method"`
}

type stdioTransport struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	mu      sync.Mutex // writes
	pmu     sync.Mutex
	pending map[int64]chan rpcResponse
	done    chan struct{}
	readErr error
}

// baseEnv is the little of Kestiro's environment a server process needs to
// start. Nothing else (no tokens, no keys) is passed on.
func baseEnv() []string {
	keep := []string{"PATH", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP", "LANG", "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "APPDATA", "LOCALAPPDATA"}
	var out []string
	for _, k := range keep {
		if v, ok := os.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func startStdio(ctx context.Context, e Extension, srv Server, o ConnectOptions) (*stdioTransport, error) {
	command := srv.Command
	if strings.HasPrefix(command, "./") || strings.HasPrefix(command, `.\`) {
		command = filepath.Join(e.dir, filepath.FromSlash(strings.ReplaceAll(command, `\`, "/")))
		if runtime.GOOS == "windows" {
			if _, err := os.Stat(command); err != nil {
				if _, err2 := os.Stat(command + ".exe"); err2 == nil {
					command += ".exe"
				}
			}
		}
	}
	env := baseEnv()
	for k, v := range srv.Env {
		val, err := expand(ctx, v, o.Secret)
		if err != nil {
			return nil, err
		}
		env = append(env, k+"="+val)
	}
	cmd := exec.Command(command, srv.Args...)
	cmd.Dir = e.dir
	cmd.Env = env
	if o.Stderr != nil {
		cmd.Stderr = o.Stderr
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", e.Manifest.Name, err)
	}
	t := &stdioTransport{cmd: cmd, stdin: stdin, pending: map[int64]chan rpcResponse{}, done: make(chan struct{})}
	go t.read(stdout)
	return t, nil
}

func (t *stdioTransport) read(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	for sc.Scan() {
		var resp rpcResponse
		if json.Unmarshal(sc.Bytes(), &resp) != nil || resp.ID == nil {
			continue // notifications and noise
		}
		t.pmu.Lock()
		ch := t.pending[*resp.ID]
		delete(t.pending, *resp.ID)
		t.pmu.Unlock()
		if ch != nil {
			ch <- resp
		}
	}
	t.readErr = sc.Err()
	close(t.done)
}

func (t *stdioTransport) write(msg any) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err = t.stdin.Write(append(b, '\n'))
	return err
}

func (t *stdioTransport) call(ctx context.Context, method string, id int64, params any) (json.RawMessage, error) {
	ch := make(chan rpcResponse, 1)
	t.pmu.Lock()
	t.pending[id] = ch
	t.pmu.Unlock()
	if err := t.write(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
		return nil, fmt.Errorf("the tool server stopped: %w", err)
	}
	select {
	case r := <-ch:
		return result(r)
	case <-t.done:
		return nil, errors.New("the tool server stopped")
	case <-ctx.Done():
		t.pmu.Lock()
		delete(t.pending, id)
		t.pmu.Unlock()
		return nil, ctx.Err()
	}
}

func (t *stdioTransport) notify(_ context.Context, method string, params any) error {
	return t.write(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
}

func (t *stdioTransport) close() error {
	_ = t.stdin.Close()
	select {
	case <-t.done:
	case <-time.After(3 * time.Second):
		if t.cmd.Process != nil {
			_ = t.cmd.Process.Kill()
		}
	}
	_ = t.cmd.Wait()
	return nil
}

func result(r rpcResponse) (json.RawMessage, error) {
	if r.Error != nil {
		return nil, fmt.Errorf("the tool server answered with an error: %s", redact.String(r.Error.Message))
	}
	return r.Result, nil
}

// ---------------------------------------------------------------- http

type httpTransport struct {
	url     string
	headers map[string]string
	hc      *http.Client
	session string
	mu      sync.Mutex
}

func (t *httpTransport) post(ctx context.Context, msg any) (*http.Response, error) {
	b, _ := json.Marshal(msg)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", ProtocolVersion)
	for k, v := range t.headers {
		req.Header.Set(k, v)
	}
	t.mu.Lock()
	if t.session != "" {
		req.Header.Set("Mcp-Session-Id", t.session)
	}
	t.mu.Unlock()
	resp, err := t.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reach the tool server: %s", redact.String(err.Error()))
	}
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		t.mu.Lock()
		t.session = sid
		t.mu.Unlock()
	}
	return resp, nil
}

func (t *httpTransport) call(ctx context.Context, method string, id int64, params any) (json.RawMessage, error) {
	resp, err := t.post(ctx, map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("the tool server answered HTTP %d", resp.StatusCode)
	}
	body := io.LimitReader(resp.Body, 16<<20)
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		sc := bufio.NewScanner(body)
		sc.Buffer(make([]byte, 64*1024), 16<<20)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var r rpcResponse
			if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &r) == nil && r.ID != nil && *r.ID == id {
				return result(r)
			}
		}
		return nil, errors.New("the tool server closed the stream without an answer")
	}
	var r rpcResponse
	if err := json.NewDecoder(body).Decode(&r); err != nil {
		return nil, fmt.Errorf("read the tool server's answer: %w", err)
	}
	return result(r)
}

func (t *httpTransport) notify(ctx context.Context, method string, params any) error {
	resp, err := t.post(ctx, map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (t *httpTransport) close() error { return nil }
