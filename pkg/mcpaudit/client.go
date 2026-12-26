// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package mcpaudit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/agents"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/pins"
	"github.com/codefreex/kestiro/pkg/redact"
)

// ProtocolVersion is the MCP protocol version Kestiro asks for.
const ProtocolVersion = "2025-06-18"

// FetchOptions tune FetchTools.
type FetchOptions struct {
	// Timeout for the whole exchange (default 30s; npx may download first).
	Timeout time.Duration
	// Getenv fills ${VAR} references in env values and headers.
	Getenv func(string) string
	// HTTP is the client for remote servers (default: 30s timeout).
	HTTP *http.Client
	// MaxPages bounds tools/list pagination (default 20).
	MaxPages int
}

func (o *FetchOptions) fill() {
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: o.Timeout}
	}
	if o.MaxPages <= 0 {
		o.MaxPages = 20
	}
}

// FetchTools connects to a server, runs the MCP handshake and lists its
// tools. A stdio server is started as a child process with the config's
// arguments and environment, and stopped afterwards: only call this for
// servers the person asked to check.
func FetchTools(ctx context.Context, s agents.Server, o FetchOptions) ([]pins.ToolDef, error) {
	o.fill()
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	var c rpcConn
	var err error
	switch s.Transport {
	case "http":
		c, err = dialHTTP(s, o)
	default:
		c, err = dialStdio(ctx, s, o)
	}
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if _, err := c.Call(ctx, "initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "kestiro", "version": core.Version},
	}); err != nil {
		return nil, fmt.Errorf("start the MCP session: %w", err)
	}
	if err := c.Notify(ctx, "notifications/initialized", nil); err != nil {
		return nil, fmt.Errorf("start the MCP session: %w", err)
	}
	var out []pins.ToolDef
	cursor := ""
	for page := 0; page < o.MaxPages; page++ {
		var params map[string]any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		res, err := c.Call(ctx, "tools/list", params)
		if err != nil {
			return nil, fmt.Errorf("list tools: %w", err)
		}
		var lr struct {
			Tools      []pins.ToolDef `json:"tools"`
			NextCursor string         `json:"nextCursor"`
		}
		if err := json.Unmarshal(res, &lr); err != nil {
			return nil, fmt.Errorf("list tools: the server sent an answer Kestiro could not read")
		}
		for _, t := range lr.Tools {
			t.Server = s.Name
			out = append(out, t)
		}
		if lr.NextCursor == "" {
			break
		}
		cursor = lr.NextCursor
	}
	return out, nil
}

// ParseToolsFile reads tool lists saved as JSON: either a tools/list result
// ({"tools": [...]}, for one server named by server) or several servers
// ({"servers": {"name": {"tools": [...]}}} or {"name": [...tools]}).
func ParseToolsFile(raw []byte, server string) ([]ToolList, error) {
	raw = agents.StripJSONC(raw)
	var one struct {
		Tools  []pins.ToolDef `json:"tools"`
		Result *struct {
			Tools []pins.ToolDef `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &one); err == nil && (one.Tools != nil || one.Result != nil) {
		if server == "" {
			return nil, errors.New("this file lists the tools of one server; say which with --server")
		}
		tools := one.Tools
		if one.Result != nil {
			tools = one.Result.Tools
		}
		for i := range tools {
			tools[i].Server = server
		}
		return []ToolList{{Server: server, Tools: tools, Source: "file"}}, nil
	}
	var multi struct {
		Servers map[string]struct {
			Tools []pins.ToolDef `json:"tools"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(raw, &multi); err == nil && len(multi.Servers) > 0 {
		var out []ToolList
		for _, name := range sortedNames(multi.Servers) {
			tl := ToolList{Server: name, Source: "file"}
			for _, t := range multi.Servers[name].Tools {
				t.Server = name
				tl.Tools = append(tl.Tools, t)
			}
			out = append(out, tl)
		}
		return out, nil
	}
	var flat map[string][]pins.ToolDef
	if err := json.Unmarshal(raw, &flat); err == nil && len(flat) > 0 {
		var out []ToolList
		for _, name := range sortedNames(flat) {
			tl := ToolList{Server: name, Source: "file"}
			for _, t := range flat[name] {
				t.Server = name
				tl.Tools = append(tl.Tools, t)
			}
			out = append(out, tl)
		}
		return out, nil
	}
	return nil, errors.New("the file is not a tool list (expected {\"tools\": [...]} or {\"servers\": {name: {\"tools\": [...]}}})")
}

func sortedNames[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

type rpcConn interface {
	Call(ctx context.Context, method string, params any) (json.RawMessage, error)
	Notify(ctx context.Context, method string, params any) error
	Close() error
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  any             `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

var refRe = regexp.MustCompile(`\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandRefs fills ${VAR} and ${env:VAR} references.
func expandRefs(v string, getenv func(string) string) string {
	return refRe.ReplaceAllStringFunc(v, func(m string) string {
		return getenv(refRe.FindStringSubmatch(m)[1])
	})
}

// ---- stdio ----

type stdioConn struct {
	cmd    *exec.Cmd
	in     io.WriteCloser
	lines  chan []byte
	stderr *tailBuffer
	mu     sync.Mutex
	nextID int
	done   chan struct{}
}

type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > 2048 {
		t.buf = t.buf[len(t.buf)-2048:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(redact.String(string(t.buf)))
}

func dialStdio(ctx context.Context, s agents.Server, o FetchOptions) (*stdioConn, error) {
	if strings.TrimSpace(s.Command) == "" {
		return nil, errors.New("the server has no command")
	}
	cmd := exec.CommandContext(ctx, s.Command, s.Args...)
	cmd.Dir = s.CWD
	env := os.Environ()
	for k, v := range s.Env {
		env = append(env, k+"="+expandRefs(v, o.Getenv))
	}
	cmd.Env = env
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	tail := &tailBuffer{}
	cmd.Stderr = tail
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", agents.MaskArgs([]string{s.Command})[0], err)
	}
	c := &stdioConn{cmd: cmd, in: in, lines: make(chan []byte, 16), stderr: tail, done: make(chan struct{})}
	go func() {
		defer close(c.lines)
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64*1024), 16<<20)
		for sc.Scan() {
			b := append([]byte(nil), sc.Bytes()...)
			select {
			case c.lines <- b:
			case <-c.done:
				return
			}
		}
	}()
	return c, nil
}

func (c *stdioConn) send(m rpcMsg) error {
	m.JSONRPC = "2.0"
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.in.Write(append(b, '\n'))
	return err
}

func (c *stdioConn) Notify(_ context.Context, method string, params any) error {
	return c.send(rpcMsg{Method: method, Params: params})
}

func (c *stdioConn) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.nextID++
	id := json.RawMessage(fmt.Sprint(c.nextID))
	if err := c.send(rpcMsg{ID: id, Method: method, Params: params}); err != nil {
		return nil, c.fail(err)
	}
	for {
		select {
		case <-ctx.Done():
			return nil, c.fail(errors.New("the server did not answer in time"))
		case line, ok := <-c.lines:
			if !ok {
				return nil, c.fail(errors.New("the server stopped"))
			}
			var m rpcMsg
			if json.Unmarshal(bytes.TrimSpace(line), &m) != nil {
				continue // servers sometimes log to stdout
			}
			if m.Method != "" && len(m.ID) > 0 {
				// A request from the server (roots, sampling): refuse it.
				_ = c.send(rpcMsg{ID: m.ID, Error: &rpcError{Code: -32601, Message: "not supported by this client"}})
				continue
			}
			if string(m.ID) != string(id) {
				continue
			}
			if m.Error != nil {
				return nil, fmt.Errorf("the server answered with an error: %s", redact.String(m.Error.Message))
			}
			return m.Result, nil
		}
	}
}

func (c *stdioConn) fail(err error) error {
	if t := c.stderr.String(); t != "" {
		if len(t) > 300 {
			t = "..." + t[len(t)-300:]
		}
		return fmt.Errorf("%w (server output: %s)", err, t)
	}
	return err
}

func (c *stdioConn) Close() error {
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	_ = c.in.Close()
	waited := make(chan error, 1)
	go func() { waited <- c.cmd.Wait() }()
	select {
	case <-waited:
	case <-time.After(2 * time.Second):
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
		<-waited
	}
	return nil
}

// ---- streamable HTTP ----

type httpConn struct {
	url     string
	headers map[string]string
	client  *http.Client
	session string
	nextID  int
}

func dialHTTP(s agents.Server, o FetchOptions) (*httpConn, error) {
	u, err := url.Parse(s.URL)
	if err != nil || u.Host == "" {
		return nil, errors.New("the server address is not a valid URL")
	}
	h := map[string]string{}
	for k, v := range s.Headers {
		h[k] = expandRefs(v, o.Getenv)
	}
	if s.AuthEnv != "" {
		if tok := o.Getenv(s.AuthEnv); tok != "" {
			h["Authorization"] = "Bearer " + tok
		}
	}
	if strings.EqualFold(u.Scheme, "http") && !isLocalHost(u.Hostname()) && (len(h) > 0 || u.User != nil || urlHasSecret(u)) {
		return nil, errors.New("refusing to send credentials over unencrypted http; use the server's https address")
	}
	// Go's client forwards custom headers such as X-API-Key on redirects,
	// even to another host or from https to http. Kestiro follows a redirect
	// only within the same server and never down to plain http.
	cl := *o.HTTP
	if cl.CheckRedirect == nil {
		cl.CheckRedirect = sameServerRedirect
	}
	return &httpConn{url: s.URL, headers: h, client: &cl}, nil
}

func urlHasSecret(u *url.URL) bool {
	for k, vs := range u.Query() {
		if secretName(k) && len(vs) > 0 && vs[0] != "" {
			return true
		}
	}
	return false
}

func sameServerRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("the server redirected too many times")
	}
	orig := via[0].URL
	if !strings.EqualFold(req.URL.Host, orig.Host) || (strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https")) {
		return fmt.Errorf("the server sent Kestiro to another address (%s); Kestiro does not follow it, so your credentials only go to the server in your config", agents.MaskURL(req.URL.String()))
	}
	return nil
}

func (c *httpConn) post(ctx context.Context, m rpcMsg) (*http.Response, error) {
	m.JSONRPC = "2.0"
	b, _ := json.Marshal(m)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", ProtocolVersion)
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		// url.Error repeats the full address, which may carry a key in its
		// query; show only the cause.
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			err = ue.Err
		}
		return nil, fmt.Errorf("connect to %s: %s", agents.MaskURL(c.url), redact.String(err.Error()))
	}
	return resp, nil
}

func (c *httpConn) Notify(ctx context.Context, method string, params any) error {
	resp, err := c.post(ctx, rpcMsg{Method: method, Params: params})
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	return nil
}

func (c *httpConn) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.nextID++
	id := json.RawMessage(fmt.Sprint(c.nextID))
	resp, err := c.post(ctx, rpcMsg{ID: id, Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.session = sid
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("the server asked for sign-in (HTTP %d); add its token to the config or sign in from the agent first", resp.StatusCode)
	case (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed) && strings.HasSuffix(strings.TrimRight(c.url, "/"), "/sse"):
		return nil, errors.New("this server uses the older SSE connection, which Kestiro cannot list tools from yet")
	case resp.StatusCode >= 300:
		return nil, fmt.Errorf("the server answered HTTP %d", resp.StatusCode)
	}
	body := io.LimitReader(resp.Body, 16<<20)
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return readSSE(body, id)
	}
	var m rpcMsg
	if err := json.NewDecoder(body).Decode(&m); err != nil {
		return nil, errors.New("the server sent an answer Kestiro could not read")
	}
	if m.Error != nil {
		return nil, fmt.Errorf("the server answered with an error: %s", redact.String(m.Error.Message))
	}
	return m.Result, nil
}

func readSSE(r io.Reader, id json.RawMessage) (json.RawMessage, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	var data strings.Builder
	flush := func() (json.RawMessage, bool, error) {
		defer data.Reset()
		if data.Len() == 0 {
			return nil, false, nil
		}
		var m rpcMsg
		if json.Unmarshal([]byte(data.String()), &m) != nil || string(m.ID) != string(id) {
			return nil, false, nil
		}
		if m.Error != nil {
			return nil, true, fmt.Errorf("the server answered with an error: %s", redact.String(m.Error.Message))
		}
		return m.Result, true, nil
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if res, ok, err := flush(); ok || err != nil {
				return res, err
			}
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if res, ok, err := flush(); ok || err != nil {
		return res, err
	}
	return nil, errors.New("the server closed the stream without an answer")
}

func (c *httpConn) Close() error { return nil }
