// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/store"
)

// testEnv is a Guard runtime on a temporary Kestiro folder.
type testEnv struct {
	t     *testing.T
	dir   string
	paths guard.Paths
	db    *store.DB
	rt    *guard.Runtime
	gw    *Gateway
}

// newEnv opens a runtime. With a non-empty policy it is written and, when
// sign is set, signed with a fresh local key so it enforces.
func newEnv(t *testing.T, pol string, sign bool, o Options) *testEnv {
	t.Helper()
	dir := t.TempDir()
	p := guard.Paths{Dir: filepath.Join(dir, "guard"), KeysDir: filepath.Join(dir, "keys")}
	p.Policy = filepath.Join(p.Dir, "policy.yaml")
	p.PolicySig = guard.SigPath(p.Policy)
	p.Central = filepath.Join(p.Dir, "central.yaml")
	p.CentralSig = guard.SigPath(p.Central)
	p.KillSignal = filepath.Join(p.Dir, "kill.state")
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if pol != "" {
		if err := os.WriteFile(p.Policy, []byte(pol), 0o600); err != nil {
			t.Fatal(err)
		}
		if sign {
			signer, err := evidence.LoadOrCreateSigner(p.KeysDir)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := policy.Sign([]byte(pol), signer.Priv, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p.PolicySig, sig, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(dir, "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	rt, err := guard.Open(ctx, db, guard.Options{Paths: &p, ApprovalWait: -1})
	if err != nil {
		t.Fatal(err)
	}
	if sign && pol != "" && !rt.Policy().Enforcing() {
		t.Fatalf("signed policy does not enforce: %+v", rt.Layers())
	}
	gw := New(rt, o)
	t.Cleanup(gw.Close)
	return &testEnv{t: t, dir: dir, paths: p, db: db, rt: rt, gw: gw}
}

// enforcing policy used by most tests.
const basePolicy = `version: 1
mode: enforce
defaults:
  read: allow
  write: allow
`

// ---------------------------------------------------------------------------
// Fake stdio MCP server

type fakeTool struct {
	Name        string
	Description string
	// Result returns the CallToolResult for arguments.
	Result func(args map[string]any) any
	// Delay before answering.
	Delay time.Duration
	// Err answers with a JSON-RPC error instead.
	Err string
}

type fakeServer struct {
	mu     sync.Mutex
	tools  []fakeTool
	calls  []string // tool names called
	killed atomic.Bool
	closed atomic.Bool
}

func (f *fakeServer) setTools(ts ...fakeTool) {
	f.mu.Lock()
	f.tools = ts
	f.mu.Unlock()
}

func (f *fakeServer) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func textResult(s string) any {
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": s}}, "isError": false}
}

// answer handles one request line and returns the reply line (or nil).
func (f *fakeServer) answer(line []byte) []byte {
	var m rpcMessage
	if json.Unmarshal(line, &m) != nil || m.Method == "" {
		return nil
	}
	if len(m.ID) == 0 {
		return nil
	}
	reply := func(v any) []byte {
		b, _ := json.Marshal(v)
		return resultResponse(m.ID, b)
	}
	switch m.Method {
	case "initialize":
		return reply(map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{"name": "fake", "version": "1"}})
	case "ping":
		return reply(map[string]any{})
	case "resources/list":
		return reply(map[string]any{"resources": []any{map[string]any{"uri": "file:///a", "name": "a"}}})
	case "tools/list":
		f.mu.Lock()
		var ts []any
		for _, t := range f.tools {
			ts = append(ts, map[string]any{"name": t.Name, "description": t.Description,
				"inputSchema": map[string]any{"type": "object"}})
		}
		f.mu.Unlock()
		return reply(map[string]any{"tools": ts})
	case "tools/call":
		var p toolCallParams
		_ = json.Unmarshal(m.Params, &p)
		args, _ := decodeArgs(p.Arguments)
		f.mu.Lock()
		f.calls = append(f.calls, p.Name)
		var tool *fakeTool
		for i := range f.tools {
			if f.tools[i].Name == p.Name {
				tool = &f.tools[i]
			}
		}
		f.mu.Unlock()
		if tool == nil {
			return errorResponse(m.ID, -32602, "unknown tool "+p.Name, nil)
		}
		if tool.Delay > 0 {
			time.Sleep(tool.Delay)
		}
		if tool.Err != "" {
			return errorResponse(m.ID, -32000, tool.Err, nil)
		}
		if tool.Result != nil {
			return reply(tool.Result(args))
		}
		return reply(textResult("ok " + p.Name))
	}
	return errorResponse(m.ID, -32601, "method not found", nil)
}

// pipeServer is a ServerConn backed by a fakeServer goroutine.
type pipeServer struct {
	f      *fakeServer
	toSrv  *io.PipeWriter // proxy writes requests here
	srvIn  *io.PipeReader
	fromW  *io.PipeWriter // server writes replies here
	fromR  *io.PipeReader
	wmu    sync.Mutex
	closed atomic.Bool
}

func newPipeServer(f *fakeServer) *pipeServer {
	srvIn, toSrv := io.Pipe()
	fromR, fromW := io.Pipe()
	p := &pipeServer{f: f, toSrv: toSrv, srvIn: srvIn, fromW: fromW, fromR: fromR}
	go func() {
		sc := bufio.NewScanner(srvIn)
		sc.Buffer(make([]byte, 1<<20), maxMessage)
		var wg sync.WaitGroup
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if out := f.answer(line); out != nil && !p.closed.Load() {
					p.wmu.Lock()
					_, _ = fromW.Write(append(out, '\n'))
					p.wmu.Unlock()
				}
			}()
		}
		wg.Wait()
		fromW.Close()
	}()
	return p
}

func (p *pipeServer) Read(b []byte) (int, error)  { return p.fromR.Read(b) }
func (p *pipeServer) Write(b []byte) (int, error) { return p.toSrv.Write(b) }
func (p *pipeServer) Close() error {
	p.f.closed.Store(true)
	p.closed.Store(true)
	p.toSrv.Close()
	return nil
}
func (p *pipeServer) Kill() error {
	p.f.killed.Store(true)
	p.closed.Store(true)
	p.toSrv.CloseWithError(io.ErrClosedPipe)
	p.fromW.Close()
	return nil
}

// agentConn drives a StdioProxy as an MCP client would.
type agentConn struct {
	t      *testing.T
	w      *io.PipeWriter
	mu     sync.Mutex
	nextID int
	waits  map[string]chan *rpcMessage
	other  chan *rpcMessage
	done   chan error
	cancel context.CancelFunc
}

// startProxy wires a proxy between a fake agent and a fake server.
func startProxy(t *testing.T, b Backend, id Identity, name string, f *fakeServer) (*agentConn, *pipeServer, *StdioProxy) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := newPipeServer(f)
	p := &StdioProxy{Name: name, Backend: b, Identity: id, In: inR, Out: outW, Server: srv,
		Logf: func(format string, a ...any) { t.Logf("proxy: "+format, a...) }}
	ctx, cancel := context.WithCancel(context.Background())
	a := &agentConn{t: t, w: inW, waits: map[string]chan *rpcMessage{}, other: make(chan *rpcMessage, 100),
		done: make(chan error, 1), cancel: cancel}
	go func() { a.done <- p.Run(ctx); outW.Close() }()
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 1<<20), maxMessage)
		for sc.Scan() {
			m, err := parseMessage(sc.Bytes())
			if err != nil {
				continue
			}
			a.mu.Lock()
			ch, ok := a.waits[string(m.ID)]
			a.mu.Unlock()
			if ok && m.isResponse() {
				ch <- m
				continue
			}
			a.other <- m
		}
	}()
	t.Cleanup(func() {
		inW.Close()
		cancel()
		select {
		case <-a.done:
		case <-time.After(10 * time.Second):
			t.Error("proxy did not stop")
		}
	})
	return a, srv, p
}

func (a *agentConn) send(method string, params any) chan *rpcMessage {
	a.mu.Lock()
	a.nextID++
	id := json.RawMessage(fmt.Sprintf("%d", a.nextID))
	ch := make(chan *rpcMessage, 1)
	a.waits[string(id)] = ch
	a.mu.Unlock()
	var raw json.RawMessage
	if params != nil {
		raw, _ = json.Marshal(params)
	}
	_, err := a.w.Write(append(encode(&rpcMessage{ID: id, Method: method, Params: raw}), '\n'))
	if err != nil {
		a.t.Fatalf("write to proxy: %v", err)
	}
	return ch
}

func (a *agentConn) notify(method string, params any) {
	var raw json.RawMessage
	if params != nil {
		raw, _ = json.Marshal(params)
	}
	_, _ = a.w.Write(append(encode(&rpcMessage{Method: method, Params: raw}), '\n'))
}

func (a *agentConn) request(method string, params any) *rpcMessage {
	a.t.Helper()
	select {
	case m := <-a.send(method, params):
		return m
	case <-time.After(15 * time.Second):
		a.t.Fatalf("no answer to %s", method)
	}
	return nil
}

func (a *agentConn) initialize() {
	a.t.Helper()
	if m := a.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "test", "version": "1"}}); m.Error != nil {
		a.t.Fatalf("initialize: %+v", m.Error)
	}
	a.notify("notifications/initialized", nil)
}

func (a *agentConn) call(tool string, args any) *rpcMessage {
	a.t.Helper()
	return a.request("tools/call", map[string]any{"name": tool, "arguments": args})
}

// callResult decodes a CallToolResult.
type callResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool           `json:"isError"`
	Meta    map[string]any `json:"_meta"`
}

func decodeCall(t *testing.T, m *rpcMessage) callResult {
	t.Helper()
	if m.Error != nil {
		t.Fatalf("JSON-RPC error: %+v", m.Error)
	}
	var r callResult
	if err := json.Unmarshal(m.Result, &r); err != nil {
		t.Fatalf("decode result %s: %v", m.Result, err)
	}
	return r
}

func (r callResult) text() string {
	var b strings.Builder
	for _, c := range r.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

func (r callResult) status() string {
	s, _ := r.Meta["kestiro/status"].(string)
	return s
}
