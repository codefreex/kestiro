// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/pins"
)

// maxMessage bounds one JSON-RPC message on a stdio pipe.
const maxMessage = 64 << 20

// drainTimeout bounds how long calls in flight may finish after the agent
// closes its input.
const drainTimeout = 10 * time.Second

// ServerConn is the connection to a real MCP server: its stdout to read,
// its stdin to write.
type ServerConn interface {
	io.Reader
	io.Writer
	// Close ends the conversation (closes the server's stdin) and waits a
	// little for it to exit.
	Close() error
	// Kill ends the server at once (hard stop).
	Kill() error
}

// ProcessServer is a stdio MCP server running as a child process.
type ProcessServer struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	done   chan struct{}
	err    error
}

// StartServer starts command with args as a child process. Its stderr goes
// to stderr (the agent's MCP log), env adds to the current environment.
func StartServer(ctx context.Context, command string, args, env []string, dir string, stderr io.Writer) (*ProcessServer, error) {
	cmd := exec.Command(command, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Dir = dir
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("start the tool server: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("start the tool server: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start the tool server %q: %w", command, err)
	}
	p := &ProcessServer{cmd: cmd, stdin: stdin, stdout: stdout, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = p.Kill()
		case <-p.done:
		}
	}()
	return p, nil
}

func (p *ProcessServer) Read(b []byte) (int, error)  { return p.stdout.Read(b) }
func (p *ProcessServer) Write(b []byte) (int, error) { return p.stdin.Write(b) }

// Close closes the server's stdin and waits up to 5 seconds for it to exit
// before killing it.
func (p *ProcessServer) Close() error {
	_ = p.stdin.Close()
	select {
	case <-p.done:
		return nil
	case <-time.After(5 * time.Second):
		return p.Kill()
	}
}

// Kill ends the server process.
func (p *ProcessServer) Kill() error {
	select {
	case <-p.done:
		return nil
	default:
	}
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	return nil
}

// Done is closed when the process has exited.
func (p *ProcessServer) Done() <-chan struct{} { return p.done }

// ExitCode is the server's exit code once it has exited.
func (p *ProcessServer) ExitCode() int {
	if p.cmd.ProcessState == nil {
		return -1
	}
	return p.cmd.ProcessState.ExitCode()
}

// StdioProxy relays one MCP conversation between an agent (on In/Out) and
// a stdio server, checking tools/list and tools/call through Guard and
// passing every other message through unchanged.
type StdioProxy struct {
	// Name is the server's name as the agent's config knows it.
	Name      string
	Backend   Backend
	Identity  Identity
	SessionID string
	In        io.Reader
	Out       io.Writer
	Server    ServerConn
	Logf      func(format string, args ...any)

	outMu    sync.Mutex
	srvMu    sync.Mutex
	pendMu   sync.Mutex
	pending  map[string]chan *rpcMessage
	inflight map[string]*inflightCall // agent request id -> call
	seq      atomic.Int64
	ready    atomic.Bool // the agent sent notifications/initialized
	gone     chan struct{}
	goneOnce sync.Once
	hardMsg  atomic.Pointer[string]
	listMu   sync.Mutex
	listAcc  []pins.ToolDef
	listed   atomic.Bool
	wg       sync.WaitGroup
	// spawnMu guards closing: once Run starts waiting for the goroutines
	// in wg, no new one may be added (WaitGroup rules).
	spawnMu sync.Mutex
	closing bool
	// idPrefix makes the ids of the proxy's own requests unguessable, so an
	// agent cannot pick an id that steals the answer to one of them.
	idPrefix string
}

// spawn runs fn in a goroutine Run waits for. It reports false once Run is
// shutting down.
func (p *StdioProxy) spawn(fn func()) bool {
	p.spawnMu.Lock()
	defer p.spawnMu.Unlock()
	if p.closing {
		return false
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		fn()
	}()
	return true
}

func (p *StdioProxy) stopSpawning() {
	p.spawnMu.Lock()
	p.closing = true
	p.spawnMu.Unlock()
}

type inflightCall struct {
	ourID  string
	cancel context.CancelFunc
}

func (p *StdioProxy) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// Run relays until the agent closes its input or the server exits. When a
// hard stop closes the server, Run keeps answering the agent with the stop
// message until the agent disconnects.
func (p *StdioProxy) Run(ctx context.Context) error {
	if p.Backend == nil || p.Server == nil || p.In == nil || p.Out == nil {
		return errors.New("the proxy is not set up")
	}
	p.pending = map[string]chan *rpcMessage{}
	p.inflight = map[string]*inflightCall{}
	p.gone = make(chan struct{})
	p.idPrefix = "kestiro-" + randomHex(6) + "-"
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	hard, unsub := p.Backend.HardStops(p.Identity)
	defer unsub()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msg, ok := <-hard:
				if !ok {
					return
				}
				p.hardStop(msg)
			}
		}
	}()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		p.readServer()
	}()
	agentDone := make(chan error, 1)
	go func() { agentDone <- p.readAgent(ctx) }()

	var err error
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-agentDone:
		if err == nil || errors.Is(err, io.EOF) {
			// The agent closed its input. Finish the calls in flight, then
			// let the server see the end of its input and answer what it
			// already read, as a direct connection would.
			waitTimeout(&p.wg, drainTimeout)
			_ = p.Server.Close()
			select {
			case <-serverDone:
			case <-time.After(2 * time.Second):
			}
		}
	case <-serverDone:
		if p.hardMsg.Load() != nil {
			// Keep answering the agent until it hangs up.
			select {
			case err = <-agentDone:
			case <-ctx.Done():
				err = ctx.Err()
			}
		}
	}
	p.stopSpawning()
	cancel()
	_ = p.Server.Close()
	waitTimeout(&p.wg, 5*time.Second)
	if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
		err = nil
	}
	return err
}

func waitTimeout(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
	}
}

func readLines(r io.Reader, fn func([]byte)) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var buf []byte
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err != nil {
			return err
		}
		buf = append(buf, chunk...)
		if len(buf) > maxMessage {
			return fmt.Errorf("a message is larger than %d MB", maxMessage>>20)
		}
		if isPrefix {
			continue
		}
		line := bytes.TrimSpace(buf)
		if len(line) > 0 {
			fn(append([]byte(nil), line...))
		}
		buf = buf[:0]
	}
}

func (p *StdioProxy) writeAgent(b []byte) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	if _, err := p.Out.Write(append(b, '\n')); err != nil {
		p.logf("Could not write to the agent: %v", err)
	}
}

func (p *StdioProxy) writeServer(b []byte) error {
	select {
	case <-p.gone:
		return errServerGone
	default:
	}
	p.srvMu.Lock()
	defer p.srvMu.Unlock()
	_, err := p.Server.Write(append(b, '\n'))
	return err
}

var errServerGone = errors.New("the tool server is not running")

func (p *StdioProxy) markGone() {
	p.goneOnce.Do(func() { close(p.gone) })
}

// readServer relays server messages to the agent, except answers to
// requests the proxy sent itself.
func (p *StdioProxy) readServer() {
	err := readLines(p.Server, func(line []byte) {
		if !isBatch(line) {
			if m, err := parseMessage(line); err == nil && m.isResponse() {
				p.pendMu.Lock()
				ch, ours := p.pending[string(m.ID)]
				p.pendMu.Unlock()
				if ours {
					ch <- m
					return
				}
			}
		}
		p.writeAgent(line)
	})
	if err != nil && !errors.Is(err, io.EOF) && p.hardMsg.Load() == nil {
		p.logf("The tool server connection ended: %v", err)
	}
	p.markGone()
}

func (p *StdioProxy) readAgent(ctx context.Context) error {
	return readLines(p.In, func(line []byte) {
		if isBatch(line) {
			var elems []json.RawMessage
			if json.Unmarshal(line, &elems) == nil {
				for _, e := range elems {
					p.fromAgent(ctx, e)
				}
				return
			}
		}
		p.fromAgent(ctx, line)
	})
}

func (p *StdioProxy) fromAgent(ctx context.Context, line []byte) {
	m, err := parseMessage(line)
	if err != nil {
		p.forward(line, nil) // let the server answer the parse error
		return
	}
	if msg := p.hardMsg.Load(); msg != nil {
		if m.isRequest() {
			p.writeAgent(stoppedReply(m.ID, *msg+" The connection to the tool server was closed. Restart the agent after someone resumes it."))
		}
		return
	}
	switch {
	case m.isRequest() && m.Method == "tools/call":
		if !p.spawn(func() { p.handleCall(ctx, m) }) {
			p.writeAgent(errorResponse(m.ID, codeInternal, "The tool server is not running.", nil))
		}
		return
	case m.isRequest() && m.Method == "tools/list":
		if msg, stopped := p.Backend.Stopped(p.Identity); stopped {
			p.writeAgent(stoppedReply(m.ID, msg))
			return
		}
		if !p.spawn(func() { p.handleList(ctx, m) }) {
			p.writeAgent(errorResponse(m.ID, codeInternal, "The tool server is not running.", nil))
		}
		return
	case m.isRequest() && !mayPassWhileStopped(m.Method):
		if msg, stopped := p.Backend.Stopped(p.Identity); stopped {
			p.writeAgent(stoppedReply(m.ID, msg))
			return
		}
	case m.isNotification() && m.Method == "notifications/cancelled":
		var cp struct {
			RequestID json.RawMessage `json:"requestId"`
			Reason    string          `json:"reason,omitempty"`
		}
		if json.Unmarshal(m.Params, &cp) == nil {
			p.pendMu.Lock()
			ic, ok := p.inflight[string(cp.RequestID)]
			p.pendMu.Unlock()
			if ok {
				ic.cancel() // the forward sends its own cancellation upstream
				return
			}
		}
	case m.isNotification() && m.Method == "notifications/initialized":
		defer p.ready.Store(true)
	}
	p.forward(line, m)
}

func (p *StdioProxy) forward(line []byte, m *rpcMessage) {
	if err := p.writeServer(line); err != nil && m != nil && m.isRequest() {
		p.writeAgent(errorResponse(m.ID, codeInternal, "The tool server is not running.", nil))
	}
}

// roundTrip sends a request of the proxy's own to the server and waits for
// the answer.
func (p *StdioProxy) roundTrip(ctx context.Context, method string, params json.RawMessage) (*rpcMessage, error) {
	id := json.RawMessage(strconv.Quote(p.idPrefix + strconv.FormatInt(p.seq.Add(1), 10)))
	ch := make(chan *rpcMessage, 1)
	p.pendMu.Lock()
	p.pending[string(id)] = ch
	p.pendMu.Unlock()
	defer func() {
		p.pendMu.Lock()
		delete(p.pending, string(id))
		p.pendMu.Unlock()
	}()
	if err := p.writeServer(encode(&rpcMessage{ID: id, Method: method, Params: params})); err != nil {
		return nil, errServerGone
	}
	select {
	case resp := <-ch:
		return resp, nil
	case <-ctx.Done():
		cancelParams, _ := json.Marshal(map[string]any{"requestId": id, "reason": "cancelled"})
		_ = p.writeServer(encode(&rpcMessage{Method: "notifications/cancelled", Params: cancelParams}))
		if hs, ok := HardStopCause(ctx); ok {
			return nil, hs
		}
		return nil, context.Cause(ctx)
	case <-p.gone:
		return nil, errServerGone
	}
}

func (p *StdioProxy) handleCall(ctx context.Context, m *rpcMessage) {
	var params toolCallParams
	if err := json.Unmarshal(m.Params, &params); err != nil || params.Name == "" {
		p.writeAgent(errorResponse(m.ID, codeInvalidParams, "tools/call needs a tool name.", nil))
		return
	}
	args, err := decodeArgs(params.Arguments)
	if err != nil {
		p.writeAgent(errorResponse(m.ID, codeInvalidParams, "The tool arguments are not a JSON object.", nil))
		return
	}
	if err := p.ensureListed(ctx); err != nil {
		p.writeAgent(failClosedReply(m.ID, err))
		return
	}
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	p.pendMu.Lock()
	p.inflight[string(m.ID)] = &inflightCall{cancel: cancel}
	p.pendMu.Unlock()
	defer func() {
		p.pendMu.Lock()
		delete(p.inflight, string(m.ID))
		p.pendMu.Unlock()
	}()
	var upstreamErr *rpcError
	req := CallRequest{Identity: p.Identity, SessionID: p.SessionID, Server: p.Name, Tool: params.Name, Args: args,
		RawArgs: params.Arguments, ApprovalID: params.approvalID(), CanMask: true}
	res, err := p.Backend.Call(callCtx, req, func(ctx context.Context, call *engine.Call) ([]byte, error) {
		send, err := maskedParams(m.Params, call)
		if err != nil {
			return nil, err
		}
		resp, err := p.roundTrip(ctx, "tools/call", send)
		if err != nil {
			return nil, err
		}
		if resp.Error != nil {
			upstreamErr = resp.Error
			return nil, fmt.Errorf("%s", resp.Error.Message)
		}
		return resp.Result, nil
	})
	if msg := p.hardMsg.Load(); msg != nil {
		p.writeAgent(resultResponse(m.ID, toolResult(*msg, true, map[string]any{"kestiro/status": "stopped"})))
		return
	}
	if err != nil {
		p.logf("Kestiro could not record or check a call to %s: %v", params.Name, err)
		if res.Status == "" || (res.Status == engine.StatusOK && len(res.Output) == 0) {
			p.writeAgent(failClosedReply(m.ID, err))
			return
		}
	}
	p.writeAgent(callReply(m.ID, res, upstreamErr))
}

// ensureListed asks the server for its tools once, before the first call,
// when the agent never listed them through the proxy (for example it
// cached the list), so pin and poisoning checks have the definitions.
//
// A server that cannot list its tools does not stop the call (the checks
// that need definitions are then skipped, as for any server without a
// list). An error means Kestiro's own check of the list failed: the call
// must then be refused, not run unchecked.
func (p *StdioProxy) ensureListed(ctx context.Context) error {
	if p.listed.Load() || !p.ready.Load() {
		return nil
	}
	p.listMu.Lock()
	defer p.listMu.Unlock()
	if p.listed.Load() {
		return nil
	}
	lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var acc []pins.ToolDef
	var cursor string
	for i := 0; i < 50; i++ {
		var params json.RawMessage
		if cursor != "" {
			params, _ = json.Marshal(map[string]string{"cursor": cursor})
		}
		resp, err := p.roundTrip(lctx, "tools/list", params)
		if err != nil || resp.Error != nil {
			return nil
		}
		page, err := parseToolsPage(resp.Result)
		if err != nil {
			return nil
		}
		acc = append(acc, page.defs...)
		if cursor = page.nextCursor; cursor == "" {
			break
		}
	}
	if _, err := p.Backend.ToolsListed(lctx, ToolsRequest{Identity: p.Identity, SessionID: p.SessionID, Server: p.Name, Tools: acc}); err != nil {
		p.logf("Kestiro could not check the tool list of %s: %v", p.Name, err)
		return fmt.Errorf("the tools %s offers could not be checked: %w", p.Name, err)
	}
	p.listAcc = acc
	p.listed.Store(true)
	return nil
}

func (p *StdioProxy) handleList(ctx context.Context, m *rpcMessage) {
	resp, err := p.roundTrip(ctx, "tools/list", m.Params)
	if err != nil {
		p.writeAgent(errorResponse(m.ID, codeInternal, "The tool server is not running.", nil))
		return
	}
	if resp.Error != nil {
		p.writeAgent(encode(&rpcMessage{ID: m.ID, Error: resp.Error}))
		return
	}
	page, err := parseToolsPage(resp.Result)
	if err != nil {
		p.logf("Kestiro could not read the tool list of %s: %v", p.Name, err)
		p.writeAgent(listFailClosedReply(m.ID, p.Name, err))
		return
	}
	var cursor struct {
		Cursor string `json:"cursor"`
	}
	_ = json.Unmarshal(m.Params, &cursor)
	p.listMu.Lock()
	if cursor.Cursor == "" {
		p.listAcc = nil
	}
	p.listAcc = append(p.listAcc, page.defs...)
	acc := append([]pins.ToolDef(nil), p.listAcc...)
	p.listMu.Unlock()
	rep, err := p.Backend.ToolsListed(ctx, ToolsRequest{Identity: p.Identity, SessionID: p.SessionID, Server: p.Name, Tools: acc})
	if err != nil {
		p.logf("Kestiro could not check the tool list of %s: %v", p.Name, err)
		p.writeAgent(listFailClosedReply(m.ID, p.Name, err))
		return
	}
	p.listed.Store(true)
	for _, f := range rep.Flags {
		p.logf("Guard: %s", f.Reason)
	}
	p.writeAgent(resultResponse(m.ID, page.filtered(rep)))
}

// hardStop cuts in-flight calls and closes the server.
func (p *StdioProxy) hardStop(msg string) {
	if !p.hardMsg.CompareAndSwap(nil, &msg) {
		return
	}
	p.logf("%s Closing the connection to %s.", msg, p.Name)
	p.pendMu.Lock()
	for _, ic := range p.inflight {
		ic.cancel()
	}
	p.pendMu.Unlock()
	_ = p.Server.Kill()
	p.markGone()
}
