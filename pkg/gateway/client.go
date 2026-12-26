// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
)

// Environment variables guard run sets for the agent and the proxies it
// starts, so they report to the run's gateway.
const (
	EnvURL   = "KESTIRO_GUARD_URL"
	EnvToken = "KESTIRO_GUARD_TOKEN"
)

// Client is a Backend that talks to a gateway's HTTP API. Identity comes
// from the token; the Identity fields of requests are ignored.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
	// Wait overrides the gateway's approval wait for every call (nil: the
	// gateway's default).
	Wait *time.Duration

	once    sync.Once
	stopped atomic.Pointer[string]
	mu      sync.Mutex
	subs    map[chan string]struct{}
	cancel  context.CancelFunc
}

var _ Backend = (*Client)(nil)

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) post(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.BaseURL, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderAgentToken, c.Token)
	resp, err := c.http().Do(req)
	if err != nil {
		return fmt.Errorf("reach the Kestiro gateway: %s", redactErr(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode/100 != 2 {
		var p problem
		if json.Unmarshal(body, &p) == nil && p.Detail != "" {
			return fmt.Errorf("the Kestiro gateway refused the request: %s", p.Detail)
		}
		return fmt.Errorf("the Kestiro gateway answered %s", resp.Status)
	}
	return json.Unmarshal(body, out)
}

// Call implements Backend: decide, run the tool locally, report the result.
func (c *Client) Call(ctx context.Context, req CallRequest, fwd engine.Forward) (Result, error) {
	args := req.RawArgs
	if len(args) == 0 && req.Args != nil {
		args, _ = json.Marshal(req.Args)
	}
	d := DecideRequest{SessionID: req.SessionID, Server: req.Server, Tool: req.Tool, Kind: req.Kind, Args: args,
		DefinitionHash: req.DefinitionHash, Command: req.Command, Path: req.Path, Recipients: req.Recipients,
		Money: req.Money, CostUSD: req.CostUSD, SQL: req.SQL, ApprovalID: req.ApprovalID, User: req.Identity.User, CanMask: req.CanMask}
	wait := req.Wait
	if wait == nil {
		wait = c.Wait
	}
	if wait != nil {
		s := wait.Seconds()
		d.WaitSeconds = &s
	}
	var resp DecideResponse
	if err := c.post(ctx, "/v1/decide", d, &resp); err != nil {
		return Result{}, err
	}
	if resp.Status != StatusForward {
		return outcomeOf(resp), nil
	}
	call := &engine.Call{SessionID: resp.SessionID, Server: req.Server, Tool: req.Tool, Args: req.Args, RawArgs: args}
	if len(resp.Args) > 0 {
		masked, err := decodeArgs(resp.Args)
		if err != nil {
			return Result{}, err
		}
		call.Args, call.RawArgs, call.Masked = masked, resp.Args, true
	}
	out, ferr := fwd(ctx, call)
	rr := ResultRequest{Result: out}
	if ferr != nil {
		rr = ResultRequest{Error: ferr.Error()}
	}
	if len(rr.Result) == 0 && rr.Error == "" {
		rr.Result = json.RawMessage("null")
	}
	// Report even when ctx was cancelled, so the call is recorded.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	var final DecideResponse
	if err := c.post(rctx, "/v1/calls/"+url.PathEscape(resp.CallID)+"/result", rr, &final); err != nil {
		return Result{}, err
	}
	return outcomeOf(final), nil
}

// ToolsListed implements Backend.
func (c *Client) ToolsListed(ctx context.Context, req ToolsRequest) (ToolsReport, error) {
	var rep ToolsReport
	err := c.post(ctx, "/v1/tools", req, &rep)
	return rep, err
}

// Stopped implements Backend from the event stream (see HardStops). Tool
// calls are checked by the gateway itself, so a missed event never lets a
// call through.
func (c *Client) Stopped(Identity) (string, bool) {
	c.start()
	if m := c.stopped.Load(); m != nil {
		return *m, true
	}
	return "", false
}

// HardStops implements Backend.
func (c *Client) HardStops(Identity) (<-chan string, func()) {
	c.start()
	ch := make(chan string, 4)
	c.mu.Lock()
	c.subs[ch] = struct{}{}
	c.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			c.mu.Lock()
			delete(c.subs, ch)
			c.mu.Unlock()
		})
	}
}

// Close stops the event stream.
func (c *Client) Close() {
	c.mu.Lock()
	cancel := c.cancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *Client) start() {
	c.once.Do(func() {
		ctx, cancel := context.WithCancel(context.Background())
		c.mu.Lock()
		c.subs = map[chan string]struct{}{}
		c.cancel = cancel
		c.mu.Unlock()
		go c.listen(ctx)
	})
}

// listen follows /v1/events, reconnecting with backoff.
func (c *Client) listen(ctx context.Context) {
	backoff := 250 * time.Millisecond
	for ctx.Err() == nil {
		err := c.listenOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			backoff = 250 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}

func (c *Client) listenOnce(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.BaseURL, "/")+"/v1/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set(HeaderAgentToken, c.Token)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("events: %s", resp.Status)
	}
	sr := newSSEReader(resp.Body)
	for {
		ev, err := sr.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if len(ev.Data) == 0 {
			continue
		}
		var ke KillEvent
		if json.Unmarshal(ev.Data, &ke) != nil {
			continue
		}
		if ke.Stopped {
			msg := ke.Message
			c.stopped.Store(&msg)
		} else {
			c.stopped.Store(nil)
		}
		if ke.Type == "stop" && ke.Hard || ke.Type == "state" && ke.Stopped && ke.Hard {
			c.mu.Lock()
			for ch := range c.subs {
				select {
				case ch <- ke.Message:
				default:
				}
			}
			c.mu.Unlock()
		}
	}
}
