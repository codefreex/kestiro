// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/worker/wire"
)

// APIError is a problem answer from Kestiro Cloud.
type APIError struct {
	Status int
	Code   string
	Detail string
}

func (e *APIError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("Kestiro Cloud answered %d (%s): %s", e.Status, e.Code, e.Detail)
	}
	return fmt.Sprintf("Kestiro Cloud answered %d", e.Status)
}

// IsCode reports whether err is an APIError with code.
func IsCode(err error, code string) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == code
}

// client calls the worker API.
type client struct {
	base string
	http *http.Client
	// slow is http with time for a model to write its answer.
	slow *http.Client
}

// modelTimeout is the longest one model call of a thread may take.
const modelTimeout = 5 * time.Minute

func newClient(base string, hc *http.Client) (*client, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("the Kestiro Cloud address %q is not an http(s) URL", base)
	}
	// Tokens travel on every call (and a customer's repository token comes
	// back at a job's start), so plain http is only for this machine.
	if u.Scheme == "http" && !loopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("the Kestiro Cloud address %q must use https (plain http only for localhost)", base)
	}
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	// Never follow redirects: a token must not be replayed to another host.
	cp := *hc
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	slow := cp
	slow.Timeout = modelTimeout
	return &client{base: u.String(), http: &cp, slow: &slow}, nil
}

func loopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// do sends a JSON request. out may be nil. It returns the status code.
func (c *client) do(ctx context.Context, method, path string, header map[string]string, in, out any) (int, error) {
	return c.send(ctx, c.http, method, path, header, in, out)
}

func (c *client) send(ctx context.Context, hc *http.Client, method, path string, header map[string]string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return 0, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kestiro-worker")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := hc.Do(req)
	if err != nil {
		return 0, fmt.Errorf("reach Kestiro Cloud: %w", scrub(err))
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if res.StatusCode >= 300 {
		ae := &APIError{Status: res.StatusCode}
		var p struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(b, &p) == nil {
			ae.Code, ae.Detail = p.Code, p.Detail
		}
		return res.StatusCode, ae
	}
	if out != nil && res.StatusCode != http.StatusNoContent && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return res.StatusCode, fmt.Errorf("read Kestiro Cloud's answer: %w", err)
		}
	}
	return res.StatusCode, nil
}

// scrub removes the URL from a transport error (no query strings or paths
// with ids in logs).
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func workerHeader(tok string) map[string]string {
	return map[string]string{wire.HeaderWorkerToken: tok}
}
func jobHeader(tok string) map[string]string { return map[string]string{wire.HeaderJobToken: tok} }

func (c *client) enroll(ctx context.Context, req wire.EnrollRequest) (wire.EnrollResponse, error) {
	var out wire.EnrollResponse
	_, err := c.do(ctx, http.MethodPost, "/api/v1/workers/enroll", nil, req, &out)
	return out, err
}

func (c *client) heartbeat(ctx context.Context, tok string, req wire.HeartbeatRequest) (wire.HeartbeatResponse, error) {
	var out wire.HeartbeatResponse
	_, err := c.do(ctx, http.MethodPost, "/api/v1/workers/heartbeat", workerHeader(tok), req, &out)
	return out, err
}

func (c *client) claim(ctx context.Context, tok string, req wire.ClaimRequest) (*wire.ClaimResponse, error) {
	var out wire.ClaimResponse
	code, err := c.do(ctx, http.MethodPost, "/api/v1/workers/claim", workerHeader(tok), req, &out)
	if err != nil || code == http.StatusNoContent {
		return nil, err
	}
	return &out, nil
}

func (c *client) status(ctx context.Context, job, tok string) (wire.StatusResponse, error) {
	var out wire.StatusResponse
	_, err := c.do(ctx, http.MethodGet, "/api/v1/workers/jobs/"+url.PathEscape(job), jobHeader(tok), nil, &out)
	return out, err
}

func (c *client) start(ctx context.Context, job, tok string, req wire.StartRequest) (wire.StartResponse, error) {
	var out wire.StartResponse
	_, err := c.do(ctx, http.MethodPost, "/api/v1/workers/jobs/"+url.PathEscape(job)+"/start", jobHeader(tok), req, &out)
	return out, err
}

func (c *client) logs(ctx context.Context, job, tok string, lines []wire.LogLine) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/workers/jobs/"+url.PathEscape(job)+"/logs", jobHeader(tok), wire.LogsRequest{Lines: lines}, nil)
	return err
}

func (c *client) model(ctx context.Context, job, tok string, req wire.ModelRequest) (wire.ModelResponse, error) {
	var out wire.ModelResponse
	_, err := c.send(ctx, c.slow, http.MethodPost, "/api/v1/workers/jobs/"+url.PathEscape(job)+"/model", jobHeader(tok), req, &out)
	return out, err
}

func (c *client) events(ctx context.Context, job, tok string, events []wire.ThreadEvent) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/workers/jobs/"+url.PathEscape(job)+"/events", jobHeader(tok), wire.EventsRequest{Events: events}, nil)
	return err
}

func (c *client) result(ctx context.Context, job, tok string, req wire.ResultRequest) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/workers/jobs/"+url.PathEscape(job)+"/result", jobHeader(tok), req, nil)
	return err
}

func (c *client) release(ctx context.Context, job, tok string) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/workers/jobs/"+url.PathEscape(job)+"/release", jobHeader(tok), struct{}{}, nil)
	return err
}
