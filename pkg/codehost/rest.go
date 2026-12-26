// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package codehost

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// maxAnswer is the most Kestiro reads of one answer.
const maxAnswer = 32 << 20

// rest is a small REST client for one host.
type rest struct {
	name  string // product name for messages
	base  string
	auth  string // Authorization header
	token string // only to take it out of messages
	hc    *http.Client
	// message reads the reason out of a failed answer.
	message func(raw []byte) string
	// tokenHelp says what to check when the token is not accepted.
	tokenHelp string
}

type call struct {
	op, method, path string
	in               any    // sent as JSON
	body             []byte // or sent as it is
	contentType      string
	accept           string
	out              any // JSON answer
}

// do makes one call. Reads are tried again a few times when the host is busy.
func (r *rest) do(ctx context.Context, c call) (raw []byte, h http.Header, err error) {
	body := c.body
	if c.in != nil {
		if body, err = json.Marshal(c.in); err != nil {
			return nil, nil, fmt.Errorf("encode request: %w", err)
		}
		c.contentType = "application/json"
	}
	for try := 0; ; try++ {
		status := 0
		raw, h, status, err = r.once(ctx, c, body)
		if err != nil {
			return nil, h, err
		}
		if status >= 200 && status < 300 {
			break
		}
		if wait, again := busy(c.method, status, h, try); again {
			select {
			case <-ctx.Done():
				return nil, h, ctx.Err()
			case <-time.After(wait):
				continue
			}
		}
		return raw, h, r.failed(c.op, status, raw)
	}
	if c.out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, c.out); err != nil {
			return raw, h, fmt.Errorf("read the answer of %s to %s: %w", r.name, c.op, err)
		}
	}
	return raw, h, nil
}

func (r *rest) once(ctx context.Context, c call, body []byte) ([]byte, http.Header, int, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, c.method, r.base+c.path, rd)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if c.accept != "" {
		req.Header.Set("Accept", c.accept)
	}
	req.Header.Set("User-Agent", "kestiro/"+core.Version)
	if c.contentType != "" {
		req.Header.Set("Content-Type", c.contentType)
	}
	if r.auth != "" {
		req.Header.Set("Authorization", r.auth)
	}
	resp, err := r.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, 0, ctx.Err()
		}
		return nil, nil, 0, fmt.Errorf("reach %s to %s: %s", r.name, c.op, r.scrub(err.Error()))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, nil, 0, fmt.Errorf("read the answer of %s to %s: %s", r.name, c.op, r.scrub(err.Error()))
	}
	if len(raw) > maxAnswer {
		return nil, nil, 0, fmt.Errorf("the answer of %s to %s is too large", r.name, c.op)
	}
	return raw, resp.Header, resp.StatusCode, nil
}

// busy says how long to wait before a read is tried again.
func busy(method string, status int, h http.Header, try int) (time.Duration, bool) {
	if method != http.MethodGet || try >= 3 {
		return 0, false
	}
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
	default:
		return 0, false
	}
	wait := time.Duration(1<<try) * 500 * time.Millisecond
	if n, err := strconv.Atoi(h.Get("Retry-After")); err == nil && n >= 0 {
		if n > 30 {
			return 0, false
		}
		wait = time.Duration(n) * time.Second
	}
	return wait, true
}

func (r *rest) failed(op string, status int, raw []byte) error {
	msg := ""
	if r.message != nil {
		msg = r.message(raw)
	}
	switch {
	case status == http.StatusUnauthorized:
		msg = "the token was not accepted; " + r.tokenHelp
	case status == http.StatusForbidden && msg == "":
		msg = "the token lacks permission; " + r.tokenHelp
	case status >= 300 && status < 400:
		msg = "it sent the request to another address, and Kestiro does not send your token there"
	}
	return &Error{Host: r.name, Status: status, Op: op, Message: r.scrub(clip(msg, 300))}
}

func (r *rest) scrub(s string) string {
	for _, t := range strings.SplitN(r.token, ":", 2) {
		if len(t) > 3 {
			s = strings.ReplaceAll(s, t, "[token]")
		}
	}
	return redact.String(s)
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func esc(s string) string { return url.PathEscape(s) }

// escPath escapes every part of a path and keeps the slashes.
func escPath(p string) string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func (r *rest) get(ctx context.Context, op, path string, out any) error {
	_, _, err := r.do(ctx, call{op: op, method: http.MethodGet, path: path, out: out})
	return err
}

func (r *rest) send(ctx context.Context, op, method, path string, in, out any) error {
	_, _, err := r.do(ctx, call{op: op, method: method, path: path, in: in, out: out})
	return err
}

// pageSize is how many entries of a list are asked for at once.
const pageSize = 100

// eachPage reads a list page by page. A list without an end is an error: a
// failed check or a rule that nobody read must not count as none.
func eachPage(what string, read func(page int) (more bool, err error)) error {
	for page := 1; page <= 20; page++ {
		if more, err := read(page); err != nil || !more {
			return err
		}
	}
	return core.Refused("%s: there are more than %d, so not all of them were read", what, 20*pageSize)
}

// file reads a file as it is.
func (r *rest) file(ctx context.Context, name, path string) ([]byte, error) {
	raw, _, err := r.do(ctx, call{op: "read " + name, method: http.MethodGet, path: path, accept: "*/*"})
	return raw, err
}
