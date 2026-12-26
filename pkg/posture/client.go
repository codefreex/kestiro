// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
)

// maxBody is the most that is read of one answer.
const maxBody = 32 << 20

// ErrNotARead is returned for a request that is not on the list of reads. It
// is a fault in Kestiro, never something the account can cause.
var ErrNotARead = errors.New("refused: this request is not on the list of reads Kestiro may make")

// Client makes read-only requests to one vendor.
type Client struct {
	HTTP *http.Client
	// Allow decides, before a request leaves, whether it is a read. Without
	// it no request is made.
	Allow func(req *http.Request, body []byte) error
	// Sign adds the credentials.
	Sign func(ctx context.Context, req *http.Request, body []byte) error
	// Every is the least time between two requests, which keeps Kestiro far
	// from the vendor's limits.
	Every time.Duration

	mu    sync.Mutex
	last  time.Time
	calls int
}

func newHTTP() *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		// A redirect could carry the credentials to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second,
			TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 45 * time.Second},
	}
}

// Calls is how many requests were made.
func (c *Client) Calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// APIError is an answer that is not a success.
type APIError struct {
	Status int
	Code   string
	Msg    string
}

func (e *APIError) Error() string {
	switch e.Status {
	case 401:
		return "the sign-in was refused" + paren(e.Code, e.Msg)
	case 403:
		return "no permission to read this" + paren(e.Code, e.Msg)
	case 429:
		return "the vendor asked Kestiro to slow down"
	}
	return "the vendor answered " + strconv.Itoa(e.Status) + paren(e.Code, e.Msg)
}

func paren(a, b string) string {
	s := strings.TrimSpace(a)
	if b = strings.TrimSpace(b); b != "" {
		if s != "" {
			s += ": "
		}
		s += b
	}
	if s == "" {
		return ""
	}
	return " (" + clip(redact.Secrets(s), 200) + ")"
}

func statusOf(err error) int {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

func codeOf(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

func notFound(err error) bool { return statusOf(err) == 404 }

// plainError is an error text without addresses, which may carry secrets.
func plainError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "no answer in time"
		}
		err = ue.Err
	}
	return clip(redact.Secrets(err.Error()), 300)
}

func clip(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "..."
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-t.C:
		return nil
	}
}

func (c *Client) pace(ctx context.Context) error {
	c.mu.Lock()
	now := time.Now()
	next := c.last.Add(c.Every)
	if next.Before(now) {
		next = now
	}
	c.last = next
	c.calls++
	c.mu.Unlock()
	return sleep(ctx, next.Sub(now))
}

// Do sends a read and returns the body. It waits and tries again when the
// vendor is busy.
func (c *Client) Do(ctx context.Context, method, rawURL string, hdr map[string]string, body []byte) ([]byte, http.Header, error) {
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
		if err != nil {
			return nil, nil, errors.New("the address cannot be used")
		}
		if len(body) == 0 {
			req.Body, req.ContentLength, req.GetBody = http.NoBody, 0, nil
		}
		req.Header.Set("User-Agent", "Kestiro")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		if c.Allow == nil {
			return nil, nil, ErrNotARead
		}
		if err := c.Allow(req, body); err != nil {
			return nil, nil, err
		}
		if err := c.pace(ctx); err != nil {
			return nil, nil, err
		}
		if c.Sign != nil {
			if err := c.Sign(ctx, req, body); err != nil {
				return nil, nil, err
			}
		}
		res, err := c.HTTP.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, context.Cause(ctx)
			}
			if try < 2 {
				if err := sleep(ctx, time.Duration(try+1)*500*time.Millisecond); err != nil {
					return nil, nil, err
				}
				continue
			}
			return nil, nil, err
		}
		b, rerr := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
		res.Body.Close()
		if rerr != nil {
			return nil, nil, fmt.Errorf("the answer broke off: %w", rerr)
		}
		if len(b) > maxBody {
			return nil, nil, errors.New("the answer is larger than Kestiro reads")
		}
		if (res.StatusCode == 429 || res.StatusCode == 503) && try < 4 {
			d := time.Duration(1<<try) * time.Second
			if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s >= 0 {
				d = min(time.Duration(s)*time.Second, 60*time.Second)
			}
			if err := sleep(ctx, d); err != nil {
				return nil, nil, err
			}
			continue
		}
		if res.StatusCode < 200 || res.StatusCode > 299 {
			code, msg := errorText(b)
			return b, res.Header, &APIError{Status: res.StatusCode, Code: code, Msg: msg}
		}
		return b, res.Header, nil
	}
}

// errorText finds the code and message in the error formats of the vendors.
func errorText(b []byte) (code, msg string) {
	t := bytes.TrimSpace(b)
	if len(t) == 0 {
		return "", ""
	}
	if t[0] == '<' {
		if n, err := parseXML(t); err == nil {
			for _, p := range []string{"Error", "Errors/Error", ""} {
				if e := n.at(p); e != nil && e.s("Code") != "" {
					return e.s("Code"), e.s("Message")
				}
			}
		}
		return "", ""
	}
	v, err := parseJSON(t)
	if err != nil {
		return "", ""
	}
	if e := v.at("error"); e.isObj() {
		return orElse(e.s("status"), e.s("code")), e.s("message")
	}
	code = orElse(v.s("errorCode"), orElse(v.s("error"), orElse(v.s("code"), v.s("__type"))))
	if i := strings.LastIndex(code, "#"); i >= 0 {
		code = code[i+1:]
	}
	msg = orElse(v.s("errorSummary"), orElse(v.s("error_description"), v.s("message")))
	return code, msg
}

// JSON does a read that answers JSON.
func (c *Client) JSON(ctx context.Context, method, rawURL string, in any) (jv, http.Header, error) {
	hdr := map[string]string{"Accept": "application/json"}
	var body []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return jv{}, nil, err
		}
		body = b
		hdr["Content-Type"] = "application/json"
	}
	b, h, err := c.Do(ctx, method, rawURL, hdr, body)
	if err != nil {
		return jv{}, h, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return jv{}, h, nil
	}
	v, err := parseJSON(b)
	if err != nil {
		return jv{}, h, errors.New("the answer is not in the format the vendor documents")
	}
	return v, h, nil
}

// Get is JSON with GET.
func (c *Client) Get(ctx context.Context, rawURL string) (jv, error) {
	v, _, err := c.JSON(ctx, http.MethodGet, rawURL, nil)
	return v, err
}

// checkBase accepts https addresses, and http only on this computer.
func checkBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the address must look like https://name.example.com")
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); h != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("the address must start with https://")
		}
	default:
		return "", errors.New("the address must start with https://")
	}
	return u.String(), nil
}
