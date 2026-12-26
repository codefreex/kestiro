// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package perf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Fetch asks a Jaeger or Zipkin server for the traces of a service.
type Fetch struct {
	URL     string // address of the server
	Service string
	Header  string // "Name: value", for servers that need a login
	Client  *http.Client
	Limit   int // most traces for each part of the time range
}

// parts is how many requests a time range is split into. A server gives only
// the newest traces of a request, so one request would leave out the oldest.
const parts = 10

// Spans reads the traces between two times.
func (f Fetch) Spans(ctx context.Context, from, to time.Time) ([]Span, error) {
	base, err := url.Parse(strings.TrimRight(f.URL, "/"))
	if err != nil || base.Host == "" || base.Scheme != "http" && base.Scheme != "https" {
		return nil, errors.New("the address must start with http:// or https://")
	}
	if f.Service == "" {
		return nil, errors.New("name the service")
	}
	step := to.Sub(from) / parts
	if step <= 0 {
		return nil, errors.New("the time range is empty")
	}
	ask := f.jaeger
	var out []Span
	seen := map[string]bool{}
	for i := range parts {
		a := from.Add(time.Duration(i) * step)
		got, err := ask(ctx, *base, a, a.Add(step))
		if err != nil && i == 0 {
			var zerr error
			if got, zerr = f.zipkin(ctx, *base, a, a.Add(step)); zerr == nil {
				ask, err = f.zipkin, nil
			}
		}
		if err != nil {
			return nil, err
		}
		for _, s := range got {
			k := fmt.Sprint(s.Trace, s.Service, s.Name, s.Start.UnixNano(), s.Took)
			if !seen[k] && !s.Start.Before(from) && s.Start.Before(to) {
				seen[k] = true
				out = append(out, s)
			}
		}
	}
	return out, nil
}

func (f Fetch) limit() string {
	if f.Limit <= 0 {
		return "200"
	}
	return strconv.Itoa(f.Limit)
}

func (f Fetch) jaeger(ctx context.Context, u url.URL, from, to time.Time) ([]Span, error) {
	u.Path = strings.TrimSuffix(u.Path, "/api") + "/api/traces"
	u.RawQuery = url.Values{"service": {f.Service}, "limit": {f.limit()}, "start": {strconv.FormatInt(from.UnixMicro(), 10)}, "end": {strconv.FormatInt(to.UnixMicro(), 10)}}.Encode()
	return f.get(ctx, u.String())
}

func (f Fetch) zipkin(ctx context.Context, u url.URL, from, to time.Time) ([]Span, error) {
	u.Path = strings.TrimSuffix(u.Path, "/api/v2") + "/api/v2/traces"
	u.RawQuery = url.Values{"serviceName": {f.Service}, "limit": {f.limit()}, "endTs": {strconv.FormatInt(to.UnixMilli(), 10)}, "lookback": {strconv.FormatInt(to.Sub(from).Milliseconds(), 10)}}.Encode()
	return f.get(ctx, u.String())
}

// keepHeaderThere follows a request to another host, or from https to http,
// without its headers: one of them can hold a login.
func keepHeaderThere(q *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	if first := via[0].URL; q.URL.Host != first.Host || q.URL.Scheme == "http" && first.Scheme == "https" {
		q.Header = http.Header{"Accept": via[0].Header["Accept"]}
	}
	return nil
}

func (f Fetch) get(ctx context.Context, address string) ([]Span, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if k, v, ok := strings.Cut(f.Header, ":"); ok {
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	c := f.Client
	if c == nil {
		c = &http.Client{Timeout: time.Minute, CheckRedirect: keepHeaderThere}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxTraces))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the trace server answers with status %d", resp.StatusCode)
	}
	b = bytes.TrimSpace(b)
	var d struct {
		Data *[]json.RawMessage `json:"data"`
	}
	switch {
	case bytes.Equal(b, []byte("[]")):
		return nil, nil // Zipkin has no traces in this part of the time
	case !json.Valid(b):
		return nil, errors.New("the server does not answer like Jaeger or Zipkin")
	case b[0] == '{' && json.Unmarshal(b, &d) == nil && d.Data != nil && len(*d.Data) == 0:
		return nil, nil // the same for Jaeger
	}
	return ReadSpans(b)
}
