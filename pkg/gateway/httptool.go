// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// HTTPUpstream is a plain HTTP API that agents call through the gateway
// (GRD-001 "plain HTTP tool calls"), e.g. stripe=https://api.stripe.com.
type HTTPUpstream struct {
	Name string
	URL  *url.URL
	// Header is added to every upstream request (a credential the gateway
	// holds, so the agent never sees it).
	Header http.Header
}

// HTTPToolHandler proxies requests to /http/{name}/{path} to an upstream
// API. Each request is one tool call: the tool is named from the upstream,
// the method and the path (POST /v1/refunds on stripe is
// "stripe.post_v1_refunds"), the arguments are the query and the body.
type HTTPToolHandler struct {
	Backend Backend
	Up      *HTTPUpstream
	Client  *http.Client
	Logf    func(format string, args ...any)
}

var (
	versionSeg = regexp.MustCompile(`^v[0-9]+(\.[0-9]+)?$`)
	numberText = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)
	nonWord    = regexp.MustCompile(`[^a-z0-9]+`)
)

// HTTPToolName names a plain HTTP call for policies: upstream, method and
// path, with id-like path segments replaced by "id".
func HTTPToolName(upstream, method, path string) string {
	parts := []string{strings.ToLower(method)}
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if seg == "" {
			continue
		}
		if s, err := url.PathUnescape(seg); err == nil {
			seg = s
		}
		ls := strings.ToLower(seg)
		switch {
		case versionSeg.MatchString(ls):
		case strings.ContainsAny(ls, "0123456789") || len(ls) > 24:
			ls = "id"
		}
		ls = strings.Trim(nonWord.ReplaceAllString(ls, "_"), "_")
		if ls != "" {
			parts = append(parts, ls)
		}
	}
	return upstream + "." + strings.Join(parts, "_")
}

// methodOverrides are headers some frameworks read to run a different method
// than the one sent. The policy name and kind come from the real method, so
// a request carrying one is refused rather than forwarded.
var methodOverrides = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// checkHTTPPath makes sure the path the policy names is the path the upstream
// runs. Upstreams and the proxies in front of them clean dot segments, read
// ";" as matrix parameters and decode %2F, so a path like
// /v1/x/%2E%2E/refunds would be named "post_v1_x_refunds" here but run as
// POST /v1/refunds there. Such paths are refused: rest (already decoded by
// the router) must not hold empty, "." or ".." segments, ";", "\", "%" or
// control characters, and the raw path must not encode "/", "\", "." or
// ";".
func checkHTTPPath(rawPath, rest string) error {
	l := strings.ToLower(rawPath)
	for _, enc := range []string{"%2f", "%5c", "%2e", "%3b", "%25"} {
		if strings.Contains(l, enc) {
			return fmt.Errorf("the path encodes %q; send the plain path", enc)
		}
	}
	trimmed := strings.TrimSuffix(strings.TrimPrefix(rest, "/"), "/")
	if trimmed == "" {
		return nil
	}
	for _, seg := range strings.Split(trimmed, "/") {
		switch {
		case seg == "":
			return fmt.Errorf("the path has an empty segment (//)")
		case seg == "." || seg == "..":
			return fmt.Errorf("the path has a %q segment", seg)
		case strings.ContainsAny(seg, ";\\%"):
			return fmt.Errorf("the path segment %q has ';', '\\' or '%%'", seg)
		}
		for _, c := range seg {
			if c < 0x20 || c == 0x7f {
				return fmt.Errorf("the path has a control character")
			}
		}
	}
	return nil
}

// httpArgs turns a request's query and body into tool arguments.
func httpArgs(r *http.Request, body []byte) map[string]any {
	args := map[string]any{}
	addValues := func(vals url.Values) {
		for k, vs := range vals {
			conv := make([]any, len(vs))
			for i, v := range vs {
				if numberText.MatchString(v) {
					conv[i] = json.Number(v)
				} else {
					conv[i] = v
				}
			}
			if len(conv) == 1 {
				args[k] = conv[0]
			} else {
				args[k] = conv
			}
		}
	}
	addValues(r.URL.Query())
	if len(bytes.TrimSpace(body)) == 0 {
		return args
	}
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case mt == "application/x-www-form-urlencoded":
		if vals, err := url.ParseQuery(string(body)); err == nil {
			addValues(vals)
			return args
		}
	case strings.HasSuffix(mt, "json") || mt == "":
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) == nil {
			if m, ok := v.(map[string]any); ok {
				for k, val := range m {
					args[k] = val
				}
			} else {
				args["body"] = v
			}
			return args
		}
	}
	args["body"] = string(body)
	return args
}

// ServeHTTP implements http.Handler. sub is the path after /http/{name}.
func (h *HTTPToolHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, _ := IdentityFrom(r.Context())
	id = withUser(id, r)
	sub := r.PathValue("rest")
	var track func(context.Context, Identity) (context.Context, func())
	if g, ok := h.Backend.(interface {
		Track(context.Context, Identity) (context.Context, func())
	}); ok {
		track = g.Track
	}
	ctx := r.Context()
	if track != nil {
		var release func()
		ctx, release = track(ctx, id)
		defer release()
		r = r.WithContext(ctx)
	}
	defer abortOnHardStop(ctx)
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Could not read the request", err.Error(), "bad_request")
		return
	}
	if len(body) > maxBody {
		writeProblem(w, http.StatusRequestEntityTooLarge, "Request too large", "Kestiro checks requests up to 16 MB.", "too_large")
		return
	}
	if err := checkHTTPPath(r.URL.EscapedPath(), sub); err != nil {
		writeProblem(w, http.StatusBadRequest, "Kestiro cannot check this path", err.Error(), "bad_path")
		return
	}
	for _, hd := range methodOverrides {
		if r.Header.Get(hd) != "" {
			writeProblem(w, http.StatusBadRequest, "Method overrides are not forwarded",
				hd+" would make the API run a different method than the one Kestiro checks. Send the real method.", "method_override")
			return
		}
	}
	args := httpArgs(r, body)
	if _, ok := args["_method"]; ok {
		writeProblem(w, http.StatusBadRequest, "Method overrides are not forwarded",
			"_method would make the API run a different method than the one Kestiro checks. Send the real method.", "method_override")
		return
	}
	raw, _ := json.Marshal(args)
	kind := policy.KindWrite
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		kind = policy.KindRead
	}
	tool := HTTPToolName(h.Up.Name, r.Method, sub)
	var status int
	var header http.Header
	req := CallRequest{Identity: id, SessionID: r.Header.Get(HeaderSession), Server: h.Up.Name, Tool: tool, Kind: kind,
		Args: args, RawArgs: raw, ApprovalID: r.Header.Get(HeaderApproval), CanMask: maskable(r)}
	client := h.Client
	if client == nil {
		client = http.DefaultClient
	}
	res, err := h.Backend.Call(ctx, req, func(ctx context.Context, call *engine.Call) ([]byte, error) {
		body, query, err := maskedHTTP(r, body, args, call)
		if err != nil {
			return nil, err
		}
		u := joinURL(h.Up.URL, sub, query)
		up, err := http.NewRequestWithContext(ctx, r.Method, u.String(), bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		up.Header = upstreamHeaders(r, h.Up.Header)
		up.ContentLength = int64(len(body))
		resp, err := client.Do(up)
		if err != nil {
			return nil, errorString(redactErr(err))
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxBody {
			return nil, errorString("the response is larger than Kestiro can check (16 MB)")
		}
		status, header = resp.StatusCode, resp.Header
		return b, nil
	})
	abortOnHardStop(ctx)
	w.Header().Set(HeaderStatus, res.Status)
	if res.SessionID != "" {
		w.Header().Set(HeaderSession, res.SessionID)
	}
	if err != nil && (res.Status == "" || res.Status == engine.StatusOK) {
		if h.Logf != nil {
			h.Logf("Kestiro could not record or check a call to %s: %v", tool, err)
		}
		if res.Status == "" {
			writeProblem(w, http.StatusBadGateway, "Kestiro could not check this call", err.Error(), "guard_error")
			return
		}
	}
	switch res.Status {
	case engine.StatusOK:
		copyResponseHeaders(w, header, false)
		w.Header().Set(HeaderStatus, res.Status)
		w.WriteHeader(status)
		_, _ = w.Write(res.Output)
	case engine.StatusPending:
		resp := ResponseOf(res)
		w.Header().Set("Retry-After", strconv.Itoa(resp.RetryAfter))
		writeJSON(w, http.StatusAccepted, resp)
	case engine.StatusWithheld:
		writeJSON(w, http.StatusOK, ResponseOf(res))
	case engine.StatusDenied:
		writeJSON(w, http.StatusForbidden, ResponseOf(res))
	default:
		writeJSON(w, http.StatusBadGateway, ResponseOf(res))
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }
