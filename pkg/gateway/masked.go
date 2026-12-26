// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/engine"
)

// A policy rule can mask values in a call (then: redact). The proxies pass
// calls on as they received them, so a masked call has to be written again.

// maskedParams returns the parameters of an MCP tools/call with the masked
// arguments, or raw when nothing was masked.
func maskedParams(raw json.RawMessage, c *engine.Call) (json.RawMessage, error) {
	if c == nil || !c.Masked {
		return raw, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errors.New("the masked call could not be written")
	}
	args, err := json.Marshal(c.Args)
	if err != nil {
		return nil, errors.New("the masked call could not be written")
	}
	m["arguments"] = args
	return json.Marshal(m)
}

// maskedBody is maskedParams for a whole JSON-RPC message.
func maskedBody(body []byte, params json.RawMessage, c *engine.Call) ([]byte, error) {
	if c == nil || !c.Masked {
		return body, nil
	}
	p, err := maskedParams(params, c)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, errors.New("the masked call could not be written")
	}
	m["params"] = p
	return json.Marshal(m)
}

// maskable reports whether an HTTP request has a form Kestiro can write
// again: a query, a form, a JSON body or plain text.
func maskable(r *http.Request) bool {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return mt == "" || mt == "application/x-www-form-urlencoded" || strings.HasSuffix(mt, "json") || strings.HasPrefix(mt, "text/")
}

// maskedHTTP returns the body and query of a request with the values that a
// rule masked in its arguments (httpArgs) replaced.
func maskedHTTP(r *http.Request, body []byte, before map[string]any, c *engine.Call) ([]byte, string, error) {
	if c == nil || !c.Masked {
		return body, r.URL.RawQuery, nil
	}
	changed := map[string]any{}
	for k, v := range c.Args {
		if !reflect.DeepEqual(v, before[k]) {
			changed[k] = v
		}
	}
	q := r.URL.Query()
	inQuery := false
	for k, v := range changed {
		if _, ok := q[k]; ok {
			q[k], inQuery = texts(v), true
		}
	}
	query := r.URL.RawQuery
	if inQuery {
		query = q.Encode()
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return body, query, nil
	}
	fail := errors.New("the masked call could not be written")
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt == "application/x-www-form-urlencoded" {
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, "", fail
		}
		for k, v := range changed {
			if _, ok := vals[k]; ok {
				vals[k] = texts(v)
			}
		}
		return []byte(vals.Encode()), query, nil
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if (strings.HasSuffix(mt, "json") || mt == "") && dec.Decode(&v) == nil {
		if m, ok := v.(map[string]any); ok {
			for k, val := range changed {
				if _, ok := m[k]; ok {
					m[k] = val
				}
			}
			v = m
		} else if nv, ok := changed["body"]; ok {
			v = nv
		}
		b, err := json.Marshal(v)
		if err != nil {
			return nil, "", fail
		}
		return b, query, nil
	}
	if s, ok := changed["body"].(string); ok {
		return []byte(s), query, nil
	}
	return body, query, nil
}

func texts(v any) []string {
	if a, ok := v.([]any); ok {
		out := make([]string, len(a))
		for i, e := range a {
			out[i] = fmt.Sprint(e)
		}
		return out
	}
	return []string{fmt.Sprint(v)}
}

// withUser adds the person a program names for its request, unless the
// access token names one.
func withUser(id Identity, r *http.Request) Identity {
	if id.User == "" {
		id.User = strings.TrimSpace(r.Header.Get(HeaderUser))
	}
	return id
}
