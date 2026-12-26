// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	maxInputs    = 2000
	maxJSONDepth = 32
)

// ExtractInputs lists the values of a request that rules inspect: the path,
// query names and values, form, JSON and multipart fields (file names, not
// file contents), cookies and selected headers. body is the part of the
// body that was read (it may be shorter than the real body).
func ExtractInputs(r *http.Request, body []byte) []Input {
	var out []Input
	add := func(where, name, value string) {
		if len(out) < maxInputs && value != "" {
			out = append(out, Input{Where: where, Name: name, Value: value})
		}
	}
	add("path", "", cleanPath(r.URL))
	if rq := r.URL.RawQuery; rq != "" {
		q, err := url.ParseQuery(rq)
		for k, vs := range q {
			add("query_name", k, k)
			for _, v := range vs {
				add("query", k, v)
			}
		}
		if err != nil {
			// A broken escape makes ParseQuery skip pairs; inspect the raw
			// query too so nothing hides behind a bad escape.
			add("query", "", rq)
		}
	}
	for _, c := range r.Cookies() {
		add("cookie", c.Name, c.Value)
	}
	for name, vs := range r.Header {
		ln := strings.ToLower(name)
		switch ln {
		case "cookie", "authorization", "proxy-authorization":
			continue // cookies are listed above; credentials are never inspected
		}
		for _, v := range vs {
			add("header", ln, v)
		}
	}
	if len(body) == 0 {
		return out
	}
	ct, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case ct == "application/x-www-form-urlencoded":
		q, err := url.ParseQuery(string(body))
		for k, vs := range q {
			add("query_name", k, k)
			for _, v := range vs {
				add("form", k, v)
			}
		}
		if err != nil {
			add("body", "", string(body))
		}
	case ct == "application/json" || strings.HasSuffix(ct, "+json"):
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			add("body", "", string(body))
		} else {
			walkJSON(v, "", 0, func(name, value string) { add("json", name, value) })
		}
	case strings.HasPrefix(ct, "multipart/"):
		if b := params["boundary"]; b != "" {
			mr := multipart.NewReader(bytes.NewReader(body), b)
			for i := 0; i < 200; i++ {
				p, err := mr.NextPart()
				if err != nil {
					break
				}
				if fn := p.FileName(); fn != "" {
					add("multipart_filename", p.FormName(), fn)
					p.Close()
					continue
				}
				v, _ := io.ReadAll(io.LimitReader(p, maxInspect))
				add("multipart", p.FormName(), string(v))
				p.Close()
			}
		}
	case strings.HasSuffix(ct, "/xml") || strings.HasSuffix(ct, "+xml") || ct == "application/graphql":
		add("body", "", string(body))
	default:
		// No content type, a text type or an unexpected one. Many apps parse the body
		// as JSON or a form whatever the header says, so a JSON or form
		// payload sent as text/plain or application/octet-stream is read as
		// such; other text is inspected as it is. Binary bodies (uploads,
		// images) are skipped.
		if !looksText(body) {
			break
		}
		if t := bytes.TrimSpace(body); len(t) > 0 && (t[0] == '{' || t[0] == '[') {
			dec := json.NewDecoder(bytes.NewReader(t))
			dec.UseNumber()
			var v any
			if err := dec.Decode(&v); err == nil {
				walkJSON(v, "", 0, func(name, value string) { add("json", name, value) })
				break
			}
		}
		if looksForm(body) {
			if q, err := url.ParseQuery(string(body)); err == nil && len(q) > 0 {
				for k, vs := range q {
					add("query_name", k, k)
					for _, v := range vs {
						add("form", k, v)
					}
				}
			}
		}
		add("body", "", string(body))
	}
	return out
}

// looksText reports whether a body is text: valid UTF-8 (allowing a cut
// rune at the end) with few control characters.
func looksText(b []byte) bool {
	if len(b) > 4096 {
		b = b[:4096]
	}
	ctrl := 0
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size <= 1 {
			if len(b)-i < utf8.UTFMax && !utf8.FullRune(b[i:]) {
				break // a rune cut by the inspection limit
			}
			return false
		}
		if r < 0x20 && r != '\n' && r != '\r' && r != '\t' {
			ctrl++
		}
		i += size
	}
	return ctrl*20 <= len(b)
}

// looksForm reports whether a body is shaped like name=value&name=value.
func looksForm(b []byte) bool {
	s := strings.TrimSpace(string(b))
	if s == "" || !strings.Contains(s, "=") || strings.ContainsAny(s, " \n\r\t") {
		return false
	}
	name, _, _ := strings.Cut(s, "=")
	return name != "" && !strings.ContainsAny(name, "{}[]<>\"'")
}

func walkJSON(v any, name string, depth int, add func(name, value string)) {
	if depth > maxJSONDepth {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			add(k, k) // keys can carry injections too
			walkJSON(x, k, depth+1, add)
		}
	case []any:
		for _, x := range t {
			walkJSON(x, name, depth+1, add)
		}
	case string:
		add(name, t)
	case json.Number:
		add(name, t.String())
	}
}
