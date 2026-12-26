// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type captured struct{ body string }

func (c *captured) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	c.body = string(b)
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Request: r,
		Body: io.NopCloser(strings.NewReader(`{"model":"m","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`))}, nil
}

// The switch is OpenRouter's own; other servers never see it.
func TestQuickIsSentOnlyWhereItIsKnown(t *testing.T) {
	for _, c := range []struct {
		base  string
		quick bool
		want  bool
	}{
		{"https://openrouter.ai/api/v1", true, true},
		{"https://openrouter.ai/api/v1", false, false},
		{"http://127.0.0.1:11434/v1", true, false},
		{"https://openrouter.ai.example.com/v1", true, false},
	} {
		tr := &captured{}
		o := &openAIChat{httpBase: httpBase{name: "x", baseURL: c.base, hc: &http.Client{Transport: tr}}, maxField: "max_tokens"}
		if _, err := o.Complete(context.Background(), "", ModelRequest{Model: "m", Quick: c.quick, Messages: []Message{{Role: RoleUser, Content: "hi"}}}); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(tr.body, `"reasoning":{"enabled":false}`); got != c.want {
			t.Errorf("%s quick %v: sent %v (%s)", c.base, c.quick, got, tr.body)
		}
	}
}
