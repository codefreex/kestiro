// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/store"
)

// recorded is one request seen by a fake provider.
type recorded struct {
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   []byte
}

// scripted is a canned answer. A zero Status means "answer with success".
type scripted struct {
	Status  int
	Body    string
	Headers map[string]string
	Delay   time.Duration
}

// fakeProvider is an httptest server that speaks one provider's API shape.
type fakeProvider struct {
	t      *testing.T
	kind   string
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []recorded
	script []scripted
	// outTokens is the output token count reported on success.
	outTokens int
}

func newFake(t *testing.T, kind string, script ...scripted) *fakeProvider {
	t.Helper()
	f := &fakeProvider{t: t, kind: kind, script: script, outTokens: 20}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeProvider) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, recorded{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Header: r.Header.Clone(), Body: body})
	var sc scripted
	if len(f.script) > 0 {
		sc = f.script[0]
		f.script = f.script[1:]
	}
	out := f.outTokens
	f.mu.Unlock()
	if sc.Delay > 0 {
		select {
		case <-time.After(sc.Delay):
		case <-r.Context().Done():
			return
		}
	}
	for k, v := range sc.Headers {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "application/json")
	if sc.Status != 0 && sc.Status != http.StatusOK {
		w.WriteHeader(sc.Status)
		io.WriteString(w, sc.Body)
		return
	}
	if r.Method == http.MethodGet {
		io.WriteString(w, `{"data":[{"id":"m"}],"models":[{"name":"models/m"}]}`)
		return
	}
	if sc.Body != "" {
		io.WriteString(w, sc.Body)
		return
	}
	echo := "Seen: " + lastUserText(f.kind, body)
	io.WriteString(w, successBody(f.kind, echo, out))
}

func (f *fakeProvider) requests() []recorded {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recorded(nil), f.reqs...)
}

// baseURL is the base_url to configure for this fake.
func (f *fakeProvider) baseURL() string {
	switch f.kind {
	case config.KindAnthropic:
		return f.srv.URL
	case config.KindGemini:
		return f.srv.URL + "/v1beta"
	}
	return f.srv.URL + "/v1"
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func successBody(kind, text string, out int) string {
	switch kind {
	case config.KindAnthropic:
		return fmt.Sprintf(`{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":%s}],"stop_reason":"end_turn","usage":{"input_tokens":100,"output_tokens":%d}}`, jsonString(text), out)
	case "openai-responses":
		return fmt.Sprintf(`{"id":"resp_1","model":"m","status":"completed","output":[{"type":"reasoning","summary":[]},{"type":"message","role":"assistant","content":[{"type":"output_text","text":%s}]}],"usage":{"input_tokens":100,"output_tokens":%d}}`, jsonString(text), out)
	case config.KindGemini:
		return fmt.Sprintf(`{"modelVersion":"m","candidates":[{"content":{"role":"model","parts":[{"text":%s}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":%d}}`, jsonString(text), out)
	}
	return fmt.Sprintf(`{"id":"c1","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":%d}}`, jsonString(text), out)
}

func lastUserText(kind string, body []byte) string {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return ""
	}
	last := func(key string) map[string]any {
		arr, _ := m[key].([]any)
		if len(arr) == 0 {
			return nil
		}
		v, _ := arr[len(arr)-1].(map[string]any)
		return v
	}
	switch kind {
	case config.KindAnthropic:
		if v := last("messages"); v != nil {
			s, _ := v["content"].(string)
			return s
		}
	case "openai-responses":
		if v := last("input"); v != nil {
			s, _ := v["content"].(string)
			return s
		}
	case config.KindGemini:
		if v := last("contents"); v != nil {
			parts, _ := v["parts"].([]any)
			if len(parts) > 0 {
				p, _ := parts[0].(map[string]any)
				s, _ := p["text"].(string)
				return s
			}
		}
	default:
		if v := last("messages"); v != nil {
			s, _ := v["content"].(string)
			return s
		}
	}
	return ""
}

// mapKeys is an in-memory KeySource.
type mapKeys map[string]string

func (k mapKeys) Lookup(provider string, env ...string) (string, string, error) {
	if v, ok := k[provider]; ok {
		return v, "test", nil
	}
	return "", "", keys.ErrNotFound
}

// sleepRecorder replaces time.Sleep in tests.
type sleepRecorder struct {
	mu     sync.Mutex
	delays []time.Duration
}

func (s *sleepRecorder) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	s.delays = append(s.delays, d)
	s.mu.Unlock()
	return ctx.Err()
}

func testLedger(t *testing.T, l budget.Limits) *budget.Ledger {
	t.Helper()
	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return budget.New(db, l)
}

func newTestRouter(t *testing.T, cfg *config.Config, k KeySource, l *budget.Ledger) (*Router, *sleepRecorder) {
	t.Helper()
	sr := &sleepRecorder{}
	r, err := New(Options{Config: cfg, Keys: k, Ledger: l, Sleep: sr.sleep, Rand: func() float64 { return 0.5 }})
	if err != nil {
		t.Fatal(err)
	}
	return r, sr
}

func userReq(text string) Request {
	return Request{Task: "review", System: "You review code.", Messages: []Message{{Role: RoleUser, Content: text}}, MaxTokens: 1000}
}

func containsAny(b []byte, vals ...string) string {
	for _, v := range vals {
		if strings.Contains(string(b), v) {
			return v
		}
	}
	return ""
}
