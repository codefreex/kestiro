// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/router/config"
)

const testKey = "test-key-0123456789"

// providerCase describes one provider's wire contract.
type providerCase struct {
	name     string // provider name in config
	kind     string // provider kind
	api      string // OpenAI flavour
	fakeKind string // response shape of the fake
	model    string
	keyless  bool
	wantPath string
	auth     func(t *testing.T, h http.Header, query string)
	body     func(t *testing.T, b map[string]any)
	// errors maps provider-shaped error answers to the expected kind.
	errors []errCase
}

type errCase struct {
	status  int
	body    string
	headers map[string]string
	want    ErrorKind
}

func num(v any) float64 { f, _ := v.(float64); return f }

func commonErrors(authBody, rateBody, notFoundBody, longBody string) []errCase {
	return []errCase{
		{status: 401, body: authBody, want: KindAuth},
		{status: 429, body: rateBody, want: KindRateLimited},
		{status: 404, body: notFoundBody, want: KindNotFound},
		{status: 400, body: longBody, want: KindTooLong},
		{status: 500, body: `{"error":{"message":"internal"}}`, want: KindServer},
		{status: 503, body: `upstream unavailable`, want: KindServer},
		{status: 400, body: `{"error":{"type":"invalid_request_error","message":"temperature: bad value"}}`, want: KindBadRequest},
	}
}

func providerCases() []providerCase {
	bearerAuth := func(t *testing.T, h http.Header, q string) {
		if got := h.Get("Authorization"); got != "Bearer "+testKey {
			t.Errorf("Authorization = %q, want bearer key", got)
		}
		if strings.Contains(q, testKey) {
			t.Error("key leaked into the URL")
		}
	}
	chatBody := func(maxField string) func(t *testing.T, b map[string]any) {
		return func(t *testing.T, b map[string]any) {
			msgs, _ := b["messages"].([]any)
			if len(msgs) != 2 {
				t.Fatalf("messages = %v, want system + user", b["messages"])
			}
			if m0, _ := msgs[0].(map[string]any); m0["role"] != "system" || m0["content"] != "You review code." {
				t.Errorf("first message = %v, want the system prompt", m0)
			}
			if m1, _ := msgs[1].(map[string]any); m1["role"] != "user" {
				t.Errorf("second message role = %v", m1["role"])
			}
			if num(b[maxField]) != 1000 {
				t.Errorf("%s = %v, want 1000", maxField, b[maxField])
			}
			other := "max_tokens"
			if maxField == "max_tokens" {
				other = "max_completion_tokens"
			}
			if _, ok := b[other]; ok {
				t.Errorf("unexpected %s in body", other)
			}
			if b["stream"] != false {
				t.Errorf("stream = %v, want false", b["stream"])
			}
		}
	}
	openAIErrs := commonErrors(
		`{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"invalid_api_key"}}`,
		`{"error":{"message":"Rate limit reached","type":"requests","code":"rate_limit_exceeded"}}`,
		`{"error":{"message":"The model does not exist","type":"invalid_request_error","code":"model_not_found"}}`,
		`{"error":{"message":"This model's maximum context length is 8192 tokens","type":"invalid_request_error","code":"context_length_exceeded"}}`,
	)
	openAIErrs = append(openAIErrs, errCase{status: 429, body: `{"error":{"message":"You exceeded your current quota","type":"insufficient_quota","code":"insufficient_quota"}}`, want: KindQuota})

	return []providerCase{
		{
			name: "anthropic", kind: config.KindAnthropic, fakeKind: config.KindAnthropic, model: "claude-test",
			wantPath: "/v1/messages",
			auth: func(t *testing.T, h http.Header, q string) {
				if h.Get("x-api-key") != testKey {
					t.Errorf("x-api-key = %q", h.Get("x-api-key"))
				}
				if h.Get("anthropic-version") != anthropicVersion {
					t.Errorf("anthropic-version = %q", h.Get("anthropic-version"))
				}
				if h.Get("Authorization") != "" {
					t.Error("Authorization header must not be sent to Anthropic")
				}
			},
			body: func(t *testing.T, b map[string]any) {
				if b["model"] != "claude-test" || num(b["max_tokens"]) != 1000 || b["system"] != "You review code." {
					t.Errorf("body = %v", b)
				}
				msgs, _ := b["messages"].([]any)
				if len(msgs) != 1 {
					t.Fatalf("messages = %v", msgs)
				}
				if m, _ := msgs[0].(map[string]any); m["role"] != "user" {
					t.Errorf("role = %v", m["role"])
				}
			},
			errors: append(commonErrors(
				`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`,
				`{"type":"error","error":{"type":"rate_limit_error","message":"Number of requests has exceeded your rate limit"}}`,
				`{"type":"error","error":{"type":"not_found_error","message":"model: claude-nope"}}`,
				`{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 250000 tokens > 200000 maximum"}}`,
			), errCase{status: 529, body: `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`, want: KindOverloaded},
				errCase{status: 400, body: `{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API."}}`, want: KindQuota}),
		},
		{
			name: "openai", kind: config.KindOpenAI, fakeKind: "openai-responses", model: "gpt-test",
			wantPath: "/v1/responses", auth: bearerAuth,
			body: func(t *testing.T, b map[string]any) {
				if b["model"] != "gpt-test" || b["instructions"] != "You review code." || num(b["max_output_tokens"]) != 1000 {
					t.Errorf("body = %v", b)
				}
				if b["store"] != false {
					t.Errorf("store = %v, want false so OpenAI does not keep the conversation", b["store"])
				}
				in, _ := b["input"].([]any)
				if len(in) != 1 {
					t.Fatalf("input = %v", in)
				}
			},
			errors: openAIErrs,
		},
		{
			name: "openai", kind: config.KindOpenAI, api: "chat", fakeKind: "chat", model: "gpt-test",
			wantPath: "/v1/chat/completions", auth: bearerAuth, body: chatBody("max_completion_tokens"), errors: openAIErrs,
		},
		{
			name: "google", kind: config.KindGemini, fakeKind: config.KindGemini, model: "gemini-test",
			wantPath: "/v1beta/models/gemini-test:generateContent",
			auth: func(t *testing.T, h http.Header, q string) {
				if h.Get("x-goog-api-key") != testKey {
					t.Errorf("x-goog-api-key = %q", h.Get("x-goog-api-key"))
				}
				if strings.Contains(q, testKey) || strings.Contains(q, "key=") {
					t.Error("Gemini key must go in a header, never the URL")
				}
			},
			body: func(t *testing.T, b map[string]any) {
				cs, _ := b["contents"].([]any)
				if len(cs) != 1 {
					t.Fatalf("contents = %v", cs)
				}
				if c, _ := cs[0].(map[string]any); c["role"] != "user" {
					t.Errorf("role = %v", c["role"])
				}
				si, _ := b["systemInstruction"].(map[string]any)
				if parts, _ := si["parts"].([]any); len(parts) != 1 {
					t.Errorf("systemInstruction = %v", b["systemInstruction"])
				}
				gc, _ := b["generationConfig"].(map[string]any)
				if num(gc["maxOutputTokens"]) != 1000 {
					t.Errorf("generationConfig = %v", gc)
				}
			},
			errors: commonErrors(
				`{"error":{"code":401,"message":"Request had invalid authentication credentials.","status":"UNAUTHENTICATED"}}`,
				`{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}`,
				`{"error":{"code":404,"message":"models/gemini-nope is not found","status":"NOT_FOUND"}}`,
				`{"error":{"code":400,"message":"The input token count exceeds the maximum context length","status":"INVALID_ARGUMENT"}}`,
			),
		},
		{
			name: "mistral", kind: config.KindMistral, fakeKind: "chat", model: "mistral-test",
			wantPath: "/v1/chat/completions", auth: bearerAuth, body: chatBody("max_tokens"),
			errors: commonErrors(
				`{"message":"Unauthorized","request_id":"r1"}`,
				`{"message":"Requests rate limit exceeded"}`,
				`{"object":"error","message":"Invalid model: mistral-nope","type":"invalid_model","code":"1500"}`,
				`{"object":"error","message":"Prompt contains 40000 tokens, too large for model with 32768 maximum context length","type":"invalid_request_error"}`,
			),
		},
		{
			name: "ollama", kind: config.KindCompat, fakeKind: "chat", model: "qwen3-coder:30b", keyless: true,
			wantPath: "/v1/chat/completions",
			auth: func(t *testing.T, h http.Header, q string) {
				if h.Get("Authorization") != "" {
					t.Errorf("no key is connected, but Authorization = %q", h.Get("Authorization"))
				}
			},
			body: chatBody("max_tokens"),
			errors: commonErrors(
				`{"error":"unauthorized"}`,
				`{"error":"server busy, please try again"}`,
				`{"error":"model \"qwen3-nope\" not found, try pulling it first"}`,
				`{"error":"input length exceeds the maximum context length"}`,
			),
		},
		{
			name: "gpubox", kind: config.KindCompat, fakeKind: "chat", model: "llama-test",
			wantPath: "/v1/chat/completions", auth: bearerAuth, body: chatBody("max_tokens"),
			errors: commonErrors(
				`{"object":"error","message":"Unauthorized","type":"Unauthorized","code":401}`,
				`{"object":"error","message":"Too many requests","type":"TooManyRequests","code":429}`,
				`{"object":"error","message":"The model llama-nope does not exist.","type":"NotFoundError","code":404}`,
				`{"object":"error","message":"This model's maximum context length is 4096 tokens.","type":"BadRequestError","code":400}`,
			),
		},
	}
}

func (pc providerCase) id() string {
	if pc.api != "" {
		return pc.name + "-" + pc.api
	}
	return pc.name
}

func (pc providerCase) config(base string) *config.Config {
	cfg := config.Defaults()
	cfg.Model.Default = pc.name + ":" + pc.model
	cfg.Providers = map[string]config.Provider{pc.name: {Kind: pc.kind, BaseURL: base, API: pc.api}}
	cfg.Prices = map[string]config.Price{pc.name + ":*": {InputPerMTok: 3, OutputPerMTok: 15}}
	return cfg
}

func (pc providerCase) keys() KeySource {
	if pc.keyless {
		return mapKeys{}
	}
	return mapKeys{pc.name: testKey}
}

func decodeBody(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("request body is not JSON: %v", err)
	}
	return m
}

// TestREQ_INT001_ProviderContract runs the router contract for every provider:
// request shape, auth header, usage and cost, error mapping, retry and fallback.
func TestREQ_INT001_ProviderContract(t *testing.T) {
	for _, pc := range providerCases() {
		t.Run(pc.id(), func(t *testing.T) {
			t.Run("request shape and auth", func(t *testing.T) {
				f := newFake(t, pc.fakeKind)
				r, _ := newTestRouter(t, pc.config(f.baseURL()), pc.keys(), testLedger(t, budget.Limits{}))
				res, err := r.Complete(context.Background(), userReq("look at this function"))
				if err != nil {
					t.Fatalf("Complete: %v", err)
				}
				reqs := f.requests()
				if len(reqs) != 1 {
					t.Fatalf("requests = %d, want 1", len(reqs))
				}
				rq := reqs[0]
				if rq.Method != http.MethodPost || rq.Path != pc.wantPath {
					t.Errorf("%s %s, want POST %s", rq.Method, rq.Path, pc.wantPath)
				}
				if ct := rq.Header.Get("Content-Type"); ct != "application/json" {
					t.Errorf("Content-Type = %q", ct)
				}
				pc.auth(t, rq.Header, rq.Query)
				pc.body(t, decodeBody(t, rq.Body))
				if res.Text != "Seen: look at this function" {
					t.Errorf("text = %q", res.Text)
				}
				if res.Usage.InputTokens != 100 || res.Usage.OutputTokens != 20 || res.Usage.Estimated {
					t.Errorf("usage = %+v", res.Usage)
				}
				// 100 in at $3/M + 20 out at $15/M
				if want := 0.0006; res.CostUSD < want-1e-9 || res.CostUSD > want+1e-9 {
					t.Errorf("cost = %v, want %v", res.CostUSD, want)
				}
				if res.Provider != pc.name || res.Model != pc.model || res.FellBack {
					t.Errorf("result = %+v", res)
				}
			})

			t.Run("ping lists models without spending", func(t *testing.T) {
				f := newFake(t, pc.fakeKind)
				r, _ := newTestRouter(t, pc.config(f.baseURL()), pc.keys(), nil)
				if _, err := r.Ping(context.Background(), pc.name); err != nil {
					t.Fatalf("Ping: %v", err)
				}
				rq := f.requests()[0]
				if rq.Method != http.MethodGet || !strings.HasSuffix(rq.Path, "/models") {
					t.Errorf("ping %s %s, want GET .../models", rq.Method, rq.Path)
				}
				pc.auth(t, rq.Header, rq.Query)
			})

			t.Run("error mapping", func(t *testing.T) {
				for _, ec := range pc.errors {
					f := newFake(t, pc.fakeKind, scripted{Status: ec.status, Body: ec.body, Headers: ec.headers})
					cfg := pc.config(f.baseURL())
					cfg.Model.MaxAttempts = 1
					r, _ := newTestRouter(t, cfg, pc.keys(), nil)
					_, err := r.Complete(context.Background(), userReq("x"))
					re, ok := AsError(err)
					if !ok {
						t.Fatalf("HTTP %d: error %v is not a router error", ec.status, err)
					}
					if re.Kind != ec.want {
						t.Errorf("HTTP %d %s: kind = %s, want %s", ec.status, ec.body, re.Kind, ec.want)
					}
					if strings.Contains(err.Error(), testKey) {
						t.Error("key appears in an error message")
					}
				}
			})

			t.Run("retries with backoff then succeeds", func(t *testing.T) {
				f := newFake(t, pc.fakeKind,
					scripted{Status: 503, Body: `{"error":{"message":"unavailable"}}`},
					scripted{Status: 429, Body: `{"error":{"message":"slow down"}}`, Headers: map[string]string{"Retry-After": "2"}},
				)
				r, sr := newTestRouter(t, pc.config(f.baseURL()), pc.keys(), testLedger(t, budget.Limits{}))
				res, err := r.Complete(context.Background(), userReq("retry me"))
				if err != nil {
					t.Fatalf("Complete: %v", err)
				}
				if n := len(f.requests()); n != 3 {
					t.Fatalf("requests = %d, want 3", n)
				}
				if len(res.Attempts) != 3 || res.Attempts[0].Kind != KindServer || res.Attempts[1].Kind != KindRateLimited {
					t.Errorf("attempts = %+v", res.Attempts)
				}
				// Full jitter with rand=0.5: 0.5 x 1s, then max(0.5 x 2s, Retry-After 2s).
				want := []time.Duration{500 * time.Millisecond, 2 * time.Second}
				if len(sr.delays) != 2 || sr.delays[0] != want[0] || sr.delays[1] != want[1] {
					t.Errorf("delays = %v, want %v", sr.delays, want)
				}
			})

			t.Run("rejected key is not retried and falls back", func(t *testing.T) {
				f := newFake(t, pc.fakeKind, scripted{Status: 401, Body: `{"error":{"message":"bad key"}}`})
				fb := newFake(t, "chat")
				cfg := pc.config(f.baseURL())
				cfg.Providers["backup"] = config.Provider{Kind: config.KindCompat, BaseURL: fb.baseURL()}
				cfg.Model.Fallbacks = []string{"backup:small-model"}
				r, _ := newTestRouter(t, cfg, pc.keys(), testLedger(t, budget.Limits{}))
				res, err := r.Complete(context.Background(), userReq("fallback please"))
				if err != nil {
					t.Fatalf("Complete: %v", err)
				}
				if n := len(f.requests()); n != 1 {
					t.Errorf("primary requests = %d, want 1 (no retry on a rejected key)", n)
				}
				if !res.FellBack || res.Provider != "backup" || res.Model != "small-model" {
					t.Errorf("result = %+v, want fallback to backup:small-model", res)
				}
				if res.Text != "Seen: fallback please" {
					t.Errorf("text = %q", res.Text)
				}
			})
		})
	}
}

// TestREQ_INT001_PerTaskModelChoice checks the model picked for each task.
func TestREQ_INT001_PerTaskModelChoice(t *testing.T) {
	cfg := config.Defaults()
	cfg.Model.Default = "anthropic:default-model"
	cfg.Model.Verifier = "openai:verifier-model"
	cfg.Model.Local = "ollama:local-model"
	cfg.Model.Tasks = map[string]string{"fix": "mistral:fix-model", "judge": "google:judge-model"}
	cfg.Model.Fallbacks = []string{"openai:verifier-model", "ollama:local-model"}
	r, _ := newTestRouter(t, cfg, mapKeys{}, nil)
	cases := []struct {
		task, override string
		want           []string
	}{
		{"review", "", []string{"anthropic:default-model", "openai:verifier-model", "ollama:local-model"}},
		{"fix", "", []string{"mistral:fix-model", "openai:verifier-model", "ollama:local-model"}},
		{"verify", "", []string{"openai:verifier-model", "ollama:local-model"}},
		{"judge", "", []string{"google:judge-model", "openai:verifier-model", "ollama:local-model"}},
		{"review", "ollama:qwen3-coder:30b", []string{"ollama:qwen3-coder:30b", "openai:verifier-model", "ollama:local-model"}},
	}
	for _, c := range cases {
		chain, err := r.Chain(c.task, c.override)
		if err != nil {
			t.Fatalf("%s: %v", c.task, err)
		}
		var got []string
		for _, ref := range chain {
			got = append(got, ref.String())
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("task %s override %q: chain = %v, want %v", c.task, c.override, got, c.want)
		}
	}
	// No model at all is a clear usage error.
	empty, _ := newTestRouter(t, config.Defaults(), mapKeys{}, nil)
	if _, err := empty.Chain("review", ""); core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "kestiro models connect") {
		t.Errorf("no model: err = %v", err)
	}
}

// TestREQ_INT001_TimeoutRetriesThenFallsBack covers the per-attempt timeout.
func TestREQ_INT001_TimeoutRetriesThenFallsBack(t *testing.T) {
	slow := newFake(t, config.KindAnthropic,
		scripted{Delay: 2 * time.Second}, scripted{Delay: 2 * time.Second})
	fb := newFake(t, "chat")
	cfg := config.Defaults()
	cfg.Model.Default = "anthropic:slow"
	cfg.Model.MaxAttempts = 2
	cfg.Model.Fallbacks = []string{"backup:fast"}
	cfg.Providers = map[string]config.Provider{
		"anthropic": {BaseURL: slow.baseURL()},
		"backup":    {Kind: config.KindCompat, BaseURL: fb.baseURL()},
	}
	sr := &sleepRecorder{}
	r, err := New(Options{Config: cfg, Keys: mapKeys{"anthropic": testKey}, Sleep: sr.sleep, Rand: func() float64 { return 0 }, Timeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := r.Complete(context.Background(), userReq("hello"))
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Errorf("took %v; per-attempt timeout not applied", time.Since(start))
	}
	if res.Provider != "backup" || len(res.Attempts) != 3 || res.Attempts[0].Kind != KindTimeout || res.Attempts[1].Kind != KindTimeout {
		t.Errorf("result = %+v", res)
	}
}

func TestMissingKeyFallsBackAndExplains(t *testing.T) {
	fb := newFake(t, "chat")
	cfg := config.Defaults()
	cfg.Model.Default = "anthropic:m"
	cfg.Model.Fallbacks = []string{"ollama:small"}
	cfg.Providers = map[string]config.Provider{"ollama": {BaseURL: fb.baseURL()}}
	r, _ := newTestRouter(t, cfg, mapKeys{}, nil)
	res, err := r.Complete(context.Background(), userReq("hi"))
	if err != nil || res.Provider != "ollama" {
		t.Fatalf("res=%+v err=%v", res, err)
	}

	cfg.Model.Fallbacks = nil
	r, _ = newTestRouter(t, cfg, mapKeys{}, nil)
	_, err = r.Complete(context.Background(), userReq("hi"))
	if core.CodeOf(err) != core.ExitUsage || !strings.Contains(err.Error(), "kestiro models connect anthropic") {
		t.Fatalf("err = %v (code %d)", err, core.CodeOf(err))
	}
}

func TestOfflineAllowsOnlyLocalEndpoints(t *testing.T) {
	local := newFake(t, "chat")
	cfg := config.Defaults()
	cfg.Model.Default = "anthropic:cloud"
	cfg.Model.Local = "ollama:local"
	cfg.Providers = map[string]config.Provider{
		"anthropic": {BaseURL: "https://api.anthropic.invalid"},
		"ollama":    {BaseURL: local.baseURL()},
	}
	r, err := New(Options{Config: cfg, Keys: mapKeys{"anthropic": testKey}, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Complete(context.Background(), userReq("offline"))
	if err != nil || res.Provider != "ollama" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	// An explicit cloud model with no local fallback is refused, not sent.
	cfg.Model.Local = ""
	r, _ = New(Options{Config: cfg, Keys: mapKeys{"anthropic": testKey}, Offline: true})
	_, err = r.Complete(context.Background(), userReq("offline"))
	if core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("err = %v code %d, want refusal", err, core.CodeOf(err))
	}
}

func TestCancelStopsImmediately(t *testing.T) {
	f := newFake(t, config.KindAnthropic, scripted{Status: 503, Body: "{}"}, scripted{Status: 503, Body: "{}"})
	cfg := config.Defaults()
	cfg.Model.Default = "anthropic:m"
	cfg.Providers = map[string]config.Provider{"anthropic": {BaseURL: f.baseURL()}}
	ctx, cancel := context.WithCancel(context.Background())
	r, err := New(Options{Config: cfg, Keys: mapKeys{"anthropic": testKey}, Sleep: func(c context.Context, d time.Duration) error {
		cancel()
		return context.Canceled
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.Complete(ctx, userReq("x"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if n := len(f.requests()); n != 1 {
		t.Errorf("requests = %d after cancel, want 1", n)
	}
}

func TestLongRetryAfterFallsBackInsteadOfWaiting(t *testing.T) {
	f := newFake(t, config.KindAnthropic, scripted{Status: 429, Body: `{}`, Headers: map[string]string{"Retry-After": "3600"}})
	fb := newFake(t, "chat")
	cfg := config.Defaults()
	cfg.Model.Default = "anthropic:m"
	cfg.Model.Fallbacks = []string{"backup:b"}
	cfg.Providers = map[string]config.Provider{"anthropic": {BaseURL: f.baseURL()}, "backup": {Kind: config.KindCompat, BaseURL: fb.baseURL()}}
	r, sr := newTestRouter(t, cfg, mapKeys{"anthropic": testKey}, nil)
	res, err := r.Complete(context.Background(), userReq("x"))
	if err != nil || res.Provider != "backup" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(sr.delays) != 0 {
		t.Errorf("slept %v; should fall back instead of waiting an hour", sr.delays)
	}
}

func TestUsageEstimatedWhenProviderOmitsIt(t *testing.T) {
	f := newFake(t, "chat", scripted{Body: `{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`})
	cfg := config.Defaults()
	cfg.Model.Default = "ollama:m"
	cfg.Providers = map[string]config.Provider{"ollama": {BaseURL: f.baseURL()}}
	r, _ := newTestRouter(t, cfg, mapKeys{}, nil)
	res, err := r.Complete(context.Background(), userReq("count these tokens please"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Usage.Estimated || res.Usage.InputTokens == 0 || res.Usage.OutputTokens == 0 {
		t.Errorf("usage = %+v, want an estimate", res.Usage)
	}
	if res.CostUSD != 0 || !res.PriceKnown {
		t.Errorf("a local model with no price set should cost 0 (cost %v known %v)", res.CostUSD, res.PriceKnown)
	}
}

func TestBlockedContentIsReported(t *testing.T) {
	cases := []struct{ kind, body string }{
		{config.KindGemini, `{"promptFeedback":{"blockReason":"SAFETY"}}`},
		{config.KindGemini, `{"candidates":[{"content":{"parts":[]},"finishReason":"SAFETY"}]}`},
		{"chat", `{"choices":[{"message":{"content":null,"refusal":"I can't help with that."},"finish_reason":"stop"}]}`},
		{"openai-responses", `{"status":"completed","output":[{"type":"message","content":[{"type":"refusal","refusal":"no"}]}]}`},
	}
	for _, c := range cases {
		f := newFake(t, c.kind, scripted{Body: c.body})
		cfg := config.Defaults()
		switch c.kind {
		case config.KindGemini:
			cfg.Model.Default = "google:g"
			cfg.Providers = map[string]config.Provider{"google": {BaseURL: f.baseURL()}}
		case "chat":
			cfg.Model.Default = "ollama:o"
			cfg.Providers = map[string]config.Provider{"ollama": {BaseURL: f.baseURL()}}
		default:
			cfg.Model.Default = "openai:o"
			cfg.Providers = map[string]config.Provider{"openai": {BaseURL: f.baseURL()}}
		}
		cfg.Model.MaxAttempts = 1
		r, _ := newTestRouter(t, cfg, mapKeys{"google": testKey, "openai": testKey}, nil)
		_, err := r.Complete(context.Background(), userReq("x"))
		if re, ok := AsError(err); !ok || re.Kind != KindBlocked {
			t.Errorf("%s %s: err = %v, want blocked", c.kind, c.body, err)
		}
	}
}

func TestParseRef(t *testing.T) {
	cases := []struct {
		in      string
		want    ModelRef
		wantErr bool
	}{
		{"anthropic:claude-sonnet-5-5", ModelRef{"anthropic", "claude-sonnet-5-5"}, false},
		{"ollama:qwen3-coder:30b", ModelRef{"ollama", "qwen3-coder:30b"}, false},
		{"OpenAI:gpt-4.1", ModelRef{"openai", "gpt-4.1"}, false},
		{"anthropic", ModelRef{}, true},
		{":model", ModelRef{}, true},
		{"anthropic:", ModelRef{}, true},
	}
	for _, c := range cases {
		got, err := ParseRef(c.in)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("ParseRef(%q) = %v, %v", c.in, got, err)
		}
	}
}

func TestModelProxySendsRequestsThroughTheProxy(t *testing.T) {
	up := newFake(t, config.KindCompat)
	var hits int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		r.RequestURI = ""
		out, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer out.Body.Close()
		for k, vs := range out.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(out.StatusCode)
		_, _ = io.Copy(w, out.Body)
	}))
	t.Cleanup(proxy.Close)
	cfg := config.Defaults()
	cfg.Model.Default = "box:m"
	cfg.Model.Proxy = proxy.URL
	cfg.Providers = map[string]config.Provider{"box": {Kind: config.KindCompat, BaseURL: up.baseURL(), NoKey: true, Local: true}}
	rt, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Complete(context.Background(), userReq("hi")); err != nil {
		t.Fatal(err)
	}
	if hits == 0 {
		t.Fatal("the model request did not go through model.proxy")
	}
}

func TestRetryAfterParsing(t *testing.T) {
	cases := []struct {
		h    http.Header
		want time.Duration
	}{
		{http.Header{"Retry-After": {"3"}}, 3 * time.Second},
		{http.Header{"Retry-After": {"1.5"}}, 1500 * time.Millisecond},
		{http.Header{"Retry-After-Ms": {"250"}}, 250 * time.Millisecond},
		{http.Header{}, 0},
		{http.Header{"Retry-After": {"soon"}}, 0},
	}
	for _, c := range cases {
		if got := retryAfter(c.h); got != c.want {
			t.Errorf("retryAfter(%v) = %v, want %v", c.h, got, c.want)
		}
	}
	future := time.Now().Add(10 * time.Second).UTC().Format(http.TimeFormat)
	if got := retryAfter(http.Header{"Retry-After": {future}}); got < 8*time.Second || got > 11*time.Second {
		t.Errorf("HTTP date retry-after = %v", got)
	}
}
