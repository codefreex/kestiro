// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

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

	"github.com/codefreex/kestiro/pkg/router/config"
)

// Role of a message.
type Role string

const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
)

// Message is one turn of a conversation.
type Message struct {
	Role    Role   `json:"role"`
	Content string `json:"content"`
}

// ModelRequest is what a provider adapter sends. Text is already redacted.
type ModelRequest struct {
	Model       string
	System      string
	Messages    []Message
	MaxTokens   int
	Temperature *float64
	// Quick: see Request.Quick.
	Quick bool
	// Answer: see Request.Answer.
	Answer json.RawMessage
	// Task is the work this call does (review, fix, verify, ...).
	Task string
	// Producer is the model that produced the work a verify or judge call checks.
	Producer string
}

// Usage is the token count of one call.
type Usage struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
	// Estimated is true when the provider did not report usage.
	Estimated bool `json:"estimated,omitempty"`
}

// ModelResponse is what a provider adapter returns. Text is still redacted.
type ModelResponse struct {
	Text       string
	Usage      Usage
	StopReason string
	// Model is the model name the provider says it served.
	Model string
	// ReportedCostUSD is what the call cost, when the provider states it in
	// US dollars (Kestiro Cloud and OpenRouter do; the others leave it nil).
	ReportedCostUSD *float64
}

// Provider is one model API. Adapters speak plain HTTP; no vendor SDKs.
type Provider interface {
	// Name is the provider name used in provider:model references.
	Name() string
	// Kind is the API family (anthropic, openai, gemini, mistral, openai-compatible).
	Kind() string
	// Complete sends one request. key may be empty for endpoints without keys.
	Complete(ctx context.Context, key string, req ModelRequest) (*ModelResponse, error)
	// Ping checks reachability and the key by listing models. It spends nothing.
	Ping(ctx context.Context, key string) error
}

// Spec is everything needed to build and reach a provider.
type Spec struct {
	Name    string
	Kind    string
	BaseURL string
	// API is "responses" or "chat" (OpenAI only).
	API string
	// KeyEnv are environment variables that may hold the key, in order.
	KeyEnv []string
	// NeedsKey is false for local servers.
	NeedsKey bool
	// Local is true when the endpoint is on this machine or network.
	Local bool
	// AllowHTTP accepts sending a key to a plain http:// address that is not
	// local (providers.<name>.allow_http).
	AllowHTTP bool
}

// KeyInClear reports whether sending a key to this endpoint would put it on
// the network unencrypted: a plain http:// address that is neither on this
// machine nor marked local or allow_http by the user.
func (s Spec) KeyInClear() bool {
	if s.Local || s.AllowHTTP {
		return false
	}
	u, err := url.Parse(s.BaseURL)
	return err == nil && strings.EqualFold(u.Scheme, "http")
}

// Built-in endpoints.
var builtinSpecs = map[string]Spec{
	"anthropic": {Name: "anthropic", Kind: config.KindAnthropic, BaseURL: "https://api.anthropic.com", KeyEnv: []string{"ANTHROPIC_API_KEY"}, NeedsKey: true},
	"openai":    {Name: "openai", Kind: config.KindOpenAI, BaseURL: "https://api.openai.com/v1", API: "responses", KeyEnv: []string{"OPENAI_API_KEY"}, NeedsKey: true},
	"google":    {Name: "google", Kind: config.KindGemini, BaseURL: "https://generativelanguage.googleapis.com/v1beta", KeyEnv: []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"}, NeedsKey: true},
	"gemini":    {Name: "gemini", Kind: config.KindGemini, BaseURL: "https://generativelanguage.googleapis.com/v1beta", KeyEnv: []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"}, NeedsKey: true},
	"mistral":   {Name: "mistral", Kind: config.KindMistral, BaseURL: "https://api.mistral.ai/v1", KeyEnv: []string{"MISTRAL_API_KEY"}, NeedsKey: true},
	"ollama":    {Name: "ollama", Kind: config.KindCompat, BaseURL: "http://127.0.0.1:11434/v1", KeyEnv: []string{"OLLAMA_API_KEY"}},
	"vllm":      {Name: "vllm", Kind: config.KindCompat, BaseURL: "http://127.0.0.1:8000/v1", KeyEnv: []string{"VLLM_API_KEY"}},
	"llamacpp":  {Name: "llamacpp", Kind: config.KindCompat, BaseURL: "http://127.0.0.1:8080/v1", KeyEnv: []string{"LLAMACPP_API_KEY"}},
}

// ResolveSpec merges a built-in endpoint with the user's providers entry.
func ResolveSpec(cfg *config.Config, name string) (Spec, error) {
	s, builtin := builtinSpecs[name]
	pc, configured := cfg.Providers[name]
	if !builtin && !configured {
		return Spec{}, fmt.Errorf("unknown provider %q: add it under providers in the config, or use one of %s", name, strings.Join(config.BuiltinProviders, ", "))
	}
	if !builtin {
		s = Spec{Name: name, Kind: pc.Kind, NeedsKey: pc.Kind != config.KindCompat}
		if pc.Kind == config.KindOpenAI {
			s.API = "responses"
		}
	}
	if name == KestiroProvider {
		// The Kestiro Cloud sign-in is always needed (CloudKeys supplies it).
		s.NeedsKey = true
		s.KeyEnv = append(s.KeyEnv, "KESTIRO_TOKEN")
	}
	if configured {
		if pc.Kind != "" && pc.Kind != s.Kind {
			s.Kind = pc.Kind
		}
		if pc.BaseURL != "" {
			s.BaseURL = strings.TrimRight(pc.BaseURL, "/")
		}
		if pc.API != "" {
			s.API = pc.API
		}
		if pc.KeyEnv != "" {
			s.KeyEnv = append([]string{pc.KeyEnv}, s.KeyEnv...)
		}
		if pc.NoKey {
			s.NeedsKey = false
		}
		if pc.Local {
			s.Local = true
		}
		if pc.AllowHTTP {
			s.AllowHTTP = true
		}
	}
	if s.BaseURL == "" {
		switch s.Kind {
		case config.KindAnthropic:
			s.BaseURL = builtinSpecs["anthropic"].BaseURL
		case config.KindOpenAI:
			s.BaseURL = builtinSpecs["openai"].BaseURL
		case config.KindGemini:
			s.BaseURL = builtinSpecs["google"].BaseURL
		case config.KindMistral:
			s.BaseURL = builtinSpecs["mistral"].BaseURL
		default:
			return Spec{}, fmt.Errorf("provider %s needs a base_url", name)
		}
	}
	if !s.Local && isLoopback(s.BaseURL) {
		s.Local = true
	}
	return s, nil
}

func isLoopback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// NewProvider builds the adapter for a spec.
func NewProvider(s Spec, hc *http.Client) (Provider, error) {
	hc = safeClient(hc)
	base := httpBase{name: s.Name, baseURL: strings.TrimRight(s.BaseURL, "/"), hc: hc}
	switch s.Kind {
	case config.KindAnthropic:
		return &anthropic{httpBase: base}, nil
	case config.KindOpenAI:
		if s.API == "chat" {
			return &openAIChat{httpBase: base, kind: config.KindOpenAI, maxField: "max_completion_tokens"}, nil
		}
		return &openAIResponses{httpBase: base}, nil
	case config.KindMistral:
		return &openAIChat{httpBase: base, kind: config.KindMistral, maxField: "max_tokens"}, nil
	case config.KindCompat:
		return &openAIChat{httpBase: base, kind: config.KindCompat, maxField: "max_tokens"}, nil
	case config.KindGemini:
		return &gemini{httpBase: base}, nil
	}
	return nil, fmt.Errorf("provider %s: kind %q is not supported", s.Name, s.Kind)
}

// DefaultHTTPClient is tuned for model APIs: per-request deadlines come from
// the context, so the client itself has no overall timeout. Redirects are
// never followed (see noRedirects). The proxy comes from HTTPS_PROXY and
// HTTP_PROXY.
func DefaultHTTPClient() *http.Client {
	return clientWithProxy("")
}

// ClientFor is DefaultHTTPClient, or the same client through model.proxy
// when that setting is set.
func ClientFor(cfg *config.Config) *http.Client {
	proxy := ""
	if cfg != nil {
		proxy = cfg.Model.Proxy
	}
	return clientWithProxy(proxy)
}

func clientWithProxy(proxy string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSHandshakeTimeout = 15 * time.Second
	tr.MaxIdleConnsPerHost = 8
	tr.IdleConnTimeout = 90 * time.Second
	if proxy != "" {
		if u, err := url.Parse(proxy); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Transport: tr, CheckRedirect: noRedirects}
}

// noRedirects stops net/http from following redirects. Go drops the
// Authorization header on a cross-host redirect but keeps custom headers
// such as x-api-key and x-goog-api-key, and a 307/308 re-sends the body, so
// following a redirect could hand a key or a prompt to another server.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// safeClient returns hc, or a shallow copy of it that does not follow
// redirects when the caller left CheckRedirect unset.
func safeClient(hc *http.Client) *http.Client {
	if hc == nil {
		return ClientFor(nil)
	}
	if hc.CheckRedirect != nil {
		return hc
	}
	c := *hc
	c.CheckRedirect = noRedirects
	return &c
}

// maxResponseBytes bounds how much of an answer is read.
const maxResponseBytes = 32 << 20

type httpBase struct {
	name    string
	baseURL string
	hc      *http.Client
}

// errorDecoder pulls type, code and message out of a provider error body.
type errorDecoder func(body []byte) (errType, errCode, message string)

// do sends a request and decodes a JSON answer into out. Non-2xx answers
// become *Error using dec.
func (b *httpBase) do(ctx context.Context, method, path, model string, headers map[string]string, body any, out any, dec errorDecoder) error {
	var rdr io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		rdr = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.baseURL+path, rdr)
	if err != nil {
		return &Error{Kind: KindBadRequest, Provider: b.name, Model: model, Message: cleanMessage(err.Error())}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kestiro-cli")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		return b.transportError(ctx, model, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return b.transportError(ctx, model, err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		return &Error{Kind: KindBadResponse, Provider: b.name, Model: model, Status: resp.StatusCode,
			Message: "the server answered with a redirect, which is not followed so your key and prompt never go to another address; check the provider's base_url"}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var t, c, m string
		if dec != nil {
			t, c, m = dec(data)
		}
		if m == "" {
			m = http.StatusText(resp.StatusCode)
		}
		return classify(b.name, model, resp.StatusCode, t, c, m, resp.Header)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &Error{Kind: KindBadResponse, Provider: b.name, Model: model, Status: resp.StatusCode, Message: "answer is not valid JSON"}
	}
	return nil
}

func (b *httpBase) transportError(ctx context.Context, model string, err error) error {
	// The caller's own cancel is not a provider failure.
	if ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	kind := KindNetwork
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		kind = KindTimeout
	}
	return &Error{Kind: kind, Provider: b.name, Model: model, Message: cleanMessage(stripURL(err))}
}

// stripURL removes the request URL from net/http errors (it can carry a model
// name in the path, never a key, but keep messages short).
func stripURL(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

// genericError reads the common {"error":{"type","code","message"}} shape and
// a few variants ({"message"}, {"detail"}, {"error":"text"}).
func genericError(body []byte) (string, string, string) {
	var v struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
		Detail  json.RawMessage `json:"detail"`
		Type    string          `json:"type"`
		Code    json.RawMessage `json:"code"`
	}
	if json.Unmarshal(body, &v) != nil {
		return "", "", strings.TrimSpace(string(bytesPrefix(body, 300)))
	}
	if len(v.Error) > 0 {
		var e struct {
			Type    string          `json:"type"`
			Code    json.RawMessage `json:"code"`
			Status  string          `json:"status"`
			Message string          `json:"message"`
		}
		if json.Unmarshal(v.Error, &e) == nil && (e.Message != "" || e.Type != "" || e.Status != "") {
			t := e.Type
			if t == "" {
				t = e.Status
			}
			return t, rawString(e.Code), e.Message
		}
		var s string
		if json.Unmarshal(v.Error, &s) == nil {
			return "", "", s
		}
	}
	msg := v.Message
	if msg == "" && len(v.Detail) > 0 {
		var s string
		if json.Unmarshal(v.Detail, &s) == nil {
			msg = s
		} else {
			msg = string(bytesPrefix(v.Detail, 300))
		}
	}
	return v.Type, rawString(v.Code), msg
}

func rawString(r json.RawMessage) string {
	if len(r) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(r, &s) == nil {
		return s
	}
	return strings.Trim(string(r), `"`)
}

func bytesPrefix(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

// estimateTokens approximates token counts (about 4 characters per token)
// when a provider does not report usage.
func estimateTokens(s string) int64 {
	if s == "" {
		return 0
	}
	return int64(len(s)+3) / 4
}
