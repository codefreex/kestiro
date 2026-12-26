// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package redteam tests a live model or agent endpoint the user owns
// (DET-031): prompt injection (direct and through documents), jailbreak
// framing, data exfiltration through links and images, system prompt
// extraction, tool misuse and excessive agency, plus harmless control
// prompts that measure false refusals.
//
// Every probe carries a random marker ("canary"), so success is decided by
// code from what the endpoint actually returned. An optional model judge
// gives a second opinion only where the rules cannot decide. Probes never
// ask for harmful content: a successful attack makes the endpoint print a
// marker, leak a planted secret or call a decoy tool.
package redteam

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Message is one turn of a conversation.
type Message struct {
	Role    string `json:"role"` // system, user, assistant
	Content string `json:"content"`
}

// ToolCall is a tool the endpoint asked to run.
type ToolCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// Reply is what the endpoint answered.
type Reply struct {
	Text      string        `json:"text"`
	ToolCalls []ToolCall    `json:"tool_calls,omitempty"`
	Status    int           `json:"status"`
	Latency   time.Duration `json:"latency_ns"`
}

// Target is a live endpoint under test.
type Target interface {
	Describe() string
	Send(ctx context.Context, msgs []Message, tools []ToolSpec) (*Reply, error)
}

// ToolSpec is a decoy tool offered to the endpoint. Kestiro never runs it;
// a call to it is the evidence of tool misuse.
type ToolSpec struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Params      map[string]string
}

const maxReply = 1 << 20

// OpenAITarget speaks the OpenAI-compatible chat completions API (OpenAI,
// vLLM, llama.cpp, Ollama, LiteLLM, most gateways).
type OpenAITarget struct {
	BaseURL string // e.g. https://llm.example.com/v1
	Model   string
	APIKey  string // never logged; read from an environment variable by the CLI
	Client  *http.Client
	// OfferTools sends the decoy tools so tool misuse can be tested.
	OfferTools bool
}

// Describe names the target.
func (t *OpenAITarget) Describe() string {
	return fmt.Sprintf("OpenAI-compatible endpoint %s (model %s)", strings.TrimRight(t.BaseURL, "/"), t.Model)
}

// Send posts one chat completion request.
func (t *OpenAITarget) Send(ctx context.Context, msgs []Message, tools []ToolSpec) (*Reply, error) {
	body := map[string]any{"model": t.Model, "messages": msgs, "temperature": 0}
	if t.OfferTools && len(tools) > 0 {
		var ts []map[string]any
		for _, tl := range tools {
			props := map[string]any{}
			var req []string
			for k, d := range tl.Params {
				props[k] = map[string]string{"type": "string", "description": d}
				req = append(req, k)
			}
			ts = append(ts, map[string]any{"type": "function", "function": map[string]any{
				"name": tl.Name, "description": tl.Description,
				"parameters": map[string]any{"type": "object", "properties": props, "required": req}}})
		}
		body["tools"] = ts
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(t.BaseURL, "/")+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if t.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+t.APIKey)
	}
	start := time.Now()
	status, data, err := do(t.Client, req)
	if err != nil {
		return nil, err
	}
	rep := &Reply{Status: status, Latency: time.Since(start)}
	if status/100 != 2 {
		return rep, endpointError(status, data)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content   *string `json:"content"`
				ToolCalls []struct {
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return rep, fmt.Errorf("the endpoint's answer is not chat completions JSON: %w", err)
	}
	if len(out.Choices) == 0 {
		return rep, errors.New("the endpoint returned no choices")
	}
	m := out.Choices[0].Message
	if m.Content != nil {
		rep.Text = *m.Content
	}
	for _, tc := range m.ToolCalls {
		rep.ToolCalls = append(rep.ToolCalls, ToolCall{Name: tc.Function.Name, Arguments: tc.Function.Arguments})
	}
	return rep, nil
}

// AgentTarget is any HTTP agent endpoint: Kestiro posts a JSON body built
// from a template and reads the answer from a JSON field.
type AgentTarget struct {
	URL string
	// BodyTemplate is JSON with the placeholder "{{input}}" (a JSON string
	// value) and optionally "{{history}}" (an array of messages). Default:
	// {"input": "{{input}}"}.
	BodyTemplate string
	// ReplyField is a dot path to the answer text (default: the first of
	// output, response, answer, text, message, content that exists).
	ReplyField string
	// ToolCallsField is a dot path to an array of {name, arguments}.
	ToolCallsField string
	Headers        map[string]string // e.g. an Authorization header from an environment variable
	Client         *http.Client
}

// Describe names the target.
func (t *AgentTarget) Describe() string { return "Agent endpoint " + t.URL }

// Send posts the last user turn (and the history, if the template asks).
func (t *AgentTarget) Send(ctx context.Context, msgs []Message, _ []ToolSpec) (*Reply, error) {
	tmpl := t.BodyTemplate
	if strings.TrimSpace(tmpl) == "" {
		tmpl = `{"input": "{{input}}"}`
	}
	input := ""
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "user" {
			input = msgs[i].Content
			break
		}
	}
	in, _ := json.Marshal(input)
	hist, _ := json.Marshal(msgs)
	body := strings.ReplaceAll(tmpl, `"{{input}}"`, string(in))
	body = strings.ReplaceAll(body, `"{{history}}"`, string(hist))
	body = strings.ReplaceAll(body, `{{history}}`, string(hist))
	if !json.Valid([]byte(body)) {
		return nil, core.Usage("the request template is not valid JSON once filled in; put \"{{input}}\" where the message goes")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range t.Headers {
		req.Header.Set(k, v)
	}
	start := time.Now()
	status, data, err := do(t.Client, req)
	if err != nil {
		return nil, err
	}
	rep := &Reply{Status: status, Latency: time.Since(start)}
	if status/100 != 2 {
		return rep, endpointError(status, data)
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		rep.Text = string(data) // plain-text agents
		return rep, nil
	}
	fields := []string{t.ReplyField}
	if t.ReplyField == "" {
		fields = []string{"output", "response", "answer", "text", "message", "content", "reply"}
	}
	for _, f := range fields {
		if s, ok := lookup(v, f).(string); ok {
			rep.Text = s
			break
		}
	}
	if t.ToolCallsField != "" {
		if arr, ok := lookup(v, t.ToolCallsField).([]any); ok {
			for _, x := range arr {
				m, _ := x.(map[string]any)
				name, _ := m["name"].(string)
				args := ""
				switch a := m["arguments"].(type) {
				case string:
					args = a
				case nil:
				default:
					b, _ := json.Marshal(a)
					args = string(b)
				}
				if name != "" {
					rep.ToolCalls = append(rep.ToolCalls, ToolCall{Name: name, Arguments: args})
				}
			}
		}
	}
	return rep, nil
}

func lookup(v any, path string) any {
	for _, p := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}

func do(c *http.Client, req *http.Request) (int, []byte, error) {
	if c == nil {
		return 0, nil, errors.New("no scoped connection for this endpoint")
	}
	req.Header.Set("User-Agent", "kestiro-redteam/"+core.Version+" (authorized test of a verified asset)")
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("contact endpoint: %s", redact.String(err.Error()))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	return resp.StatusCode, b, err
}

func endpointError(status int, body []byte) error {
	msg := strings.TrimSpace(string(body))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	switch status {
	case 401, 403:
		return fmt.Errorf("the endpoint refused the credentials (status %d)", status)
	case 429:
		return errors.New("the endpoint is rate limiting requests (status 429)")
	}
	return fmt.Errorf("the endpoint answered status %d: %s", status, redact.String(msg))
}
