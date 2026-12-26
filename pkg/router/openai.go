// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/codefreex/kestiro/pkg/router/config"
)

func bearer(key string) map[string]string {
	if key == "" {
		return nil
	}
	return map[string]string{"Authorization": "Bearer " + key}
}

// openAIChat speaks the Chat Completions API (POST /chat/completions). It is
// used for OpenAI (api: chat), Mistral and every OpenAI-compatible server
// (Ollama, vLLM, llama.cpp).
type openAIChat struct {
	httpBase
	kind string
	// maxField is max_completion_tokens (OpenAI) or max_tokens (others).
	maxField string
}

// isOpenRouter reports whether base is OpenRouter's own address. Its
// "reasoning" setting is not part of the API other servers share, and some
// refuse requests with settings they do not know.
func isOpenRouter(base string) bool {
	u, err := url.Parse(base)
	return err == nil && strings.EqualFold(u.Hostname(), "openrouter.ai")
}

func (o *openAIChat) Name() string { return o.name }
func (o *openAIChat) Kind() string { return o.kind }

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content json.RawMessage `json:"content"`
			Refusal string          `json:"refusal"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
		// Cost is what OpenRouter charged for the call, in US dollars.
		Cost *float64 `json:"cost"`
	} `json:"usage"`
	// Kestiro is set by Kestiro Cloud's AI credits endpoint.
	Kestiro *struct {
		PriceMicros int64  `json:"price_micros"`
		Currency    string `json:"currency"`
		Model       string `json:"model"`
	} `json:"kestiro"`
}

func (o *openAIChat) Complete(ctx context.Context, key string, req ModelRequest) (*ModelResponse, error) {
	msgs := make([]chatMessage, 0, len(req.Messages)+1)
	if req.System != "" {
		msgs = append(msgs, chatMessage{Role: "system", Content: req.System})
	}
	for _, m := range req.Messages {
		msgs = append(msgs, chatMessage{Role: string(m.Role), Content: m.Content})
	}
	body := map[string]any{
		"model":    req.Model,
		"messages": msgs,
		"stream":   false,
	}
	if req.MaxTokens > 0 {
		body[o.maxField] = req.MaxTokens
	}
	if req.Temperature != nil {
		body["temperature"] = *req.Temperature
	}
	if req.Quick && isOpenRouter(o.baseURL) {
		body["reasoning"] = map[string]any{"enabled": false}
	}
	if isOpenRouter(o.baseURL) {
		body["usage"] = map[string]any{"include": true} // the answer then states what the call cost
	}
	if f := answerFormat(o.name, req.Answer); f != nil {
		body["response_format"] = f
	}
	headers := bearer(key)
	if o.name == KestiroProvider {
		if headers == nil {
			headers = map[string]string{}
		}
		if req.Task != "" {
			headers["Kestiro-Task"] = req.Task
		}
		if req.Producer != "" {
			headers["Kestiro-Producer-Model"] = req.Producer
		}
		body["stream"] = true
	}
	var out chatResponse
	var err error
	if o.name == KestiroProvider {
		err = o.doStream(ctx, "/chat/completions", req.Model, headers, body, &out, genericError)
	} else {
		err = o.do(ctx, http.MethodPost, "/chat/completions", req.Model, headers, body, &out, genericError)
	}
	if err != nil {
		return nil, err
	}
	if len(out.Choices) == 0 {
		return nil, &Error{Kind: KindBadResponse, Provider: o.name, Model: req.Model, Message: "the answer has no choices"}
	}
	ch := out.Choices[0]
	text := chatContent(ch.Message.Content)
	if text == "" && (ch.Message.Refusal != "" || ch.FinishReason == "content_filter") {
		return nil, &Error{Kind: KindBlocked, Provider: o.name, Model: req.Model, Message: cleanMessage(ch.Message.Refusal)}
	}
	resp := &ModelResponse{Text: text, StopReason: ch.FinishReason, Model: out.Model}
	if out.Kestiro != nil && o.name == KestiroProvider && strings.EqualFold(out.Kestiro.Currency, "USD") {
		v := float64(out.Kestiro.PriceMicros) / 1e6
		resp.ReportedCostUSD = &v
	}
	if out.Usage != nil && out.Usage.Cost != nil && *out.Usage.Cost >= 0 && isOpenRouter(o.baseURL) {
		resp.ReportedCostUSD = out.Usage.Cost
	}
	if out.Usage != nil && (out.Usage.PromptTokens > 0 || out.Usage.CompletionTokens > 0) {
		resp.Usage = Usage{InputTokens: out.Usage.PromptTokens, OutputTokens: out.Usage.CompletionTokens}
	} else {
		resp.Usage = estimateUsage(req, text)
	}
	return resp, nil
}

// chatContent accepts a plain string or an array of text parts.
func chatContent(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) == nil {
		var sb strings.Builder
		for _, p := range parts {
			if p.Type == "" || p.Type == "text" || p.Type == "output_text" {
				sb.WriteString(p.Text)
			}
		}
		return sb.String()
	}
	return ""
}

func (o *openAIChat) Ping(ctx context.Context, key string) error {
	return o.do(ctx, http.MethodGet, "/models", "", bearer(key), nil, nil, genericError)
}

// openAIResponses speaks the OpenAI Responses API (POST /responses).
type openAIResponses struct{ httpBase }

func (o *openAIResponses) Name() string { return o.name }
func (o *openAIResponses) Kind() string { return config.KindOpenAI }

type responsesRequest struct {
	Model           string        `json:"model"`
	Instructions    string        `json:"instructions,omitempty"`
	Input           []chatMessage `json:"input"`
	MaxOutputTokens int           `json:"max_output_tokens,omitempty"`
	Temperature     *float64      `json:"temperature,omitempty"`
	// Store false asks OpenAI not to keep the conversation for later retrieval.
	Store bool `json:"store"`
}

type responsesResponse struct {
	Model             string `json:"model"`
	Status            string `json:"status"`
	IncompleteDetails *struct {
		Reason string `json:"reason"`
	} `json:"incomplete_details"`
	Output []struct {
		Type    string `json:"type"`
		Content []struct {
			Type    string `json:"type"`
			Text    string `json:"text"`
			Refusal string `json:"refusal"`
		} `json:"content"`
	} `json:"output"`
	Usage *struct {
		InputTokens  int64 `json:"input_tokens"`
		OutputTokens int64 `json:"output_tokens"`
	} `json:"usage"`
}

func (o *openAIResponses) Complete(ctx context.Context, key string, req ModelRequest) (*ModelResponse, error) {
	body := responsesRequest{Model: req.Model, Instructions: req.System, MaxOutputTokens: req.MaxTokens, Temperature: req.Temperature}
	for _, m := range req.Messages {
		body.Input = append(body.Input, chatMessage{Role: string(m.Role), Content: m.Content})
	}
	var out responsesResponse
	if err := o.do(ctx, http.MethodPost, "/responses", req.Model, bearer(key), body, &out, genericError); err != nil {
		return nil, err
	}
	var sb strings.Builder
	refused := ""
	for _, item := range out.Output {
		if item.Type != "message" {
			continue
		}
		for _, c := range item.Content {
			switch c.Type {
			case "output_text":
				sb.WriteString(c.Text)
			case "refusal":
				refused = c.Refusal
			}
		}
	}
	if sb.Len() == 0 && refused != "" {
		return nil, &Error{Kind: KindBlocked, Provider: o.name, Model: req.Model, Message: cleanMessage(refused)}
	}
	if out.Status == "failed" {
		return nil, &Error{Kind: KindServer, Provider: o.name, Model: req.Model, Message: "the response failed"}
	}
	stop := out.Status
	if out.IncompleteDetails != nil && out.IncompleteDetails.Reason != "" {
		stop = out.IncompleteDetails.Reason
	}
	resp := &ModelResponse{Text: sb.String(), StopReason: stop, Model: out.Model}
	if out.Usage != nil {
		resp.Usage = Usage{InputTokens: out.Usage.InputTokens, OutputTokens: out.Usage.OutputTokens}
	} else {
		resp.Usage = estimateUsage(req, resp.Text)
	}
	return resp, nil
}

func (o *openAIResponses) Ping(ctx context.Context, key string) error {
	return o.do(ctx, http.MethodGet, "/models", "", bearer(key), nil, nil, genericError)
}

func estimateUsage(req ModelRequest, answer string) Usage {
	in := estimateTokens(req.System)
	for _, m := range req.Messages {
		in += estimateTokens(m.Content) + 4
	}
	return Usage{InputTokens: in, OutputTokens: estimateTokens(answer), Estimated: true}
}
