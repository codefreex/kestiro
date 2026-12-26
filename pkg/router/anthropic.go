// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/router/config"
)

// anthropicVersion is the Messages API version header value.
const anthropicVersion = "2023-06-01"

// anthropic speaks the Anthropic Messages API (POST /v1/messages).
type anthropic struct{ httpBase }

func (a *anthropic) Name() string { return a.name }
func (a *anthropic) Kind() string { return config.KindAnthropic }

func (a *anthropic) headers(key string) map[string]string {
	h := map[string]string{"anthropic-version": anthropicVersion}
	if key != "" {
		h["x-api-key"] = key
	}
	return h
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicRequest struct {
	Model       string             `json:"model"`
	MaxTokens   int                `json:"max_tokens"`
	System      string             `json:"system,omitempty"`
	Messages    []anthropicMessage `json:"messages"`
	Temperature *float64           `json:"temperature,omitempty"`
}

type anthropicResponse struct {
	Model   string `json:"model"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StopReason string `json:"stop_reason"`
	Usage      struct {
		InputTokens              int64 `json:"input_tokens"`
		OutputTokens             int64 `json:"output_tokens"`
		CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
		CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
	} `json:"usage"`
}

func (a *anthropic) Complete(ctx context.Context, key string, req ModelRequest) (*ModelResponse, error) {
	body := anthropicRequest{Model: req.Model, MaxTokens: req.MaxTokens, System: req.System, Temperature: req.Temperature}
	for _, m := range req.Messages {
		body.Messages = append(body.Messages, anthropicMessage{Role: string(m.Role), Content: m.Content})
	}
	var out anthropicResponse
	if err := a.do(ctx, http.MethodPost, "/v1/messages", req.Model, a.headers(key), body, &out, genericError); err != nil {
		return nil, err
	}
	var sb strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	if sb.Len() == 0 && out.StopReason == "refusal" {
		return nil, &Error{Kind: KindBlocked, Provider: a.name, Model: req.Model, Message: "the model declined to answer"}
	}
	return &ModelResponse{
		Text:       sb.String(),
		StopReason: out.StopReason,
		Model:      out.Model,
		Usage: Usage{
			InputTokens:  out.Usage.InputTokens + out.Usage.CacheCreationInputTokens + out.Usage.CacheReadInputTokens,
			OutputTokens: out.Usage.OutputTokens,
		},
	}, nil
}

func (a *anthropic) Ping(ctx context.Context, key string) error {
	return a.do(ctx, http.MethodGet, "/v1/models?limit=1", "", a.headers(key), nil, nil, genericError)
}
