// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/codefreex/kestiro/pkg/router/config"
)

// gemini speaks the Google Gemini API (POST /models/{model}:generateContent).
// The key goes in the x-goog-api-key header, never in the URL.
type gemini struct{ httpBase }

func (g *gemini) Name() string { return g.name }
func (g *gemini) Kind() string { return config.KindGemini }

func (g *gemini) headers(key string) map[string]string {
	if key == "" {
		return nil
	}
	return map[string]string{"x-goog-api-key": key}
}

type geminiPart struct {
	Text string `json:"text"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiGenConfig struct {
	MaxOutputTokens int      `json:"maxOutputTokens,omitempty"`
	Temperature     *float64 `json:"temperature,omitempty"`
}

type geminiRequest struct {
	Contents          []geminiContent `json:"contents"`
	SystemInstruction *geminiContent  `json:"systemInstruction,omitempty"`
	GenerationConfig  geminiGenConfig `json:"generationConfig"`
}

type geminiResponse struct {
	ModelVersion string `json:"modelVersion"`
	Candidates   []struct {
		Content struct {
			Parts []struct {
				Text    string `json:"text"`
				Thought bool   `json:"thought"`
			} `json:"parts"`
		} `json:"content"`
		FinishReason string `json:"finishReason"`
	} `json:"candidates"`
	PromptFeedback *struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
	UsageMetadata *struct {
		PromptTokenCount     int64 `json:"promptTokenCount"`
		CandidatesTokenCount int64 `json:"candidatesTokenCount"`
		ThoughtsTokenCount   int64 `json:"thoughtsTokenCount"`
	} `json:"usageMetadata"`
}

func (g *gemini) Complete(ctx context.Context, key string, req ModelRequest) (*ModelResponse, error) {
	body := geminiRequest{GenerationConfig: geminiGenConfig{MaxOutputTokens: req.MaxTokens, Temperature: req.Temperature}}
	if req.System != "" {
		body.SystemInstruction = &geminiContent{Parts: []geminiPart{{Text: req.System}}}
	}
	for _, m := range req.Messages {
		role := "user"
		if m.Role == RoleAssistant {
			role = "model"
		}
		body.Contents = append(body.Contents, geminiContent{Role: role, Parts: []geminiPart{{Text: m.Content}}})
	}
	path := "/models/" + url.PathEscape(strings.TrimPrefix(req.Model, "models/")) + ":generateContent"
	var out geminiResponse
	if err := g.do(ctx, http.MethodPost, path, req.Model, g.headers(key), body, &out, genericError); err != nil {
		return nil, err
	}
	if out.PromptFeedback != nil && out.PromptFeedback.BlockReason != "" && len(out.Candidates) == 0 {
		return nil, &Error{Kind: KindBlocked, Provider: g.name, Model: req.Model, Message: "blocked: " + out.PromptFeedback.BlockReason}
	}
	if len(out.Candidates) == 0 {
		return nil, &Error{Kind: KindBadResponse, Provider: g.name, Model: req.Model, Message: "the answer has no candidates"}
	}
	c := out.Candidates[0]
	var sb strings.Builder
	for _, p := range c.Content.Parts {
		if !p.Thought {
			sb.WriteString(p.Text)
		}
	}
	if sb.Len() == 0 && (c.FinishReason == "SAFETY" || c.FinishReason == "BLOCKLIST" || c.FinishReason == "PROHIBITED_CONTENT" || c.FinishReason == "RECITATION") {
		return nil, &Error{Kind: KindBlocked, Provider: g.name, Model: req.Model, Message: "finish reason " + c.FinishReason}
	}
	resp := &ModelResponse{Text: sb.String(), StopReason: c.FinishReason, Model: out.ModelVersion}
	if u := out.UsageMetadata; u != nil {
		resp.Usage = Usage{InputTokens: u.PromptTokenCount, OutputTokens: u.CandidatesTokenCount + u.ThoughtsTokenCount}
	} else {
		resp.Usage = estimateUsage(req, resp.Text)
	}
	return resp, nil
}

func (g *gemini) Ping(ctx context.Context, key string) error {
	return g.do(ctx, http.MethodGet, "/models?pageSize=1", "", g.headers(key), nil, nil, genericError)
}
