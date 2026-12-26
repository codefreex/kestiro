// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// doStream sends a chat request that asks for server-sent events and joins
// the chunks into one answer. A JSON answer is still accepted, so an older
// server that does not stream keeps working.
func (b *httpBase) doStream(ctx context.Context, path, model string, headers map[string]string, body any, out *chatResponse, dec errorDecoder) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.baseURL+path, bytes.NewReader(buf))
	if err != nil {
		return &Error{Kind: KindBadRequest, Provider: b.name, Model: model, Message: cleanMessage(err.Error())}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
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
	trim := bytes.TrimSpace(data)
	if len(trim) > 0 && trim[0] == '{' {
		if err := json.Unmarshal(trim, out); err != nil {
			return &Error{Kind: KindBadResponse, Provider: b.name, Model: model, Status: resp.StatusCode, Message: "answer is not valid JSON"}
		}
	} else if err := assembleChatStream(data, out); err != nil {
		return &Error{Kind: KindBadResponse, Provider: b.name, Model: model, Status: resp.StatusCode, Message: err.Error()}
	}
	if price := resp.Header.Get("Kestiro-Price-Micros"); price != "" {
		n, convErr := strconv.ParseInt(price, 10, 64)
		if convErr == nil && n >= 0 {
			cur := resp.Header.Get("Kestiro-Currency")
			if cur == "" {
				cur = "USD"
			}
			out.Kestiro = &struct {
				PriceMicros int64  `json:"price_micros"`
				Currency    string `json:"currency"`
				Model       string `json:"model"`
			}{PriceMicros: n, Currency: cur, Model: resp.Header.Get("Kestiro-Model")}
		}
	}
	return nil
}

func assembleChatStream(data []byte, out *chatResponse) error {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var text strings.Builder
	finish := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ":") || !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			break
		}
		var chunk struct {
			Model   string `json:"model"`
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
					Refusal string `json:"refusal"`
				} `json:"delta"`
				Message struct {
					Content json.RawMessage `json:"content"`
					Refusal string          `json:"refusal"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens     int64    `json:"prompt_tokens"`
				CompletionTokens int64    `json:"completion_tokens"`
				Cost             *float64 `json:"cost"`
			} `json:"usage"`
		}
		if json.Unmarshal([]byte(payload), &chunk) != nil {
			continue
		}
		if chunk.Model != "" {
			out.Model = chunk.Model
		}
		if chunk.Usage != nil {
			out.Usage = &struct {
				PromptTokens     int64    `json:"prompt_tokens"`
				CompletionTokens int64    `json:"completion_tokens"`
				Cost             *float64 `json:"cost"`
			}{PromptTokens: chunk.Usage.PromptTokens, CompletionTokens: chunk.Usage.CompletionTokens, Cost: chunk.Usage.Cost}
		}
		if len(chunk.Choices) == 0 {
			continue
		}
		ch := chunk.Choices[0]
		if ch.Delta.Content != "" {
			text.WriteString(ch.Delta.Content)
		} else if got := chatContent(ch.Message.Content); got != "" {
			text.WriteString(got)
		}
		if ch.Delta.Refusal != "" || ch.Message.Refusal != "" {
			ensureChatChoice(out)
			if ch.Delta.Refusal != "" {
				out.Choices[0].Message.Refusal = ch.Delta.Refusal
			} else {
				out.Choices[0].Message.Refusal = ch.Message.Refusal
			}
		}
		if ch.FinishReason != "" {
			finish = ch.FinishReason
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	content, _ := json.Marshal(text.String())
	ensureChatChoice(out)
	out.Choices[0].Message.Content = content
	out.Choices[0].FinishReason = finish
	if text.Len() == 0 && out.Choices[0].Message.Refusal == "" {
		return errors.New("the streamed answer was empty")
	}
	return nil
}

func ensureChatChoice(out *chatResponse) {
	if len(out.Choices) > 0 {
		return
	}
	out.Choices = append(out.Choices, struct {
		Message struct {
			Content json.RawMessage `json:"content"`
			Refusal string          `json:"refusal"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	}{})
}
