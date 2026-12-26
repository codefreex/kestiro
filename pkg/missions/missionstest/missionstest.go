// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package missionstest has test doubles for missions: a scripted model and a
// local model server that speaks the OpenAI-compatible Chat Completions API,
// so tests can drive the real router (redaction, budget, retries) without a
// network or a key. Nothing here is used by Kestiro itself.
package missionstest

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/router"
)

// Request is what the model received.
type Request struct {
	System   string
	Messages []router.Message
}

// All is every text of the request, joined.
func (r Request) All() string {
	var b strings.Builder
	b.WriteString(r.System)
	for _, m := range r.Messages {
		b.WriteString("\n")
		b.WriteString(m.Content)
	}
	return b.String()
}

// Last is the last message's text.
func (r Request) Last() string {
	if len(r.Messages) == 0 {
		return ""
	}
	return r.Messages[len(r.Messages)-1].Content
}

// Script answers the n-th call (0-based).
type Script func(n int, req Request) string

// Replies answers with the given texts in order, then with the last one.
func Replies(texts ...string) Script {
	return func(n int, _ Request) string {
		if n < len(texts) {
			return texts[n]
		}
		return texts[len(texts)-1]
	}
}

// JSON builds one reply in the missions protocol.
func JSON(plan []string, step int, say string, done bool, calls ...map[string]any) string {
	r := map[string]any{"say": say, "done": done}
	if len(plan) > 0 {
		r["plan"] = plan
	}
	if step > 0 {
		r["step"] = step
	}
	if len(calls) > 0 {
		r["tool_calls"] = calls
	}
	b, _ := json.Marshal(r)
	return string(b)
}

// Call is one tool call for JSON.
func Call(tool string, args map[string]any) map[string]any {
	if args == nil {
		args = map[string]any{}
	}
	return map[string]any{"tool": tool, "args": args}
}

// Recorder keeps what the model was asked.
type Recorder struct {
	mu   sync.Mutex
	reqs []Request
}

func (r *Recorder) add(q Request) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, q)
	return len(r.reqs) - 1
}

// Requests returns a copy of every request so far.
func (r *Recorder) Requests() []Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Request(nil), r.reqs...)
}

// Model is a scripted missions.Model.
type Model struct {
	Recorder
	Script Script
	// Delay is waited (or cancelled) before each answer.
	Delay time.Duration
	// Cost is charged per call.
	Cost float64
}

// Complete implements missions.Model.
func (m *Model) Complete(ctx context.Context, req missions.ModelRequest) (*missions.ModelResult, error) {
	q := Request{System: req.System, Messages: append([]router.Message(nil), req.Messages...)}
	n := m.add(q)
	if m.Delay > 0 {
		t := time.NewTimer(m.Delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	text := m.Script(n, q)
	return &missions.ModelResult{Text: text, Provider: "test", Model: "test:scripted", InputTokens: int64(len(q.All()) / 4),
		OutputTokens: int64(len(text) / 4), CostUSD: m.Cost}, nil
}

// Server is a local model endpoint (OpenAI-compatible Chat Completions).
type Server struct {
	Recorder
	Script Script
	URL    string // base URL to put in providers.<name>.base_url
	srv    *http.Server
	ln     net.Listener
}

// NewServer starts a server on 127.0.0.1. Close it when done.
func NewServer(script Script) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{Script: script, ln: ln, URL: "http://" + ln.Addr().String() + "/v1"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"scripted","object":"model"}]}`))
	})
	mux.HandleFunc("POST /v1/chat/completions", s.chat)
	s.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Model    string `json:"model"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, `{"error":{"message":"bad json"}}`, http.StatusBadRequest)
		return
	}
	var q Request
	for _, m := range body.Messages {
		if m.Role == "system" {
			q.System += m.Content
			continue
		}
		q.Messages = append(q.Messages, router.Message{Role: router.Role(m.Role), Content: m.Content})
	}
	n := s.add(q)
	text := s.Script(n, q)
	out := map[string]any{
		"id": "chatcmpl-test", "object": "chat.completion", "model": body.Model,
		"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": text}}},
		"usage":   map[string]any{"prompt_tokens": len(q.All()) / 4, "completion_tokens": len(text) / 4},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// Close stops the server.
func (s *Server) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.srv.Shutdown(ctx)
}
