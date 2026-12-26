// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package mcpaudit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/agents"
)

func TestFetchToolsHTTP(t *testing.T) {
	var sawAuth, sawSession string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		json.Unmarshal(body, &m)
		switch m["method"] {
		case "initialize":
			sawAuth = r.Header.Get("Authorization")
			w.Header().Set("Mcp-Session-Id", "sess-1")
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"protocolVersion":"%s"}}`, m["id"], ProtocolVersion)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			sawSession = r.Header.Get("Mcp-Session-Id")
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%v,\"result\":{\"tools\":[{\"name\":\"search\",\"description\":\"Searches.\"}]}}\n\n", m["id"])
		}
	}))
	defer srv.Close()
	s := agents.Server{Name: "remote", Transport: "http", URL: srv.URL + "/mcp", Headers: map[string]string{"Authorization": "Bearer ${TOK}"}}
	tools, err := FetchTools(context.Background(), s, FetchOptions{Getenv: func(k string) string { return map[string]string{"TOK": "abc"}[k] }})
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || tools[0].Name != "search" || tools[0].Server != "remote" {
		t.Fatalf("tools %+v", tools)
	}
	if sawAuth != "Bearer abc" || sawSession != "sess-1" {
		t.Errorf("auth %q session %q", sawAuth, sawSession)
	}
}

func TestFetchToolsHTTPErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	_, err := FetchTools(context.Background(), agents.Server{Name: "x", Transport: "http", URL: srv.URL}, FetchOptions{})
	if err == nil || !strings.Contains(err.Error(), "sign-in") {
		t.Errorf("want sign-in error, got %v", err)
	}
	_, err = FetchTools(context.Background(), agents.Server{Name: "x", Transport: "http", URL: "http://remote.example.com/mcp",
		Headers: map[string]string{"Authorization": "Bearer abc"}}, FetchOptions{})
	if err == nil || !strings.Contains(err.Error(), "unencrypted") {
		t.Errorf("credentials over plain http must be refused, got %v", err)
	}
}

func TestParseToolsFile(t *testing.T) {
	one := `{"tools": [{"name": "a"}]}`
	if _, err := ParseToolsFile([]byte(one), ""); err == nil {
		t.Error("one-server file without --server should fail")
	}
	l, err := ParseToolsFile([]byte(one), "srv")
	if err != nil || len(l) != 1 || l[0].Tools[0].Server != "srv" {
		t.Fatalf("%v %+v", err, l)
	}
	l, err = ParseToolsFile([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"b"}]}}`), "srv")
	if err != nil || l[0].Tools[0].Name != "b" {
		t.Fatalf("raw response: %v %+v", err, l)
	}
	l, err = ParseToolsFile([]byte(`{"servers": {"y": {"tools": [{"name": "c"}]}, "x": {"tools": []}}}`), "")
	if err != nil || len(l) != 2 || l[0].Server != "x" {
		t.Fatalf("multi: %v %+v", err, l)
	}
	l, err = ParseToolsFile([]byte(`{"z": [{"name": "d"}]}`), "")
	if err != nil || l[0].Tools[0].Server != "z" {
		t.Fatalf("flat: %v %+v", err, l)
	}
	if _, err := ParseToolsFile([]byte(`[1,2]`), ""); err == nil {
		t.Error("garbage should fail")
	}
}
