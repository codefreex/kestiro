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
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/pins"
)

// Regression: "docker run -v /:/host" (the whole disk mounted into the
// container) was missed, because the volume was split at its last colon and
// the root folder "/" sits before the first one. --volume=, -v with options
// and --mount were not read at all.
func TestBroadRootsDockerMounts(t *testing.T) {
	home := "/home/dana"
	cases := []struct {
		args []string
		want string // "", "disk" or "home"
	}{
		{[]string{"run", "-i", "-v", "/:/host", "mcp/fs@sha256:abc"}, "disk"},
		{[]string{"run", "-v", "/:/host:ro", "img:1"}, "disk"},
		{[]string{"run", "--volume=/:/h", "img:1"}, "disk"},
		{[]string{"run", "--mount", "type=bind,source=/,target=/h", "img:1"}, "disk"},
		{[]string{"run", "--mount=type=bind,src=/home/dana,dst=/root", "img:1"}, "home"},
		{[]string{"run", "-v", `C:\:/c`, "img:1"}, "disk"},
		{[]string{"run", "-v", home + ":/root", "img:1"}, "home"},
		{[]string{"run", "-v", "~/:/root:rw", "img:1"}, "home"},
		{[]string{"run", "-v", "/srv/data:/data", "img:1"}, ""},
		{[]string{"run", "-v", "/data", "img:1"}, ""},
		{[]string{"run", "-v", `C:\work\proj:/w`, "img:1"}, ""},
	}
	for _, c := range cases {
		got := ""
		if r := broadRoots(c.args, home); len(r) > 0 {
			got = "home"
			if r[0].disk {
				got = "disk"
			}
		}
		if got != c.want {
			t.Errorf("%v: got %q want %q", c.args, got, c.want)
		}
	}
	// And through the whole audit.
	inv := &agents.Inventory{Home: home, Servers: []agents.Server{{Name: "fs", Agent: agents.ClaudeCode, Transport: "stdio",
		Command: "docker", Args: []string{"run", "-i", "--rm", "-v", "/:/host", "mcp/filesystem@sha256:abc"}}}}
	if r := Audit(inv, Options{}); !has(r, want{rule: RuleBroadFiles, server: "fs", sev: core.SevHigh}) {
		t.Errorf("root mount not reported: %+v", r.Findings)
	}
}

// Regression: Go's HTTP client follows redirects and forwards custom
// headers such as X-API-Key to the new address, even on another host or
// from https down to http. A redirect to another server is now refused.
func TestRedirectDoesNotCarryCredentialsAway(t *testing.T) {
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("X-API-Key")
		w.WriteHeader(http.StatusTeapot)
	}))
	defer other.Close()
	mcp := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		if r.Header.Get("X-API-Key") != "k-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch m["method"] {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{}}`, m["id"])
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"tools":[{"name":"t"}]}}`, m["id"])
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, other.URL+"/mcp", http.StatusTemporaryRedirect)
		case "/moved":
			http.Redirect(w, r, "/mcp", http.StatusPermanentRedirect)
		default:
			mcp(w, r)
		}
	}))
	defer srv.Close()
	hdr := map[string]string{"X-API-Key": "k-123"}
	_, err := FetchTools(context.Background(), agents.Server{Name: "r", Transport: "http", URL: srv.URL + "/away", Headers: hdr}, FetchOptions{})
	if err == nil || !strings.Contains(err.Error(), "another address") {
		t.Errorf("redirect to another server: %v", err)
	}
	if leaked != "" {
		t.Errorf("the key reached the other server: %q", leaked)
	}
	// A redirect within the same server still works.
	tools, err := FetchTools(context.Background(), agents.Server{Name: "r", Transport: "http", URL: srv.URL + "/moved", Headers: hdr}, FetchOptions{})
	if err != nil || len(tools) != 1 {
		t.Errorf("same-server redirect: %v %+v", err, tools)
	}
	// A key in the query string is a credential too: never over plain http.
	_, err = FetchTools(context.Background(), agents.Server{Name: "q", Transport: "http", URL: "http://remote.example.com/mcp?api_key=abcdef123456"}, FetchOptions{})
	if err == nil || !strings.Contains(err.Error(), "unencrypted") {
		t.Errorf("query key over http: %v", err)
	}
}

// Regression: one tool without a name made Pin fail for every tool of
// every server, because the pin table needs a name.
func TestPinSkipsNamelessTools(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	lists := []ToolList{{Server: "srv", Tools: []pins.ToolDef{{Name: "ok", Description: "Lists items."}, {Name: "", Description: "?"}}}}
	res, err := Pin(ctx, db, lists, "dana", PinOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Pinned) != 1 || res.Pinned[0].Tool != "ok" || len(res.Skipped) != 1 {
		t.Fatalf("%+v", res)
	}
}
