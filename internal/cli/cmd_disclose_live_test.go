// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/desk"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
)

// TestREQ_DSK009_LiveTestKeepsToTheRules runs the real live tester against a
// shop on this computer with a flaw in its search page. Every request carries
// the declared name and the programme's header, only reads, and stays at the
// address that was allowed. What it finds has a signed record the service
// accepts, and it is stored with the research, not with the user's findings.
func TestREQ_DSK009_LiveTestKeepsToTheRules(t *testing.T) {
	l := dskSetup(t)
	l.ok(t, "disclose", "on")
	var mu sync.Mutex
	var bad []string
	seen := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		bad = append(bad, "a request reached another address")
		mu.Unlock()
	}))
	defer other.Close()
	shop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen++
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			bad = append(bad, r.Method+" "+r.URL.String())
		}
		if ua := r.UserAgent(); !strings.Contains(ua, "acme-research") {
			bad = append(bad, "user agent "+ua)
		}
		if r.Header.Get("X-Bug-Bounty") != "pat" {
			bad = append(bad, "without the programme's header: "+r.URL.String())
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/search" {
			fmt.Fprintf(w, "<html><body><h1>Results for %s</h1></body></html>", r.URL.Query().Get("q"))
			return
		}
		fmt.Fprintf(w, `<html><body><a href="/search?q=shoes">Search</a> <a href="%s/x">Partner</a></body></html>`, other.URL)
	}))
	defer shop.Close()

	app := &App{Out: &strings.Builder{}, Err: &strings.Builder{}}
	defer app.Close()
	ctx := context.Background()
	s, err := dskOpen(ctx, app, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	live, err := newDskLive(s)
	if err != nil {
		t.Fatal(err)
	}
	target, err := assets.ParseTarget(shop.URL)
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("127.0.0.1")
	// Written by hand: the permission check itself never allows an address on
	// this computer (TestREQ_GAP048 in pkg/desk).
	prog := &desk.Program{ID: "prg_test", Name: "Acme", Scope: []desk.ScopeItem{{Kind: "url", Value: shop.URL, InScope: true}}}
	perm := &desk.Permission{Program: prog, Decision: &assets.Decision{Target: target, Asset: assets.Asset{ID: "programme"}, Env: assets.EnvLab, IPs: []net.IP{ip}, PinnedIP: ip, NonDestructiveOnly: true, CheckedAt: time.Now(), ProofExpiresAt: time.Now().Add(time.Hour)},
		Rate: 200, UserAgent: "acme-research kestiro", Headers: map[string]string{"X-Bug-Bounty": "pat"}, Until: time.Now().Add(time.Hour)}
	root := t.TempDir()
	if err := live.Test(ctx, perm, root); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(bad) != 0 || seen == 0 {
		t.Fatalf("%d requests, against the rules: %v", seen, bad)
	}
	mu.Unlock()

	st := findings.New(s.DB(), findings.Options{Trusted: live.keys})
	p, err := st.ProjectByRoot(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := st.List(ctx, findings.Filter{ProjectID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	confirmed := 0
	for _, f := range fs {
		if f.Label != core.LabelVerified {
			continue
		}
		confirmed++
		if rep := evidence.Verify(f.EvidenceRef, live.keys); rep.Result != evidence.Valid {
			t.Fatalf("%s: the record does not verify: %+v", f.Title, rep)
		}
	}
	if confirmed == 0 {
		t.Fatalf("the flaw in the search page was not confirmed: %+v", fs)
	}
	if out := l.ok(t, "--json", "findings", "list"); strings.Contains(out, "/search") {
		t.Fatal("a flaw of the research is among the user's findings")
	}
}
