// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package assets

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Dot segments, encoded dot segments and backslashes must not let a target
// leave a registered web address.
func TestREQ_DSK003_PathTraversalStaysInScope(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.res.setIPs("app.example.net", []string{"203.0.114.70"})
	u := f.add(t, "https://app.example.net/admin", KindURL, EnvStaging)
	f.verifyDNS(t, u)

	tests := []struct {
		target string
		reason Reason // empty = allowed
	}{
		{"https://app.example.net/admin/users", ""},
		{"https://app.example.net/admin/x/../users", ""},
		{"https://app.example.net/admin/../secret", ReasonOutOfScope},
		{"https://app.example.net/admin/%2e%2e/secret", ReasonOutOfScope},
		{"https://app.example.net/admin/%2E%2E/secret", ReasonOutOfScope},
		{"https://app.example.net/admin/%252e%252e/secret", ReasonOutOfScope},
		{"https://app.example.net/admin%2f..%2fsecret", ReasonOutOfScope},
		{`https://app.example.net/admin\..\secret`, ReasonOutOfScope},
		{"https://app.example.net/admin/..", ReasonOutOfScope},
		{"https://app.example.net/admin;x/../../secret", ReasonOutOfScope},
	}
	for _, tc := range tests {
		t.Run(tc.target, func(t *testing.T) {
			_, err := f.reg.ScopeCheck(ctx, tc.target)
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("expected allowed, got %v", err)
				}
				return
			}
			wantRefusal(t, err, tc.reason)
		})
	}

	// An asset cannot be registered with a path that hides a traversal.
	for _, target := range []string{"https://app.example.net/a/../b", "https://app.example.net/a/%2e%2e/b"} {
		if _, err := f.reg.Add(ctx, AddRequest{Target: target, Kind: KindURL, Env: EnvStaging}); core.CodeOf(err) != core.ExitUsage {
			t.Fatalf("add %s: expected a usage error, got %v", target, err)
		}
	}
}

// The pinned HTTP client must refuse traversal paths too, before anything is sent.
func TestREQ_SEC004_ClientRefusesTraversalAndOtherPorts(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "ok")
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	other := httptest.NewServer(handler)
	defer other.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	_, otherPort, _ := net.SplitHostPort(other.Listener.Addr().String())

	f := newFixture(t)
	f.res.setIPs("lab.test", []string{"127.0.0.1"})
	a := f.add(t, "http://lab.test:"+port+"/app", KindURL, EnvLab)
	f.res.setTXT("lab.test", a.ProofRecord())
	if _, err := f.reg.Verify(ctx, a.ID, MethodDNS); err != nil {
		t.Fatal(err)
	}
	d, err := f.reg.ScopeCheck(ctx, "http://lab.test:"+port+"/app")
	if err != nil {
		t.Fatal(err)
	}
	if d.AllowedPort() == 0 {
		t.Fatal("a web address with a port must pin that port")
	}
	client := d.HTTPClient(5 * time.Second)
	resp, err := client.Get("http://lab.test:" + port + "/app/ok")
	if err != nil {
		t.Fatalf("in-scope request: %v", err)
	}
	resp.Body.Close()

	for _, u := range []string{
		"http://lab.test:" + port + "/app/../admin",
		"http://lab.test:" + port + "/app/%2e%2e/admin",
		"http://lab.test:" + otherPort + "/app",
		"http://127.0.0.1:" + otherPort + "/app",
	} {
		before := hits.Load()
		resp, err := client.Get(u)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s: expected refusal", u)
		}
		if _, ok := AsRefusal(err); !ok {
			t.Fatalf("%s: expected a scope refusal, got %v", u, err)
		}
		if hits.Load() != before {
			t.Fatalf("%s: out-of-scope request reached a server", u)
		}
	}
	// A raw dial to another port of the same host is refused as well.
	if c, err := d.DialContext(ctx, "tcp", "lab.test:"+otherPort); err == nil {
		c.Close()
		t.Fatal("dial to another port allowed")
	}
}

func TestDecisionAllowedPort(t *testing.T) {
	tests := []struct {
		a    Asset
		want int
	}{
		{Asset{Kind: KindDomain, Host: "example.com"}, 0},
		{Asset{Kind: KindHost, Host: "example.com"}, 0},
		{Asset{Kind: KindHost, Host: "example.com", Port: 8443}, 8443},
		{Asset{Kind: KindURL, Host: "example.com", Scheme: "https", Path: "/app"}, 443},
		{Asset{Kind: KindURL, Host: "example.com", Scheme: "http", Port: 8080}, 8080},
		{Asset{Kind: KindDB, Host: "db.example.com", Scheme: "postgres"}, 0},
		{Asset{Kind: KindDB, Host: "db.example.com", Scheme: "postgres", Port: 5432}, 5432},
	}
	for _, tc := range tests {
		d := &Decision{Asset: tc.a}
		if got := d.AllowedPort(); got != tc.want {
			t.Errorf("%+v: got %d, want %d", tc.a, got, tc.want)
		}
	}
}

// A domain proven with a website file must stay proven when rechecked; the
// recheck uses the same method instead of DNS only.
func TestREQ_ENT011_RecheckUsesTheOriginalProofMethod(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.res.setIPs("example.org", []string{"203.0.114.41"})
	a := f.add(t, "example.org", KindDomain, EnvStaging)
	f.fet.files["https://example.org/.well-known/kestiro-verify.txt"] = a.ProofRecord()
	if _, err := f.reg.Verify(ctx, a.ID, MethodFile); err != nil {
		t.Fatal(err)
	}
	d, err := f.reg.ScopeCheck(ctx, "example.org", WithRecheck())
	if err != nil {
		t.Fatalf("recheck of a file-proven domain refused: %v", err)
	}
	if d.Asset.ProofMethod != ProofFile {
		t.Fatalf("proof method after recheck = %s", d.Asset.ProofMethod)
	}
	// Removing the file still blocks testing.
	delete(f.fet.files, "https://example.org/.well-known/kestiro-verify.txt")
	_, err = f.reg.ScopeCheck(ctx, "example.org", WithRecheck())
	wantRefusal(t, err, ReasonProofMissing)
}

// A more specific registration decides the environment. A broader asset with
// a looser environment cannot be used to skip the production confirmation.
func TestREQ_DSK003_SpecificEnvironmentWins(t *testing.T) {
	for _, verifyHost := range []bool{true, false} {
		name := "production host verified"
		if !verifyHost {
			name = "production host not verified"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			f.res.setIPs("api.example.com", []string{"203.0.114.80"})
			f.res.setIPs("dev.example.com", []string{"203.0.114.81"})
			dom := f.add(t, "example.com", KindDomain, EnvStaging)
			f.verifyDNS(t, dom)
			host := f.add(t, "api.example.com", KindHost, EnvProduction)
			if verifyHost {
				f.verifyDNS(t, host)
			}

			// When the host itself is not verified the first refusal names
			// that; either way the staging run is blocked.
			_, err := f.reg.ScopeCheck(ctx, "api.example.com", WithEnv(EnvStaging))
			if verifyHost {
				wantRefusal(t, err, ReasonEnvMismatch)
			} else if core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("staging run on a production host allowed: %v", err)
			}
			_, err = f.reg.ScopeCheck(ctx, "https://api.example.com/v1")
			if verifyHost {
				wantRefusal(t, err, ReasonProductionConfirm)
			} else if core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("unconfirmed production run allowed: %v", err)
			}
			d, err := f.reg.ScopeCheck(ctx, "api.example.com", WithProductionConfirmed())
			if err != nil {
				t.Fatal(err)
			}
			if d.Env != EnvProduction || !d.NonDestructiveOnly || d.DestructiveAllowed {
				t.Fatalf("decision must be production and non-destructive: %+v", d)
			}
			// Other sub-domains keep the domain's staging environment.
			d, err = f.reg.ScopeCheck(ctx, "dev.example.com", WithEnv(EnvStaging))
			if err != nil {
				t.Fatal(err)
			}
			if d.Env != EnvStaging || d.NonDestructiveOnly {
				t.Fatalf("dev.example.com: %+v", d)
			}
		})
	}
}

// Passwords typed into a target never reach the refusal or the history.
func TestScopeCheckMasksCredentials(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, target := range []string{"admin:hunter2secret@example.com", "https://admin:hunter2secret@example.com/x y"} {
		_, err := f.reg.ScopeCheck(ctx, target)
		r, ok := AsRefusal(err)
		if !ok {
			t.Fatalf("%s: expected refusal, got %v", target, err)
		}
		if strings.Contains(r.Msg, "hunter2secret") || strings.Contains(r.Target, "hunter2secret") {
			t.Fatalf("refusal repeats the password: %+v", r)
		}
	}
	evs, err := f.reg.Events(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if strings.Contains(e.Target+e.Detail, "hunter2secret") {
			t.Fatalf("history repeats the password: %+v", e)
		}
	}
}

// Stored times sort as text, so List returns assets in the order added even
// when one was added on a whole second.
func TestListKeepsCreationOrder(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.now = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	first := f.add(t, "a.example.com", KindHost, EnvStaging)
	f.now = f.now.Add(100 * time.Millisecond)
	second := f.add(t, "b.example.com", KindHost, EnvStaging)
	list, err := f.reg.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].ID != first.ID || list[1].ID != second.ID {
		t.Fatalf("order: %v", []string{list[0].Value, list[1].Value})
	}
}

// The value every message tells the user to type must find its asset, even
// when a web address or a host with a port shares the same host name.
func TestGetPrefersExactValue(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	dom := f.add(t, "example.com", KindDomain, EnvStaging)
	u := f.add(t, "https://example.com/app", KindURL, EnvStaging)
	h := f.add(t, "example.com:8443", KindHost, EnvStaging)
	tests := []struct {
		ref  string
		want string
	}{
		{"example.com", dom.ID},
		{"EXAMPLE.com", dom.ID},
		{"https://example.com/app", u.ID},
		{"example.com:8443", h.ID},
		{u.ID, u.ID},
	}
	for _, tc := range tests {
		got, err := f.reg.Get(ctx, tc.ref)
		if err != nil {
			t.Fatalf("Get(%q): %v", tc.ref, err)
		}
		if got.ID != tc.want {
			t.Fatalf("Get(%q) = %s (%s), want %s", tc.ref, got.ID, got.Value, tc.want)
		}
	}
	// Verify and remove by the domain's own name work too.
	f.res.setTXT("example.com", dom.ProofRecord())
	if _, err := f.reg.Verify(ctx, "example.com", MethodDNS); err != nil {
		t.Fatalf("verify by value: %v", err)
	}
	if a, err := f.reg.Remove(ctx, "example.com"); err != nil || a.ID != dom.ID {
		t.Fatalf("remove by value: %v %v", a.ID, err)
	}
}

// An AI agent (or store, or database) registered with a path keeps the
// pinned HTTP client inside that path, as the scope check does.
func TestREQ_SEC004_ClientKeepsAgentPath(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	f := newFixture(t)
	f.res.setIPs("agent.test", []string{"127.0.0.1"})
	a := f.add(t, "http://agent.test:"+port+"/mcp", KindAgent, EnvLab)
	f.res.setTXT("agent.test", a.ProofRecord())
	if _, err := f.reg.Verify(ctx, a.ID, MethodDNS); err != nil {
		t.Fatal(err)
	}
	if _, err := f.reg.ScopeCheck(ctx, "http://agent.test:"+port+"/admin"); err == nil {
		t.Fatal("scope check allowed a path outside the agent")
	}
	d, err := f.reg.ScopeCheck(ctx, "http://agent.test:"+port+"/mcp")
	if err != nil {
		t.Fatal(err)
	}
	client := d.HTTPClient(5 * time.Second)
	resp, err := client.Get("http://agent.test:" + port + "/mcp/tools")
	if err != nil {
		t.Fatalf("in-scope request: %v", err)
	}
	resp.Body.Close()
	before := hits.Load()
	resp, err = client.Get("http://agent.test:" + port + "/admin")
	if err == nil {
		resp.Body.Close()
		t.Fatal("request outside the agent path allowed")
	}
	if _, ok := AsRefusal(err); !ok {
		t.Fatalf("expected a scope refusal, got %v", err)
	}
	if hits.Load() != before {
		t.Fatal("out-of-scope request reached the server")
	}
}

// Destructive checks need a local lab: every address loopback, private or
// link-local. A lab label on a public address, or a mixed answer, gets
// standard checks only (GAP-083).
func TestREQ_SEC003_DestructiveOnlyForLocalAddresses(t *testing.T) {
	tests := []struct {
		name        string
		ips         []string
		destructive bool
	}{
		{"loopback", []string{"127.0.0.1"}, true},
		{"private", []string{"10.1.2.3", "192.168.1.9"}, true},
		{"public", []string{"203.0.114.90"}, false},
		{"public and private", []string{"203.0.114.90", "10.1.2.3"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			f.res.setIPs("box.example.com", tc.ips)
			a := f.add(t, "box.example.com", KindHost, EnvLab)
			f.verifyDNS(t, a)
			d, err := f.reg.ScopeCheck(ctx, "box.example.com")
			if err != nil {
				t.Fatal(err)
			}
			if d.DestructiveAllowed != tc.destructive || d.LocalLab != tc.destructive {
				t.Fatalf("destructive=%v local=%v, want %v", d.DestructiveAllowed, d.LocalLab, tc.destructive)
			}
			if d.NonDestructiveOnly {
				t.Fatal("a lab is never production")
			}
		})
	}
}

// The add commands that refusals suggest must work as typed: name:port is a
// host, and a bare lab name is a host that a website file can prove.
func TestAddAcceptsSuggestedForms(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	tests := []struct {
		target string
		env    Env
		kind   Kind
	}{
		{"example.com:8443", EnvStaging, KindHost},
		{"lab.test:3000", EnvLab, KindHost},
		{"localhost", EnvLab, KindHost},
		{"example.org", EnvStaging, KindDomain},
	}
	for _, tc := range tests {
		a, err := f.reg.Add(ctx, AddRequest{Target: tc.target, Env: tc.env})
		if err != nil {
			t.Fatalf("add %s: %v", tc.target, err)
		}
		if a.Kind != tc.kind {
			t.Fatalf("add %s: kind %s, want %s", tc.target, a.Kind, tc.kind)
		}
	}
	// The scope check's own suggestion for an unregistered lab address.
	f.res.setIPs("dev.test", []string{"127.0.0.1"})
	_, err := f.reg.ScopeCheck(ctx, "dev.test:5173")
	r, ok := AsRefusal(err)
	if !ok || !strings.Contains(r.Msg, "kestiro assets add dev.test:5173") {
		t.Fatalf("unexpected refusal: %v", err)
	}
	if _, err := f.reg.Add(ctx, AddRequest{Target: "dev.test:5173", Env: EnvLab}); err != nil {
		t.Fatalf("suggested add failed: %v", err)
	}

	// A bare lab name is proven with a website file under auto.
	f.res.setIPs("localhost", []string{"127.0.0.1"})
	lab, err := f.reg.Get(ctx, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	f.fet.files["http://localhost/.well-known/kestiro-verify.txt"] = lab.ProofRecord()
	if _, err := f.reg.Verify(ctx, "localhost", MethodAuto); err != nil {
		t.Fatalf("verify lab by file: %v", err)
	}
	d, err := f.reg.ScopeCheck(ctx, "http://localhost/app", WithEnv(EnvLab))
	if err != nil {
		t.Fatal(err)
	}
	if !d.DestructiveAllowed {
		t.Fatalf("local lab decision: %+v", d)
	}
}
