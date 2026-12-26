// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// TestRedirectsAreNeverFollowed: Go keeps custom headers such as x-api-key
// and x-goog-api-key on a cross-host redirect, and a 307 re-sends the body.
// A redirecting endpoint must never pass the key or the prompt on.
func TestRedirectsAreNeverFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		if r.Header.Get("x-api-key") != "" || r.Header.Get("x-goog-api-key") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("key forwarded to another server on %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	for _, kind := range []string{config.KindAnthropic, config.KindGemini, config.KindOpenAI, config.KindCompat} {
		for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL+r.URL.Path, status)
			}))
			cfg := config.Defaults()
			cfg.Model.Default = "p:m"
			cfg.Model.MaxAttempts = 1
			base := redir.URL + "/v1"
			cfg.Providers = map[string]config.Provider{"p": {Kind: kind, BaseURL: base}}
			r, _ := newTestRouter(t, cfg, mapKeys{"p": testKey}, nil)
			_, err := r.Complete(context.Background(), userReq("secret plans"))
			re, ok := AsError(err)
			if !ok || re.Kind != KindBadResponse || !strings.Contains(err.Error(), "redirect") {
				t.Errorf("%s HTTP %d: err = %v, want a clear redirect error", kind, status, err)
			}
			if _, err := r.Ping(context.Background(), "p"); err == nil {
				t.Errorf("%s HTTP %d: ping followed a redirect", kind, status)
			}
			redir.Close()
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the other server received %d requests", n)
	}
}

// TestCallerClientStillRefusesRedirects: a caller-supplied client without
// CheckRedirect gets the same protection, without being modified.
func TestCallerClientStillRefusesRedirects(t *testing.T) {
	hc := &http.Client{}
	c := safeClient(hc)
	if c.CheckRedirect == nil || hc.CheckRedirect != nil {
		t.Fatalf("safeClient must copy and protect the client (copy %v, original %v)", c.CheckRedirect != nil, hc.CheckRedirect != nil)
	}
}

// TestGeminiAliasSharesTheGoogleKey: kestiro models connect gemini stores
// the key under google, and either name finds it.
func TestGeminiAliasSharesTheGoogleKey(t *testing.T) {
	for _, name := range []string{"google", "gemini"} {
		f := newFake(t, config.KindGemini)
		cfg := config.Defaults()
		cfg.Model.Default = name + ":gemini-test"
		cfg.Providers = map[string]config.Provider{name: {BaseURL: f.baseURL()}}
		r, _ := newTestRouter(t, cfg, mapKeys{"google": testKey}, nil)
		if _, err := r.Complete(context.Background(), userReq("hi")); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := f.requests()[0].Header.Get("x-goog-api-key"); got != testKey {
			t.Errorf("%s: x-goog-api-key = %q", name, got)
		}
		if _, err := r.Ping(context.Background(), name); err != nil {
			t.Errorf("%s ping: %v", name, err)
		}
	}
	if KeyName("gemini") != "google" || KeyName("openai") != "openai" {
		t.Error("KeyName mapping is wrong")
	}
}

// TestInternalHostsHiddenWithoutConfig: host names on private-network
// domains (.internal, .corp, .lan, ...) are hidden even with no
// redaction.host_suffixes, while dotted code names are left alone.
func TestInternalHostsHiddenWithoutConfig(t *testing.T) {
	cases := []struct {
		in        string
		hidden    []string
		untouched []string
	}{
		{"connect to db-1.prod.internal:5432 now", []string{"db-1.prod.internal"}, nil},
		{"ldap at dc01.acme.corp.", []string{"dc01.acme.corp"}, nil},
		{"printer.home.arpa and nas.lan", []string{"printer.home.arpa", "nas.lan"}, nil},
		{"import jdk.internal.misc.Unsafe", nil, []string{"jdk.internal.misc.Unsafe"}},
		{"the internal API", nil, []string{"internal API"}},
		{"see example.com", nil, []string{"example.com"}},
	}
	for _, c := range cases {
		p := newPrivacy(compileMasks(config.Redaction{}))
		out := p.Redact(c.in)
		for _, h := range c.hidden {
			if strings.Contains(out, h) {
				t.Errorf("%q: %s not hidden: %s", c.in, h, out)
			}
		}
		for _, u := range c.untouched {
			if !strings.Contains(out, u) {
				t.Errorf("%q: %s should be left alone: %s", c.in, u, out)
			}
		}
		if got := p.Restore(out); got != c.in {
			t.Errorf("restore = %q, want %q", got, c.in)
		}
	}
}

// TestInternalHostNeverReachesProvider runs an internal host through a real
// adapter with no redaction settings at all.
func TestInternalHostNeverReachesProvider(t *testing.T) {
	f := newFake(t, config.KindAnthropic)
	cfg := config.Defaults()
	cfg.Model.Default = "anthropic:m"
	cfg.Providers = map[string]config.Provider{"anthropic": {BaseURL: f.baseURL()}}
	r, _ := newTestRouter(t, cfg, mapKeys{"anthropic": testKey}, nil)
	const prompt = "why does billing.svc.internal time out?"
	res, err := r.Complete(context.Background(), userReq(prompt))
	if err != nil {
		t.Fatal(err)
	}
	if b := f.requests()[0].Body; strings.Contains(string(b), "billing.svc.internal") {
		t.Errorf("internal host sent to the provider: %s", b)
	}
	if res.Text != "Seen: "+prompt {
		t.Errorf("answer not restored: %q", res.Text)
	}
}

// TestVerifierIndependenceLabel: a verify or judge answer from the same
// provider (or model) as the default is labelled less independent.
func TestVerifierIndependenceLabel(t *testing.T) {
	f := newFake(t, "chat")
	g := newFake(t, "chat")
	cfg := config.Defaults()
	cfg.Model.Default = "ollama:worker"
	cfg.Providers = map[string]config.Provider{
		"ollama": {BaseURL: f.baseURL()},
		"other":  {Kind: config.KindCompat, BaseURL: g.baseURL()},
	}
	cases := []struct {
		task, verifier, want string
	}{
		{"verify", "", SameModel},
		{"judge", "ollama:checker", SameProvider},
		{"verify", "other:checker", ""},
		{"review", "", ""},
	}
	for _, c := range cases {
		cfg.Model.Verifier = c.verifier
		r, _ := newTestRouter(t, cfg, mapKeys{}, nil)
		req := userReq("check")
		req.Task = c.task
		res, err := r.Complete(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if res.Independence != c.want {
			t.Errorf("task %s verifier %q: independence = %q, want %q", c.task, c.verifier, res.Independence, c.want)
		}
	}
}

// TestPlanThatFitsIsNeverRefused: when --plan says the job fits, the first
// call must not then be refused. The plan's high end and the router's
// reservation used different input margins (1.2 and 1.3), so a budget equal
// to the plan's high estimate refused the very call the plan promised.
func TestPlanThatFitsIsNeverRefused(t *testing.T) {
	f := newFake(t, config.KindAnthropic)
	cfg := config.Defaults()
	cfg.Model.Default = "anthropic:m"
	cfg.Providers = map[string]config.Provider{"anthropic": {BaseURL: f.baseURL()}}
	cfg.Prices = map[string]config.Price{"anthropic:m": {InputPerMTok: 3, OutputPerMTok: 15}}
	req := userReq(strings.Repeat("func a() {}\n", 2000))
	req.Scope = budget.Scope{JobID: "job_fit"}

	planner, _ := newTestRouter(t, cfg, mapKeys{"anthropic": testKey}, nil)
	free, err := planner.Plan(context.Background(), req, 1)
	if err != nil {
		t.Fatal(err)
	}
	ledger := testLedger(t, budget.Limits{PerJobUSD: free.HighUSD})
	r, _ := newTestRouter(t, cfg, mapKeys{"anthropic": testKey}, ledger)
	plan, err := r.Plan(context.Background(), req, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Fits {
		t.Fatalf("plan with a budget equal to its own high estimate should fit: %+v", plan)
	}
	if _, err := r.Complete(context.Background(), req); err != nil {
		t.Fatalf("the plan said it fits, but the call was refused: %v", err)
	}
}

// roundTripFunc is an http.RoundTripper for tests that must not open sockets.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestKeyNeverSentOverPlainHTTP: a key is never sent to a plain http://
// address that is not on this machine, unless the user marks the server as
// on their own network (allow_http or local). Keyless servers are fine.
func TestKeyNeverSentOverPlainHTTP(t *testing.T) {
	cases := []struct {
		name     string
		prov     config.Provider
		keys     mapKeys
		wantSent bool
	}{
		{"http with key is refused", config.Provider{Kind: config.KindCompat, BaseURL: "http://models.example.test/v1"}, mapKeys{"p": testKey}, false},
		{"anthropic over http is refused", config.Provider{Kind: config.KindAnthropic, BaseURL: "http://proxy.example.test"}, mapKeys{"p": testKey}, false},
		{"allow_http opts in", config.Provider{Kind: config.KindCompat, BaseURL: "http://10.0.0.5:8000/v1", AllowHTTP: true}, mapKeys{"p": testKey}, true},
		{"local opts in", config.Provider{Kind: config.KindCompat, BaseURL: "http://10.0.0.5:8000/v1", Local: true}, mapKeys{"p": testKey}, true},
		{"https is fine", config.Provider{Kind: config.KindCompat, BaseURL: "https://models.example.test/v1"}, mapKeys{"p": testKey}, true},
		{"keyless http is fine", config.Provider{Kind: config.KindCompat, BaseURL: "http://10.0.0.5:11434/v1", NoKey: true}, mapKeys{}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var sent []*http.Request
			hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				sent = append(sent, r)
				body := successBody(c.prov.Kind, "ok", 1)
				if r.Method == http.MethodGet {
					body = `{"data":[]}`
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})}
			cfg := config.Defaults()
			cfg.Model.Default = "p:m"
			cfg.Providers = map[string]config.Provider{"p": c.prov}
			r, err := New(Options{Config: cfg, Keys: c.keys, HTTPClient: hc, Sleep: (&sleepRecorder{}).sleep})
			if err != nil {
				t.Fatal(err)
			}
			_, cerr := r.Complete(context.Background(), userReq("hello"))
			_, perr := r.Ping(context.Background(), "p")
			if c.wantSent {
				if cerr != nil || perr != nil || len(sent) != 2 {
					t.Fatalf("complete err %v, ping err %v, sent %d; want both sent", cerr, perr, len(sent))
				}
				return
			}
			if len(sent) != 0 {
				t.Fatalf("%d requests left the machine carrying the key over plain http", len(sent))
			}
			for _, err := range []error{cerr, perr} {
				re, ok := AsError(err)
				if !ok || re.Kind != KindInsecure || !strings.Contains(err.Error(), "allow_http") {
					t.Errorf("err = %v, want a clear plain-http refusal", err)
				}
			}
			if core.CodeOf(cerr) != core.ExitRefused {
				t.Errorf("exit code = %d, want %d (refused by a safety rule)", core.CodeOf(cerr), core.ExitRefused)
			}
		})
	}
}

// TestEchoedKeyIsScrubbedFromErrors: a server that echoes a rejected key
// with no known prefix must not get it onto the screen or into logs.
func TestEchoedKeyIsScrubbedFromErrors(t *testing.T) {
	const plainKey = "q7Rk2LmN9pXv4TzW8sYb1HcJ6dFgA3eU"
	body := `{"message":"Unauthorized: key ` + plainKey + ` is not valid"}`
	f := newFake(t, "chat", scripted{Status: 401, Body: body}, scripted{Status: 401, Body: body})
	cfg := config.Defaults()
	cfg.Model.Default = "mistral:m"
	cfg.Providers = map[string]config.Provider{"mistral": {BaseURL: f.baseURL()}}
	r, _ := newTestRouter(t, cfg, mapKeys{"mistral": plainKey}, nil)
	_, cerr := r.Complete(context.Background(), userReq("hi"))
	_, perr := r.Ping(context.Background(), "mistral")
	for name, err := range map[string]error{"complete": cerr, "ping": perr} {
		if err == nil {
			t.Fatalf("%s: expected an auth error", name)
		}
		if strings.Contains(err.Error(), plainKey) {
			t.Errorf("%s: the key appears in the error: %v", name, err)
		}
		if re, ok := AsError(err); !ok || re.Kind != KindAuth {
			t.Errorf("%s: err = %v, want an auth error", name, err)
		}
	}
}

// TestPriceUnderEitherGoogleName: gemini and google are one provider, so a
// price set under either name applies to both.
func TestPriceUnderEitherGoogleName(t *testing.T) {
	cfg := config.Defaults()
	cfg.Prices = map[string]config.Price{"google:gemini-x": {InputPerMTok: 1, OutputPerMTok: 2}, "gemini:*": {InputPerMTok: 5, OutputPerMTok: 6}}
	r, _ := newTestRouter(t, cfg, mapKeys{}, nil)
	cases := []struct {
		ref   string
		in    float64
		known bool
	}{
		{"gemini:gemini-x", 1, true},
		{"google:gemini-x", 1, true},
		{"google:other", 5, true},
		{"anthropic:m", cfg.Budget.UnknownPrice.InputPerMTok, false},
	}
	for _, c := range cases {
		ref, _ := ParseRef(c.ref)
		p, err := r.PriceOf(ref)
		if err != nil {
			t.Fatal(err)
		}
		if p.Known != c.known || p.InputPerMTok != c.in {
			t.Errorf("%s: price = %+v, want input %v known %v", c.ref, p, c.in, c.known)
		}
	}
}
