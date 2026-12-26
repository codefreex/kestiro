// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/router/config"
)

const cloudToken = "kss_test_cloud_session_value"

// fakeCloud is Kestiro Cloud's AI credits endpoint for one organization.
type fakeCloud struct {
	srv     *httptest.Server
	mu      sync.Mutex
	bodies  []map[string]any
	auths   []string
	credits bool // false: answer 402 out of credits
}

func newFakeCloud(t *testing.T) *fakeCloud {
	f := &fakeCloud{credits: true}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.auths = append(f.auths, r.Header.Get("Authorization"))
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+cloudToken {
			w.WriteHeader(401)
			io.WriteString(w, `{"code":"unauthorized","detail":"Sign in again."}`)
			return
		}
		switch r.URL.Path {
		case "/api/v1/orgs/o1/ai/routes":
			io.WriteString(w, `{"currency":"USD","tasks":[{"task":"review","chain":["anthropic/claude-sonnet-4.5"],"source":"global"},
{"task":"verify","chain":["openai/gpt-5"],"source":"global"},{"task":"plan","chain":[],"problem":"No model is set"}]}`)
		case "/api/v1/orgs/o1/ai/v1/chat/completions":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			f.bodies = append(f.bodies, body)
			ok := f.credits
			f.mu.Unlock()
			if !ok {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(402)
				io.WriteString(w, `{"type":"https://kestiro.io/problems/ai-credits-exhausted","code":"ai_credits_exhausted","status":402,"detail":"Your organization does not have enough AI credits for this request."}`)
				return
			}
			if stream, _ := body["stream"].(bool); stream {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Kestiro-Price-Micros", "13125")
				w.Header().Set("Kestiro-Currency", "USD")
				w.Header().Set("Kestiro-Model", "anthropic/claude-sonnet-4.5")
				io.WriteString(w, "data: {\"model\":\"anthropic/claude-sonnet-4.5\",\"choices\":[{\"delta\":{\"content\":\"looks \"}}]}\n\n")
				io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"fine\"},\"finish_reason\":\"stop\"}]}\n\n")
				io.WriteString(w, "data: [DONE]\n\n")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"id":"kst-1","object":"chat.completion","model":"anthropic/claude-sonnet-4.5",
"choices":[{"index":0,"message":{"role":"assistant","content":"looks fine"},"finish_reason":"stop"}],
"usage":{"prompt_tokens":1000,"completion_tokens":500,"total_tokens":1500,"cost":0.013125},
"kestiro":{"task":"review","model":"anthropic/claude-sonnet-4.5","price_micros":13125,"currency":"USD","balance_micros":986875}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func kestiroConfig(cloud *fakeCloud) *config.Config {
	cfg := config.Defaults()
	cfg.Providers = map[string]config.Provider{
		"kestiro": {Kind: config.KindCompat, BaseURL: CloudBaseURL(cloud.srv.URL, "o1"), AllowHTTP: true},
	}
	cfg.Model.Routing = RoutingKestiro
	cfg.Model.Default = "anthropic:claude-own"
	return cfg
}

// TestREQ_INT001_KestiroCloudRoutingAndOwnChoices: with Kestiro AI credits
// connected, tasks go to Kestiro Cloud's routes unless the user set a model
// for the task; a task Cloud has no route for uses the user's default.
func TestREQ_INT001_KestiroCloudRoutingAndOwnChoices(t *testing.T) {
	cloud := newFakeCloud(t)
	cfg := kestiroConfig(cloud)
	cfg.Model.Tasks = map[string]string{"fix": "anthropic:my-fixer"}
	routes, err := FetchCloudRoutes(context.Background(), nil, cloud.srv.URL, "o1", cloudToken)
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{Config: cfg, CloudRoutes: routes})
	if err != nil {
		t.Fatal(err)
	}
	for task, want := range map[string]string{
		"review": "kestiro:task:review",  // Cloud route
		"verify": "kestiro:task:verify",  // Cloud route wins over the default (no verifier set)
		"fix":    "anthropic:my-fixer",   // the user's own choice wins
		"plan":   "anthropic:claude-own", // Cloud has no route: the user's default
	} {
		chain, err := r.Chain(task, "")
		if err != nil {
			t.Fatal(err)
		}
		if chain[0].String() != want {
			t.Errorf("%s -> %s, want %s", task, chain[0], want)
		}
	}
	// The user's own verifier is their choice for verify and judge.
	cfg.Model.Verifier = "openai:my-verifier"
	rv, err := New(Options{Config: cfg, CloudRoutes: routes})
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range []string{"verify", "judge"} {
		if c, _ := rv.Chain(task, ""); c[0].String() != "openai:my-verifier" {
			t.Fatalf("%s with own verifier -> %v, want openai:my-verifier", task, c)
		}
	}
	cfg.Model.Verifier = ""
	// Unknown routes (offline): Cloud is still asked; it routes itself.
	r2, _ := New(Options{Config: cfg})
	if c, _ := r2.Chain("plan", ""); c[0].String() != "kestiro:task:plan" {
		t.Fatalf("offline chain = %v", c)
	}
	// Local routing ignores Cloud.
	cfg.Model.Routing = "local"
	r3, _ := New(Options{Config: cfg, CloudRoutes: routes})
	if c, _ := r3.Chain("review", ""); c[0].String() != "anthropic:claude-own" {
		t.Fatalf("local chain = %v", c)
	}
	// A wrong sign-in is reported, not hidden.
	if _, err := FetchCloudRoutes(context.Background(), nil, cloud.srv.URL, "o1", "bad"); err == nil {
		t.Fatal("bad token accepted")
	}
}

// TestREQ_INT003_KestiroCreditsSpendInLedgerAndRedacted: a call paid with
// AI credits uses the Cloud sign-in as its key, is redacted locally first,
// and records Cloud's price in the local budget ledger.
func TestREQ_INT003_KestiroCreditsSpendInLedgerAndRedacted(t *testing.T) {
	cloud := newFakeCloud(t)
	cfg := kestiroConfig(cloud)
	l := testLedger(t, budget.Limits{PerJobUSD: 5})
	keysrc := CloudKeys{Base: mapKeys{}, Token: func() (string, error) { return cloudToken, nil }}
	r, _ := newTestRouter(t, cfg, keysrc, l)
	res, err := r.Complete(context.Background(), userReq("key AKIAIOSFODNN7EXAMPLE here"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Provider != "kestiro" || res.Model != "task:review" || res.ServedModel != "anthropic/claude-sonnet-4.5" {
		t.Fatalf("result = %+v", res)
	}
	if res.CostUSD != 0.013125 || !res.PriceKnown {
		t.Fatalf("cost = %v known=%v", res.CostUSD, res.PriceKnown)
	}
	b, _ := json.Marshal(cloud.bodies)
	if strings.Contains(string(b), "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(string(b), `"model":"task:review"`) {
		t.Fatalf("sent = %s", b)
	}
	if len(cloud.bodies) != 1 || cloud.bodies[0]["stream"] != true {
		t.Fatalf("kestiro provider did not ask Cloud to stream: %s", b)
	}
	if res.Text != "looks fine" {
		t.Fatalf("streamed text = %q", res.Text)
	}
	usage, err := l.UsageSince(context.Background(), time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var total float64
	for _, u := range usage {
		total += u.CostUSD
	}
	if total < 0.0131 || total > 0.0132 {
		t.Fatalf("ledger = %+v", usage)
	}
	// Not signed in: the kestiro provider has no key and says how to fix it.
	r2, _ := newTestRouter(t, cfg, CloudKeys{Base: mapKeys{}}, testLedger(t, budget.Limits{}))
	if _, err := r2.Complete(context.Background(), userReq("x")); err == nil || !strings.Contains(err.Error(), "kestiro cloud login") {
		t.Fatalf("no sign-in error = %v", err)
	}
}

// TestREQ_INT001_KestiroOutOfCreditsFallsBackOnlyWhenSet: out of credits
// (402) is not retried; the user's fallback is used if they set one,
// otherwise the command stops with the reason.
func TestREQ_INT001_KestiroOutOfCreditsFallsBackOnlyWhenSet(t *testing.T) {
	cloud := newFakeCloud(t)
	cloud.credits = false
	cfg := kestiroConfig(cloud)
	keysrc := CloudKeys{Base: mapKeys{"vllm": "x"}, Token: func() (string, error) { return cloudToken, nil }}
	r, _ := newTestRouter(t, cfg, keysrc, testLedger(t, budget.Limits{}))
	_, err := r.Complete(context.Background(), userReq("x"))
	var fe *FailedError
	if !errors.As(err, &fe) || len(fe.Errors) != 1 {
		t.Fatalf("err = %v", err)
	}
	if re, ok := AsError(fe.Errors[0]); !ok || re.Kind != KindQuota {
		t.Fatalf("kind = %v", fe.Errors[0])
	}
	if len(cloud.bodies) != 1 {
		t.Fatalf("402 was retried: %d calls", len(cloud.bodies))
	}
	local := newFake(t, config.KindCompat)
	cfg.Providers["vllm"] = config.Provider{Kind: config.KindCompat, BaseURL: local.baseURL(), NoKey: true}
	cfg.Model.Fallbacks = []string{"vllm:qwen"}
	r2, _ := newTestRouter(t, cfg, keysrc, testLedger(t, budget.Limits{}))
	res, err := r2.Complete(context.Background(), userReq("x"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Provider != "vllm" || !res.FellBack {
		t.Fatalf("fallback = %+v", res)
	}
}

func TestCloudRoutesCache(t *testing.T) {
	p := RoutesCacheFile(t.TempDir())
	if LoadCloudRoutes(p) != nil {
		t.Fatal("missing cache should be nil")
	}
	in := &CloudRoutes{FetchedAt: time.Now().UTC(), Tasks: []CloudRoute{{Task: "review", Chain: []string{"m"}}}}
	if err := SaveCloudRoutes(p, in); err != nil {
		t.Fatal(err)
	}
	out := LoadCloudRoutes(p)
	if out == nil || !out.Has("review") || out.Has("fix") {
		t.Fatalf("cache = %+v", out)
	}
}
