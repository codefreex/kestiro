// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// Seeded values. They are fake and only shaped like real ones.
var seededSecrets = []string{
	"AKIAIOSFODNN7EXAMPLE",
	"sk-ant-api03-" + strings.Repeat("Xy7z", 8),
	"ghp_" + strings.Repeat("a1B2", 9),
	"jane.doe@example.org",
	"10.20.30.40",
	"hunter22hunter",
	"Sup3rS3cret!",
	"billing-db.corp.acme-internal.net",
	"Project Nightjar",
	"4242 4242 4242 4242",
}

const seededPrompt = `Please review this config:
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
ANTHROPIC = sk-ant-api03-Xy7zXy7zXy7zXy7zXy7zXy7zXy7zXy7z
token: ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2
owner: jane.doe@example.org
server 10.20.30.40 connects to billing-db.corp.acme-internal.net
password = "hunter22hunter"
db: postgres://app:Sup3rS3cret!@billing-db.corp.acme-internal.net:5432/shop
This belongs to Project Nightjar. Card on file 4242 4242 4242 4242.`

// TestREQ_INT004_RouterRedactsEveryProviderRequest sends seeded secrets
// through every provider adapter, records the raw HTTP traffic at the fake
// provider, and checks that no seeded value was sent while the answer is
// restored locally.
func TestREQ_INT004_RouterRedactsEveryProviderRequest(t *testing.T) {
	for _, pc := range providerCases() {
		t.Run(pc.id(), func(t *testing.T) {
			f := newFake(t, pc.fakeKind)
			cfg := pc.config(f.baseURL())
			cfg.Redaction = config.Redaction{HostSuffixes: []string{"corp.acme-internal.net"}, Terms: []string{"Project Nightjar"}}
			r, _ := newTestRouter(t, cfg, pc.keys(), testLedger(t, budget.Limits{}))
			req := userReq(seededPrompt)
			req.System = "Context for jane.doe@example.org at 10.20.30.40"
			req.Messages = append([]Message{{Role: RoleUser, Content: "earlier: AKIAIOSFODNN7EXAMPLE"}, {Role: RoleAssistant, Content: "noted"}}, req.Messages...)
			res, err := r.Complete(context.Background(), req)
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			for _, rq := range f.requests() {
				if leak := containsAny(rq.Body, seededSecrets...); leak != "" {
					t.Errorf("seeded value %q appeared in the request body sent to the provider", leak)
				}
				if leak := containsAny([]byte(rq.Path+"?"+rq.Query), seededSecrets...); leak != "" {
					t.Errorf("seeded value %q appeared in the request URL", leak)
				}
				for name, vals := range rq.Header {
					for _, v := range vals {
						if leak := containsAny([]byte(v), seededSecrets...); leak != "" {
							t.Errorf("seeded value %q appeared in header %s", leak, name)
						}
					}
				}
				if !strings.Contains(string(rq.Body), "«KST_") {
					t.Error("request body has no placeholders; redaction did not run")
				}
			}
			// The fake echoes the redacted prompt; the router must restore it locally.
			if res.Text != "Seen: "+seededPrompt {
				t.Errorf("answer was not restored:\n%s", res.Text)
			}
			if res.Redactions < len(seededSecrets)-1 {
				t.Errorf("redactions = %d, want at least %d", res.Redactions, len(seededSecrets)-1)
			}
		})
	}
}

func TestLeakGuardIgnoresPlaceholdersOnly(t *testing.T) {
	cases := []struct {
		in   string
		leak bool
	}{
		{`password = «KST_PASSWORD_1»`, false},
		{`db: postgres://app:«KST_CONNECTION_URL_1»@db/shop`, false},
		{`see «KST_EMAIL_1» and «KST_HOST_2»`, false},
		{`raw jane.doe@example.org`, true},
		{`AKIAIOSFODNN7EXAMPLE`, true},
	}
	for _, c := range cases {
		if got := leaked(c.in); got != c.leak {
			t.Errorf("leaked(%q) = %v, want %v", c.in, got, c.leak)
		}
	}
}

func TestUserTermsNeverBreakPlaceholders(t *testing.T) {
	p := newPrivacy(compileMasks(config.Redaction{Terms: []string{"EMAIL", "kst"}}))
	in := "mail jane.doe@example.org about EMAIL rules and kst"
	out := p.Redact(in)
	if strings.Contains(out, "jane.doe") || strings.Contains(out, "EMAIL rules") {
		t.Fatalf("not hidden: %s", out)
	}
	if got := p.Restore(out); got != in {
		t.Fatalf("restore = %q, want %q", got, in)
	}
}

// TestREQ_INT003_RouterStopsAtBudgetKeepsPartial runs a three-step job whose
// budget covers only two calls. The third call is refused before anything is
// sent, the first two results are kept, and the exit code is 4 (partial).
func TestREQ_INT003_RouterStopsAtBudgetKeepsPartial(t *testing.T) {
	f := newFake(t, config.KindAnthropic)
	f.outTokens = 400
	cfg := config.Defaults()
	cfg.Model.Default = "anthropic:m"
	cfg.Providers = map[string]config.Provider{"anthropic": {BaseURL: f.baseURL()}}
	cfg.Prices = map[string]config.Price{"anthropic:m": {InputPerMTok: 3, OutputPerMTok: 15}}
	// Each call costs $0.0063 (100 in, 400 out); each reservation is about
	// $0.0150 (1000 tokens of answer allowed). $0.025 fits two calls only.
	ledger := testLedger(t, budget.Limits{PerJobUSD: 0.025})
	r, _ := newTestRouter(t, cfg, mapKeys{"anthropic": testKey}, ledger)
	scope := budget.Scope{JobID: "job_partial"}
	steps := []string{"file a.go", "file b.go", "file c.go"}
	part, err := budget.Run(context.Background(), steps, func(ctx context.Context, s string) (string, error) {
		req := userReq(s)
		req.Scope = scope
		res, err := r.Complete(ctx, req)
		if err != nil {
			return "", err
		}
		return res.Text, nil
	})
	if err == nil {
		t.Fatal("expected a budget stop")
	}
	if !budget.IsExceeded(err) || core.CodeOf(err) != core.ExitPartial {
		t.Fatalf("err = %v (code %d), want budget stop with exit 4", err, core.CodeOf(err))
	}
	if len(part.Done) != 2 || part.Done[0] != "Seen: file a.go" || part.Done[1] != "Seen: file b.go" || part.Skipped != 1 {
		t.Errorf("partial = %+v", part)
	}
	if n := len(f.requests()); n != 2 {
		t.Errorf("provider saw %d requests, want 2 (the third must not be sent)", n)
	}
	st, _ := ledger.Status(context.Background(), scope)
	if len(st) != 1 || st[0].SpentUSD > 0.025 {
		t.Errorf("status = %+v; spend must stay within the cap", st)
	}
	if !strings.Contains(err.Error(), "Results so far are kept") {
		t.Errorf("message = %q", err.Error())
	}
}

// TestREQ_INT003_PlanBeforeSpend checks --plan style estimates spend nothing.
func TestREQ_INT003_PlanBeforeSpend(t *testing.T) {
	f := newFake(t, config.KindAnthropic)
	cfg := config.Defaults()
	cfg.Model.Default = "anthropic:m"
	// A non-local address: planning must not contact it at all.
	cfg.Providers = map[string]config.Provider{"anthropic": {BaseURL: "https://api.anthropic.invalid"}}
	ledger := testLedger(t, budget.Limits{PerJobUSD: 1})
	r, _ := newTestRouter(t, cfg, mapKeys{"anthropic": testKey}, ledger)
	req := userReq(strings.Repeat("code ", 4000))
	req.Scope = budget.Scope{JobID: "job_plan"}
	plan, err := r.Plan(context.Background(), req, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.requests()) != 0 {
		t.Fatal("planning sent a request")
	}
	if plan.LowUSD <= 0 || plan.HighUSD <= plan.LowUSD {
		t.Errorf("plan range = %v..%v", plan.LowUSD, plan.HighUSD)
	}
	// No price set for anthropic:m, so the cautious price is used and noted.
	if len(plan.Notes) == 0 || !strings.Contains(plan.Notes[0], "No price is set") {
		t.Errorf("notes = %v", plan.Notes)
	}
	if plan.RemainingUSD != 1 {
		t.Errorf("remaining = %v, want 1", plan.RemainingUSD)
	}
}
