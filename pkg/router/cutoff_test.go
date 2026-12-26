// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// The first body is what a real thinking model sent for a review on
// 24 December 2026: 1,500 tokens of thinking and no answer.
var cutOffBodies = map[string]string{
	"chat":               `{"model":"m","choices":[{"message":{"role":"assistant","content":null,"refusal":null,"reasoning":"**Analyzing**"},"finish_reason":"length","native_finish_reason":"incomplete"}],"usage":{"prompt_tokens":748,"completion_tokens":1500,"completion_tokens_details":{"reasoning_tokens":1500}}}`,
	"openai-responses":   `{"model":"m","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[{"type":"reasoning","summary":[]}],"usage":{"input_tokens":748,"output_tokens":1500}}`,
	config.KindAnthropic: `{"model":"m","content":[{"type":"thinking","thinking":"hm"}],"stop_reason":"max_tokens","usage":{"input_tokens":748,"output_tokens":1500}}`,
	config.KindGemini:    `{"modelVersion":"m","candidates":[{"content":{"role":"model"},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":748,"thoughtsTokenCount":1500}}`,
}

func limitOf(t *testing.T, body []byte) float64 {
	t.Helper()
	b := decodeBody(t, body)
	for _, k := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens"} {
		if v, ok := b[k]; ok {
			return num(v)
		}
	}
	g, _ := b["generationConfig"].(map[string]any)
	return num(g["maxOutputTokens"])
}

func TestREQ_INT001_CutOffAnswerGetsMoreRoom(t *testing.T) {
	for _, pc := range providerCases() {
		t.Run(pc.id(), func(t *testing.T) {
			f := newFake(t, pc.fakeKind, scripted{Body: cutOffBodies[pc.fakeKind]})
			if cutOffBodies[pc.fakeKind] == "" {
				t.Fatalf("no cut-off body for %q", pc.fakeKind)
			}
			l := testLedger(t, budget.Limits{})
			r, sr := newTestRouter(t, pc.config(f.baseURL()), pc.keys(), l)
			req := userReq("review this fix")
			req.MaxTokens = 1500
			res, err := r.Complete(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			reqs := f.requests()
			if len(reqs) != 2 || limitOf(t, reqs[0].Body) != 1500 || limitOf(t, reqs[1].Body) != 8000 {
				t.Fatalf("%d requests, want one with 1500 and one with 8000", len(reqs))
			}
			if res.Text != "Seen: review this fix" || res.FellBack || len(res.Attempts) != 2 || res.Attempts[0].Kind != KindCutOff || res.Attempts[1].Kind != "" {
				t.Errorf("result = %+v", res)
			}
			// Both calls are paid for, so both are counted.
			if res.Usage.InputTokens != 848 || res.Usage.OutputTokens != 1520 {
				t.Errorf("usage = %+v, want both calls", res.Usage)
			}
			if want := (848*3 + 1520*15) / 1e6; math.Abs(res.CostUSD-want) > 1e-9 {
				t.Errorf("cost = %v, want %v", res.CostUSD, want)
			}
			if n := len(sr.delays); n != 0 {
				t.Errorf("waited %d times; the model did answer, so there is nothing to wait for", n)
			}
		})
	}
}

func compat(f *fakeProvider, more ...string) *config.Config {
	cfg := config.Defaults()
	cfg.Model.Default = "ollama:m"
	cfg.Model.Fallbacks = more
	cfg.Providers = map[string]config.Provider{"ollama": {BaseURL: f.baseURL()}}
	return cfg
}

func TestCutOffTwiceTriesTheNextModelAndSaysWhy(t *testing.T) {
	cut := scripted{Body: cutOffBodies["chat"]}
	f := newFake(t, "chat", cut, cut)
	r, _ := newTestRouter(t, compat(f, "ollama:other"), mapKeys{}, nil)
	res, err := r.Complete(context.Background(), userReq("hello"))
	if err != nil || !res.FellBack || res.Model != "other" || len(f.requests()) != 3 {
		t.Fatalf("result %+v, error %v, %d requests", res, err, len(f.requests()))
	}

	f = newFake(t, "chat", cut, cut)
	r, _ = newTestRouter(t, compat(f), mapKeys{}, nil)
	_, err = r.Complete(context.Background(), userReq("hello"))
	if err == nil || !strings.Contains(err.Error(), "used up its answer limit") {
		t.Fatalf("error = %v", err)
	}
	var fe *FailedError
	if !errors.As(err, &fe) || len(fe.Errors) != 1 {
		t.Fatalf("error = %#v", err)
	}

	// A model that refuses the higher limit: the cut-off answer is the reason.
	f = newFake(t, "chat", cut, scripted{Status: 400, Body: `{"error":{"message":"max_tokens is too large"}}`})
	r, _ = newTestRouter(t, compat(f), mapKeys{}, nil)
	if _, err = r.Complete(context.Background(), userReq("hello")); err == nil || !strings.Contains(err.Error(), "used up its answer limit") {
		t.Fatalf("error = %v", err)
	}
}

func TestCutOffTextIsKeptButHalfAJSONAnswerIsNot(t *testing.T) {
	half := `{"model":"m","choices":[{"message":{"content":"{\"approved\": tr"},"finish_reason":"length"}],"usage":{"prompt_tokens":5,"completion_tokens":5}}`
	f := newFake(t, "chat", scripted{Body: half})
	r, _ := newTestRouter(t, compat(f), mapKeys{}, nil)
	res, err := r.Complete(context.Background(), userReq("write a text"))
	if err != nil || len(f.requests()) != 1 || res.StopReason != "length" {
		t.Fatalf("a long text that was cut short must be returned as it is: %+v, %v, %d requests", res, err, len(f.requests()))
	}

	f = newFake(t, "chat", scripted{Body: half})
	r, _ = newTestRouter(t, compat(f), mapKeys{}, nil)
	req := userReq("answer in JSON")
	req.Answer = json.RawMessage(`{"type":"object"}`)
	if res, err = r.Complete(context.Background(), req); err != nil || len(f.requests()) != 2 || res.Text != "Seen: answer in JSON" {
		t.Fatalf("half a JSON answer must be asked for again: %+v, %v, %d requests", res, err, len(f.requests()))
	}
}

func TestRoomier(t *testing.T) {
	for in, want := range map[int]int{16: 8000, 1500: 8000, 4096: 16384, 6000: 24000, 20000: 32000, 64000: 64000} {
		if got := roomier(in); got != want {
			t.Errorf("roomier(%d) = %d, want %d", in, got, want)
		}
	}
}

type answers struct{ body string }

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Request: r, Body: io.NopCloser(strings.NewReader(a.body))}, nil
}

// OpenRouter states what a call cost. Another server's figure is not trusted.
func TestOpenRouterCostIsUsed(t *testing.T) {
	body := `{"model":"m","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"cost":0.0123}}`
	for base, want := range map[string]bool{"https://openrouter.ai/api/v1": true, "https://models.example.com/v1": false} {
		o := &openAIChat{httpBase: httpBase{name: "x", baseURL: base, hc: &http.Client{Transport: answers{body}}}, maxField: "max_tokens"}
		res, err := o.Complete(context.Background(), "", ModelRequest{Model: "m", Messages: []Message{{Role: RoleUser, Content: "hi"}}})
		if err != nil {
			t.Fatal(err)
		}
		if got := res.ReportedCostUSD != nil && *res.ReportedCostUSD == 0.0123; got != want {
			t.Errorf("%s: cost %v", base, res.ReportedCostUSD)
		}
	}
}

// A caller with little money left gets no call that could cost more than that,
// and learns what an answer nobody could use has cost.
func TestREQ_UIP070_ACallNeverCostsMoreThanItMay(t *testing.T) {
	pc := providerCases()[0]
	run := func(maxUSD float64, l *budget.Ledger) (int, error) {
		f := newFake(t, pc.fakeKind, scripted{Body: cutOffBodies[pc.fakeKind]})
		r, _ := newTestRouter(t, pc.config(f.baseURL()), pc.keys(), l)
		req := userReq("review this fix")
		req.MaxTokens, req.MaxUSD = 1500, maxUSD
		_, err := r.Complete(context.Background(), req)
		return len(f.requests()), err
	}
	for _, l := range []*budget.Ledger{nil, testLedger(t, budget.Limits{PerDayUSD: 5})} {
		var limit *LimitError
		n, err := run(0.01, l)
		if n != 0 || !errors.As(err, &limit) || limit.NeededUSD <= 0.0225 || Paid(err) != 0 || core.CodeOf(err) != core.ExitRefused {
			t.Fatalf("%d requests, %v, paid %v", n, err, Paid(err))
		}
		// The first answer is cut off. Asking again with more room could cost
		// more than what is left, so nobody asks.
		want := (748*3 + 1500*15) / 1e6
		limit = nil
		if n, err = run(0.03, l); n != 1 || !errors.As(err, &limit) || math.Abs(Paid(err)-want) > 1e-9 || math.Abs(limit.LimitUSD-(0.03-want)) > 1e-9 {
			t.Fatalf("%d requests, %v, paid %v, want %v", n, err, Paid(err), want)
		}
		if n, err = run(0.3, l); n != 2 || err != nil {
			t.Fatalf("%d requests, %v", n, err)
		}
	}
}
