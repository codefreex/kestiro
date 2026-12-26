// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
)

// timingBackend measures, per call, the time spent in the real tool
// (step 8) and the engine's own decision and result-scan time.
type timingBackend struct {
	*Gateway
	mu       sync.Mutex
	upstream []time.Duration
	engine   []time.Duration
}

func (b *timingBackend) Call(ctx context.Context, req CallRequest, fwd engine.Forward) (Result, error) {
	var up time.Duration
	res, err := b.Gateway.Call(ctx, req, func(ctx context.Context, c *engine.Call) ([]byte, error) {
		start := time.Now()
		out, err := fwd(ctx, c)
		up = time.Since(start)
		return out, err
	})
	steps := res.Decision.Latency
	if res.Result != nil {
		steps += res.Result.Latency
	}
	b.mu.Lock()
	b.upstream = append(b.upstream, up)
	b.engine = append(b.engine, steps)
	b.mu.Unlock()
	return res, err
}

func p95(ds []time.Duration) time.Duration {
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[(len(s)*95+99)/100-1]
}

// TestREQ_GRD001_ProxyLatencyP95 sends 2,000 tool calls through the stdio
// proxy and checks that the latency Kestiro adds (everything except the
// tool's own time: framing, the ten pipeline steps including recording to
// the hash chain, and relaying) stays under 20 ms at p95. 08 A2's budget
// covers steps 1-7 and 9 only; this test also includes recording.
func TestREQ_GRD001_ProxyLatencyP95(t *testing.T) {
	if testing.Short() {
		t.Skip("latency run skipped in -short mode")
	}
	pol := basePolicy + `rules:
  - id: no-bulk-export
    when: { tool: export_all }
    then: deny
  - id: hold-refunds
    when: { tool: refund, args.amount_gt: 10000 }
    then: require_approval
redact: [secrets, card_numbers]
`
	env := newEnv(t, pol, true, Options{})
	tb := &timingBackend{Gateway: env.gw}
	f := &fakeServer{}
	f.setTools(defaultTools()...)
	a, _, _ := startProxy(t, tb, bot, "docs", f)
	a.initialize()
	a.request("tools/list", nil)
	const n = 2000
	totals := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		args := map[string]any{"q": "order status", "n": i}
		start := time.Now()
		r := decodeCall(t, a.call("search_docs", args))
		totals = append(totals, time.Since(start))
		if r.IsError {
			t.Fatalf("call %d refused: %+v", i, r)
		}
	}
	if len(tb.upstream) != n {
		t.Fatalf("measured %d calls", len(tb.upstream))
	}
	added := make([]time.Duration, n)
	for i := range totals {
		added[i] = totals[i] - tb.upstream[i]
	}
	addedP95, engineP95, totalP95 := p95(added), p95(tb.engine), p95(totals)
	t.Logf("2000 proxied calls: added latency p95 %v (engine steps 1-7 and 9: p95 %v), end-to-end p95 %v",
		addedP95, engineP95, totalP95)
	if addedP95 >= 20*time.Millisecond {
		t.Fatalf("p95 added latency %v, budget 20ms", addedP95)
	}
}
