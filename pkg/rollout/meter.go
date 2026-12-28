// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/perf"
)

// meter sends requests to both versions at the same time and compares them.
type meter struct {
	limits Limits
	now    func() time.Time
	client *http.Client
	paths  []string
	every  time.Duration

	// earlier is what the old version did in the steps before this one.
	earlier tally

	mu       sync.Mutex
	old, new side
}

// tally counts requests.
type tally struct{ sent, failed int }

type side struct {
	on       bool
	sent     int
	failed   int
	inARow   int
	times    []float64 // milliseconds, of the requests that worked
	last     string    // why the last request failed
	firstBad time.Time
}

func (m *meter) start(ctx context.Context, old, new *Address) {
	for _, x := range []struct {
		a *Address
		s *side
	}{{old, &m.old}, {new, &m.new}} {
		if x.a != nil {
			x.s.on = true
			go m.loop(ctx, *x.a, x.s)
		}
	}
}

func (m *meter) loop(ctx context.Context, a Address, s *side) {
	t := time.NewTicker(m.every)
	defer t.Stop()
	for i := 0; ; i++ {
		took, err := m.ask(ctx, a, m.paths[i%len(m.paths)])
		if ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		s.sent++
		if err != nil {
			if s.failed++; s.failed == 1 {
				s.firstBad = m.now()
			}
			s.inARow++
			s.last = err.Error()
		} else {
			s.inARow = 0
			s.times = append(s.times, took)
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *meter) ask(ctx context.Context, a Address, path string) (float64, error) {
	u := a.URL + path
	if a.Query != "" {
		sep := "?"
		if strings.Contains(u, "?") {
			sep = "&"
		}
		u += sep + a.Query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	for k, v := range a.Header {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", "Kestiro rollout check")
	start := time.Now()
	resp, err := m.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%s does not answer", path)
	}
	defer resp.Body.Close()
	// The time counts until the last part of the answer is there. How long the
	// connection takes to close says nothing about the version: a tunnel to a
	// pod can add a second to that.
	end := time.Now()
	buf := make([]byte, 32<<10)
	for got := 0; err == nil && got < 10<<20; {
		var k int
		if k, err = resp.Body.Read(buf); k > 0 {
			end, got = time.Now(), got+k
		}
	}
	if err == io.EOF {
		err = nil
	}
	took := float64(end.Sub(start)) / float64(time.Millisecond)
	switch {
	case err != nil:
		return 0, fmt.Errorf("%s breaks off its answer", path)
	case resp.StatusCode >= 500:
		return 0, fmt.Errorf("%s answers with status %d", path, resp.StatusCode)
	case resp.StatusCode >= 400:
		return 0, fmt.Errorf("%s answers with status %d", path, resp.StatusCode)
	}
	return took, nil
}

const (
	wrongInARow = 3
	leastTimes  = 20 // answers of each version before their times count
	leastSent   = 5
	luck        = 0.01
	// While a step runs, Kestiro looks after every answer. Something unlikely
	// happens sooner or later then, so only the last look uses the limit above.
	earlyLuck = luck / 5
)

// judge says why the new version has to go, if it has to.
func (m *meter) judge(final bool) *breach {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, o := &m.new, &m.old
	if !n.on {
		return nil
	}
	// After the last step the old version is known from the step before.
	known := o.on || o.sent > 0
	if n.inARow >= wrongInARow {
		// The chance to see so many failures in a row somewhere, when the new
		// version fails as often as the old one.
		if !known || float64(n.sent)*rowChance(m.earlier.sent+o.sent, m.earlier.failed+o.failed, n.inARow) < earlyLuck {
			return &breach{fmt.Sprintf("the new version fails: %s, %d times in a row", n.last, n.inARow), n.firstBad}
		}
	}
	if n.failed > 1 {
		rate, limit := float64(n.failed)/float64(n.sent), earlyLuck
		if final {
			limit = luck
		}
		worse := !known || perf.RateChance(o.failed, o.sent, n.failed, n.sent) < limit || o.failed == 0 && final
		if rate > m.limits.MaxErrors && worse && (n.sent >= leastSent || final) {
			return &breach{fmt.Sprintf("%d of %d requests to the new version fail (the limit is %g%%): %s", n.failed, n.sent, 100*m.limits.MaxErrors, n.last), n.firstBad}
		}
	}
	if len(n.times) < leastTimes {
		return nil
	}
	if l := m.limits.MaxLatency; l > 0 {
		if p := p95(n.times); p > float64(l)/float64(time.Millisecond) {
			return &breach{fmt.Sprintf("the new version is too slow: 95 of 100 answers take up to %.0f ms (the limit is %s)", p, l), m.now()}
		}
	}
	if len(o.times) >= leastTimes {
		c := perf.Compare(perf.Series{Before: o.times, After: n.times}, perf.Options{Limit: m.limits.MaxSlowdown, MinCount: leastTimes})
		// Some milliseconds more are not worth going back for.
		if c.Result == perf.Slower && c.After.Median-c.Before.Median > 5 {
			return &breach{fmt.Sprintf("the new version is %.0f%% slower: %.0f ms instead of %.0f ms", 100*c.Change, c.After.Median, c.Before.Median), m.now()}
		}
	}
	return nil
}

// rowChance is the chance that the next requests all fail, after failed of sent
// did. A few requests say little about how often a version fails, so each
// further failure in the row counts as a sign that it fails more often. Before
// the first request, one failure in four is expected.
func rowChance(sent, failed, inARow int) float64 {
	c := 1.0
	for i := range inARow {
		c *= (float64(failed+i) + 0.25) / float64(sent+i+1)
	}
	return c
}

// enough says whether there are enough answers to go on. With times, there
// must also be enough of them to compare how fast the versions are.
func (m *meter) enough(times bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.new.on {
		return true
	}
	return m.new.sent >= leastSent && m.new.inARow == 0 && (!times || !m.few())
}

// oldKnown is what the old version did in this step.
func (m *meter) oldKnown() side {
	m.mu.Lock()
	defer m.mu.Unlock()
	return side{sent: m.old.sent, failed: m.old.failed, times: slices.Clone(m.old.times)}
}

func (m *meter) few() bool {
	return len(m.new.times) < leastTimes || m.old.on && len(m.old.times) < leastTimes
}

func (m *meter) summary() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.new.on {
		return "No requests were sent to the new version; only the state that the platform reports was watched"
	}
	say := func(s *side) string {
		return fmt.Sprintf("%d of %d requests failed, usual answer time %.0f ms", s.failed, s.sent, perf.Median(s.times))
	}
	out := "New version: " + say(&m.new)
	if m.old.on {
		out += ". Old version: " + say(&m.old)
	}
	if m.few() {
		out += ". That is too few answers to compare how fast they are"
	}
	return out
}

func p95(v []float64) float64 {
	s := slices.Sorted(slices.Values(v))
	return s[len(s)*95/100]
}
