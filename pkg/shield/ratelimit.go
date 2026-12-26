// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"math"
	"sync"
	"time"
)

// maxBuckets caps memory: past this many clients, idle buckets are dropped.
const maxBuckets = 100_000

type bucket struct {
	tokens float64
	last   time.Time
}

// limiter is a token bucket per client key.
type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	swept   time.Time
}

func newLimiter() *limiter { return &limiter{buckets: map[string]*bucket{}} }

// allow takes one token for key. It returns false and the time until the
// next token when the bucket is empty.
func (l *limiter) allow(key string, rate float64, burst int, now time.Time) (bool, time.Duration) {
	if rate <= 0 || burst < 1 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) > time.Minute || len(l.buckets) > maxBuckets {
		l.sweep(now, rate, burst)
	}
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: float64(burst), last: now}
		l.buckets[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(float64(burst), b.tokens+elapsed*rate)
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / rate * float64(time.Second))
	return false, wait
}

// sweep drops buckets that have refilled completely (idle clients).
func (l *limiter) sweep(now time.Time, rate float64, burst int) {
	full := time.Duration(float64(burst) / rate * float64(time.Second))
	for k, b := range l.buckets {
		if now.Sub(b.last) > full {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) > maxBuckets {
		l.buckets = map[string]*bucket{}
	}
	l.swept = now
}

// throttle lets one notice per key through per window (used so a flood of
// refused requests does not become a flood of stored events).
type throttle struct {
	mu     sync.Mutex
	window time.Duration
	seen   map[string]time.Time
}

func newThrottle(window time.Duration) *throttle {
	return &throttle{window: window, seen: map[string]time.Time{}}
}

func (t *throttle) allow(key string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if last, ok := t.seen[key]; ok && now.Sub(last) < t.window {
		return false
	}
	if len(t.seen) > maxBuckets {
		for k, v := range t.seen {
			if now.Sub(v) >= t.window {
				delete(t.seen, k)
			}
		}
		if len(t.seen) > maxBuckets {
			t.seen = map[string]time.Time{}
		}
	}
	t.seen[key] = now
	return true
}
