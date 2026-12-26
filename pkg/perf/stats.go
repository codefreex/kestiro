// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package perf tells whether a program or a service became slower after a
// change. It compares measurements from before and after, says how sure it is,
// and answers "cannot tell" when the measurements do not settle it.
//
// The method: the medians are compared, a bootstrap gives the range in which
// the real change lies with 95% confidence, and a rank test (Mann-Whitney)
// gives the chance that the difference is luck. Medians and ranks are used
// because times have long tails and are not normally distributed. When many
// operations are compared at once, the chances are corrected for that (Holm).
package perf

import (
	"cmp"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
)

// Results of a comparison.
const (
	Slower     = "slower"
	Faster     = "faster"
	Same       = "same"
	CannotTell = "cannot tell"
)

// Options of a comparison.
type Options struct {
	Limit    float64 // smallest slowdown to report, 0.10 is 10%
	MinCount int     // fewest measurements on each side
}

// DefaultLimit reports slowdowns of 10% and more.
const DefaultLimit = 0.10

const (
	alpha     = 0.01 // accepted chance that a reported change is luck
	minCount  = 8
	resamples = 2000
)

func (o Options) limit() float64 {
	if o.Limit <= 0 {
		return DefaultLimit
	}
	return o.Limit
}

func (o Options) min() int { return max(o.MinCount, minCount) }

// Comparison is the answer for one operation.
type Comparison struct {
	Name   string  `json:"name"`
	Result string  `json:"result"`
	Unit   string  `json:"unit"`
	Before Summary `json:"before"`
	After  Summary `json:"after"`

	Change float64 `json:"change"` // 0.2 is 20% slower, -0.1 is 10% faster
	Low    float64 `json:"change_low"`
	High   float64 `json:"change_high"`
	Chance float64 `json:"chance_of_luck"`
	// Usual is how much the median moved between parts of the time before the
	// change, when nothing was changed.
	Usual  float64 `json:"usual_movement,omitempty"`
	Reason string  `json:"reason"`
}

// Summary describes one side.
type Summary struct {
	Count  int     `json:"count"`
	Median float64 `json:"median"`
	P95    float64 `json:"p95"`
}

func summarize(v []float64) Summary {
	if len(v) == 0 {
		return Summary{}
	}
	s := slices.Clone(v)
	slices.Sort(s)
	return Summary{len(s), quantile(s, 0.5), quantile(s, 0.95)}
}

// quantile reads a sorted list.
func quantile(s []float64, q float64) float64 {
	if len(s) == 0 {
		return 0
	}
	i := q * float64(len(s)-1)
	lo := int(i)
	if lo+1 >= len(s) {
		return s[len(s)-1]
	}
	return s[lo] + (i-float64(lo))*(s[lo+1]-s[lo])
}

// Series is the measurements of one operation. A higher value is slower.
type Series struct {
	Name, Unit    string
	Before, After []float64
	Usual         float64 // see Comparison
}

// Compare answers for one operation.
func Compare(s Series, o Options) Comparison { return CompareAll([]Series{s}, o)[0] }

// CompareAll answers for several operations and corrects for their number.
// Slower operations come first, the largest change at the top.
func CompareAll(all []Series, o Options) []Comparison {
	out := make([]Comparison, len(all))
	for i, s := range all {
		out[i] = measure(s, o)
	}
	correct(out)
	for i := range out {
		out[i].decide(o)
	}
	rank := map[string]int{Slower: 0, CannotTell: 1, Same: 2, Faster: 3}
	slices.SortStableFunc(out, func(a, b Comparison) int {
		return cmp.Or(rank[a.Result]-rank[b.Result], cmp.Compare(b.Change, a.Change))
	})
	return out
}

func measure(s Series, o Options) Comparison {
	c := Comparison{Name: s.Name, Unit: s.Unit, Before: summarize(s.Before), After: summarize(s.After), Chance: 1, Usual: s.Usual}
	if min(c.Before.Count, c.After.Count) < o.min() || c.Before.Median <= 0 {
		return c
	}
	c.Change = c.After.Median/c.Before.Median - 1
	c.Low, c.High = bootstrap(s.Before, s.After)
	c.Chance = rankTest(s.Before, s.After)
	return c
}

func (c *Comparison) decide(o Options) {
	limit := o.limit()
	least := max(limit, c.Usual)
	sure := c.Chance < alpha
	between := fmt.Sprintf("between %+.1f%% and %+.1f%%", 100*c.Low, 100*c.High)
	switch n := min(c.Before.Count, c.After.Count); {
	case n < o.min():
		c.Result, c.Reason = CannotTell, fmt.Sprintf("only %d measurements on one side, at least %d are needed", n, o.min())
	case c.Before.Median <= 0:
		c.Result, c.Reason = CannotTell, "the measurements before the change are zero"
	case sure && c.Low > 0 && c.Change >= least:
		c.Result, c.Reason = Slower, percent(c.Change)+" slower, "+between
	case sure && c.High < 0 && -c.Change >= least:
		c.Result, c.Reason = Faster, percent(-c.Change)+" faster, "+between
	case c.Change >= limit && c.Change < c.Usual:
		c.Result, c.Reason = CannotTell, fmt.Sprintf("%s slower, but it also moved by %s before the change", percent(c.Change), percent(c.Usual))
	case c.High < limit:
		c.Result, c.Reason = Same, fmt.Sprintf("not slower by %s or more (%s)", percent(limit), between)
	default:
		c.Result, c.Reason = CannotTell, fmt.Sprintf("the change lies %s. About %d measurements on each side would settle it", between, c.needed(limit, n))
	}
}

// needed estimates how many measurements make the range narrow enough: the
// width shrinks with the square root of the count.
func (c *Comparison) needed(limit float64, n int) int {
	f := (c.High - c.Low) / limit
	return int(math.Ceil(float64(n)*max(f*f, 1.5)/10)) * 10
}

func percent(f float64) string { return fmt.Sprintf("%.1f%%", 100*f) }

// bootstrap gives the 95% range of the relative change of the median. The
// random numbers start from the data, so the same input gives the same answer.
func bootstrap(before, after []float64) (low, high float64) {
	seed := uint64(len(before))<<32 | uint64(len(after)) //nolint:gosec // lengths are positive
	for _, v := range [][]float64{before, after} {
		for _, x := range v {
			seed = seed*1099511628211 ^ math.Float64bits(x)
		}
	}
	r := rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15)) //nolint:gosec // resampling, not a secret
	median := func(v, buf []float64) float64 {
		for i := range buf {
			buf[i] = v[r.IntN(len(v))]
		}
		slices.Sort(buf)
		return quantile(buf, 0.5)
	}
	before, after = thin(before), thin(after)
	b, a := make([]float64, len(before)), make([]float64, len(after))
	changes := make([]float64, 0, resamples)
	for range resamples {
		if m := median(before, b); m > 0 {
			changes = append(changes, median(after, a)/m-1)
		}
	}
	slices.Sort(changes)
	return quantile(changes, 0.025), quantile(changes, 0.975)
}

// thin keeps the resampling fast: 1,000 evenly spread ranks describe the
// middle of a large sample as well as all of them, and give a wider range,
// never a narrower one.
func thin(v []float64) []float64 {
	const most = 1000
	if len(v) <= most {
		return v
	}
	s := slices.Clone(v)
	slices.Sort(s)
	out := make([]float64, most)
	for i := range out {
		out[i] = s[i*(len(s)-1)/(most-1)]
	}
	return out
}

// rankTest is the two-sided Mann-Whitney U test: the chance of a difference
// at least this large when both sides are the same.
func rankTest(a, b []float64) float64 {
	n, m := len(a), len(b)
	type item struct {
		v     float64
		first bool
	}
	all := make([]item, 0, n+m)
	for _, v := range a {
		all = append(all, item{v, true})
	}
	for _, v := range b {
		all = append(all, item{v, false})
	}
	slices.SortFunc(all, func(x, y item) int { return cmp.Compare(x.v, y.v) })
	var ranks, ties float64
	for i := 0; i < len(all); {
		j := i
		for j < len(all) && all[j].v == all[i].v {
			j++
		}
		for k := i; k < j; k++ {
			if all[k].first {
				ranks += float64(i+j+1) / 2
			}
		}
		t := float64(j - i)
		ties += t*t*t - t
		i = j
	}
	u := ranks - float64(n*(n+1))/2
	u = min(u, float64(n*m)-u)
	if ties == 0 && n <= 20 && m <= 20 {
		return exactRank(n, m, int(u))
	}
	total := float64(n + m)
	sd := math.Sqrt(float64(n*m) / 12 * (total + 1 - ties/(total*(total-1))))
	if sd == 0 {
		return 1
	}
	z := (float64(n*m)/2 - u - 0.5) / sd
	return min(1, math.Erfc(z/math.Sqrt2))
}

// exactRank is the exact chance for small samples without equal values: the
// share of the orders of n and m values that are at least this uneven.
func exactRank(n, m, u int) float64 {
	// ways[j][k] counts the orders of i values of one side and j of the other
	// in which the pairs that are the wrong way round add up to k.
	ways := make([][]float64, m+1)
	for j := range ways {
		ways[j] = make([]float64, n*m+1)
		ways[j][0] = 1
	}
	for range n {
		next := make([][]float64, m+1)
		next[0] = make([]float64, n*m+1)
		next[0][0] = 1
		for j := 1; j <= m; j++ {
			next[j] = slices.Clone(next[j-1])
			for k := j; k <= n*m; k++ {
				next[j][k] += ways[j][k-j]
			}
		}
		ways = next
	}
	var all, low float64
	for k, w := range ways[m] {
		all += w
		if k <= u {
			low += w
		}
	}
	return min(1, 2*low/all)
}

// correct adjusts the chances for the number of comparisons (Holm).
func correct(cs []Comparison) {
	order := make([]int, len(cs))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(cs[a].Chance, cs[b].Chance) })
	worst := 0.0
	for k, i := range order {
		worst = max(worst, min(1, cs[i].Chance*float64(len(cs)-k)))
		cs[i].Chance = worst
	}
}

// RateChance is the chance of at least this many bad results after the change
// when nothing changed (one-sided Fisher exact test).
func RateChance(badBefore, before, badAfter, after int) float64 {
	if before == 0 || after == 0 {
		return 1
	}
	lg := func(n int) float64 { v, _ := math.Lgamma(float64(n) + 1); return v }
	choose := func(n, k int) float64 { return lg(n) - lg(k) - lg(n-k) }
	bad, all := badBefore+badAfter, before+after
	base := choose(all, after)
	var p float64
	for k := badAfter; k <= min(bad, after); k++ {
		if after-k <= all-bad {
			p += math.Exp(choose(bad, k) + choose(all-bad, after-k) - base)
		}
	}
	return min(1, p)
}

// Drift is how much the median of consecutive parts of v moved away from the
// median of all of it: what this operation does without any change.
func Drift(v []float64) float64 {
	const parts, least = 5, 20
	all := summarize(v).Median
	if len(v) < parts*least || all <= 0 {
		return 0
	}
	var worst float64
	for i := range parts {
		worst = max(worst, math.Abs(summarize(v[i*len(v)/parts:(i+1)*len(v)/parts]).Median/all-1))
	}
	return worst
}

// Median of the values; 0 when there are none.
func Median(v []float64) float64 { return summarize(v).Median }
