// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package perf

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// times are measurements with a long tail, as real ones have.
func times(r *rand.Rand, n int, median, spread float64) []float64 {
	out := make([]float64, n)
	for i := range out {
		out[i] = median * math.Exp(spread*r.NormFloat64())
		if r.IntN(20) == 0 {
			out[i] *= 1.5 + 2*r.Float64()
		}
	}
	return out
}

func TestREQ_DET025_FlagsASeeded20PercentSlowdown(t *testing.T) {
	const rounds = 300
	r := rand.New(rand.NewPCG(1, 2))
	found, wrong := 0, 0
	for range rounds {
		if c := Compare(Series{Before: times(r, 30, 100, 0.05), After: times(r, 30, 120, 0.05)}, Options{}); c.Result == Slower {
			found++
			if c.Change < 0.1 || c.Change > 0.35 || c.Low > c.Change || c.High < c.Change {
				t.Errorf("estimate %+v", c)
			}
		}
		if c := Compare(Series{Before: times(r, 30, 100, 0.05), After: times(r, 30, 100, 0.05)}, Options{}); c.Result == Slower || c.Result == Faster {
			wrong++
		}
	}
	t.Logf("%d of %d seeded slowdowns found, %d of %d unchanged pairs reported", found, rounds, wrong, rounds)
	if found < rounds*99/100 || wrong > 1 {
		t.Fatalf("found %d of %d, wrong %d", found, rounds, wrong)
	}
}

func TestREQ_DET025_SaysWhenItCannotTell(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	few := Compare(Series{Before: []float64{1, 1, 1}, After: []float64{2, 2, 2}}, Options{})
	noisy := Compare(Series{Before: times(r, 10, 100, 0.6), After: times(r, 10, 115, 0.6)}, Options{})
	for _, c := range []Comparison{few, noisy} {
		if c.Result != CannotTell || !strings.Contains(c.Reason, "measurements") {
			t.Errorf("%+v", c)
		}
	}
	if c := Compare(Series{Before: times(r, 100, 100, 0.03), After: times(r, 100, 104, 0.03)}, Options{}); c.Result != Same {
		t.Errorf("a slowdown of 4%% with a limit of 10%%: %+v", c)
	}
	// An operation that moves by itself is not blamed on the change.
	moving := times(r, 100, 100, 0.03)
	for i := 40; i < 60; i++ {
		moving[i] *= 1.5
	}
	s := Series{Before: moving, After: times(r, 100, 125, 0.03), Usual: Drift(moving)}
	if c := Compare(s, Options{}); c.Result != CannotTell || !strings.Contains(c.Reason, "before the change") {
		t.Errorf("%+v", c)
	}
}

// With 200 unchanged operations, almost none may be reported.
func TestManyOperationsDoNotGiveFalseAlarms(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	var all []Series
	for i := range 200 {
		all = append(all, Series{Name: strconv.Itoa(i), Before: times(r, 60, 100, 0.2), After: times(r, 60, 100, 0.2)})
	}
	all = append(all, Series{Name: "slow", Before: times(r, 60, 100, 0.2), After: times(r, 60, 150, 0.2)})
	got := CompareAll(all, Options{})
	if got[0].Name != "slow" || got[0].Result != Slower || got[1].Result == Slower {
		t.Fatalf("%+v\n%+v", got[0], got[1])
	}
}

func TestRankTestKnownValues(t *testing.T) {
	// All 5 of one side below all 5 of the other: 2 of the 252 orders.
	if p := rankTest([]float64{1, 2, 3, 4, 5}, []float64{6, 7, 8, 9, 10}); math.Abs(p-2.0/252) > 1e-9 {
		t.Errorf("p = %v", p)
	}
	// Reference values from scipy.stats.mannwhitneyu (exact, two-sided).
	if p := rankTest([]float64{19, 22, 16, 29, 24}, []float64{20, 11, 17, 12}); math.Abs(p-0.111111) > 1e-5 {
		t.Errorf("p = %v", p)
	}
	if p := rankTest([]float64{1, 1, 1}, []float64{1, 1, 1}); p != 1 {
		t.Errorf("p = %v", p)
	}
	// Fisher's exact test, one side: the lady tasting tea.
	if p := RateChance(1, 4, 3, 4); math.Abs(p-17.0/70) > 1e-9 {
		t.Errorf("p = %v", p)
	}
	if p := RateChance(0, 1000, 20, 1000); p > 1e-5 {
		t.Errorf("p = %v", p)
	}
}

func TestReadResults(t *testing.T) {
	files := map[string]string{
		"go":         "goos: linux\nBenchmarkParse-8   \t 1000\t 1200 ns/op\t 12 B/op\nBenchmarkParse-8 1000 1300 ns/op\nBenchmarkSort/n=10-8 5 900.5 ns/op\nPASS\nok x 1.2s\n",
		"hyperfine":  `{"results":[{"command":"a","mean":1,"times":[1,2,3]}]}`,
		"pytest":     `{"benchmarks":[{"name":"test_a","fullname":"t.py::test_a","stats":{"data":[0.1,0.2]}}]}`,
		"google":     `{"benchmarks":[{"name":"BM_x/8","run_name":"BM_x/8","run_type":"iteration","real_time":2.5,"time_unit":"us"},{"name":"BM_x/8_mean","run_name":"BM_x/8","run_type":"aggregate","real_time":2.5,"time_unit":"us"}]}`,
		"jmh":        `[{"benchmark":"a.B.c","mode":"avgt","params":{"n":"10"},"primaryMetric":{"scoreUnit":"ns/op","rawData":[[1,2],[3,4]]}}]`,
		"numbers":    "1.5\n2\n# note\n3\n",
		"json list":  "[1,2,3]",
		"with a BOM": "\xef\xbb\xbf1\n2\n",
	}
	want := map[string]string{"go": "map[BenchmarkParse:[1200 1300] BenchmarkSort/n=10:[900.5]] ns", "hyperfine": "map[a:[1 2 3]] s", "pytest": "map[t.py::test_a:[0.1 0.2]] s",
		"google": "map[BM_x/8:[2500]] ns", "jmh": "map[a.B.c (n=10):[1 2 3 4]] ns", "numbers": "map[measurements:[1.5 2 3]] ", "json list": "map[measurements:[1 2 3]] ", "with a BOM": "map[measurements:[1 2]] "}
	for name, f := range files {
		r, err := ReadResults([]byte(f))
		if got := fmt.Sprint(r.Values, " ", r.Unit); err != nil || got != want[name] {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	for _, bad := range []string{"", "hello", "{", `{"benchmarks":[{"name":"a","stats":{"mean":1}}]}`, `[{"benchmark":"a","mode":"thrpt"}]`} {
		if r, err := ReadResults([]byte(bad)); err == nil {
			t.Errorf("%q gave %+v", bad, r)
		}
	}
}

// spansJSON writes the same traces in each supported format.
func spansJSON(t *testing.T, format string, spans []Span) []byte {
	t.Helper()
	m := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	type obj = map[string]any
	var zip []obj
	var jae []obj
	var lines []byte
	for i, s := range spans {
		zt := obj{}
		var jt []obj
		code := 0
		if s.Failed {
			zt["error"], jt, code = "yes", append(jt, obj{"key": "error", "value": true}), 2
		}
		zt["service.version"] = s.Version
		zip = append(zip, obj{"traceId": s.Trace, "id": strconv.Itoa(i), "name": s.Name, "timestamp": s.Start.UnixMicro(), "duration": s.Took.Microseconds(), "localEndpoint": obj{"serviceName": s.Service}, "tags": zt})
		jae = append(jae, obj{"traceID": s.Trace, "spans": []obj{{"traceID": s.Trace, "operationName": s.Name, "startTime": s.Start.UnixMicro(), "duration": s.Took.Microseconds(), "processID": "p1", "tags": jt}},
			"processes": obj{"p1": obj{"serviceName": s.Service, "tags": []obj{{"key": "service.version", "value": s.Version}}}}})
		at := []obj{{"key": "service.name", "value": obj{"stringValue": s.Service}}, {"key": "service.version", "value": obj{"stringValue": s.Version}}}
		lines = append(lines, m(obj{"resourceSpans": []obj{{"resource": obj{"attributes": at}, "scopeSpans": []obj{{"spans": []obj{{"traceId": s.Trace, "name": s.Name,
			"startTimeUnixNano": strconv.FormatInt(s.Start.UnixNano(), 10), "endTimeUnixNano": strconv.FormatInt(s.Start.Add(s.Took).UnixNano(), 10), "status": obj{"code": code}}}}}}}})...)
		lines = append(lines, '\n')
	}
	switch format {
	case "zipkin":
		return m(zip)
	case "jaeger":
		return m(obj{"data": jae})
	}
	return lines
}

// day is one day of traces of a shop; checkout gets 20% slower at noon.
func day(seed uint64) (spans []Span, noon time.Time) {
	r := rand.New(rand.NewPCG(seed, 9))
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	noon = start.Add(12 * time.Hour)
	for i := range 1000 {
		at := start.Add(time.Duration(i) * 86 * time.Second)
		s := Span{Trace: fmt.Sprintf("%032x", i), Service: "shop", Version: "1.0", Start: at}
		slow := 1.0
		if !at.Before(noon) {
			s.Version, slow = "1.1", 1.2
		}
		add := func(name string, ms float64) {
			x := s
			x.Name, x.Took = name, time.Duration(ms*1000)*time.Microsecond
			spans = append(spans, x)
		}
		add("GET /checkout", 200*slow*math.Exp(0.1*r.NormFloat64()))
		add("GET /home", 50*math.Exp(0.1*r.NormFloat64()))
		add("query", 5*math.Exp(0.1*r.NormFloat64()))
		add("query", 5*math.Exp(0.1*r.NormFloat64()))
		if i%50 == 0 { // fast failures must not hide or cause a change
			x := s
			x.Name, x.Took, x.Failed = "GET /checkout", time.Millisecond, true
			spans = append(spans, x)
		}
	}
	return spans, noon
}

func checkDay(t *testing.T, spans []Span, sp Split) {
	t.Helper()
	got := CompareAll(OperationSeries(spans, sp), Options{})
	if len(got) != 3 || got[0].Name != "shop: GET /checkout" || got[0].Result != Slower || math.Abs(got[0].Change-0.2) > 0.05 {
		t.Fatalf("%+v", got)
	}
	for _, c := range got[1:] {
		if c.Result != Same {
			t.Errorf("%+v", c)
		}
		if c.Name == "shop: query" && c.Before.Count+c.After.Count > 1000 {
			t.Errorf("two calls in one trace count once: %+v", c)
		}
	}
}

func TestREQ_DET025_FindsTheSlowerOperationInTraces(t *testing.T) {
	spans, noon := day(7)
	for _, format := range []string{"otlp", "jaeger", "zipkin"} {
		t.Run(format, func(t *testing.T) {
			got, err := ReadSpans(spansJSON(t, format, spans))
			if err != nil || len(got) != len(spans) {
				t.Fatalf("%d spans of %d, %v", len(got), len(spans), err)
			}
			checkDay(t, got, Split{At: noon, Service: "shop"})
			checkDay(t, got, Split{BeforeVersion: "1.0", AfterVersion: "1.1"})
		})
	}
	if _, err := ReadSpans([]byte(`{"hello":1}`)); err == nil {
		t.Error("a file without traces was accepted")
	}
}

func TestFetchFromATraceServer(t *testing.T) {
	spans, noon := day(8)
	for _, kind := range []string{"jaeger", "zipkin"} {
		t.Run(kind, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				q := r.URL.Query()
				n := func(k string) int64 { v, _ := strconv.ParseInt(q.Get(k), 10, 64); return v }
				var from, to time.Time
				switch {
				case kind == "jaeger" && r.URL.Path == "/api/traces" && q.Get("service") == "shop":
					from, to = time.UnixMicro(n("start")), time.UnixMicro(n("end"))
				case kind == "zipkin" && r.URL.Path == "/api/v2/traces" && q.Get("serviceName") == "shop":
					to = time.UnixMilli(n("endTs"))
					from = to.Add(-time.Duration(n("lookback")) * time.Millisecond)
				default:
					w.WriteHeader(http.StatusNotFound)
					return
				}
				var in []Span
				for _, s := range spans {
					if !s.Start.Before(from) && !s.Start.After(to) {
						in = append(in, s)
					}
				}
				_, _ = w.Write(spansJSON(t, kind, in))
			}))
			defer srv.Close()
			f := Fetch{URL: srv.URL, Service: "shop", Header: "Authorization: Bearer test"}
			got, err := f.Spans(context.Background(), noon.Add(-12*time.Hour), noon.Add(12*time.Hour))
			if err != nil || len(got) != len(spans) {
				t.Fatalf("%d spans of %d, %v", len(got), len(spans), err)
			}
			checkDay(t, got, Split{At: noon})
			f.Header = ""
			if _, err := f.Spans(context.Background(), noon, noon.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "401") {
				t.Fatalf("without a login: %v", err)
			}
		})
	}
}

// A trace server that sends the request on must not give the login away.
func TestTheLoginStaysWithTheTraceServer(t *testing.T) {
	var got []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("X-Api-Key")+r.Header.Get("Authorization"))
		_, _ = w.Write([]byte("[]"))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/here/api/traces" {
			got = append(got, "kept:"+r.Header.Get("X-Api-Key"))
			_, _ = w.Write([]byte("[]"))
			return
		}
		to := other.URL
		if strings.HasPrefix(r.URL.Path, "/move") {
			to = "/here"
		}
		http.Redirect(w, r, to+"/api/traces", http.StatusFound)
	}))
	defer srv.Close()
	now := time.Now()
	for path, want := range map[string]string{"": "", "/move": "kept:test"} {
		got = nil
		f := Fetch{URL: srv.URL + path, Service: "shop", Header: "X-Api-Key: test"}
		if _, err := f.Spans(context.Background(), now.Add(-time.Hour), now); err != nil || len(got) != parts || got[0] != want {
			t.Errorf("%q: %v %q", path, err, got)
		}
	}
	safe, _ := http.NewRequest(http.MethodGet, "https://traces.example.com", nil)
	open, _ := http.NewRequest(http.MethodGet, "http://traces.example.com", nil)
	open.Header.Set("X-Api-Key", "test")
	if err := keepHeaderThere(open, []*http.Request{safe}); err != nil || open.Header.Get("X-Api-Key") != "" {
		t.Errorf("sent without encryption: %v %v", err, open.Header)
	}
}

// TestMain also serves as the program that is measured.
func TestMain(m *testing.M) {
	if v := os.Getenv("KESTIRO_PERF_SLEEP"); v != "" {
		if v == "fail" {
			fmt.Println("out of memory")
			os.Exit(3)
		}
		ms, _ := strconv.Atoi(v)
		time.Sleep(time.Duration(ms) * time.Millisecond)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestREQ_DET025_FindsASlowerProgram(t *testing.T) {
	prog := func(v string) func(context.Context) *exec.Cmd {
		return func(ctx context.Context) *exec.Cmd {
			c := exec.CommandContext(ctx, os.Args[0])
			c.Env = append(os.Environ(), "KESTIRO_PERF_SLEEP="+v)
			return c
		}
	}
	// 250 ms and 20% more, so that starting the program weighs little.
	// On a busy machine 12 runs may not settle it. Then more are needed, as the
	// answer says. An answer that says "same" is wrong at once.
	for runs := 12; ; runs *= 3 {
		before, after, err := Bench{Before: prog("250"), After: prog("300"), Runs: runs, Warmup: 1}.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		c := Compare(Series{Unit: "ms", Before: before, After: after}, Options{})
		if c.Result == Slower {
			break
		}
		if c.Result != CannotTell || runs > 100 {
			t.Fatalf("%d runs: %+v", runs, c)
		}
		t.Logf("%d runs: %s", runs, c.Reason)
	}
	if _, _, err := (Bench{Before: prog("1"), After: prog("fail"), Runs: 3}).Run(context.Background()); err == nil || !strings.Contains(err.Error(), "out of memory") || !strings.Contains(err.Error(), `"after"`) {
		t.Fatalf("a program that fails: %v", err)
	}
}
