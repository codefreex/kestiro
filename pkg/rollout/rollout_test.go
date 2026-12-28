// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fake is a target with two real web servers behind it.
type fake struct {
	old, new   *httptest.Server
	share      atomic.Int64
	started    bool
	backs      int
	backFails  int
	notReady   int
	healthErr  error
	moveErr    error
	noAddress  bool
	slowStart  chan struct{}
	remembered map[string]string
}

func newFake(t *testing.T, old, new http.HandlerFunc) *fake {
	f := &fake{old: httptest.NewServer(old), new: httptest.NewServer(new)}
	t.Cleanup(f.old.Close)
	t.Cleanup(f.new.Close)
	return f
}

func (f *fake) Name() string { return "test service" }
func (f *fake) Versions(context.Context) (string, string, error) {
	return "v1", "v2", nil
}
func (f *fake) Shares(w []int) []int { return w }
func (f *fake) Start(ctx context.Context) error {
	f.started = true
	if f.slowStart != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-f.slowStart:
		}
	}
	return nil
}
func (f *fake) Shift(_ context.Context, p int) error {
	f.share.Store(int64(p))
	return f.moveErr
}
func (f *fake) Healthy(context.Context) error {
	if f.notReady > 0 {
		f.notReady--
		return ErrNotReady
	}
	return f.healthErr
}
func (f *fake) Reach(context.Context) (old, new *Address, err error) {
	if f.noAddress || f.share.Load() == 0 {
		return nil, nil, nil
	}
	return &Address{URL: f.old.URL}, &Address{URL: f.new.URL}, nil
}
func (f *fake) Back(context.Context) error {
	f.backs++
	if f.backFails > 0 {
		f.backFails--
		return errors.New("no connection")
	}
	f.share.Store(0)
	return nil
}
func (f *fake) Remember() map[string]string { return map[string]string{"old": "v1"} }
func (f *fake) Recall(m map[string]string)  { f.remembered = m }

func answers(d time.Duration, badShare float64) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(d + time.Duration(rand.Int64N(int64(2*time.Millisecond))))
		if rand.Float64() < badShare {
			w.WriteHeader(500)
		}
	}
}

// failsEvery fails one request in n, never two in a row: by chance three could
// fail in a row, which is another reason to go back.
func failsEvery(n int64, d time.Duration) http.HandlerFunc {
	var asked atomic.Int64
	ok := answers(d, 0)
	return func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1)%n == 0 {
			w.WriteHeader(500)
			return
		}
		ok(w, r)
	}
}

func quick(t *testing.T) Options {
	st := Store{t.TempDir()}
	return Options{Hold: 700 * time.Millisecond, Ready: 3 * time.Second, Every: 12 * time.Millisecond, Save: st.Save}
}

func start(t *testing.T, f *fake, o Options) (Record, error) {
	t.Helper()
	rec := Record{ID: "rol_test0001", Kind: "test"}
	err := Run(context.Background(), f, o, &rec)
	return rec, err
}

func TestREQ_FIX011_GoodVersionGoesLiveStepByStep(t *testing.T) {
	f := newFake(t, answers(2*time.Millisecond, 0), answers(2*time.Millisecond, 0))
	f.notReady = 1
	var shares []int64
	o := quick(t)
	o.Checks = []Check{{"own check", func(context.Context) error {
		if s := f.share.Load(); !slices.Contains(shares, s) {
			shares = append(shares, s)
		}
		return nil
	}}}
	rec, err := start(t, f, o)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(shares, []int64{10, 50, 100}) || f.backs != 0 || rec.Status != StatusDone || rec.Share != 100 || rec.Old != "v1" || rec.New != "v2" {
		t.Fatalf("shares %v, %d times back, record %+v", shares, f.backs, rec)
	}
}

// The acceptance test: a seeded bad deploy goes back within 2 minutes, and no
// larger share of the traffic ever saw it.
func TestREQ_FIX011_BadVersionGoesBackByItself(t *testing.T) {
	good := answers(2*time.Millisecond, 0)
	tests := []struct {
		name     string
		new      http.HandlerFunc
		set      func(*fake, *Options)
		why      string
		maxShare int
	}{
		{"always fails", answers(0, 1), nil, "answers with status 500", 10},
		{"fails sometimes", failsEvery(12, 2*time.Millisecond), func(_ *fake, o *Options) { o.Hold = 4 * time.Second }, "requests to the new version fail", 50},
		// Long enough for the 20 answers of each version that a comparison needs,
		// also on a busy machine.
		{"twice as slow", answers(25*time.Millisecond, 0), func(_ *fake, o *Options) { o.Hold = 4 * time.Second }, "slower", 10},
		{"slower than allowed", answers(25*time.Millisecond, 0), func(_ *fake, o *Options) {
			o.Hold = 4 * time.Second
			o.Limits.MaxLatency, o.Limits.MaxSlowdown = 15*time.Millisecond, 100
		}, "too slow", 10},
		{"does not start", good, func(f *fake, _ *Options) { f.healthErr = errors.New("the new version crashed") }, "crashed", 10},
		{"never ready", good, func(f *fake, o *Options) { f.notReady, o.Ready = 1000, 100*time.Millisecond }, "not ready after", 10},
		{"the platform refuses", good, func(f *fake, _ *Options) { f.moveErr = errors.New("quota") }, "quota", 10},
		{"the own check fails", good, func(_ *fake, o *Options) {
			o.Hold = 5 * time.Second
			o.Checks = []Check{{"orders per minute", func(context.Context) error { return errors.New("the value is 3") }}}
		}, "orders per minute: the value is 3", 10},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, good, tc.new)
			o := quick(t)
			if tc.set != nil {
				tc.set(f, &o)
			}
			began := time.Now()
			rec, err := start(t, f, o)
			if err == nil || !strings.Contains(err.Error(), tc.why) {
				t.Fatalf("got %v, want %q", err, tc.why)
			}
			seen := 0
			for _, e := range rec.Events {
				var p int
				if n, _ := fmt.Sscanf(e.Text, "%d%% of the traffic", &p); n == 1 {
					seen = max(seen, p)
				}
			}
			if f.share.Load() != 0 || rec.Status != StatusTakenBack || rec.Share != 0 || seen > tc.maxShare {
				t.Fatalf("share %d, seen %d, %+v", f.share.Load(), seen, rec)
			}
			if d := time.Since(began); d > 2*time.Minute {
				t.Fatalf("it took %s", d)
			}
		})
	}
}

// The same rule without any waiting: 5 steps with 10 to 60 requests each, and a
// look after each one. At most 1.5% may go back for no reason, and a version
// that fails much more often than the old one always goes back.
func TestREQ_FIX011_ChanceIsNoReason(t *testing.T) {
	const runs = 4000
	rnd := rand.New(rand.NewPCG(11, 29))
	goesBack := func(oldBad, newBad float64, requests int) float64 {
		back := 0
		for range runs {
			var before side
			var earlier tally
		rollout:
			for range 5 {
				m := &meter{limits: Limits{MaxErrors: 0.9}, now: time.Now, earlier: tally{earlier.sent + before.sent, earlier.failed + before.failed}}
				m.old.on, m.new.on = true, true
				for range requests {
					m.old.sent++
					if rnd.Float64() < oldBad {
						m.old.failed++
					}
					m.new.sent++
					if rnd.Float64() < newBad {
						m.new.failed++
						m.new.inARow++
					} else {
						m.new.inARow = 0
					}
					if m.judge(false) != nil {
						back++
						break rollout
					}
				}
				before, earlier = m.oldKnown(), m.earlier
			}
		}
		return float64(back) / runs
	}
	for _, bad := range []float64{0.02, 0.1, 0.3, 0.5} {
		for _, requests := range []int{10, 30, 60} {
			if got := goesBack(bad, bad, requests); got > 0.015 {
				t.Errorf("both versions fail %g%% of %d requests: %.2f%% go back", 100*bad, requests, 100*got)
			}
		}
	}
	if got := goesBack(0.02, 0.95, 30); got < 0.999 {
		t.Errorf("a broken version goes back in %.2f%% only", 100*got)
	}
}

// Both versions fail by chance, equally often. One in a hundred goes back for no
// reason; more than 2 of 20 means that the rule is wrong.
func TestREQ_FIX011_OldVersionFailsTooIsNoReason(t *testing.T) {
	const n = 20
	why := make(chan string, n)
	for range n {
		go func() {
			f := newFake(t, answers(0, 0.3), answers(0, 0.3))
			o := quick(t)
			o.Limits.MaxErrors = 0.9
			rec, _ := start(t, f, o)
			why <- rec.Reason
		}()
	}
	var got []string
	for range n {
		if s := <-why; s != "" {
			got = append(got, s)
		}
	}
	if len(got) > 2 {
		t.Fatalf("%d of %d went back: %q", len(got), n, got)
	}
}

func TestFirstFailuresAreWeighed(t *testing.T) {
	for _, x := range []struct {
		oldSent, oldFailed, newSent, newFailed, inARow int
		max                                            float64
		final, back                                    bool
	}{
		{3, 0, 3, 3, 3, 0.9, false, false}, // too early to blame the new version
		{5, 0, 5, 5, 5, 0.9, false, true},
		{10, 0, 3, 3, 3, 0.9, false, true}, // the old version is known to be sound
		{30, 0, 30, 3, 3, 0.9, false, true},
		{30, 9, 30, 11, 3, 0.9, false, false}, // the old version fails as well
		{30, 9, 30, 30, 30, 0.9, false, true},
		{60, 6, 60, 17, 0, 0.01, false, false}, // the chance is 1 in 105: not enough yet
		{60, 6, 60, 17, 0, 0.01, true, true},   // enough at the end
		{60, 0, 60, 2, 0, 0.01, false, false},
		{60, 0, 60, 2, 0, 0.01, true, true}, // over the limit, and the old version never failed
		{60, 2, 60, 3, 0, 0.01, true, false},
	} {
		for _, on := range []bool{true, false} { // after the last step the old version is known from before
			m := &meter{limits: Limits{MaxErrors: x.max, MaxSlowdown: 0.5}, now: time.Now}
			m.old = side{on: on, sent: x.oldSent, failed: x.oldFailed}
			m.new = side{on: true, sent: x.newSent, failed: x.newFailed, inARow: x.inARow, last: "/ answers with status 500"}
			if b := m.judge(x.final); (b != nil) != x.back {
				t.Errorf("%+v, old version asked %v: %+v", x, on, b)
			}
		}
	}
	// When nothing is known about the old version.
	m := &meter{limits: Limits{MaxErrors: 0.9}, now: time.Now}
	m.new = side{on: true, sent: 3, failed: 3, inARow: 3}
	if m.judge(false) == nil {
		t.Error("three failures in a row are not seen without an old version")
	}
}

// Many good rollouts of an unchanged version must not go back by accident.
func TestREQ_FIX011_NoFalseAlarm(t *testing.T) {
	const n = 40
	bad := make(chan string, n)
	for range n {
		go func() {
			f := newFake(t, answers(3*time.Millisecond, 0), answers(3*time.Millisecond, 0))
			rec, err := start(t, f, quick(t))
			if err != nil {
				bad <- rec.Reason
				return
			}
			bad <- ""
		}()
	}
	var got []string
	for range n {
		if s := <-bad; s != "" {
			got = append(got, s)
		}
	}
	if len(got) > 0 {
		t.Fatalf("%d of %d went back: %v", len(got), n, got)
	}
}

func TestREQ_FIX011_StopAndInterrupt(t *testing.T) {
	good := answers(time.Millisecond, 0)
	t.Run("stop agents", func(t *testing.T) {
		f := newFake(t, good, good)
		o := quick(t)
		var stop atomic.Bool
		o.Stopped = stop.Load
		o.Hold = 10 * time.Second
		time.AfterFunc(300*time.Millisecond, func() { stop.Store(true) })
		began := time.Now()
		rec, err := start(t, f, o)
		if !errors.Is(err, errStopped) || time.Since(began) > 1300*time.Millisecond {
			t.Fatalf("%v after %s", err, time.Since(began))
		}
		if f.backs != 0 || f.share.Load() != 10 || rec.Status != StatusStopped || rec.Share != 10 {
			t.Fatalf("something was changed after the stop: %+v", rec)
		}
	})
	t.Run("stop agents during a long copy", func(t *testing.T) {
		f := newFake(t, good, good)
		f.slowStart = make(chan struct{})
		o := quick(t)
		var stop atomic.Bool
		o.Stopped = stop.Load
		time.AfterFunc(300*time.Millisecond, func() { stop.Store(true) })
		began := time.Now()
		rec, err := start(t, f, o)
		if !errors.Is(err, errStopped) || time.Since(began) > 1300*time.Millisecond || rec.Status != StatusStopped || f.backs != 0 || f.share.Load() != 0 {
			t.Fatalf("%v after %s: %+v", err, time.Since(began), rec)
		}
	})
	t.Run("interrupted", func(t *testing.T) {
		f := newFake(t, good, good)
		o := quick(t)
		o.Hold = 10 * time.Second
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		rec := Record{ID: "rol_test0001"}
		if err := Run(ctx, f, o, &rec); err == nil || f.share.Load() != 0 || rec.Status != StatusTakenBack || !strings.Contains(rec.Reason, "interrupted") {
			t.Fatalf("%v %+v", err, rec)
		}
	})
	t.Run("the way back fails twice", func(t *testing.T) {
		f := newFake(t, good, answers(0, 1))
		f.backFails = 2
		if rec, _ := start(t, f, quick(t)); f.backs != 3 || rec.Status != StatusTakenBack {
			t.Fatalf("%d tries, %+v", f.backs, rec)
		}
	})
	t.Run("there is no way back", func(t *testing.T) {
		f := newFake(t, good, answers(0, 1))
		f.backFails = 99
		if rec, err := start(t, f, quick(t)); rec.Status != StatusNeedsPerson || !strings.Contains(err.Error(), "failed too") {
			t.Fatalf("%v, %+v", err, rec)
		}
	})
}

func TestREQ_FIX011_WithoutAddressesTheServiceItselfIsWatched(t *testing.T) {
	var f *fake
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if rand.Int64N(100) < f.share.Load() { // the new version gets its share, and fails
			w.WriteHeader(502)
		}
	}))
	defer front.Close()
	f = newFake(t, answers(0, 0), answers(0, 0))
	f.noAddress = true
	o := quick(t)
	o.Public = front.URL
	rec, err := start(t, f, o)
	if err == nil || rec.Status != StatusTakenBack || !strings.Contains(rec.Reason, "502") {
		t.Fatalf("%v %+v", err, rec)
	}
}

// A key for a protected preview stays with that preview.
func TestHeadersDoNotGoToAnotherHost(t *testing.T) {
	var got http.Header
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer other.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, other.URL, http.StatusFound)
		case "/here":
			http.Redirect(w, r, "/end", http.StatusFound)
		default:
			got = r.Header.Clone()
		}
	}))
	defer site.Close()
	r := &run{}
	r.defaults()
	m := &meter{client: r.Client}
	for path, want := range map[string]string{"/away": "", "/here": "key"} {
		got = nil
		if _, err := m.ask(t.Context(), Address{URL: site.URL, Header: http.Header{"X-Preview-Key": {"key"}}}, path); err != nil || got == nil || got.Get("X-Preview-Key") != want {
			t.Errorf("%s: %v %v", path, err, got)
		}
	}
}

// A release that is packed on Windows runs on a Linux server, and nobody else
// there can change it.
func TestPermissionsOfARelease(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"run.sh": "#!/bin/sh\n", "app": "\x7fELF\x02", "page.html": "hi", "bin/empty": ""} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := fs.FileMode(0o644)
		if name == "run.sh" || name == "app" {
			mode = 0o755
		}
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	r, err := (&Servers{Source: dir}).pack()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	z, err := gzip.NewReader(r)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"run.sh": 0o755, "app": 0o755, "page.html": 0o644, "bin/": 0o755, "bin/empty": 0o644}
	for tr := tar.NewReader(z); ; {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if m, ok := want[h.Name]; !ok || h.Mode&0o777 != m {
			t.Errorf("%s has %o, want %o", h.Name, h.Mode, m)
		}
		delete(want, h.Name)
	}
	if len(want) > 0 {
		t.Errorf("missing: %v", want)
	}
}

func TestStore(t *testing.T) {
	s := Store{t.TempDir()}
	if _, err := s.Get(""); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, id := range []string{"rol_aaaaaa", "rol_bbbbbb"} {
		if err := s.Save(Record{ID: id, Started: now.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := s.Get(""); err != nil || r.ID != "rol_bbbbbb" {
		t.Fatalf("%v %v", r, err)
	}
	for _, id := range []string{"../../etc/passwd", "rol_zzzzzz", "rol_../aaaaaa"} {
		if _, err := s.Get(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", id, err)
		}
	}
	if s.Save(Record{ID: "../x"}) == nil {
		t.Error("a bad id was saved")
	}
	// Someone looks at the rollout while it goes on. Windows refuses to
	// replace a file that is being read.
	f, err := os.Open(filepath.Join(s.Dir, "rol_aaaaaa.json"))
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, func() { f.Close() })
	if err := s.Save(Record{ID: "rol_aaaaaa", Started: now, Reason: "done"}); err != nil {
		t.Errorf("saved while it was read: %v", err)
	}
}
