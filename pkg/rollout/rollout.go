// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package rollout puts a new version live step by step and takes it back by
// itself when it does worse than the old one.
//
// A Target is where the version runs: a Kubernetes Deployment, a group of
// servers, or a hosting platform. The engine sends a small share of the
// traffic to the new version, watches errors, answer times and the state that
// the target reports, and goes on to the next share only when all is well.
// Anything else, also an interruption, ends with the old version live again.
package rollout

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Target is a place where a new version goes live.
type Target interface {
	// Name says what it is, in plain words.
	Name() string
	// Versions gives the version that is live now and the new one.
	Versions(ctx context.Context) (old, new string, err error)
	// Shares gives the possible shares for the wanted ones. A place that can
	// only switch over completely answers with 100.
	Shares(want []int) []int
	// Start prepares the new version. It may not receive traffic yet, except
	// where the target cannot prepare it without.
	Start(ctx context.Context) error
	// Shift sends this share of the traffic to the new version. 100 makes it
	// the live version.
	Shift(ctx context.Context, percent int) error
	// Healthy gives an error when the target says that the new version is
	// broken, and ErrNotReady while it is still starting.
	Healthy(ctx context.Context) error
	// Reach gives ways to send requests to each version. Nil when a version
	// cannot be reached apart.
	Reach(ctx context.Context) (old, new *Address, err error)
	// Back makes the old version live again and removes what Start made. It
	// must work from any state, also when called twice.
	Back(ctx context.Context) error
	// Remember gives what Back needs to know, and Recall puts it into a new
	// Target, so that a later command can go back too.
	Remember() map[string]string
	Recall(map[string]string)
}

// ErrNotReady means that the new version is still starting.
var ErrNotReady = errors.New("still starting")

// Address is where requests to one version go.
type Address struct {
	URL    string // without a trailing slash
	Header http.Header
	Query  string
	// Close ends what was opened for this address.
	Close func()
}

func (a *Address) close() {
	if a != nil && a.Close != nil {
		a.Close()
	}
}

// Limits say when a new version is taken back.
type Limits struct {
	MaxErrors   float64       // share of failed requests, 0.01 is 1%
	MaxSlowdown float64       // compared with the old version, 0.5 is 50% slower
	MaxLatency  time.Duration // for 95 of 100 requests; 0 is no limit
}

// Options of a rollout.
type Options struct {
	Shares []int         // for example 10, 50, 100
	Hold   time.Duration // how long to watch each share
	Ready  time.Duration // how long the new version may take to start
	Every  time.Duration // time between two requests to one version
	Limits Limits

	Paths  []string // paths to request, for targets with addresses of their own
	Public string   // address of the service, when the target has none of its own
	Client *http.Client

	// Checks are more health checks: a metric, a command. Each runs every
	// few seconds, and two failures in a row take the version back.
	Checks []Check

	Stopped func() bool // Stop agents was used
	Save    func(Record) error
	Tell    func(Event) // progress
	Now     func() time.Time
}

// Check is a health check with a name for people.
type Check struct {
	Name string
	Run  func(ctx context.Context) error
}

// States of a rollout.
const (
	StatusRunning     = "running"
	StatusDone        = "done"
	StatusTakenBack   = "taken back"
	StatusStopped     = "stopped"
	StatusNeedsPerson = "needs a person" // the way back failed
)

// Record is what is kept of a rollout.
type Record struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"`
	Spec     map[string]string `json:"spec"`  // what the person asked for; no secrets
	State    map[string]string `json:"state"` // what is needed to go back later; no secrets
	Target   string            `json:"target"`
	Old      string            `json:"old_version"`
	New      string            `json:"new_version"`
	Status   string            `json:"status"`
	Share    int               `json:"share"` // percent for the new version
	Reason   string            `json:"reason,omitempty"`
	Started  time.Time         `json:"started"`
	Ended    time.Time         `json:"ended,omitzero"`
	BackTook string            `json:"took_back_in,omitempty"` // from the first sign to the old version live
	Events   []Event           `json:"events"`
}

// Event is one line of progress.
type Event struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// breach is why a version is taken back.
type breach struct {
	reason string
	since  time.Time
}

func (b *breach) Error() string { return b.reason }

// errStopped means that Stop agents was used.
var errStopped = errors.New("everything was stopped")

type run struct {
	before side // what the old version did in the last step
	// earlier is what it did in the steps before that one.
	earlier tally
	Options
	t   Target
	rec *Record
}

// Run puts the new version live. rec has ID, Kind and Spec; the rest is
// filled in. The error is nil only when the new version is live.
func Run(ctx context.Context, t Target, o Options, rec *Record) error {
	r := &run{Options: o, t: t, rec: rec}
	r.defaults()
	ctx, end := r.untilStopped(ctx)
	defer end()
	old, new, err := t.Versions(ctx)
	if err != nil {
		return err
	}
	if old == new {
		return fmt.Errorf("%s is already live", new)
	}
	rec.Target, rec.Old, rec.New, rec.Status, rec.Started, rec.State = t.Name(), old, new, StatusRunning, r.Now().UTC(), t.Remember()
	if err := r.save(); err != nil {
		return err // without a record there is no way back later
	}
	r.tell("%s: %s is live, %s is new", rec.Target, old, new)
	err = r.steps(ctx)
	if err == nil {
		return r.end(StatusDone, "")
	}
	if errors.Is(err, errStopped) || errors.Is(context.Cause(ctx), errStopped) {
		err = errStopped
		r.tell("Stopped at %d%%. Nothing more is changed.", rec.Share)
		_ = r.end(StatusStopped, "Stop agents was used")
		return err
	}
	reason, since := err.Error(), r.Now()
	var b *breach
	if errors.As(err, &b) {
		since = b.since
	}
	if ctx.Err() != nil {
		reason = "the rollout was interrupted"
	}
	r.tell("Going back to %s: %s", old, reason)
	if berr := Back(ctx, t); berr != nil {
		r.tell("Going back failed: %v", berr)
		_ = r.end(StatusNeedsPerson, reason+"; going back failed: "+berr.Error())
		return fmt.Errorf("%s. Going back to %s failed too: %w", reason, old, berr)
	}
	rec.Share = 0
	rec.BackTook = r.Now().Sub(since).Round(time.Second).String()
	r.tell("%s is live again, %s after the first sign", old, rec.BackTook)
	_ = r.end(StatusTakenBack, reason)
	return errors.New(reason)
}

// untilStopped gives a context that ends as soon as Stop agents is used, so
// that a long copy to a server or a slow platform does not go on after it.
func (r *run) untilStopped(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if r.Stopped() {
					cancel(errStopped)
					return
				}
			}
		}
	}()
	return ctx, func() { cancel(nil) }
}

// Back makes the old version live again. It has its own time, because the
// rollout may have been interrupted, and tries three times.
func Back(ctx context.Context, t Target) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 100*time.Second)
	defer cancel()
	var err error
	for try := range 3 {
		if try > 0 {
			if sleep(ctx, 2*time.Second) != nil {
				break
			}
		}
		if err = t.Back(ctx); err == nil {
			return nil
		}
	}
	return err
}

func (r *run) defaults() {
	set := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	set(&r.Hold, time.Minute)
	set(&r.Ready, 2*time.Minute)
	set(&r.Every, 500*time.Millisecond)
	if len(r.Shares) == 0 {
		r.Shares = []int{10, 50, 100}
	}
	if r.Limits.MaxErrors <= 0 {
		r.Limits.MaxErrors = 0.01
	}
	if r.Limits.MaxSlowdown <= 0 {
		r.Limits.MaxSlowdown = 0.5
	}
	if r.Client == nil {
		r.Client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: keepHeadersThere}
	}
	if r.Stopped == nil {
		r.Stopped = func() bool { return false }
	}
	if r.Save == nil {
		r.Save = func(Record) error { return nil }
	}
	if r.Tell == nil {
		r.Tell = func(Event) {}
	}
	if r.Now == nil {
		r.Now = time.Now
	}
}

// keepHeadersThere follows a request to another host, or from https to http,
// without its headers: they can hold the key of a protected preview or of a
// metrics server.
func keepHeadersThere(q *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	if first := via[0].URL; q.URL.Host != first.Host || q.URL.Scheme == "http" && first.Scheme == "https" {
		q.Header = http.Header{"User-Agent": via[0].Header["User-Agent"]}
	}
	return nil
}

func (r *run) save() error { return r.Save(*r.rec) }

func (r *run) tell(format string, a ...any) {
	e := Event{r.Now().UTC(), fmt.Sprintf(format, a...)}
	r.rec.Events = append(r.rec.Events, e)
	r.Tell(e)
	_ = r.save()
}

func (r *run) end(status, reason string) error {
	r.rec.Status, r.rec.Reason, r.rec.Ended = status, reason, r.Now().UTC()
	return r.save()
}

// steps goes through the shares and returns why it stopped, if it did.
func (r *run) steps(ctx context.Context) error {
	if r.Stopped() {
		return errStopped
	}
	if err := r.t.Start(ctx); err != nil {
		return fmt.Errorf("the new version could not be prepared: %w", err)
	}
	r.rec.State = r.t.Remember()
	// Where the new version has an address of its own, it is tried before
	// anyone is sent to it.
	if old, new, err := r.t.Reach(ctx); err == nil && new != nil {
		old.close()
		new.close()
		if err := r.watch(ctx, 0); err != nil {
			return err
		}
	}
	for _, p := range r.t.Shares(r.Shares) {
		if r.Stopped() {
			return errStopped
		}
		since := r.Now()
		r.rec.Share = p // also when Shift fails half-way
		if err := r.t.Shift(ctx, p); err != nil {
			return &breach{fmt.Sprintf("moving %d%% of the traffic failed: %v", p, err), since}
		}
		r.rec.State = r.t.Remember()
		r.tell("%d%% of the traffic goes to %s", p, r.rec.New)
		if err := r.watch(ctx, p); err != nil {
			return err
		}
	}
	r.tell("%s is live", r.rec.New)
	return nil
}

// watch waits until the new version runs and then compares it with the old
// one for the hold time.
func (r *run) watch(ctx context.Context, share int) error {
	began := r.Now()
	bad := func(err error) error { return &breach{err.Error(), began} }
	for {
		if r.Stopped() {
			return errStopped
		}
		err := r.t.Healthy(ctx)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !errors.Is(err, ErrNotReady) {
			return bad(err)
		}
		if r.Now().Sub(began) > r.Ready {
			return bad(fmt.Errorf("the new version is not ready after %s (%w)", r.Ready, err))
		}
		if err := sleep(ctx, time.Second); err != nil {
			return err
		}
	}
	old, new, err := r.t.Reach(ctx)
	if err != nil {
		return bad(fmt.Errorf("the new version cannot be reached: %w", err))
	}
	if new == nil && r.Public != "" && share > 0 {
		new = &Address{URL: strings.TrimRight(r.Public, "/")}
	}
	defer old.close()
	defer new.close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	m := &meter{limits: r.Limits, now: r.Now, client: r.Client, paths: r.Paths, every: r.Every}
	if len(m.paths) == 0 {
		m.paths = []string{"/"}
	}
	m.earlier = r.earlier
	if old == nil {
		// The old version gets no more traffic: compare with its last answers.
		m.old = r.before
	} else {
		m.earlier.sent += r.before.sent
		m.earlier.failed += r.before.failed
	}
	m.start(ctx, old, new)
	hold := r.Hold
	if share == 0 {
		hold = min(hold, 15*time.Second)
	}
	fails := make([]int, len(r.Checks))
	tick := time.NewTicker(min(time.Second, max(r.Every, 10*time.Millisecond)))
	defer tick.Stop()
	nextCheck := r.Now()
	for start := r.Now(); ; {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		if r.Stopped() {
			return errStopped
		}
		now := r.Now()
		over := now.Sub(start) >= hold
		if b := m.judge(over); b != nil {
			return b
		}
		if now.After(nextCheck) || over {
			nextCheck = now.Add(3 * time.Second)
			if err := r.t.Healthy(ctx); err != nil && !errors.Is(err, ErrNotReady) && ctx.Err() == nil {
				return &breach{err.Error(), now}
			}
			for i, c := range r.Checks {
				if share == 0 {
					break // these look at the live service, which has not changed
				}
				if err := c.Run(ctx); err == nil {
					fails[i] = 0
				} else if fails[i]++; fails[i] >= 2 && ctx.Err() == nil {
					return &breach{fmt.Sprintf("%s: %v", c.Name, err), now.Add(-3 * time.Second)}
				}
			}
			if over && slices.Max(append(fails, 0)) > 0 {
				over = false // a check has just failed once: look again first
			}
		}
		// Wait up to twice as long for enough answers to compare the times.
		if over && m.enough(now.Sub(start) < 2*hold) {
			// The last answers may have come in after the look above.
			if b := m.judge(true); b != nil {
				return b
			}
			if m.old.on {
				r.before, r.earlier = m.oldKnown(), m.earlier
			}
			if s := m.summary(); s != "" {
				r.tell("%s", s)
			}
			return nil
		}
		if now.Sub(start) > 3*hold+10*time.Second {
			return &breach{"too few answers to judge the new version", start}
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
