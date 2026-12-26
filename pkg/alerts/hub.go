// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package alerts tells people what happens in Kestiro. It watches the local
// database for held actions, serious findings, urgent advisories, blocked
// attacks, incidents, budgets, scheduled jobs and recoveries, and hands each
// one to the channels a person chose (pkg/notify). It also starts the
// scheduled jobs that wait for such an event.
//
// Every Kestiro program shares one queue in the database. One of them, the
// one that holds the worker lease, reads the sources and sends. The console
// runs a Hub for as long as it is open; a short program such as a hook
// starts a small one in the background when it leaves something to send.
package alerts

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/watchers"
)

const (
	workerMark  = "worker"
	consoleMark = "console"
	startedMark = "worker_started"

	leaseTTL   = 15 * time.Second
	tick       = time.Second
	cleanEvery = time.Hour
	dueEvery   = 10 * time.Minute
	// patience is how long a round waits for its messages. A slow channel
	// goes on in the background, so new held actions still go out at once.
	patience = 2 * time.Second
	// idleFor is how long the background helper stays after the last thing
	// to do, so a burst of held actions starts it once.
	idleFor = 20 * time.Second
	// waitFor is the longest the helper waits for alerts held by quiet
	// hours. Alerts due later are sent by the next Kestiro program.
	waitFor = 14 * time.Hour
)

// Hub reads the sources and sends the alerts.
type Hub struct {
	DB       *store.DB
	Channels *notify.ChannelStore
	// Approvals answers and lists held actions. Nil makes one on DB.
	Approvals *approvals.Service
	// CloudLink is the page of Kestiro Cloud where held actions can be
	// answered, or empty when this computer is not linked.
	CloudLink func(ctx context.Context) string
	// Listen answers buttons pressed in Slack for one channel until ctx
	// ends (pkg/approvals/slackapp). Nil leaves the buttons off.
	Listen func(ctx context.Context, ch notify.Channel) error
	// Advisories checks the projects for urgent advisories. Nil skips it.
	Advisories *AdvisoryWatch
	Now        func() time.Time
	Logf       func(format string, args ...any)

	once    sync.Once
	id      string
	center  *notify.Center
	appr    *approvals.Alerts
	mu      sync.Mutex
	listens map[string]*listening
	nextDue time.Time
	nextTi  time.Time
	cleaned time.Time
	cursors map[string]*cursor
}

// cursor is how far a source was read. It is written down now and then, not
// for every row: a publish has a key, so what is read twice is told once.
type cursor struct {
	last  int64
	saved int64
	at    time.Time
}

type listening struct {
	cancel context.CancelFunc
	done   chan struct{}
	stamp  time.Time
}

func (h *Hub) init() {
	h.once.Do(func() {
		h.id = core.NewID("hub")
		h.center = &notify.Center{Channels: h.Channels, Now: h.Now, Logf: h.logf}
		svc := h.Approvals
		if svc == nil {
			svc = approvals.New(h.DB, approvals.Options{Now: h.Now})
		}
		h.appr = &approvals.Alerts{S: svc, Center: h.center, Link: h.link}
		h.listens = map[string]*listening{}
		h.cursors = map[string]*cursor{}
	})
}

func (h *Hub) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h *Hub) logf(f string, a ...any) {
	if h.Logf != nil {
		h.Logf("%s", redact.String(fmt.Sprintf(f, a...)))
	}
}

// Center is the queue the hub sends from.
func (h *Hub) Center() *notify.Center {
	h.init()
	return h.center
}

// link is the page where a held action can be answered: the address a person
// set, else the console running on this computer, else Kestiro Cloud.
func (h *Hub) link(ctx context.Context, id string) string {
	if base := h.base(ctx); base != "" {
		if id == "" {
			return base + "/approvals"
		}
		return base + "/approvals/" + url.PathEscape(id)
	}
	if h.CloudLink != nil {
		return h.CloudLink(ctx)
	}
	return ""
}

// base is the address of a console people can open, without a slash at the
// end.
func (h *Hub) base(ctx context.Context) string {
	if set, err := h.Center().Settings(ctx); err == nil && set.ConsoleURL != "" {
		return strings.TrimRight(set.ConsoleURL, "/")
	}
	v, ok, err := h.Channels.Mark(ctx, consoleMark)
	if err != nil || !ok {
		return ""
	}
	until, addr, _ := strings.Cut(v, "|")
	ms, err := strconv.ParseInt(until, 10, 64)
	if err != nil || ms < h.now().UnixMilli() {
		return ""
	}
	return strings.TrimRight(addr, "/")
}

// ConsoleAt records that a console answers at addr for the next two minutes,
// so alerts can link to it. The console calls it again while it runs. The
// address carries no sign-in.
func ConsoleAt(ctx context.Context, ch *notify.ChannelStore, addr string, now time.Time) error {
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("the console address is not valid")
	}
	return ch.SetMark(ctx, consoleMark, fmt.Sprintf("%d|%s://%s", now.Add(2*time.Minute).UnixMilli(), u.Scheme, u.Host))
}

// lease takes or renews the right to read the sources and send.
func (h *Hub) lease(ctx context.Context) (bool, error) {
	now := h.now()
	res, err := h.DB.ExecContext(ctx, `INSERT INTO notify_marks(name,value,at) VALUES(?,?,?)
		ON CONFLICT(name) DO UPDATE SET value=excluded.value, at=excluded.at
		WHERE CAST(substr(notify_marks.value,1,instr(notify_marks.value,'|')-1) AS INTEGER)<? OR substr(notify_marks.value,instr(notify_marks.value,'|')+1)=?`,
		workerMark, fmt.Sprintf("%d|%s", now.Add(leaseTTL).UnixMilli(), h.id), now.Format(time.RFC3339Nano), now.UnixMilli(), h.id)
	if err != nil {
		return false, fmt.Errorf("take the alert worker lease: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (h *Hub) release() {
	_, _ = h.DB.ExecContext(context.Background(), `DELETE FROM notify_marks WHERE name=? AND substr(value,instr(value,'|')+1)=?`, workerMark, h.id)
}

// WorkerAlive reports whether some Kestiro program is sending alerts now.
func WorkerAlive(ctx context.Context, ch *notify.ChannelStore, now time.Time) bool {
	v, ok, err := ch.Mark(ctx, workerMark)
	if err != nil || !ok {
		return false
	}
	until, _, _ := strings.Cut(v, "|")
	ms, err := strconv.ParseInt(until, 10, 64)
	return err == nil && ms >= now.UnixMilli()
}

// Step reads every source once and sends what is due. It returns how many
// held actions still wait for an answer.
func (h *Hub) Step(ctx context.Context) (int, error) { return h.step(ctx, 0) }

// step is Step that waits this long for the messages, or 0 for all of them.
func (h *Hub) step(ctx context.Context, wait time.Duration) (int, error) {
	h.init()
	var errs []error
	open, err := h.appr.Step(ctx)
	if err != nil {
		errs = append(errs, err)
	}
	for _, s := range sources {
		if err := h.tail(ctx, s); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.name, err))
		}
	}
	if err := h.saveCursors(ctx, false); err != nil {
		errs = append(errs, err)
	}
	now := h.now()
	if h.Advisories != nil && !now.Before(h.nextTi) {
		h.nextTi = now.Add(advisoryLook)
		h.Advisories.Start(ctx, h.center.Active(ctx, notify.CatAdvisories) || h.jobWaits(ctx, watchers.TriggerAdvisoryExploited))
	}
	if !now.Before(h.nextDue) {
		h.nextDue = now.Add(dueEvery)
		if err := h.dueSoon(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if _, err := h.center.DeliverWithin(ctx, wait); err != nil {
		errs = append(errs, err)
	}
	if now.Sub(h.cleaned) > cleanEvery {
		h.cleaned = now
		if err := h.center.Clean(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return open, errors.Join(errs...)
}

// jobWaits reports whether a job that may run waits for a kind of event.
func (h *Hub) jobWaits(ctx context.Context, kind string) bool {
	jobs, err := (&watchers.Store{DB: h.DB}).Jobs(ctx)
	if err != nil {
		return false
	}
	for _, j := range jobs {
		if j.State != watchers.StateActive {
			continue
		}
		for _, t := range j.Triggers {
			if t.Kind == kind {
				return true
			}
		}
	}
	return false
}

// Run sends alerts until ctx ends. While another Kestiro program holds the
// lease it waits, and takes over within 15 seconds when that one ends.
func (h *Hub) Run(ctx context.Context) error {
	return h.loop(ctx, func(int) bool { return false })
}

// RunUntilIdle sends alerts until no held action waits and the queue is
// empty. It returns at once when another program already sends.
func (h *Hub) RunUntilIdle(ctx context.Context) error {
	h.init()
	if WorkerAlive(ctx, h.Channels, h.now()) {
		return nil
	}
	busy := h.now()
	return h.loop(ctx, func(open int) bool {
		now := h.now()
		n, next, err := h.center.Waiting(ctx)
		if open > 0 || err != nil || (n > 0 && next.Before(now.Add(waitFor))) {
			busy = now
			return false
		}
		return now.Sub(busy) >= idleFor
	})
}

func (h *Hub) loop(ctx context.Context, done func(open int) bool) error {
	h.init()
	defer h.release()
	defer h.center.Wait()
	defer h.saveCursors(context.WithoutCancel(ctx), true)
	defer h.stopListening()
	if h.Advisories != nil {
		defer h.Advisories.Wait()
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	said := ""
	var mine bool
	var asked time.Time
	for {
		var err error
		// Every write can make another program's transaction start again, so
		// the lease is renewed a few times before it ends, not every second.
		if !mine || time.Since(asked) >= leaseTTL/3 {
			asked = time.Now()
			had := mine
			if mine, err = h.lease(ctx); mine && !had {
				h.cursors = map[string]*cursor{} // another program may have read on
			}
		}
		if err == nil && mine {
			h.listen(ctx)
			var open int
			open, err = h.step(ctx, patience)
			if ctx.Err() == nil && done(open) {
				return nil
			}
		} else if err == nil {
			h.stopListening()
			if done(0) {
				return nil
			}
		}
		if err != nil && ctx.Err() == nil && err.Error() != said {
			said = err.Error() // the same trouble is written down once
			h.logf("Alerts: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// listen keeps one listener per Slack app channel that can take answers.
func (h *Hub) listen(ctx context.Context) {
	if h.Listen == nil {
		return
	}
	all, err := h.Channels.List(ctx)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	want := map[string]bool{}
	for _, ch := range all {
		if ch.Kind != notify.KindSlackApp || !ch.Enabled {
			continue
		}
		if tok, err := h.Channels.Secret(ch, "app_token"); err != nil || tok == "" {
			continue
		}
		want[ch.ID] = true
		if l := h.listens[ch.ID]; l != nil {
			if l.stamp.Equal(ch.ChangedAt) {
				continue
			}
			l.cancel()
			<-l.done
		}
		lctx, cancel := context.WithCancel(ctx)
		l := &listening{cancel: cancel, done: make(chan struct{}), stamp: ch.ChangedAt}
		h.listens[ch.ID] = l
		go func() {
			defer close(l.done)
			if err := h.Listen(lctx, ch); err != nil && lctx.Err() == nil {
				h.logf("Slack channel %s cannot take answers: %v", ch.ID, err)
				_ = h.Channels.SetMark(lctx, listenMark(ch.ID), ch.ChangedAt.Format(time.RFC3339Nano)+"|"+redact.String(err.Error()))
			}
		}()
	}
	for id, l := range h.listens {
		if !want[id] {
			l.cancel()
			<-l.done
			delete(h.listens, id)
		}
	}
}

func listenMark(id string) string { return "listen:" + id }

// ListenProblem says why the buttons in a Slack channel do not work, or
// nothing. A channel that was changed since then is tried again.
func ListenProblem(ctx context.Context, st *notify.ChannelStore, ch notify.Channel) string {
	if ch.Kind != notify.KindSlackApp || !ch.Enabled {
		return ""
	}
	v, ok, err := st.Mark(ctx, listenMark(ch.ID))
	at, why, _ := strings.Cut(v, "|")
	if err != nil || !ok || at != ch.ChangedAt.Format(time.RFC3339Nano) {
		return ""
	}
	return "Nobody can answer from Slack: " + why
}

func (h *Hub) stopListening() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, l := range h.listens {
		l.cancel()
		<-l.done
		delete(h.listens, id)
	}
}
