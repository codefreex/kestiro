// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/worker/wire"
)

const (
	// maxHeldEvents is how many events wait while Kestiro Cloud does not answer.
	maxHeldEvents = 1000
	eventsTimeout = 10 * time.Second
)

// threadEvents sends a thread's activity. Events that could not be sent go
// again with the next ones; their numbers make that safe. Sending ends with
// the job, so a stopped job never waits for it.
type threadEvents struct {
	ctx  context.Context
	w    *Worker
	job  string
	tok  string
	seq  int
	held []wire.ThreadEvent
	hide *strings.Replacer
}

func newThreadEvents(ctx context.Context, w *Worker, job, tok, dir string) *threadEvents {
	hide := []string{tok, "[token]"}
	for _, d := range []string{dir, w.cfg.StateDir} {
		if full, err := filepath.Abs(d); err == nil && len(full) > len("C:\\") {
			hide = append(hide, full, "[job folder]", filepath.ToSlash(full), "[job folder]")
		}
	}
	return &threadEvents{ctx: ctx, w: w, job: job, tok: tok, hide: strings.NewReplacer(hide...)}
}

// clean hides the job's token and folder, secrets and personal data. All
// text that leaves a thread job goes through it.
func (e *threadEvents) clean(s string) string {
	return redact.String(e.hide.Replace(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")))
}

func (e *threadEvents) add(ev wire.ThreadEvent) {
	e.seq++
	ev.Seq = e.seq
	ev.Text = clip(e.clean(ev.Text), wire.MaxThreadEventText)
	ev.Detail = clip(e.clean(ev.Detail), wire.MaxThreadEventDetail)
	e.held = append(e.held, ev)
	if n := len(e.held); n > maxHeldEvents {
		e.held = e.held[n-maxHeldEvents:]
	}
	e.flush()
}

func (e *threadEvents) flush() {
	for len(e.held) > 0 && e.ctx.Err() == nil {
		n := min(len(e.held), wire.MaxThreadEvents)
		ctx, cancel := context.WithTimeout(e.ctx, eventsTimeout)
		err := e.w.api.events(ctx, e.job, e.tok, e.held[:n])
		cancel()
		var ae *APIError
		refused := errors.As(err, &ae) && ae.Status < 500 && ae.Status != 429
		if err != nil {
			e.w.cfg.Log.Warn("sending the thread's activity failed", "job", e.job, "error", err.Error())
		}
		if err != nil && !refused {
			return
		}
		e.held = e.held[n:]
	}
}
