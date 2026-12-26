// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import (
	"context"
	"errors"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind"
)

const (
	lateEvery = 10 * time.Second
	lateFor   = time.Hour
)

// Watch implements History.
func (k *Keeper) Watch(ctx context.Context, database string) (func(context.Context, []rewind.Work) error, error) {
	list, err := k.sources(ctx, database)
	if err != nil {
		return nil, err
	}
	type begun struct {
		source string
		t      *rewind.Target
		after  rewind.Place
	}
	var all []begun
	var errs []error
	for _, s := range list {
		t, err := k.connect(ctx, s)
		if err == nil {
			var p rewind.Place
			if p, err = t.Place(ctx); err == nil {
				all = append(all, begun{s.Name, t, p})
			}
		}
		if err != nil && !errors.Is(err, rewind.ErrNotCaptured) {
			errs = append(errs, err)
		}
	}
	if len(all) == 0 {
		return nil, errors.Join(errs...)
	}
	return func(ctx context.Context, w []rewind.Work) error {
		var errs []error
		for _, b := range all {
			upto, err := b.t.Place(ctx)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			part := make([]rewind.Work, len(w))
			for i, x := range w {
				x.After, x.Upto = b.after, upto
				part[i] = x
			}
			if _, err := b.t.Attribute(ctx, part, time.Second); err != nil {
				errs = append(errs, err)
				k.later(lateWork{b.source, part, time.Now().Add(lateFor)})
			}
		}
		return errors.Join(errs...)
	}, errors.Join(errs...)
}

// later tries work again until it is recorded: a recovery that runs right
// now, or a database that is away, must not lose it.
func (k *Keeper) later(w lateWork) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.late = append(k.late, w)
	if k.trying {
		return
	}
	select {
	case <-k.closed:
		return
	default:
	}
	k.trying = true
	k.tries.Go(k.retry)
}

func (k *Keeper) retry() {
	t := time.NewTicker(lateEvery)
	defer t.Stop()
	for last := false; !last; {
		select {
		case <-k.closed:
			last = true
		case <-t.C:
		}
		k.mu.Lock()
		todo := k.late
		k.late = nil
		k.mu.Unlock()
		var left []lateWork
		for _, w := range todo {
			ctx, cancel := context.WithTimeout(context.Background(), historyWait)
			if err := k.record(ctx, w); err != nil && time.Now().Before(w.until) {
				left = append(left, w)
			}
			cancel()
		}
		k.mu.Lock()
		if k.late = append(left, k.late...); len(k.late) == 0 {
			k.trying = false
			k.mu.Unlock()
			return
		}
		k.mu.Unlock()
	}
}

func (k *Keeper) record(ctx context.Context, w lateWork) error {
	s, err := k.local.Source(ctx, w.source)
	if err != nil {
		return err
	}
	t, err := k.connect(ctx, s)
	if err != nil {
		return err
	}
	_, err = t.Attribute(ctx, w.work, historyWait/2)
	return err
}
