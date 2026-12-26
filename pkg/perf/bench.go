// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package perf

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Bench measures two commands against each other.
type Bench struct {
	Before, After func(ctx context.Context) *exec.Cmd
	Runs          int // of each, after the warm-up
	Warmup        int
	Progress      func(done, all int)
}

// Run runs both commands in turns, so that a machine that gets slower or
// faster over time affects both the same. The times are in milliseconds.
func (b Bench) Run(ctx context.Context) (before, after []float64, err error) {
	sides := [2]struct {
		name string
		cmd  func(context.Context) *exec.Cmd
		out  *[]float64
	}{{"before", b.Before, &before}, {"after", b.After, &after}}
	for i := -b.Warmup; i < b.Runs; i++ {
		first := i & 1 // before-after, after-before, ...
		for _, s := range [2]int{first, 1 - first} {
			took, err := timed(ctx, sides[s].cmd(ctx))
			if err != nil {
				return nil, nil, fmt.Errorf("the %q command failed: %w", sides[s].name, err)
			}
			if i >= 0 {
				*sides[s].out = append(*sides[s].out, took)
			}
		}
		if b.Progress != nil && i >= 0 {
			b.Progress(i+1, b.Runs)
		}
	}
	return before, after, nil
}

func timed(ctx context.Context, cmd *exec.Cmd) (float64, error) {
	var out tail
	cmd.Stdout, cmd.Stderr = &out, &out
	start := time.Now()
	err := cmd.Run()
	took := time.Since(start)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err != nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			err = errors.New(err.Error() + ": " + s)
		}
		return 0, err
	}
	return float64(took) / float64(time.Millisecond), nil
}

// tail keeps the last part of what a program prints.
type tail []byte

func (t *tail) Write(p []byte) (int, error) {
	const most = 500
	*t = append(*t, p...)
	if n := len(*t); n > most {
		*t = append((*t)[:0], (*t)[n-most:]...)
	}
	return len(p), nil
}
