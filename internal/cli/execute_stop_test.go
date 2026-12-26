// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestStoppedInPlainWords: Ctrl+C is not an internal error, and nobody has to
// know what a context is.
func TestStoppedInPlainWords(t *testing.T) {
	const plain = "stopped before it was finished"
	broken := errors.New("the disk is full")
	for name, c := range map[string]struct {
		stop bool // Ctrl+C while it runs
		err  func(context.Context) error
		say  string
		code int
	}{
		"stopped":                       {true, func(ctx context.Context) error { return ctx.Err() }, plain, core.ExitPartial},
		"stopped deep inside":           {true, func(ctx context.Context) error { return fmt.Errorf("read a.txt: %w", ctx.Err()) }, plain, core.ExitPartial},
		"stopped by the command itself": {false, func(context.Context) error { return context.Canceled }, plain, core.ExitPartial},
		"it says how to go on": {true, func(context.Context) error {
			return &core.ExitError{Code: core.ExitPartial, Err: errors.New("stopped; continue with --resume")}
		}, "stopped; continue with --resume", core.ExitPartial},
		"another problem at that moment": {true, func(context.Context) error { return broken }, "the disk is full", core.ExitInternal},
		"another problem":                {false, func(context.Context) error { return broken }, "the disk is full", core.ExitInternal},
	} {
		ctx, stop := context.WithCancel(context.Background())
		root := &cobra.Command{Use: "kestiro", SilenceErrors: true, SilenceUsage: true}
		root.AddCommand(&cobra.Command{Use: "work", RunE: func(cmd *cobra.Command, _ []string) error {
			if c.stop {
				stop()
			}
			return c.err(cmd.Context())
		}})
		var out, errs bytes.Buffer
		app := &App{Out: &out, Err: &errs, JSON: true}
		cmd, err := Execute(ctx, root, []string{"work"})
		stop()
		PrintFailure(app, cmd, []string{"work"}, err)
		var got commandFailed
		if uerr := json.Unmarshal(out.Bytes(), &got); uerr != nil {
			t.Fatalf("%s: %q: %v", name, out.String(), uerr)
		}
		if core.CodeOf(err) != c.code || got.Error != c.say || strings.TrimSpace(errs.String()) != "kestiro: "+c.say {
			t.Errorf("%s: exit %d, %q, %+v", name, core.CodeOf(err), errs.String(), got)
		}
		if c.say == plain && !errors.Is(err, context.Canceled) {
			t.Errorf("%s: the cause is lost", name)
		}
	}
}
