// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
)

// Execute runs one command line. A command line the program cannot understand
// (an unknown command or option, a missing or extra argument) ends with exit
// code 2, so a script can tell a typing mistake from a problem in Kestiro.
func Execute(ctx context.Context, root *cobra.Command, args []string) (*cobra.Command, error) {
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return asUsage(err) })
	usageArgs(root)
	// Without this, `kestiro guard kil` would show the help of `guard` and
	// report success.
	if c, rest, err := root.Find(args); err == nil && c.HasParent() && c.HasSubCommands() && !c.Runnable() {
		if name := firstArg(c, rest); name != "" && name != "help" {
			return c, core.Usage("%s", unknownCommand(c, name))
		}
	}
	root.SetArgs(args)
	c, err := root.ExecuteContextC(ctx)
	if err != nil {
		if _, _, ferr := root.Find(args); ferr != nil {
			err = asUsage(err)
		}
		if ctx.Err() != nil || err == context.Canceled { //nolint:errorlint // with words around it the reason may be another one
			err = stopped(err)
		}
	}
	return c, err
}

// stopped says in plain words that the command was ended, usually with Ctrl+C.
// A command that explains itself, for example how to continue, keeps its own
// words.
func stopped(err error) error {
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), context.Canceled.Error()) {
		return err
	}
	return &core.ExitError{Code: core.ExitPartial, Err: stoppedError{err}}
}

type stoppedError struct{ cause error }

func (stoppedError) Error() string   { return "stopped before it was finished" }
func (e stoppedError) Unwrap() error { return e.cause }

// asUsage gives an error exit code 2, unless it already carries a code.
func asUsage(err error) error {
	var coded *core.ExitError
	if err == nil || errors.As(err, &coded) {
		return err
	}
	return &core.ExitError{Code: core.ExitUsage, Err: err}
}

func usageArgs(c *cobra.Command) {
	if check := c.Args; check != nil {
		c.Args = func(c *cobra.Command, args []string) error { return asUsage(check(c, args)) }
	}
	for _, s := range c.Commands() {
		usageArgs(s)
	}
}

// firstArg returns the first word that is neither an option nor its value.
func firstArg(c *cobra.Command, args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return ""
		case strings.HasPrefix(a, "--"):
			if name := a[2:]; !strings.Contains(name, "=") {
				if f := c.Flag(name); f != nil && f.NoOptDefVal == "" {
					i++
				}
			}
		case len(a) > 1 && a[0] == '-':
			if f := c.Flags().ShorthandLookup(a[len(a)-1:]); f != nil && f.NoOptDefVal == "" {
				i++
			}
		default:
			return a
		}
	}
	return ""
}

func unknownCommand(c *cobra.Command, name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "unknown command %q for %q", name, c.CommandPath())
	if c.SuggestionsMinimumDistance <= 0 {
		c.SuggestionsMinimumDistance = 2
	}
	if s := c.SuggestionsFor(name); len(s) > 0 {
		b.WriteString("\n\nDid you mean this?\n")
		for _, n := range s {
			fmt.Fprintf(&b, "\t%v\n", n)
		}
	}
	return b.String()
}
