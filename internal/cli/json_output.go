// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
)

// commandDone is what a command that only does something (pause a job,
// remove a skill) prints with --json when it succeeded, so a script always
// gets a JSON answer (CLI-003).
type commandDone struct {
	OK bool `json:"ok"`
	// Messages are the lines a person would have seen.
	Messages []string `json:"messages"`
}

// commandFailed is what --json prints when a command could not do its work,
// so a script reads the reason in the same place as the answer.
type commandFailed struct {
	OK       bool   `json:"ok"` // always false
	Error    string `json:"error"`
	ExitCode int    `json:"exit_code"`
}

// PrintFailure tells the person, and with --json also the script, why a command
// failed. A command that already printed its result (a scan that found
// something, a check that did not pass) has answered: then only the exit code
// and the line on the error output follow.
func PrintFailure(app *App, cmd *cobra.Command, args []string, err error) {
	if err == nil {
		return
	}
	fmt.Fprintln(app.Err, "kestiro:", err)
	if !app.JSON && !asksJSON(args) {
		return
	}
	if cmd != nil && longRunning[strings.TrimPrefix(cmd.CommandPath(), "kestiro ")] {
		return
	}
	if w, ok := app.Out.(*outWriter); ok && w.wrote {
		return
	}
	b, merr := json.MarshalIndent(commandFailed{Error: err.Error(), ExitCode: core.CodeOf(err)}, "", "  ")
	if merr != nil {
		return
	}
	fmt.Fprintln(app.Out, string(b))
}

// asksJSON finds --json on a command line that could not be understood, so
// that app.JSON was never set.
func asksJSON(args []string) bool {
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "--json", "--json=true":
			return true
		}
	}
	return false
}

// checkOutput, when set (in tests), receives what each command printed.
var checkOutput func(command string, out []byte)

// outWriter remembers whether a command printed anything.
type outWriter struct {
	io.Writer
	wrote bool
	kept  *bytes.Buffer
}

func (w *outWriter) Write(p []byte) (int, error) {
	w.wrote = true
	if w.kept != nil {
		w.kept.Write(p)
	}
	return w.Writer.Write(p)
}

// answerJSON makes every successful --json command answer in JSON, even one
// that has nothing to show.
func answerJSON(app *App, root *cobra.Command) {
	if app.Out == nil {
		return
	}
	w := &outWriter{Writer: app.Out}
	if checkOutput != nil {
		w.kept = &bytes.Buffer{}
	}
	app.Out = w
	root.PersistentPostRunE = func(cmd *cobra.Command, args []string) error {
		if !app.JSON || app.Out != w {
			return nil
		}
		if !w.wrote && !longRunning[strings.TrimPrefix(cmd.CommandPath(), "kestiro ")] {
			msgs := app.notes
			if msgs == nil {
				msgs = []string{}
			}
			if err := app.Print(commandDone{OK: true, Messages: msgs}, nil); err != nil {
				return err
			}
		}
		if w.kept != nil {
			checkOutput(strings.TrimPrefix(cmd.CommandPath(), "kestiro "), w.kept.Bytes())
		}
		return nil
	}
}

// longRunning commands talk to another program on standard output, or serve
// until they are stopped, so nothing is added to their output.
var longRunning = map[string]bool{
	"guard hook": true, "guard proxy": true, "mcp serve": true, "model-test serve": true, "recover store listen": true, "ui": true,
}
