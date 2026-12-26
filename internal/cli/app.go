// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/codefreex/kestiro/pkg/store"
)

// App carries global flags and shared resources for every command.
type App struct {
	JSON       bool
	ConfigPath string
	ProjectDir string
	Model      string
	BudgetUSD  float64
	Offline    bool
	NoUpdate   bool
	Yes        bool
	Verbose    int
	NoColor    bool

	Out io.Writer
	Err io.Writer

	db *store.DB
	// owner is set when this App works on a database of its own (cmd_disclose
	// research): the spending limits and Stop agents are still the owner's.
	owner *App
	// notes are Infof lines kept for the --json answer (json_output.go).
	notes []string
}

// DB opens the local database once per process.
func (a *App) DB(ctx context.Context) (*store.DB, error) {
	if a.db != nil {
		return a.db, nil
	}
	db, err := store.OpenDefault(ctx)
	if err != nil {
		return nil, err
	}
	a.db = db
	return db, nil
}

// main is the App whose database holds the limits and Stop agents.
func (a *App) main() *App {
	if a.owner != nil {
		return a.owner
	}
	return a
}

// Close releases resources.
func (a *App) Close() {
	if a.db != nil {
		a.db.Close()
	}
}

// Print writes v as JSON when --json is set, otherwise calls human().
func (a *App) Print(v any, human func(w io.Writer)) error {
	if a.JSON {
		enc := json.NewEncoder(a.Out)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	human(a.Out)
	return nil
}

// Infof prints a line to stderr. With --json it is kept, and becomes the
// answer of a command that prints nothing else.
func (a *App) Infof(format string, args ...any) {
	if a.JSON {
		a.notes = append(a.notes, fmt.Sprintf(format, args...))
		return
	}
	fmt.Fprintf(a.Err, format+"\n", args...)
}

// Debugf prints when -v is set.
func (a *App) Debugf(format string, args ...any) {
	if a.Verbose > 0 {
		fmt.Fprintf(a.Err, format+"\n", args...)
	}
}

// Project returns the project folder (flag or working directory).
func (a *App) Project() string {
	if a.ProjectDir != "" {
		return a.ProjectDir
	}
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return wd
}
