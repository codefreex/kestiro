// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestREQ_CLI003_TypingMistakesAreUsageErrors: exit code 2 for a command line
// that makes no sense, 0 for help (04-cli-spec section 7).
func TestREQ_CLI003_TypingMistakesAreUsageErrors(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	for line, want := range map[string]int{
		"nosuch":                       core.ExitUsage,
		"guard kil":                    core.ExitUsage,
		"guard --project . kil --json": core.ExitUsage,
		"guard --project=. -v kil":     core.ExitUsage,
		"scan --nosuch":                core.ExitUsage,
		"findings show":                core.ExitUsage,
		"findings show one two --json": core.ExitUsage,
		"version extra":                core.ExitUsage,
		"evidence verify":              core.ExitUsage,
		"report --format nosuch":       core.ExitUsage,
		"guard":                        core.ExitOK,
		"guard --json":                 core.ExitOK,
		"guard --help":                 core.ExitOK,
		"guard --project .":            core.ExitOK,
		"help guard":                   core.ExitOK,
		"version":                      core.ExitOK,
		"completion bash":              core.ExitOK,
		"__complete guard ":            core.ExitOK,
	} {
		var out bytes.Buffer
		app := &App{Out: &out, Err: &out}
		root := Root(app)
		root.SetOut(&out)
		root.SetErr(&out)
		_, err := Execute(context.Background(), root, strings.Split(line, " "))
		app.Close()
		if got := core.CodeOf(err); got != want {
			t.Errorf("kestiro %s: exit code %d, want %d (%v)", line, got, want, err)
		}
		if line == "guard kil" && (err == nil || !strings.Contains(err.Error(), "\tkill\n")) {
			t.Errorf("no suggestion: %v", err)
		}
	}
}
