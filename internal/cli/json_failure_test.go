// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// runMain does what cmd/kestiro does.
func runMain(args ...string) (stdout, stderr string, code int) {
	var out, errs bytes.Buffer
	app := &App{Out: &out, Err: &errs}
	root := Root(app)
	root.SetOut(&out)
	root.SetErr(&errs)
	cmd, err := Execute(context.Background(), root, args)
	app.Close()
	PrintFailure(app, cmd, args, err)
	return out.String(), errs.String(), core.CodeOf(err)
}

// TestREQ_CLI003_FailuresAnswerInJSON: a script that asked for JSON gets the
// reason as JSON, whatever went wrong, and never two documents.
func TestREQ_CLI003_FailuresAnswerInJSON(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	for name, c := range map[string]struct {
		args []string
		code int
		say  string
	}{
		"an unknown command":         {[]string{"--json", "scann"}, core.ExitUsage, "unknown command"},
		"an unknown sub-command":     {[]string{"guard", "kil", "--json"}, core.ExitUsage, "unknown command"},
		"an unknown option":          {[]string{"version", "--json", "--colour"}, core.ExitUsage, "unknown flag"},
		"a missing argument":         {[]string{"evidence", "bundle", "--json"}, core.ExitUsage, "arg"},
		"a folder that is not there": {[]string{"--json", "evidence", "bundle", filepath.Join(t.TempDir(), "none")}, 0, "none"},
	} {
		out, errs, code := runMain(c.args...)
		var got commandFailed
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Errorf("%s: %q is not JSON: %v", name, out, err)
			continue
		}
		if got.OK || got.ExitCode != code || code == 0 || (c.code != 0 && code != c.code) || !strings.Contains(got.Error, c.say) {
			t.Errorf("%s: exit %d, %+v", name, code, got)
		}
		if !strings.HasPrefix(errs, "kestiro: ") {
			t.Errorf("%s: the person sees %q", name, errs)
		}
	}
	if out, errs, code := runMain("scann"); out != "" || code != core.ExitUsage || errs == "" {
		t.Errorf("without --json: %q %q %d", out, errs, code)
	}
	if out, _, _ := runMain("scann", "--", "--json"); out != "" {
		t.Errorf("--json after -- is not an option: %q", out)
	}

	// A check that did not pass has answered already: one document.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, code := runMain("--json", "evidence", "verify", dir)
	if code == 0 {
		t.Fatal("a folder without a signature is valid")
	}
	dec := json.NewDecoder(strings.NewReader(out))
	var v map[string]any
	if err := dec.Decode(&v); err != nil || dec.More() {
		t.Errorf("%v: %q", err, out)
	}
	if _, isFailure := v["exit_code"]; isFailure {
		t.Errorf("the result was replaced: %q", out)
	}
	// Commands that speak another protocol on standard output stay clean.
	app := &App{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, JSON: true}
	root := Root(app)
	hook, _, err := root.Find([]string{"guard", "hook"})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	app.Out = &outWriter{Writer: &buf}
	PrintFailure(app, hook, []string{"guard", "hook", "--json"}, core.Usage("no"))
	if buf.Len() != 0 {
		t.Errorf("the hook answered %q", buf.String())
	}
}
