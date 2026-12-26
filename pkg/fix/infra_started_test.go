// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

// answers is a runner that gives one prepared answer after the other, and the
// last one again and again.
type answers struct {
	list []sandbox.Result
	n    int
}

func (a *answers) Name() string                    { return "docker" }
func (a *answers) Isolation() sandbox.Level        { return sandbox.LevelContainer }
func (a *answers) Available(context.Context) error { return nil }
func (a *answers) Run(context.Context, sandbox.Spec) (sandbox.Result, error) {
	r := a.list[min(a.n, len(a.list)-1)]
	a.n++
	return r, nil
}

// A container that did not start, or was ended by a limit, says nothing about
// the changed file: the check is left out, and the file is not called wrong.
func TestREQ_FIX009_OnlyTheToolItselfRejectsAFile(t *testing.T) {
	down := sandbox.Result{ExitCode: 128, Stderr: []byte("time=\"2026-12-24T23:22:02Z\" level=error msg=\"Error waiting for container: cannot start a stopped process\"\ndocker: Error response from daemon: cannot start a stopped process\n")}
	valid := sandbox.Result{Stdout: []byte("kestiro-tool-started\nSuccess! The configuration is valid.\n")}
	wrong := sandbox.Result{ExitCode: 1, Stdout: []byte("kestiro-tool-started\n"), Stderr: []byte("Error: Unsupported argument\n")}
	silent := sandbox.Result{}
	for _, c := range []struct {
		name  string
		list  []sandbox.Result
		runs  int
		state string
		says  string
	}{
		{"never started", []sandbox.Result{down}, 3, FileSkipped, "could not start"},
		{"started the second time", []sandbox.Result{down, valid}, 2, FilePassed, ""},
		{"wrong the second time", []sandbox.Result{down, wrong}, 3, FileFailed, "Unsupported argument"},
		{"ended without a word", []sandbox.Result{silent}, 3, FileSkipped, "could not start"},
		{"out of memory", []sandbox.Result{{ExitCode: 137, LimitHit: "memory", Stdout: []byte("kestiro-tool-started\n")}}, 1, FileSkipped, "ran out of memory"},
		{"valid", []sandbox.Result{valid}, 1, FilePassed, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			t.Setenv("KESTIRO_HOME", t.TempDir())
			db, err := store.OpenDefault(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			dir, base := t.TempDir(), t.TempDir()
			for _, d := range []string{dir, base} {
				if err := os.WriteFile(filepath.Join(d, "main.tf"), []byte("locals {}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// The unchanged file is valid.
			run := &answers{list: c.list}
			if c.state == FileFailed {
				run.list = append(run.list[:len(run.list):len(run.list)], valid)
			}
			e := &engine{o: Options{Sandbox: &verify.Sandbox{Runners: []sandbox.Runner{run}, DB: db}}, base: &verify.Workspace{Dir: base}, res: &Result{}}
			cand := &Candidate{N: 1, Files: []string{"main.tf"}}
			if err := e.checkFiles(ctx, dir, cand); err != nil {
				t.Fatal(err)
			}
			if len(cand.FileChecks) != 1 {
				t.Fatalf("checks: %+v", cand.FileChecks)
			}
			fc := cand.FileChecks[0]
			if fc.State != c.state || !strings.Contains(fc.Detail, c.says) || run.n != c.runs {
				t.Errorf("after %d runs: %+v", run.n, fc)
			}
			if bad := cand.Discarded != "" || cand.Valid != nil && !*cand.Valid; bad != (c.state == FileFailed) {
				t.Errorf("the fix was ruled out: %q", cand.Discarded)
			}
		})
	}
}
