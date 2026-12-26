// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestScheduledJobsCommands(t *testing.T) {
	autoHome(t, false)
	proj := t.TempDir()
	out, _, code := runCLI(t, "scheduled-jobs", "presets")
	if code != 0 || !strings.Contains(out, "dependency-watcher") {
		t.Fatalf("presets: %s", out)
	}
	if _, errs, code := runCLI(t, "scheduled-jobs", "create", "--project", proj, "--preset", "dependency-watcher", "--cron", "* * * * *"); code != core.ExitUsage {
		t.Fatalf("every minute: %d %s", code, errs)
	}
	out, errs, code := runCLI(t, "scheduled-jobs", "create", "--project", proj, "--preset", "dependency-watcher", "--json")
	if code != 0 {
		t.Fatalf("create: %d %s", code, errs)
	}
	var v struct {
		ID          string `json:"id"`
		State       string `json:"state"`
		Fingerprint string `json:"fingerprint"`
		Reviewed    bool   `json:"reviewed"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || v.State != "paused" || v.Reviewed {
		t.Fatalf("created: %v %s", err, out)
	}
	if _, errs, code := runCLI(t, "scheduled-jobs", "resume", v.ID); code != core.ExitRefused {
		t.Fatalf("resume without a person: %d %s", code, errs)
	}
	autoInteractive = func() bool { return true }
	if _, errs, code := runCLI(t, "scheduled-jobs", "resume", v.ID); code != core.ExitRefused || !strings.Contains(errs, "review") {
		t.Fatalf("resume before review: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "scheduled-jobs", "review", v.ID, "--fingerprint", v.Fingerprint); code != 0 {
		t.Fatalf("review: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "scheduled-jobs", "resume", v.ID); code != 0 {
		t.Fatalf("resume: %d %s", code, errs)
	}
	out, _, _ = runCLI(t, "scheduled-jobs", "list")
	if !strings.Contains(out, "active") {
		t.Fatalf("list: %s", out)
	}
	// Adding a skill pauses it until it is reviewed again.
	out, errs, code = runCLI(t, "scheduled-jobs", "set", v.ID, "--skill", "dependency-review", "--skill", "secret-sweep", "--json")
	if code != 0 || !strings.Contains(out, `"state": "paused"`) || !strings.Contains(out, `"reviewed": false`) {
		t.Fatalf("set: %d %s %s", code, out, errs)
	}
	out, _, _ = runCLI(t, "scheduled-jobs", "show", v.ID)
	if !strings.Contains(out, "Most it can do here: Suggest") {
		t.Fatalf("show: %s", out)
	}
	if out, _, code := runCLI(t, "scheduled-jobs", "notes", v.ID); code != 0 || !strings.Contains(out, "No notes yet") {
		t.Fatalf("notes: %s", out)
	}
	if _, errs, code := runCLI(t, "scheduled-jobs", "delete", v.ID); code != 0 {
		t.Fatalf("delete: %d %s", code, errs)
	}
}
