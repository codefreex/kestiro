// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/harden"
)

// The check only reads. Changes are never tested through the command here:
// they would be made on the machine that runs the tests. The virtual machines
// of pkg/harden/testdata/lab do that.
func TestREQ_DET034_HardenCheckOnThisMachine(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	out, errOut, code := runCLI(t, "harden", "check", "--json")
	var rep harden.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != 0 || len(rep.Checks) < 10 {
		t.Fatalf("exit %d, %v, %d items: %s", code, err, len(rep.Checks), errOut)
	}
}

// What may stop working is said before the change is made, also when the
// person already named the item.
func TestREQ_FIX018_HardenSaysWhatMayStop(t *testing.T) {
	const warning = "Programs that connect without a password are refused."
	var b strings.Builder
	printHardenPlan(&b, harden.Plan{Changes: []harden.Change{{Title: "Let PostgreSQL ask for a login", Warning: warning, NeedsConfirm: true}},
		Skipped: []harden.Skip{{Title: "Ports", Reason: "Only you can tell."}}})
	for _, want := range []string{"Careful: " + warning, "kestiro harden confirm", "Ports: Only you can tell."} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("%q is missing in:\n%s", want, b.String())
		}
	}
	b.Reset()
	printHardenReport(&b, harden.Report{OS: "linux", Failed: 1, Checks: []harden.Check{{ID: "linux.postgresql_login", Title: "PostgreSQL",
		Status: harden.StatusFail, AutoFix: true, ByName: warning, Fix: "Edit the file."}}}, false)
	if !strings.Contains(b.String(), "--only linux.postgresql_login") || !strings.Contains(b.String(), "Careful:  "+warning) {
		t.Error(b.String())
	}
}
