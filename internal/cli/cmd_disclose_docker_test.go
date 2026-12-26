// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/desk"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
)

// TestREQ_DSK011_RealIsolation runs the code of a foreign project the way a
// customer's computer does: in the strongest isolation Docker offers there,
// without a network. It runs only when KESTIRO_REAL_DOCKER=1.
func TestREQ_DSK011_RealIsolation(t *testing.T) {
	if os.Getenv("KESTIRO_REAL_DOCKER") != "1" {
		t.Skip("set KESTIRO_REAL_DOCKER=1 to run this against real Docker")
	}
	real := vfySandboxRunners
	l := dskSetup(t)
	vfySandboxRunners = real
	l.ok(t, "disclose", "on")
	out, errOut, code := l.run(t, "--json", "disclose", "research", dskRepo)
	var c desk.Copy
	if err := json.Unmarshal([]byte(out), &c); err != nil || code != 0 || len(c.Reports) != 1 {
		t.Fatalf("exit %d %v\n%s\n%s", code, err, out, errOut)
	}
	var v desk.View
	if err := json.Unmarshal([]byte(l.ok(t, "--json", "disclose", "draft", c.Reports[0])), &v); err != nil {
		t.Fatal(err)
	}
	if p := v.Report.Patch; p == nil || !p.FailedBefore || !p.PassedAfter {
		t.Fatalf("patch %+v, note %q", p, v.Report.PatchNote)
	}
	seen := 0
	err := filepath.WalkDir(filepath.Join(os.Getenv("KESTIRO_HOME"), "disclosure"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.Name() != "result.json" {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var r verify.Result
		if err := json.Unmarshal(b, &r); err != nil || r.Sandbox == nil {
			return err
		}
		seen++
		t.Logf("%s: %s (%s), network %s", filepath.Base(filepath.Dir(p)), r.Sandbox.Isolation, r.Sandbox.Runner, r.Sandbox.Network)
		if r.Sandbox.Network != string(sandbox.NetworkNone) {
			t.Errorf("foreign code had a network: %+v", r.Sandbox)
		}
		return nil
	})
	if err != nil || seen == 0 {
		t.Fatalf("%v: no proof names its isolation", err)
	}
}
