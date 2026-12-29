// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package hooks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// While Windows replaces the list of central policies it can be missing for a
// moment. The hook must still read it then.
func TestREQ_GRD014_TheHookReadsAListThatIsBeingReplaced(t *testing.T) {
	e := newEnv(t, policy.Enforce)
	e.paths.CentralDir = filepath.Join(e.paths.Dir, "central")
	if err := os.MkdirAll(e.paths.CentralDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(guard.CentralFile(e.paths.CentralDir, "00"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, func() {
		_ = os.WriteFile(filepath.Join(e.paths.CentralDir, guard.CentralSetFile), []byte(`{"statement":"x"}`), 0o600)
	})
	st, err := LoadState(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.runner.policies(st, e.paths); err != nil {
		t.Fatal(err)
	}
	// The list of this test has no valid signature, so reading it says so.
	if a := RecentAlerts(e.dir, 1); len(a) != 1 || !strings.Contains(a[0].Message, "not signed by a key it trusts") {
		t.Fatalf("the list was not read: %+v", a)
	}
}
