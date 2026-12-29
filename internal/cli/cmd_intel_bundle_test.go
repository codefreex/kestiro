// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// What "coverage intel export" tells people to carry over is enough to import
// the folder on a computer that has never seen the key.
func TestIntelExport_SaysWhatTheOtherComputerNeeds(t *testing.T) {
	first, other := t.TempDir(), t.TempDir()
	t.Setenv("KESTIRO_HOME", first)
	feed := filepath.Join(t.TempDir(), "osv.json")
	if err := os.WriteFile(feed, []byte(`{"id":"OSV-2026-1","modified":"2026-12-01T00:00:00Z","summary":"Sample","affected":[{"package":{"ecosystem":"npm","name":"sample-package"},"versions":["1.0.0"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := runCLI(t, "coverage", "intel", "import", feed); code != core.ExitOK {
		t.Fatalf("import of the feed: %d\n%s%s", code, out, errOut)
	}
	folder := filepath.Join(t.TempDir(), "advisories")
	out, errOut, code := runCLI(t, "coverage", "intel", "export", folder)
	if code != core.ExitOK {
		t.Fatalf("export: %d\n%s%s", code, out, errOut)
	}
	key := filepath.Join(first, "keys", "evidence_ed25519.pub")
	for _, want := range []string{key, "kestiro coverage intel import advisories --key evidence_ed25519.pub"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not name %q:\n%s", want, out)
		}
	}

	t.Setenv("KESTIRO_HOME", other)
	if _, _, code := runCLI(t, "coverage", "intel", "import", folder); code == core.ExitOK {
		t.Error("the folder was imported without the key it is signed with")
	}
	if out, errOut, code := runCLI(t, "coverage", "intel", "import", folder, "--key", key); code != core.ExitOK {
		t.Errorf("import with the key: %d\n%s%s", code, out, errOut)
	}
}
