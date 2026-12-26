// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestREQ_GAP081_EvidenceKeyInTheSystemKeychain (SEC-001): the person moves
// the key, signs and checks proof with it, and moves it back.
func TestREQ_GAP081_EvidenceKeyInTheSystemKeychain(t *testing.T) {
	keyring.MockInit()
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	proof := t.TempDir()
	if err := os.WriteFile(filepath.Join(proof, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(want int, args ...string) string {
		t.Helper()
		out, errs, code := runCLI(t, args...)
		if code != want {
			t.Fatalf("kestiro %s: %d\n%s\n%s", strings.Join(args, " "), code, out, errs)
		}
		return out + errs
	}
	keptIn := func() string {
		var l struct {
			KeptIn string `json:"kept_in"`
		}
		if err := json.Unmarshal([]byte(run(0, "--json", "evidence", "keys")), &l); err != nil {
			t.Fatal(err)
		}
		return l.KeptIn
	}
	if got := keptIn(); got != "" {
		t.Errorf("a place without a key: %q", got)
	}
	run(0, "evidence", "bundle", proof)
	if out := run(0, "evidence", "keys"); keptIn() != "file" || !strings.Contains(out, "kestiro evidence keys move keychain") {
		t.Errorf("%s", out)
	}
	if out := run(0, "evidence", "keys", "move", "keychain"); keptIn() != "keychain" || !strings.Contains(out, "now in the system keychain") {
		t.Errorf("%s", out)
	}
	run(0, "evidence", "verify", proof)
	run(0, "evidence", "bundle", proof)
	run(0, "evidence", "verify", proof)
	run(0, "evidence", "keys", "move", "file")
	if out := run(0, "evidence", "keys", "move", "file"); !strings.Contains(out, "already in a file") {
		t.Errorf("%s", out)
	}
	run(core.ExitUsage, "evidence", "keys", "move", "cloud")
	keyring.MockInitWithError(errors.New("no secret service"))
	if out := run(core.ExitRefused, "evidence", "keys", "move", "keychain"); !strings.Contains(out, "The key stays where it is") || keptIn() != "file" {
		t.Errorf("%s", out)
	}
	run(0, "evidence", "verify", proof)

	// The person said that every secret belongs in the keychain.
	keyring.MockInit()
	second := t.TempDir()
	t.Setenv("KESTIRO_HOME", second)
	if err := os.WriteFile(filepath.Join(second, "config.yaml"), []byte("keys:\n  backend: keychain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(0, "evidence", "key")
	if keptIn() != "keychain" {
		t.Errorf("a new key was kept in %q", keptIn())
	}
}
