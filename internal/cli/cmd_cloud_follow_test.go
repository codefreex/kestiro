// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/store"
)

// TestCloudSettingsNeedAPerson: what leaves the computer is shown in plain
// words and changes only when a person says so.
func TestCloudSettingsNeedAPerson(t *testing.T) {
	cloudTestSetup(t)
	home, err := store.Home()
	if err != nil {
		t.Fatal(err)
	}
	out, _, code := runCLI(t, "cloud", "settings")
	if code != 0 || !strings.Contains(out, "content") || !strings.Contains(out, "what tools were given and returned") {
		t.Fatalf("settings: %d %s", code, out)
	}
	if s, _ := gateway.LoadSharing(home); s.Content || !s.Approvals || !s.History || !s.Background {
		t.Fatalf("defaults: %+v", s)
	}
	_, errs, code := runCLI(t, "cloud", "settings", "--content", "on")
	if code != core.ExitRefused || !strings.Contains(errs, "needs a person") {
		t.Fatalf("changed without a person: %d %s", code, errs)
	}
	out, errs, code = runCLI(t, "--yes", "--json", "cloud", "settings", "--content", "on", "--background", "off", "--hook-wait", "5")
	var v cloudSettingsView
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || !v.Content || v.Background || v.HookWait != 5 {
		t.Fatalf("change: %d %s %s", code, out, errs)
	}
	if s, _ := gateway.LoadSharing(home); !s.Content || s.Background || s.HookWait != 5 {
		t.Fatalf("saved: %+v", s)
	}
	for _, args := range [][]string{{"--history", "maybe"}, {"--hook-wait", "121"}} {
		if _, errs, code := runCLI(t, append([]string{"--yes", "cloud", "settings"}, args...)...); code != core.ExitUsage {
			t.Fatalf("%v: %d %s", args, code, errs)
		}
	}
}

// TestCloudUnlinkRemovesEverythingOfTheOrganization: after unlinking, the
// credential, the organization's policies and its key are gone, and the
// local policy stays.
func TestCloudUnlinkRemovesEverythingOfTheOrganization(t *testing.T) {
	_, mem := cloudTestSetup(t)
	if _, errs, code := runCLI(t, "--yes", "cloud", "unlink"); code != core.ExitUsage || !strings.Contains(errs, "not linked") {
		t.Fatalf("unlink before link: %d %s", code, errs)
	}
	out, errs, code := runCLI(t, "cloud", "link", "--token", "ket_test_once")
	if code != 0 || !strings.Contains(out, "What is sent") {
		t.Fatalf("link: %d %s %s", code, out, errs)
	}
	paths, err := guard.DefaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	put := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(paths.KeysDir, "trusted", "kestiro-cloud-o-acme-abcdef0123456789.pub")
	mine := filepath.Join(paths.KeysDir, "trusted", "mine.pub")
	put(filepath.Join(paths.CentralDir, guard.CentralSetFile), "{}")
	put(key, "k")
	put(mine, "k")
	put(paths.Policy, "version: 1\n")
	if _, errs, code = runCLI(t, "cloud", "unlink"); code != core.ExitRefused || !strings.Contains(errs, "needs a person") {
		t.Fatalf("unlink without a person: %d %s", code, errs)
	}
	if out, errs, code = runCLI(t, "--yes", "cloud", "unlink"); code != 0 || !strings.Contains(out, "Disconnected") {
		t.Fatalf("unlink: %d %s %s", code, out, errs)
	}
	if _, err := mem.Get(cloudclient.SecretMachine); err == nil {
		t.Fatal("the credential is still stored")
	}
	home, _ := store.Home()
	if p, _ := cloudclient.LoadProfile(home); p.MachineID != "" || p.SigningKey != nil {
		t.Fatalf("profile: %+v", p)
	}
	for _, p := range []string{key, filepath.Join(paths.CentralDir, guard.CentralSetFile)} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s is still there", p)
		}
	}
	for _, p := range []string{mine, paths.Policy} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s is gone", p)
		}
	}
	out, _, _ = runCLI(t, "cloud", "status")
	if !strings.Contains(out, "not linked") {
		t.Fatalf("status: %s", out)
	}
}

// TestREQ_GAP077_TrustingAPhoneNeedsAPerson: an agent on this computer
// cannot trust a phone, which would let it confirm its own gates.
func TestREQ_GAP077_TrustingAPhoneNeedsAPerson(t *testing.T) {
	cloudTestSetup(t)
	out, _, code := runCLI(t, "cloud", "phones")
	if code != 0 || !strings.Contains(out, "No phone") {
		t.Fatalf("phones: %d %s", code, out)
	}
	for _, args := range [][]string{{"cloud", "phones", "trust", "AAAA-BBBB-CCCC"}, {"--yes", "cloud", "phones", "trust", "AAAA-BBBB-CCCC"}} {
		if _, errs, code := runCLI(t, args...); code != core.ExitRefused || !strings.Contains(errs, "needs a person") {
			t.Fatalf("%v: %d %s", args, code, errs)
		}
	}
	if _, errs, code := runCLI(t, "cloud", "phones", "remove", "AAAA-BBBB-CCCC"); code != core.ExitUsage {
		t.Fatalf("remove an unknown phone: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "cloud", "follow"); code != core.ExitUsage || !strings.Contains(errs, "not linked") {
		t.Fatalf("follow: %d %s", code, errs)
	}
}

// TestREQ_GAP077_TrustingAPhoneNeedsAConfirmation: a program that fakes a
// terminal cannot trust a phone either. It takes what the person confirms
// with, and starting over with new devices does not get around the wait.
func TestREQ_GAP077_TrustingAPhoneNeedsAConfirmation(t *testing.T) {
	cloudTestSetup(t)
	old := grdInteractive
	grdInteractive = func() bool { return true }
	t.Cleanup(func() { grdInteractive = old })
	ctx := context.Background()
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, id := range []string{"dev_one", "dev_two"} {
		if _, err := db.ExecContext(ctx, `INSERT INTO cloud_phones(id,name,person,public_key,first_seen,last_seen) VALUES(?,?,?,?,?,?)`,
			id, "Phone "+id, "Ana", "key of "+id, "2026-12-25T10:00:00.000Z", "2026-12-25T10:00:00.000Z"); err != nil {
			t.Fatal(err)
		}
	}
	trusted := func(id string) bool {
		var at *string
		if err := db.QueryRowContext(ctx, `SELECT trusted_at FROM cloud_phones WHERE id=?`, id).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at != nil
	}
	seen := typePassphrase(t)
	if out, errs, code := runCLI(t, "cloud", "phones", "trust", "dev_one"); code != 0 || !trusted("dev_one") || len(*seen) != 2 {
		t.Fatalf("the person: %d %s %s %q", code, out, errs, *seen)
	}
	seen = typePassphrase(t, "guess number one", "guess number two", "guess number three")
	if _, errs, code := runCLI(t, "--yes", "cloud", "phones", "trust", "dev_two"); code != core.ExitRefused || trusted("dev_two") || !strings.Contains(errs, "did not match") {
		t.Fatalf("a program that guesses: %d %s %q", code, errs, *seen)
	}
	typePassphrase(t)
	if _, errs, code := runCLI(t, "--yes", "guard", "devices", "reset"); code != 0 {
		t.Fatalf("reset: %d %s", code, errs)
	}
	if _, errs, code := runCLI(t, "cloud", "phones", "trust", "dev_two"); code != core.ExitRefused || trusted("dev_two") || !strings.Contains(errs, "works from") {
		t.Fatalf("right after a reset: %d %s", code, errs)
	}
	if _, _, code := runCLI(t, "cloud", "phones", "remove", "dev_one"); code != 0 || trusted("dev_one") {
		t.Fatal("taking trust away must always work")
	}
}
