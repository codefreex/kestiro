// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func planned(p Plan, id string) bool {
	for _, c := range p.Changes {
		if c.CheckID == id {
			return true
		}
	}
	return false
}

func skipped(p Plan, id string) string {
	for _, s := range p.Skipped {
		if s.CheckID == id {
			return s.Reason
		}
	}
	return ""
}

// Root at the console with a key, and a sudo user without one: turning off
// both root login and password login would leave nobody able to log in over
// SSH. One of the two must be held back.
func TestREQ_FIX018_BothSSHChangesNeverLockEveryoneOut(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(f *fakeSys)
		wantSkip string
		wantPlan string
	}{
		{
			name:     "root with key, sudo user without key",
			setup:    func(f *fakeSys) {},
			wantSkip: IDSSHRootLogin,
			wantPlan: IDSSHPasswordLogin,
		},
		{
			name: "root login already off, sudo user without key",
			setup: func(f *fakeSys) {
				f.put("/etc/ssh/sshd_config.d/10-root.conf", "PermitRootLogin no\n")
			},
			wantSkip: IDSSHPasswordLogin,
		},
		{
			name: "passwords already off, sudo user without key",
			setup: func(f *fakeSys) {
				f.put("/etc/ssh/sshd_config.d/10-pw.conf", "PasswordAuthentication no\n")
			},
			wantSkip: IDSSHRootLogin,
		},
		{
			name: "sudo user with key: both changes are safe",
			setup: func(f *fakeSys) {
				f.put("/home/admin/.ssh/authorized_keys", authorizedKey)
			},
			wantPlan: IDSSHRootLogin,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := linuxHost(t)
			// Running as root at the console, not through sudo.
			delete(f.env, "SUDO_USER")
			f.env["USER"] = "root"
			f.put("/root/.ssh/authorized_keys", authorizedKey)
			os.Remove(f.p("/home/admin/.ssh/authorized_keys"))
			tc.setup(f)

			p := planAll(t, newTestEngine(t, f))
			if tc.wantSkip != "" {
				if planned(p, tc.wantSkip) {
					t.Fatalf("%s must be held back: %+v", tc.wantSkip, p.Changes)
				}
				if skipped(p, tc.wantSkip) == "" {
					t.Fatalf("no reason given for holding back %s: %+v", tc.wantSkip, p.Skipped)
				}
			}
			if tc.wantPlan != "" && !planned(p, tc.wantPlan) {
				t.Fatalf("%s should be planned; skipped: %+v", tc.wantPlan, p.Skipped)
			}
			if planned(p, IDSSHRootLogin) && planned(p, IDSSHPasswordLogin) {
				// Both only when a sudo user can still log in with a key.
				if len(newTestEngine(t, f).sudoUsersWithKey(sudoUsers(f), readKeyAccess(context.Background(), f))) == 0 {
					t.Fatal("both SSH changes planned with no sudo user holding a key")
				}
			}
		})
	}
}

// Undo runs as root and reads its record from the Kestiro folder. A record
// that was edited to name another file, or a backup outside its folder, is
// refused and nothing is written.
func TestUndoRefusesAlteredRecord(t *testing.T) {
	tests := []struct {
		name  string
		alter func(b *Batch)
	}{
		{"file outside the managed set", func(b *Batch) { b.Changes[0].Files[0].Path = "/etc/shadow" }},
		{"backup outside the batch folder", func(b *Batch) { b.Changes[0].Files[0].Backup = "../../other/00-0-sshd_config.bak" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f := linuxHost(t)
			f.put("/etc/shadow", "root:*:1::::::\n")
			e := newTestEngine(t, f)
			b, err := e.Apply(ctx, planAll(t, e, IDSSHRootLogin))
			if err != nil || b.Changes[0].Status != ChangeApplied {
				t.Fatalf("apply: %v %+v", err, b.Changes)
			}
			tc.alter(&b)
			data, _ := json.Marshal(b)
			if err := os.WriteFile(filepath.Join(e.Dir, b.ID, "manifest.json"), data, 0o600); err != nil {
				t.Fatal(err)
			}
			f.writes = nil
			_, err = e.Undo(ctx, b.ID, true)
			if core.CodeOf(err) != core.ExitRefused {
				t.Fatalf("expected refusal, got %v", err)
			}
			if len(f.writes) != 0 || f.get("/etc/shadow") != "root:*:1::::::\n" {
				t.Fatalf("an altered record wrote files: %v", f.writes)
			}
		})
	}
}

// A record whose id does not match its folder is ignored.
func TestHistoryIgnoresMismatchedRecord(t *testing.T) {
	ctx := context.Background()
	f := linuxHost(t)
	e := newTestEngine(t, f)
	b, err := e.Apply(ctx, planAll(t, e, IDSSHRootLogin))
	if err != nil {
		t.Fatal(err)
	}
	b.ID = "hdn_other"
	data, _ := json.Marshal(b)
	dir := filepath.Join(e.Dir, "hdn_planted")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	hist, err := e.History()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hist {
		if h.ID == "hdn_other" {
			t.Fatal("a record in the wrong folder was listed")
		}
	}
	if _, err := e.Undo(ctx, "hdn_other", false); core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("undo of a planted record: %v", err)
	}
}

// Applying an empty plan leaves no empty undo folder behind.
func TestApplyEmptyPlanWritesNothing(t *testing.T) {
	f := linuxHost(t)
	e := newTestEngine(t, f)
	if _, err := e.Apply(context.Background(), Plan{}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(e.Dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("empty apply left %d entries", len(entries))
	}
}

// The lockout prechecks look where the SSH server looks for keys, and know
// when keys do not work at all.
func TestREQ_FIX018_PrecheckFollowsSSHKeySettings(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(f *fakeSys)
		wantPlan bool
	}{
		{"default key file", func(f *fakeSys) {}, true},
		{"key logins turned off", func(f *fakeSys) {
			f.put("/etc/ssh/sshd_config.d/10-keys.conf", "PubkeyAuthentication no\n")
		}, false},
		{"keys read from another folder, none there", func(f *fakeSys) {
			f.put("/etc/ssh/sshd_config.d/10-keys.conf", "AuthorizedKeysFile /etc/ssh/keys/%u\n")
		}, false},
		{"keys read from another folder, key there", func(f *fakeSys) {
			f.put("/etc/ssh/sshd_config.d/10-keys.conf", "AuthorizedKeysFile /etc/ssh/keys/%u\n")
			f.put("/etc/ssh/keys/admin", authorizedKey)
		}, true},
		{"key files turned off", func(f *fakeSys) {
			f.put("/etc/ssh/sshd_config.d/10-keys.conf", "AuthorizedKeysFile none\n")
		}, false},
		{"second default file", func(f *fakeSys) {
			os.Remove(f.p("/home/admin/.ssh/authorized_keys"))
			f.put("/home/admin/.ssh/authorized_keys2", authorizedKey)
		}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := linuxHost(t)
			tc.setup(f)
			p := planAll(t, newTestEngine(t, f), IDSSHPasswordLogin)
			if got := planned(p, IDSSHPasswordLogin); got != tc.wantPlan {
				t.Fatalf("password change planned = %v, want %v (skipped: %+v)", got, tc.wantPlan, p.Skipped)
			}
			if !tc.wantPlan && skipped(p, IDSSHPasswordLogin) == "" {
				t.Fatal("no reason given")
			}
		})
	}
}

func TestExpandKeyPath(t *testing.T) {
	tests := []struct{ pat, want string }{
		{".ssh/authorized_keys", "/home/admin/.ssh/authorized_keys"},
		{"%h/.ssh/keys", "/home/admin/.ssh/keys"},
		{"/etc/ssh/keys/%u", "/etc/ssh/keys/admin"},
		{"/etc/ssh/keys/%U", "/etc/ssh/keys/1000"},
		{"~/.ssh/k", "/home/admin/.ssh/k"},
		{"/etc/100%%/%u", "/etc/100%/admin"},
		{"/etc/%x", ""},
		{"/etc/%", ""},
	}
	for _, tc := range tests {
		if got := expandKeyPath(tc.pat, "admin", "/home/admin", "1000"); got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.pat, got, tc.want)
		}
	}
}

// On a socket-activated SSH server with no server running, there is nothing
// to reload; the change is kept and the socket must stay active.
func TestREQ_FIX018_SocketActivatedSSH(t *testing.T) {
	for _, socketUp := range []bool{true, false} {
		name := "socket active"
		if !socketUp {
			name = "socket stops"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := linuxHost(t)
			reloads := 0
			f.on("systemctl", func(args []string) (string, error) {
				switch {
				case args[0] == "is-active" && args[1] == "ssh.socket":
					// The seeded failure: the socket dies once the new
					// setting is in the file.
					if !socketUp && strings.Contains(f.get(sshdConfigPath), "PermitRootLogin no") {
						return "failed\n", errors.New("exit status 3")
					}
					return "active\n", nil
				case args[0] == "is-active":
					return "inactive\n", errors.New("exit status 3")
				case args[0] == "is-enabled":
					return "disabled\n", errors.New("exit status 1")
				case args[0] == "reload":
					reloads++
					return "", errors.New("exit status 1: ssh.service is not active, cannot reload")
				}
				return "", errors.New("unexpected systemctl call")
			})
			e := newTestEngine(t, f)
			p := planAll(t, e, IDSSHRootLogin)
			orig := f.get(sshdConfigPath)
			b, err := e.Apply(ctx, p)
			if err != nil {
				t.Fatal(err)
			}
			want := ChangeApplied
			if !socketUp {
				want = ChangeReverted
			}
			if b.Changes[0].Status != want {
				t.Fatalf("status %s (%s), want %s", b.Changes[0].Status, b.Changes[0].Detail, want)
			}
			if reloads != 0 {
				t.Fatalf("reloaded a stopped service %d time(s)", reloads)
			}
			if !socketUp && f.get(sshdConfigPath) != orig {
				t.Fatal("file not restored after the socket stopped")
			}
		})
	}
}
