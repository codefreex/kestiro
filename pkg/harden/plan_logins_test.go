// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// The Red Hat family: the policy tool runs, SSH reads the result, and a
// policy that SSH cannot use goes back.
func TestREQ_FIX018_EncryptionPolicy(t *testing.T) {
	ctx := context.Background()
	for _, works := range []bool{true, false} {
		s := seededLinux(t, false)
		s.put("/etc/os-release", rockyRelease)
		const before = "# one word\n\nLEGACY\n"
		s.put(cryptoPolicyFile, before)
		used := ""
		s.on("update-crypto-policies", func([]string) (string, error) {
			_, used, _ = strings.Cut(strings.TrimSpace(s.get(cryptoPolicyFile)), "\n\n")
			return "", nil
		})
		s.on("sshd -t -f "+sshdConfigPath, func([]string) (string, error) {
			if used == "DEFAULT" && !works {
				return "", errors.New("no hostkeys available")
			}
			return "", nil
		})
		e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
		p := planNamed(t, e, idCryptoPolicy)
		if len(p.Changes) != 1 || !p.Changes[0].NeedsConfirm {
			t.Fatalf("%+v", p)
		}
		b, err := e.Apply(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		if works {
			if b.Changes[0].Status != ChangeApplied || used != "DEFAULT" || !strings.HasPrefix(s.get(cryptoPolicyFile), "# one word\n") {
				t.Fatalf("%+v, in use %q, file %q", b.Changes[0], used, s.get(cryptoPolicyFile))
			}
			if _, err := e.Undo(ctx, "", false); err != nil {
				t.Fatal(err)
			}
		} else if b.Changes[0].Status != ChangeReverted {
			t.Fatalf("%+v", b.Changes[0])
		}
		if s.get(cryptoPolicyFile) != before || used != "LEGACY" {
			t.Errorf("works=%v: the old policy is not back: in use %q, file %q", works, used, s.get(cryptoPolicyFile))
		}
	}
}

// Nobody loses sudo: a person without a password keeps the old rule.
func TestREQ_FIX018_SudoPasswordNeverLocksOut(t *testing.T) {
	const deb = "root:x:0:\nsudo:x:27:admin\nops:x:900:\n"
	for _, tc := range []struct{ rule, shadow, after, why string }{
		{"deploy ALL=(ALL) NOPASSWD: ALL\n", "deploy:$6$x$y:1::::::\n", "deploy ALL=(ALL) ALL\n", ""},
		{"# deploy ALL=(ALL) NOPASSWD: ALL\ndeploy\tALL=(ALL:ALL) NOPASSWD:ALL\nbot ALL=(ALL) NOPASSWD: /bin/x\n", "deploy:$6$x$y:1::::::\n",
			"# deploy ALL=(ALL) NOPASSWD: ALL\ndeploy\tALL=(ALL:ALL) ALL\nbot ALL=(ALL) NOPASSWD: /bin/x\n", ""},
		{"%sudo ALL=(ALL) NOPASSWD: ALL\n", "admin:$6$x$y:1::::::\n", "%sudo ALL=(ALL) ALL\n", ""},
		{"%sudo ALL=(ALL) NOPASSWD: ALL\n", "admin:!:1::::::\n", "", "admin has no password"},
		{"%ops ALL=(ALL) NOPASSWD: ALL\n", "ann:*:1::::::\n", "", "ann has no password"}, // her main group
		{"deploy ALL=(ALL) NOPASSWD: ALL\n", "deploy:!$6$x$y:1::::::\n", "", "deploy has no password"},
		{"deploy ALL=(ALL) NOPASSWD: ALL\n", "", "", "deploy has no password"},
		{"gone ALL=(ALL) NOPASSWD: ALL\n", "", "", "not one of this machine"},
		{"ADMINS ALL=(ALL) NOPASSWD: ALL\n", "", "", "which people"},
		{"ALL ALL=(ALL) NOPASSWD: ALL\n", "", "", "which people"},
		{"#1000 ALL=(ALL) NOPASSWD: ALL\n+net ALL=(ALL) NOPASSWD: ALL\n", "", "", "which people"},
		{"Defaults !authenticate\n", "", "", "turns the password off"},
	} {
		s := seededLinux(t, false)
		s.put("/etc/group", deb)
		s.put("/etc/passwd", s.get("/etc/passwd")+"ann:x:1005:900::/home/ann:/bin/sh\ndeploy:x:1006:1006::/home/deploy:/bin/sh\n")
		s.put("/etc/shadow", "root:*:1::::::\n"+tc.shadow)
		s.put("/etc/sudoers.d/90-deploy", tc.rule)
		e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
		rep, err := CheckHost(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.PlanFixes(context.Background(), rep, []string{idSudoNoPassword})
		if err != nil {
			t.Fatal(err)
		}
		if tc.why != "" {
			if len(p.Changes) != 0 || len(p.Skipped) != 1 || !strings.Contains(p.Skipped[0].Reason, tc.why) {
				t.Errorf("%q: %+v", tc.rule, p)
			}
			continue
		}
		if len(p.Changes) != 1 || !p.Changes[0].NeedsConfirm || string(p.Changes[0].Files[0].after) != tc.after {
			t.Errorf("%q: %+v %+v", tc.rule, p.Changes, p.Skipped)
		}
	}
}

func TestSetYAML(t *testing.T) {
	const auth, on = "security.authorization", "enabled"
	for _, tc := range []struct{ in, out string }{
		{"net:\n  bindIp: 0.0.0.0", "net:\n  bindIp: 0.0.0.0\nsecurity:\n  authorization: enabled\n"},
		{"# only a comment\n", "# only a comment\nsecurity:\n  authorization: enabled\n"},
		{"security:\n  authorization: disabled # for now\nnet:\n  port: 1\n", "security:\n  authorization: enabled # for now\nnet:\n  port: 1\n"},
		{"security:\n  authorization: \"disabled\" # x\n", "security:\n  authorization: enabled # x\n"},
		{"security.authorization: disabled\n", "security.authorization: enabled\n"},
		{"security:\n    javascriptEnabled: true\nnet:\n    port: 1\n", "security:\n    authorization: enabled\n    javascriptEnabled: true\nnet:\n    port: 1\n"},
		{"#security:\nnet:\n  port: 1\n", "#security:\nnet:\n  port: 1\nsecurity:\n  authorization: enabled\n"},
		{"security: {javascriptEnabled: true}\n", ""}, {"security:\n", ""}, {"{net: {port: 1}}\n", ""}, {"a: [\n", ""}, {"- a\n", ""},
	} {
		got, ok := setYAML(tc.in, auth, on)
		if ok != (tc.out != "") || ok && got != tc.out {
			t.Errorf("%q\n got %v %q\nwant %q", tc.in, ok, got, tc.out)
		}
	}
	if got, ok := setYAML("a: 1\nxpack:\n  security:\n    enabled: false\n", "xpack.security.enabled", "true"); !ok || got != "a: 1\nxpack:\n  security:\n    enabled: true\n" {
		t.Errorf("%v %q", ok, got)
	}
}

func TestREQ_FIX018_DatabaseAndPoolSettings(t *testing.T) {
	s := seededLinux(t, false)
	s.put("/etc/postgresql/16/main/pg_hba.conf", "# TYPE DATABASE USER ADDRESS METHOD trust\nlocal  all  all  trust  # why\nlocal all postgres peer\nhost all trust 10.0.0.0 255.0.0.0 trust\nhostssl all all ::/0\ttrust\n")
	s.put("/etc/postgresql/9.6/main/pg_hba.conf", "host all all 0.0.0.0/0 trust\n")
	s.put("/etc/php/8.3/fpm/pool.d/a.conf", "[a]\nuser = root\ngroup = root\n;listen = 1\nlisten = 0.0.0.0:9001\nlisten.backlog = 5\n")
	s.put("/etc/php/8.3/fpm/pool.d/b.conf", "[b]\nuser = b\nlisten = 9002\nlisten.allowed_clients = 10.0.0.1\n")
	s.put(loginDefsPath, "# ENCRYPT_METHOD DES\nENCRYPT_METHOD\tMD5\nUMASK 022\n")
	p := planNamed(t, &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}, idPostgres, idPHPPools, idPasswordHashing)
	got := map[string]string{}
	for _, c := range p.Changes {
		for _, f := range c.Files {
			got[f.Path] = string(f.after)
		}
	}
	want := map[string]string{
		"/etc/postgresql/16/main/pg_hba.conf":  "# TYPE DATABASE USER ADDRESS METHOD trust\nlocal  all  all  peer  # why\nlocal all postgres peer\nhost all trust 10.0.0.0 255.0.0.0 scram-sha-256\nhostssl all all ::/0\tscram-sha-256\n",
		"/etc/postgresql/9.6/main/pg_hba.conf": "host all all 0.0.0.0/0 md5\n",
		"/etc/php/8.3/fpm/pool.d/a.conf":       "[a]\nuser = www-data\ngroup = root\n;listen = 1\nlisten = 127.0.0.1:9001\nlisten.backlog = 5\n",
		loginDefsPath:                          "# ENCRYPT_METHOD DES\nENCRYPT_METHOD\tSHA512\nUMASK 022\n",
	}
	for f, w := range want {
		if got[f] != w {
			t.Errorf("%s\n got %q\nwant %q", f, got[f], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d files, want %d: %+v", len(got), len(want), p.Skipped)
	}
}

// What only a person can do says why, and how.
func TestREQ_FIX018_LeftToThePersonSaysWhy(t *testing.T) {
	for _, s := range []*seededSys{seededLinux(t, true), seededWindows(t, true), seededMac(t, true)} {
		rep, err := CheckHost(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range rep.Checks {
			if c.Status == StatusFail && !c.AutoFix && (onlyYou[c.ID] == "" || c.Fix == "") {
				t.Errorf("%s has no change and no reason", c.ID)
			}
		}
	}
}
