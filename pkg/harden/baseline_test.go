// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// allFail checks that a badly set up machine fails every item and that each
// one explains itself, and allPass that a well set up one fails none.
func allFail(t *testing.T, rep Report, skip ...string) {
	t.Helper()
	for _, c := range rep.Checks {
		if oneOf(c.ID, skip...) {
			continue
		}
		if c.Status != StatusFail {
			t.Errorf("%s = %s, want fail (current %q, detail %q)", c.ID, c.Status, c.Current, c.Detail)
		} else if c.Current == "" || c.Detail == "" || c.Fix == "" || c.Expected == "" || c.Area == "" {
			t.Errorf("%s does not explain itself: %+v", c.ID, c)
		}
	}
}

func allPass(t *testing.T, sys System) {
	t.Helper()
	rep, err := CheckHost(context.Background(), sys)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Checks {
		if c.Status == StatusFail || c.Status == StatusUnknown {
			t.Errorf("on a well set up machine %s = %s (%s %s)", c.ID, c.Status, c.Current, c.Detail)
		}
	}
	if rep.Rating != "Strong" || rep.Score != 100 {
		t.Errorf("a well set up machine is rated %s, %d", rep.Rating, rep.Score)
	}
}

func TestREQ_DET034_LinuxDetectsEverySeededMisconfiguration(t *testing.T) {
	rep, err := CheckHost(context.Background(), seededLinux(t, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range linuxGroups() {
		for _, id := range g.ids {
			if _, ok := rep.Find(id); !ok {
				t.Errorf("%s is missing from the report", id)
			}
		}
	}
	// Red Hat family only, and one that needs the links of a real /proc. Both
	// are tested on real machines.
	allFail(t, rep, idCryptoPolicy, idAppsAsRoot)
	if rep.Rating != "Act now" {
		t.Errorf("rating %q", rep.Rating)
	}
	if c, _ := rep.Find(idSudoNoPassword); len(c.References) != 1 || c.References[0] != (Reference{benchUbuntu, "5.2.4"}) {
		t.Errorf("references %+v", c.References)
	}
	allPass(t, seededLinux(t, false))
}

func TestREQ_DET034_WindowsDetectsEverySeededMisconfiguration(t *testing.T) {
	rep, err := CheckHost(context.Background(), seededWindows(t, true))
	if err != nil || len(rep.Checks) < 24 {
		t.Fatalf("%v, %d checks", err, len(rep.Checks))
	}
	allFail(t, rep)
	allPass(t, seededWindows(t, false))
}

func TestREQ_DET034_MacDetectsEverySeededMisconfiguration(t *testing.T) {
	rep, err := CheckHost(context.Background(), seededMac(t, true))
	if err != nil || len(rep.Checks) < 13 {
		t.Fatalf("%v, %d checks", err, len(rep.Checks))
	}
	allFail(t, rep)
	allPass(t, seededMac(t, false))
}

func applyAllAndUndo(t *testing.T, s *seededSys, least int) {
	t.Helper()
	ctx := context.Background()
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	before := s.state(t)
	rep, err := CheckHost(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range rep.Checks {
		if c.Status == StatusFail && c.AutoFix {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) < least {
		t.Fatalf("only %d items have an automatic change: %v", len(ids), ids)
	}
	p, err := e.PlanFixes(ctx, rep, ids)
	if err != nil {
		t.Fatal(err)
	}
	for _, sk := range p.Skipped {
		t.Errorf("no change for %s: %s", sk.CheckID, sk.Reason)
	}
	if s.state(t) != before {
		t.Fatal("the preview changed something")
	}
	b, err := e.Apply(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range b.Changes {
		if c.Status != ChangeApplied {
			t.Errorf("%s: %s (%s)", c.CheckID, c.Status, c.Detail)
		}
	}
	after, _ := CheckHost(ctx, s)
	for _, id := range ids {
		if c, _ := after.Find(id); c.Status != StatusPass {
			t.Errorf("after the change %s = %s (%s)", id, c.Status, c.Current)
		}
	}
	if t.Failed() {
		return
	}
	if _, err := e.Undo(ctx, "", false); err != nil {
		t.Fatal(err)
	}
	if got := s.state(t); got != before {
		t.Fatalf("undo did not restore everything exactly:\n%s", diffLines(before, got))
	}
}

func diffLines(a, b string) string {
	have := map[string]bool{}
	for _, l := range strings.Split(a, "\n") {
		have[l] = true
	}
	var out []string
	for _, l := range strings.Split(b, "\n") {
		if !have[l] {
			out = append(out, "+ "+l)
		}
		delete(have, l)
	}
	for l := range have {
		out = append(out, "- "+l)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func TestREQ_FIX018_EveryLinuxChangeIsUndoneExactly(t *testing.T) {
	applyAllAndUndo(t, seededLinux(t, true), 43)
}

func TestREQ_FIX018_EveryWindowsChangeIsUndoneExactly(t *testing.T) {
	applyAllAndUndo(t, seededWindows(t, true), 19)
}

func TestREQ_FIX018_EveryMacChangeIsUndoneExactly(t *testing.T) {
	applyAllAndUndo(t, seededMac(t, true), 8)
}

// A change that can stop something in use is made only when it is named.
func TestREQ_FIX018_RiskyChangesMustBeNamed(t *testing.T) {
	p := planAll(t, &Engine{Sys: seededLinux(t, true), Dir: t.TempDir(), Now: time.Now})
	for _, c := range p.Changes {
		if oneOf(c.CheckID, IDFirewall, idRedis, idMySQL, idNginxListing, idApacheListing, idSudoNoPassword, idPHPPools, idPostgres, idMongo, idElastic) {
			t.Errorf("%s was planned without being named", c.CheckID)
		}
	}
	said := false
	for _, s := range p.Skipped {
		said = said || s.CheckID == IDFirewall && strings.Contains(s.Reason, "--only linux.firewall")
	}
	if !said {
		t.Errorf("nothing tells how to turn the firewall on: %+v", p.Skipped)
	}
}

func planNamed(t *testing.T, e *Engine, only ...string) Plan {
	t.Helper()
	p := planAll(t, e, only...)
	if len(p.Changes) != len(only) {
		t.Fatalf("plan %+v, skipped %+v", p.Changes, p.Skipped)
	}
	return p
}

// remote puts the machine behind an SSH session.
func remote(s *seededSys, pid string) {
	s.put("/proc/self/status", "Name:\tkestiro\nPPid:\t50\n")
	s.put("/proc/50/status", "Name:\tsudo\nPPid:\t"+pid+"\n")
	s.put("/proc/"+pid+"/status", "Name:\tsshd-session\nPPid:\t1\nUid:\t0\t0\t0\t0\n")
}

func TestREQ_FIX018_UnconfirmedRemoteChangeIsUndone(t *testing.T) {
	ctx := context.Background()
	s := seededLinux(t, true)
	remote(s, "60")
	orig := s.get(sshdConfigPath)
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	plan := func() Plan { return planNamed(t, e, IDSSHPasswordLogin, "linux.kernel_links") }

	// Without a way back, a change that could lock someone out is not made.
	b, err := e.Apply(ctx, plan())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range b.Changes {
		want := ChangeApplied
		if c.CheckID == IDSSHPasswordLogin {
			want = ChangeSkipped
		}
		if c.Status != want {
			t.Fatalf("%s = %s (%s)", c.CheckID, c.Status, c.Detail)
		}
	}
	if s.get(sshdConfigPath) != orig {
		t.Fatal("the SSH settings changed without a way back")
	}
	if _, err := e.Undo(ctx, b.ID, false); err != nil {
		t.Fatal(err)
	}

	var scheduled string
	e.ScheduleUndo = func(_ context.Context, id string, after time.Duration) error {
		if after != 5*time.Minute || s.get(sshdConfigPath) != orig {
			t.Error("the way back must be arranged before the change")
		}
		scheduled = id
		return nil
	}
	b, err = e.Apply(ctx, plan())
	if err != nil || scheduled != b.ID || !b.WaitsForConfirm() {
		t.Fatalf("%v %q %+v", err, scheduled, b)
	}
	if last := b.Changes[len(b.Changes)-1]; last.CheckID != IDSSHPasswordLogin || last.Status != ChangeApplied {
		t.Fatalf("%+v", b.Changes)
	}
	// The same session cannot confirm: it was open before the change.
	if _, err := e.Confirm(ctx, ""); !errors.Is(err, errSameSession) {
		t.Fatalf("confirm from the same session: %v", err)
	}
	u, err := e.UndoUnconfirmed(ctx, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.get(sshdConfigPath) != orig {
		t.Fatal("the unconfirmed change is still there")
	}
	for _, c := range u.Changes {
		if c.CheckID == "linux.kernel_links" && c.Status != ChangeApplied {
			t.Fatal("a change that needs no confirmation was undone too")
		}
	}

	// Confirmed from a new session, it stays.
	b, err = e.Apply(ctx, planNamed(t, e, IDSSHPasswordLogin))
	if err != nil {
		t.Fatal(err)
	}
	remote(s, "61")
	if b, err = e.Confirm(ctx, b.ID); err != nil || b.WaitsForConfirm() {
		t.Fatalf("%v %+v", err, b)
	}
	if _, err := e.UndoUnconfirmed(ctx, b.ID); !errors.Is(err, ErrNothingToUndo) {
		t.Fatalf("a confirmed change was undone: %v", err)
	}
	if !strings.Contains(s.get(sshdConfigPath), "PasswordAuthentication no") {
		t.Fatal("the confirmed change is gone")
	}
}

func init() { settleTime = 20 * time.Millisecond }

// stubborn is a machine whose kernel ignores new values, as in a container.
type stubborn struct{ *seededSys }

func (stubborn) WriteKernel(string, string) error { return nil }

func TestREQ_FIX018_BadChangesGoBackByThemselves(t *testing.T) {
	tests := []struct {
		name, check, why string
		seed             func(e *Engine, s *seededSys)
	}{
		{"SSH does not answer", idSSHMaxTries, "does not answer", func(_ *Engine, s *seededSys) {
			s.ssh = func() error { return errors.New("connection refused") }
		}},
		{"nginx rejects the file", idNginxTLS, "not accepted", func(_ *Engine, s *seededSys) {
			s.on("nginx -t", func([]string) (string, error) { return "", errors.New("unknown directive") })
		}},
		{"a port closes", idNginxVersion, "nothing answers on port 80", func(_ *Engine, s *seededSys) {
			s.on("systemctl", func(a []string) (string, error) {
				if a[0] == "reload" && a[1] == "nginx.service" {
					row, first := tcpRow(anyAddr, 80, "0A", 2), tcpRow(anyAddr, 22, "0A", 1)
					tcp := strings.Replace(s.get("/proc/net/tcp"), row, "", 1)
					if !strings.Contains(s.get(nginxConf), "server_tokens") {
						tcp = strings.Replace(tcp, first, first+row, 1)
					}
					s.put("/proc/net/tcp", tcp)
				}
				return s.systemctl(a)
			})
		}},
		{"SSH stops", idSSHMaxTries, "", func(_ *Engine, s *seededSys) {
			s.on("systemctl", func(a []string) (string, error) {
				out, err := s.systemctl(a)
				if a[0] == "reload" && strings.HasPrefix(a[1], "ssh") && strings.Contains(s.get(sshdConfigPath), "MaxAuthTries 4") {
					_, _ = s.systemctl([]string{"stop", a[1]})
				}
				return out, err
			})
		}},
		{"SSH stops a moment later", idSSHMaxTries, "", func(_ *Engine, s *seededSys) {
			var dies time.Time
			s.on("systemctl", func(a []string) (string, error) {
				if a[0] == "is-active" && !dies.IsZero() && time.Now().After(dies) {
					dies = time.Time{}
					_, _ = s.systemctl([]string{"stop", "ssh"})
				}
				if a[0] == "reload" && strings.Contains(s.get(sshdConfigPath), "MaxAuthTries 4") {
					dies = time.Now().Add(settleTime / 2)
				}
				return s.systemctl(a)
			})
		}},
		{"the person's own check fails", "linux.net_spoofing", "shop is down", func(e *Engine, s *seededSys) {
			e.Health = func(context.Context) error {
				if strings.HasPrefix(s.get(kernelPath("net.ipv4.conf.all.rp_filter")), "2") {
					return errors.New("shop is down")
				}
				return nil
			}
		}},
		{"another setting wins", idApacheVersion, "still not in order", func(_ *Engine, s *seededSys) {
			s.put("/etc/apache2/conf-enabled/zzz.conf", "ServerTokens Full\n")
		}},
		{"the kernel refuses", "linux.net_syncookies", "did not take", func(e *Engine, s *seededSys) { e.Sys = stubborn{s} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := seededLinux(t, true)
			e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
			p := planNamed(t, e, tc.check)
			tc.seed(e, s)
			before := s.state(t)
			b, err := e.Apply(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			if c := b.Changes[0]; c.Status != ChangeReverted || !strings.Contains(c.Detail, tc.why) {
				t.Fatalf("%s: %s", c.Status, c.Detail)
			}
			if got := s.state(t); got != before {
				t.Fatalf("not everything went back:\n%s", diffLines(before, got))
			}
		})
	}
}

func TestREQ_FIX018_OwnCheckMustPassFirst(t *testing.T) {
	s := seededLinux(t, true)
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now, Health: func(context.Context) error { return errors.New("status 502") }}
	p := planNamed(t, e, "linux.net_spoofing")
	before := s.state(t)
	if _, err := e.Apply(context.Background(), p); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("got %v", err)
	}
	if s.state(t) != before {
		t.Fatal("something changed")
	}
}

// One change of a file that is rolled back does not stop the next one.
func TestREQ_FIX018_NextChangeOfTheSameFileStillWorks(t *testing.T) {
	s := seededLinux(t, true)
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	p := planNamed(t, e, idSSHMaxTries, idSSHGrace)
	calls := 0
	s.on("sshd -t -f /etc/ssh/sshd_config", func([]string) (string, error) {
		if calls++; calls == 1 {
			return "", errors.New("Bad configuration option")
		}
		return "", nil
	})
	b, err := e.Apply(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if b.Changes[0].Status != ChangeReverted || b.Changes[1].Status != ChangeApplied {
		t.Fatalf("%+v", b.Changes)
	}
	first, second := "MaxAuthTries 4", "LoginGraceTime 60"
	if b.Changes[0].CheckID == idSSHGrace {
		first, second = second, first
	}
	if got := s.get(sshdConfigPath); strings.Contains(got, first) || !strings.Contains(got, second) {
		t.Fatalf("got\n%s", got)
	}
}

func TestUndoRefusesAlteredSettings(t *testing.T) {
	for _, s := range []Setting{
		{"kernel:net.ipv4.tcp_syncookies", "0", "1"}, {"permissions:/etc/shadow", "0644 0:42", "0640 0:42"}, {"shared-folder:/tmp", "0777 0:0", "1777 0:0"},
		{"service:telnet.socket", "on", "off"}, {"account:guest", "no password", "locked"}, {"ufw-port:22/tcp", "closed", "open"}, {"registry:" + winNLA, "0", "1"},
		{"registry:" + winLsa + "|RunAsPPL", "not set:0", "1"}, {"mac-preference:" + macUpdateDomain + "|AutomaticDownload", "not set", "1"},
	} {
		if _, _, err := s.kind(); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	for _, s := range []Setting{
		{"kernel:kernel.core_pattern", "|/tmp/x", "1"}, {"kernel:net.ipv4.tcp_syncookies", "|/tmp/x", "1"}, {"permissions:/etc/../bin/sh", "0777 0:0", "0755 0:0"},
		{"permissions:/usr/bin/bash", "4755 0:0", "0755 0:0"}, {"permissions:/etc/shadow", "0600 0:0", "0644 0:0"}, {"permissions:/etc/shadow", "0644 0:0", "0644 1000:0"},
		{"service:evil.service", "on", "off"}, {"account:root; rm -rf /", "no password", "locked"}, {"ufw-port:22/tcp --dry", "closed", "open"},
		{"registry:" + winLsa + "|Other", "0", "1"}, {"registry:" + winNLA, "0", "2"}, {"shell:rm", "a", "b"}, {"windows:guest", "off", "on"},
		{"shared-folder:/etc", "0777 0:0", "1777 0:0"}, {"mac-service:com.example", "on", "off"},
	} {
		if _, _, err := s.kind(); err == nil {
			t.Errorf("%+v was accepted", s)
		}
	}
	for p, want := range map[string]bool{"/etc/ssh/sshd_config": true, "/etc/nginx/sites-enabled/shop": true, "/etc/sysctl.d/99-zz-kestiro-net-spoofing.conf": true,
		"/etc/sudoers.d/90-deploy": true, "/etc/mongod.conf": true, "/var/lib/pgsql/16/data/pg_hba.conf": true, "/etc/sudoers.d/../shadow": false, "/var/lib/pgsql/data/PG_VERSION": false,
		"/etc/passwd": false, "/etc/nginx/../passwd": false, "/etc/sysctl.d/x.conf": false, "/etc/cron.d/x": false, "/root/.ssh/authorized_keys": false} {
		if managedFile(p) != want {
			t.Errorf("managedFile(%s) = %v", p, !want)
		}
	}
}

func TestReaders(t *testing.T) {
	for v, want := range map[string]int{"120": 120, "2m": 120, "1h30m": 5400, "0": 0, "x": -1, "10q": -1} {
		if got := seconds(v); got != want {
			t.Errorf("seconds(%q) = %d", v, got)
		}
	}
	for v, want := range map[string]bool{"all -SSLv3": true, "all -SSLv3 -TLSv1 -TLSv1.1": false, "-all +TLSv1.2 +TLSv1.3": false, "TLSv1.2": false, "+TLSv1 +TLSv1.2": true} {
		if got := apacheOldTLS(v); got != want {
			t.Errorf("apacheOldTLS(%q) = %v", v, got)
		}
	}
	for v, want := range map[string]string{"Indexes FollowSymLinks": "FollowSymLinks", "Indexes": "None", "+Indexes +FollowSymLinks": "-Indexes +FollowSymLinks"} {
		if got := withoutIndexes(v); got != want {
			t.Errorf("withoutIndexes(%q) = %q", v, got)
		}
	}
	if !versionLess("6.8.0-9-generic", "6.8.0-51-generic") || versionLess("6.8.0-51", "6.8.0-51") || kernelFlavour("6.8.0-51-generic") != "generic" || kernelFlavour("5.14.0-503.el9.x86_64") != "x86_64" {
		t.Error("kernel versions")
	}
	for l, want := range map[string]bool{"deploy ALL=(ALL) NOPASSWD: ALL": true, "deploy ALL=(ALL) NOPASSWD:ALL": true, "deploy ALL=NOPASSWD: /bin/ls, ALL": true,
		"deploy ALL=(ALL) NOPASSWD: /usr/bin/apt, /bin/ALLOW": false, "%sudo ALL=(ALL:ALL) ALL": false} {
		if got := sudoAllNoPass.MatchString(l); got != want {
			t.Errorf("sudo rule %q = %v", l, got)
		}
	}
	if d := openDebugger([]string{"java", "-agentlib:jdwp=transport=dt_socket,server=y,address=*:5005"}); d == "" {
		t.Error("an open Java debugger was not seen")
	}
	if d := openDebugger([]string{"node", "--inspect=9229"}); d != "" {
		t.Errorf("a local debugger was reported: %s", d)
	}
}

// A firewall rule that someone added after the change stays there.
func TestREQ_FIX018_UndoKeepsRulesOfOthers(t *testing.T) {
	s := seededLinux(t, true)
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	b, err := e.Apply(context.Background(), planNamed(t, e, IDFirewall))
	if err != nil || b.Changes[0].Status != ChangeApplied {
		t.Fatalf("%v %+v", err, b.Changes)
	}
	if _, err := s.Run(context.Background(), "ufw", "allow", "9999/tcp"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Undo(context.Background(), "", false); err != nil {
		t.Fatal(err)
	}
	if got := s.get("/etc/ufw/user.rules"); got != "*filter\n-A ufw-user-input 9999/tcp\n" || s.win["ufw"] != "false" {
		t.Fatalf("%q, firewall on: %s", got, s.win["ufw"])
	}
}
