// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// dying is a machine on which Kestiro is killed right after its n-th step.
type dying struct {
	*seededSys
	left int
}

type killed struct{}

func (d *dying) step() {
	if d.left--; d.left == 0 {
		panic(killed{})
	}
}

func (d *dying) WriteFile(p string, b []byte, perm fs.FileMode) error {
	defer d.step()
	return d.seededSys.WriteFile(p, b, perm)
}

func (d *dying) WriteKernel(k, v string) error {
	defer d.step()
	return d.seededSys.WriteKernel(k, v)
}

func (d *dying) SetMode(p string, m fs.FileMode, u, g int) error {
	defer d.step()
	return d.seededSys.SetMode(p, m, u, g)
}

func (d *dying) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "systemctl" && strings.HasPrefix(args[0], "is-") || len(args) > 0 && args[0] == "-T" {
		return d.seededSys.Run(ctx, name, args...)
	}
	defer d.step()
	return d.seededSys.Run(ctx, name, args...)
}

// dies runs f and says whether Kestiro was killed in it.
func dies(f func()) (yes bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, yes = r.(killed); !yes {
				panic(r)
			}
		}
	}()
	f()
	return false
}

// Wherever Kestiro is killed, undo puts everything back exactly.
func TestREQ_FIX018_UndoWorksAfterBeingKilled(t *testing.T) {
	ctx := context.Background()
	cuts := 0
	for n := 1; ; n += 1 + n/12 {
		s := seededLinux(t, true)
		d := &dying{seededSys: s}
		e := &Engine{Sys: d, Dir: t.TempDir(), Now: time.Now}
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
		p, err := e.PlanFixes(ctx, rep, ids)
		if err != nil {
			t.Fatal(err)
		}
		before := s.state(t)
		d.left = n
		if !dies(func() { _, _ = e.Apply(ctx, p) }) {
			break
		}
		if s.state(t) == before {
			continue
		}
		cuts++
		e = &Engine{Sys: s, Dir: e.Dir, Now: time.Now} // a new program
		if _, err := e.Apply(ctx, p); core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "harden undo hdn_") {
			t.Fatalf("step %d: a new run on top of a half change: %v", n, err)
		}
		if _, err := e.Undo(ctx, "", false); err != nil {
			t.Fatalf("step %d: %v", n, err)
		}
		if got := s.state(t); got != before {
			t.Fatalf("step %d: not everything went back:\n%s", n, diffLines(before, got))
		}
	}
	if cuts < 25 {
		t.Fatalf("only %d places were tried", cuts)
	}
}

// Killed in the middle of the change that locks the person out: the planned
// way back still works.
func TestREQ_FIX018_LockoutAfterBeingKilledGoesBack(t *testing.T) {
	ctx := context.Background()
	s := seededLinux(t, true)
	remote(s, "60")
	orig := s.get(sshdConfigPath)
	var cancelled string
	e := &Engine{Sys: &dying{seededSys: s, left: 1}, Dir: t.TempDir(), Now: time.Now,
		ScheduleUndo: func(context.Context, string, time.Duration) error { return nil },
		CancelUndo:   func(_ context.Context, id string) { cancelled = id }}
	p := planNamed(t, &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}, idSSHMaxTries)
	if !dies(func() { _, _ = e.Apply(ctx, p) }) || s.get(sshdConfigPath) == orig {
		t.Fatal("the change was not made")
	}
	e.Sys = s
	h, err := e.History()
	if err != nil || len(h) != 1 || h[0].Changes[0].Status != ChangeStarted || !h[0].WaitsForConfirm() {
		t.Fatalf("%+v %v", h, err)
	}
	remote(s, "61")
	if _, err := e.Confirm(ctx, ""); err == nil || !strings.Contains(err.Error(), "cut off") {
		t.Fatalf("a half change was confirmed: %v", err)
	}
	b, err := e.UndoUnconfirmed(ctx, h[0].ID)
	if err != nil || s.get(sshdConfigPath) != orig || b.WaitsForConfirm() || cancelled != b.ID {
		t.Fatalf("%v %+v %q", err, b, cancelled)
	}
}

func TestUndoRefusesADamagedBackup(t *testing.T) {
	ctx := context.Background()
	s := seededLinux(t, true)
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	b, err := e.Apply(ctx, planNamed(t, e, idSSHMaxTries))
	if err != nil {
		t.Fatal(err)
	}
	after := s.get(sshdConfigPath)
	if err := os.WriteFile(filepath.Join(e.Dir, b.ID, b.Changes[0].Files[0].Backup), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Undo(ctx, "", false); err == nil || !strings.Contains(err.Error(), "damaged") || s.get(sshdConfigPath) != after {
		t.Fatalf("an empty backup was put back: %v", err)
	}
}

// Stop agents and Ctrl-C take the change that is under way back and make no
// other one.
func TestREQ_FIX018_StopInTheMiddle(t *testing.T) {
	s := seededLinux(t, true)
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	p := planNamed(t, e, idSSHMaxTries, "linux.net_spoofing", "linux.kernel_links")
	ctx, cancel := context.WithCancelCause(context.Background())
	calls := 0
	e.Health = func(ctx context.Context) error {
		if calls++; calls == 3 { // before the first change, after it, after the second
			cancel(errors.New("Stop agents was used"))
			<-ctx.Done()
		}
		return ctx.Err()
	}
	b, err := e.Apply(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if got := []string{b.Changes[0].Status, b.Changes[1].Status, b.Changes[2].Status}; got[0] != ChangeApplied || got[1] != ChangeReverted || got[2] != ChangeSkipped {
		t.Fatalf("%v", got)
	}
	if d := b.Changes[1].Detail; !strings.Contains(d, "stopped before the change was checked (Stop agents was used)") || strings.Contains(d, "canceled") {
		t.Errorf("%s", d)
	}
}

// proc makes a chain of programs, the first one started this one.
func proc(s *seededSys, up string, chain ...[3]string) {
	s.put("/proc/uptime", up+" 1.00\n")
	s.put("/proc/self/status", "Name:\tkestiro\nPPid:\t"+chain[0][0]+"\n")
	for i, c := range chain {
		parent := "1"
		if i+1 < len(chain) {
			parent = chain[i+1][0]
		}
		s.put("/proc/"+c[0]+"/status", "Name:\t"+c[1]+"\nPPid:\t"+parent+"\n")
		s.put("/proc/"+c[0]+"/stat", c[0]+" ("+c[1]+" (x) y) S "+parent+strings.Repeat(" 0", 17)+" "+c[2]+" 0 0\n")
		s.put("/proc/"+c[0]+"/environ", "TERM=xterm\x00")
	}
}

// Inside tmux no parent is an SSH server and sudo has dropped the variables,
// and still the person is far away.
func TestREQ_FIX018_SessionsAreRecognised(t *testing.T) {
	ctx := context.Background()
	s := seededLinux(t, true)
	const first, second = "192.0.2.7 50000 192.0.2.1 22", "192.0.2.7 50001 192.0.2.1 22"
	tmux := func(conn string) {
		proc(s, "1000", [3]string{"50", "sudo", "99000"}, [3]string{"51", "bash", "98000"}, [3]string{"52", "tmux: server", "20000"})
		s.put("/proc/51/environ", "TERM=xterm\x00SSH_CONNECTION="+conn+"\x00HOME=/root\x00")
	}
	ssh := func(conn, started, up string) {
		proc(s, up, [3]string{"70", "sudo", started}, [3]string{"71", "bash", started}, [3]string{"72", "sshd-session", started})
		s.put("/proc/70/environ", "SSH_CONNECTION="+conn+"\x00")
	}
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now, ScheduleUndo: func(context.Context, string, time.Duration) error { return nil }}
	tmux(first)
	b, err := e.Apply(ctx, planNamed(t, e, idSSHMaxTries))
	if err != nil || b.Session != first || !b.WaitsForConfirm() || b.UpAt != 1000 {
		t.Fatalf("%v %+v", err, b)
	}
	ssh(first, "10000", "1010") // the connection that tmux was started from
	if _, err := e.Confirm(ctx, ""); !errors.Is(err, errSameSession) {
		t.Errorf("the same connection outside tmux: %v", err)
	}
	ssh(second, "99900", "1010")
	if _, err := e.Confirm(ctx, ""); !errors.Is(err, errOldSession) {
		t.Errorf("a connection from before the change: %v", err)
	}
	tmux(second)
	if _, err := e.Confirm(ctx, ""); !errors.Is(err, errOldSession) {
		t.Errorf("tmux, which does not say when the connection was opened: %v", err)
	}
	ssh(second, "100200", "1010")
	if b, err := e.Confirm(ctx, ""); err != nil || b.WaitsForConfirm() {
		t.Errorf("a new connection: %v", err)
	}
	// After a restart every connection is a new one.
	if _, err := e.Undo(ctx, "", false); err != nil {
		t.Fatal(err)
	}
	tmux(first)
	if _, err = e.Apply(ctx, planNamed(t, e, idSSHMaxTries)); err != nil {
		t.Fatal(err)
	}
	ssh(second, "3000", "40")
	if _, err := e.Confirm(ctx, ""); err != nil {
		t.Errorf("after a restart: %v", err)
	}
}

func TestREQ_FIX018_MacSessionsAreRecognised(t *testing.T) {
	s := seededMac(t, true)
	calls := 0
	s.on("ps", func(a []string) (string, error) {
		calls++
		return []string{"  812 /usr/bin/sudo\n", "  811 -zsh\n", "  810 sshd-session: sam@ttys001\n"}[min(calls, 3)-1], nil
	})
	if got := Session(s); !strings.HasPrefix(got, "sshd ") {
		t.Errorf("got %q", got)
	}
	s.on("ps", func([]string) (string, error) { return "    0 /sbin/launchd\n", nil })
	if got := Session(s); got != "" {
		t.Errorf("at the machine itself: %q", got)
	}
}

// The way back waits for the command that is still making changes.
func TestREQ_FIX018_WayBackWaitsForApply(t *testing.T) {
	ctx := context.Background()
	s := seededLinux(t, true)
	remote(s, "60")
	orig := s.get(sshdConfigPath)
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	type result struct {
		b   Batch
		err error
	}
	back := make(chan result, 1)
	e.ScheduleUndo = func(_ context.Context, id string, _ time.Duration) error {
		go func() { // far too early
			b, err := (&Engine{Sys: s, Dir: e.Dir, Now: time.Now}).UndoUnconfirmed(ctx, id)
			back <- result{b, err}
		}()
		return nil
	}
	slow := 0
	e.Health = func(context.Context) error {
		if slow++; slow > 1 {
			time.Sleep(400 * time.Millisecond)
			select {
			case r := <-back:
				t.Errorf("undone while the change was being made: %v", r.err)
			default:
			}
		}
		return nil
	}
	if _, err := e.Apply(ctx, planNamed(t, e, idSSHMaxTries, idSSHGrace)); err != nil {
		t.Fatal(err)
	}
	if r := <-back; r.err != nil || s.get(sshdConfigPath) != orig {
		t.Fatalf("%v\n%s", r.err, s.get(sshdConfigPath))
	}
}

// Turning the firewall on must not lock out the people who work over Remote
// Desktop.
func TestREQ_FIX018_WindowsFirewallKeepsRemoteDesktop(t *testing.T) {
	s := seededWindows(t, true)
	s.win["rule"] = "off"
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	p := planAll(t, e, "windows.firewall")
	if len(p.Changes) != 0 || len(p.Skipped) != 1 || !strings.Contains(p.Skipped[0].Reason, "Enable-NetFirewallRule") {
		t.Fatalf("%+v", p)
	}
	delete(s.win, "rule")
	if p := planNamed(t, e, "windows.firewall"); !p.Changes[0].NeedsConfirm {
		t.Error("a change that can shut out SSH waits for nobody")
	}
}

// Another command that reads the record at the same moment, such as the list
// of changes, does not stop the change. Windows refuses to replace a file that
// is being read.
func TestREQ_FIX018_RecordCanBeReadDuringTheChange(t *testing.T) {
	s := seededLinux(t, true)
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	var open *os.File
	e.Health = func(context.Context) error {
		if ms, _ := filepath.Glob(filepath.Join(e.Dir, "hdn_*", "manifest.json")); len(ms) == 1 && open == nil {
			var err error
			if open, err = os.Open(ms[0]); err != nil {
				return err
			}
			time.AfterFunc(300*time.Millisecond, func() { open.Close() })
		}
		return nil
	}
	b, err := e.Apply(context.Background(), planNamed(t, e, idSSHMaxTries, "linux.kernel_links"))
	if err != nil || open == nil {
		t.Fatalf("%v, read %v", err, open != nil)
	}
	for _, c := range b.Changes {
		if c.Status != ChangeApplied {
			t.Errorf("%s: %s %s", c.CheckID, c.Status, c.Detail)
		}
	}
}

// Until the first connection after a start, Ubuntu has no SSH server running
// and no folder for one, and then the server does not even check its files.
func TestREQ_FIX018_SSHStartedOnDemand(t *testing.T) {
	ctx := context.Background()
	for _, private := range []bool{true, false} {
		s := seededLinux(t, true)
		s.units["ssh.service"], s.units["ssh.socket"] = "inactive enabled", "active enabled"
		inside := false
		for _, cmd := range []string{"sshd -T", "sshd -t -f " + sshdConfigPath} {
			run := s.handlers[cmd]
			s.on(cmd, func(a []string) (string, error) {
				if !inside {
					return "", errors.New("sshd: exit status 255: Missing privilege separation directory: /run/sshd")
				}
				return run(a)
			})
		}
		s.on("unshare", func(a []string) (string, error) {
			if !private { // as in a container
				return "", errors.New("unshare: exit status 1: unshare failed: Operation not permitted")
			}
			inside = true
			defer func() { inside = false }()
			return s.Run(ctx, a[4], a[5:]...)
		})
		e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
		before := s.state(t)
		if rep, _ := CheckHost(ctx, s); private {
			if c, _ := rep.Find(idSSHCrypto); c.Status != StatusFail {
				t.Errorf("the settings were not read: %s", c.Status)
			}
		}
		b, err := e.Apply(ctx, planNamed(t, e, idSSHMaxTries))
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]string{true: ChangeApplied, false: ChangeReverted}[private]; b.Changes[0].Status != want {
			t.Fatalf("%s: %s", b.Changes[0].Status, b.Changes[0].Detail)
		}
		if private {
			if _, err := e.Undo(ctx, "", false); err != nil {
				t.Fatal(err)
			}
		} else if d := b.Changes[0].Detail; strings.Contains(d, "Going back") {
			t.Error(d)
		}
		if got := s.state(t); got != before {
			t.Fatalf("not everything went back:\n%s", diffLines(before, got))
		}
	}
}

// Where SSH is switched off, the file is changed for its next start and
// nothing is started.
func TestREQ_FIX018_SSHSwitchedOff(t *testing.T) {
	ctx := context.Background()
	s := seededLinux(t, true)
	s.units["ssh.service"] = "inactive disabled"
	delete(s.units, "ssh.socket")
	s.ssh = func() error { return errors.New("connection refused") }
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	before := s.state(t)
	b, err := e.Apply(ctx, planNamed(t, e, idSSHMaxTries))
	if err != nil || b.Changes[0].Status != ChangeApplied {
		t.Fatalf("%v %+v", err, b.Changes)
	}
	if _, err := e.Undo(ctx, "", false); err != nil {
		t.Fatal(err)
	}
	if got := s.state(t); got != before {
		t.Fatalf("not everything went back:\n%s", diffLines(before, got))
	}
}

// The change stopped SSH, and then Kestiro itself was killed. The way back
// has to start SSH again.
func TestREQ_FIX018_UndoStartsWhatTheChangeStopped(t *testing.T) {
	ctx := context.Background()
	s := seededLinux(t, true)
	s.on("systemctl", func(a []string) (string, error) {
		out, err := s.systemctl(a)
		if a[0] == "reload" && strings.HasPrefix(a[1], "ssh") && strings.Contains(s.get(sshdConfigPath), "MaxAuthTries 4") {
			_, _ = s.systemctl([]string{"stop", a[1]})
			panic(killed{})
		}
		return out, err
	})
	e := &Engine{Sys: s, Dir: t.TempDir(), Now: time.Now}
	p := planNamed(t, e, idSSHMaxTries)
	before := s.state(t)
	if !dies(func() { _, _ = e.Apply(ctx, p) }) || s.state(t) == before {
		t.Fatal("not killed in the middle")
	}
	if _, err := e.Undo(ctx, "", false); err != nil {
		t.Fatal(err)
	}
	if got := s.state(t); got != before {
		t.Fatalf("not everything went back:\n%s", diffLines(before, got))
	}
}
