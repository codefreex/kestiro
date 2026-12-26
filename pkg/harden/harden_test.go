// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// fakeSys is a System rooted in a temporary folder with scripted commands.
type fakeSys struct {
	t        *testing.T
	osName   string
	root     string
	rootUser bool
	env      map[string]string
	bins     map[string]bool
	handlers map[string]func(args []string) (string, error)
	ran      []string
	writes   []string
	removes  []string
}

func newFakeSys(t *testing.T, osName string) *fakeSys {
	return &fakeSys{t: t, osName: osName, root: t.TempDir(), env: map[string]string{}, bins: map[string]bool{},
		handlers: map[string]func([]string) (string, error){}}
}

func (f *fakeSys) p(path string) string { return filepath.Join(f.root, filepath.FromSlash(path)) }

func (f *fakeSys) put(path, content string) {
	f.t.Helper()
	full := f.p(path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeSys) get(path string) string {
	b, err := os.ReadFile(f.p(path))
	if err != nil {
		return "<missing>"
	}
	return string(b)
}

func (f *fakeSys) on(cmd string, h func(args []string) (string, error)) { f.handlers[cmd] = h }

func (f *fakeSys) OS() string                         { return f.osName }
func (f *fakeSys) Hostname() string                   { return "test-host" }
func (f *fakeSys) ReadFile(p string) ([]byte, error)  { return os.ReadFile(f.p(p)) }
func (f *fakeSys) Stat(p string) (fs.FileInfo, error) { return os.Stat(f.p(p)) }
func (f *fakeSys) Getenv(k string) string             { return f.env[k] }
func (f *fakeSys) IsRoot() bool                       { return f.rootUser }
func (f *fakeSys) LookPath(name string) (string, error) {
	if f.bins[name] {
		return "/usr/bin/" + name, nil
	}
	return "", errors.New("not found")
}
func (f *fakeSys) WriteFile(p string, data []byte, perm fs.FileMode) error {
	f.writes = append(f.writes, p)
	if err := os.MkdirAll(filepath.Dir(f.p(p)), 0o755); err != nil {
		return err
	}
	return os.WriteFile(f.p(p), data, perm)
}
func (f *fakeSys) Remove(p string) error {
	f.removes = append(f.removes, p)
	return os.Remove(f.p(p))
}
func (f *fakeSys) Glob(pattern string) ([]string, error) {
	m, err := filepath.Glob(f.p(pattern))
	out := make([]string, 0, len(m))
	for _, x := range m {
		rel, _ := filepath.Rel(f.root, x)
		out = append(out, "/"+filepath.ToSlash(rel))
	}
	return out, err
}
func (f *fakeSys) Run(_ context.Context, name string, args ...string) (string, error) {
	name = strings.TrimPrefix(name, "/usr/bin/") // LookPath results
	full := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.ran = append(f.ran, full)
	if h, ok := f.handlers[full]; ok {
		return h(args)
	}
	if h, ok := f.handlers[name]; ok {
		return h(args)
	}
	return "", fmt.Errorf("%s: not found", name)
}

// sshdT emulates `sshd -T` from the fake files.
func (f *fakeSys) sshdT(_ []string) (string, error) {
	vals := map[string]string{}
	if err := parseSSHDFile(f, sshdConfigPath, vals, 0); err != nil {
		return "", err
	}
	if _, ok := vals["permitrootlogin"]; !ok {
		vals["permitrootlogin"] = "without-password"
	}
	if _, ok := vals["passwordauthentication"]; !ok {
		vals["passwordauthentication"] = "yes"
	}
	var sb strings.Builder
	sb.WriteString("port 22\n")
	for _, k := range []string{"permitrootlogin", "passwordauthentication", "pubkeyauthentication", "authorizedkeysfile"} {
		if v, ok := vals[k]; ok {
			sb.WriteString(k + " " + v + "\n")
		}
	}
	return sb.String(), nil
}

const debianRelease = "PRETTY_NAME=\"Debian GNU/Linux 13\"\nID=debian\n"
const ubuntuRelease = "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n"
const rockyRelease = "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"

const stockSSHD = `# This is the sshd server system-wide configuration file.
Include /etc/ssh/sshd_config.d/*.conf

Port 22
#PermitRootLogin prohibit-password
PermitRootLogin yes
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes
Subsystem sftp /usr/lib/openssh/sftp-server
`

const authorizedKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@laptop\n"

// linuxHost seeds a Debian-like host with the given misconfigurations.
func linuxHost(t *testing.T) *fakeSys {
	f := newFakeSys(t, "linux")
	f.rootUser = true
	f.env["SUDO_USER"] = "admin"
	f.bins["systemctl"] = true
	f.bins["sshd"] = true
	f.put("/etc/os-release", debianRelease)
	f.put(sshdConfigPath, stockSSHD)
	f.put("/etc/ssh/sshd_config.d/.keep", "")
	f.put("/usr/bin/unattended-upgrade", "#!/usr/bin/python3\n")
	f.put(aptAutoPath, "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n")
	f.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:Admin:/home/admin:/bin/bash\n")
	f.put("/etc/group", "root:x:0:\nsudo:x:27:admin\n")
	f.put("/home/admin/.ssh/authorized_keys", authorizedKey)
	f.on("sshd -T", f.sshdT)
	f.on("sshd -t -f /etc/ssh/sshd_config", func([]string) (string, error) { return "", nil })
	active := map[string]string{"ssh": "active", "firewalld": "inactive", "nftables": "inactive"}
	f.on("systemctl", func(args []string) (string, error) {
		switch args[0] {
		case "is-active":
			if s, ok := active[args[1]]; ok {
				return s + "\n", nil
			}
			return "inactive\n", errors.New("exit status 3")
		case "is-enabled":
			return "disabled\n", errors.New("exit status 1")
		case "reload":
			return "", nil
		}
		return "", errors.New("unexpected systemctl call")
	})
	return f
}

func statuses(r Report) map[string]Status {
	m := map[string]Status{}
	for _, c := range r.Checks {
		m[c.ID] = c.Status
	}
	return m
}

func TestREQ_DET034_LinuxDetectsSeededMisconfigurations(t *testing.T) {
	tests := []struct {
		name  string
		setup func(f *fakeSys)
		want  map[string]Status
	}{
		{
			name:  "stock debian with root login and passwords",
			setup: func(*fakeSys) {},
			want:  map[string]Status{IDSSHRootLogin: StatusFail, IDSSHPasswordLogin: StatusFail, IDAutoUpdates: StatusFail, IDFirewall: StatusFail},
		},
		{
			name: "hardened host",
			setup: func(f *fakeSys) {
				f.put("/etc/ssh/sshd_config.d/10-hardening.conf", "PermitRootLogin no\nPasswordAuthentication no\n")
				f.put(aptAutoPath, "APT::Periodic::Unattended-Upgrade \"1\";\n")
				f.on("ufw", func([]string) (string, error) { return "Status: active\n", nil })
				f.bins["ufw"] = true
			},
			want: map[string]Status{IDSSHRootLogin: StatusPass, IDSSHPasswordLogin: StatusPass, IDAutoUpdates: StatusPass, IDFirewall: StatusPass},
		},
		{
			name: "non-root reads config files, Match blocks are ignored",
			setup: func(f *fakeSys) {
				f.rootUser = false
				f.put(sshdConfigPath, "PasswordAuthentication no\nMatch User deploy\n  PermitRootLogin yes\nMatch all\nPermitRootLogin no\n")
				f.put("/etc/ufw/ufw.conf", "ENABLED=yes\n")
			},
			want: map[string]Status{IDSSHRootLogin: StatusPass, IDSSHPasswordLogin: StatusPass, IDAutoUpdates: StatusFail, IDFirewall: StatusPass},
		},
		{
			name: "drop-in included first overrides the main file",
			setup: func(f *fakeSys) {
				f.rootUser = false
				f.put("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n")
				f.put(sshdConfigPath, "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nPermitRootLogin prohibit-password\n")
			},
			want: map[string]Status{IDSSHRootLogin: StatusFail, IDSSHPasswordLogin: StatusFail},
		},
		{
			name: "no ssh server, unattended-upgrades missing, firewalld active",
			setup: func(f *fakeSys) {
				os.Remove(f.p(sshdConfigPath))
				os.Remove(f.p("/usr/bin/unattended-upgrade"))
				f.bins["sshd"] = false
				f.put("/etc/os-release", ubuntuRelease)
				prev := f.handlers["systemctl"]
				f.on("systemctl", func(args []string) (string, error) {
					if args[0] == "is-active" && args[1] == "firewalld" {
						return "active\n", nil
					}
					return prev(args)
				})
			},
			want: map[string]Status{IDSSHRootLogin: StatusNotApplicable, IDSSHPasswordLogin: StatusNotApplicable, IDAutoUpdates: StatusFail, IDFirewall: StatusPass},
		},
		{
			name: "rhel with dnf-automatic download-only",
			setup: func(f *fakeSys) {
				f.put("/etc/os-release", rockyRelease)
				f.put("/etc/dnf/automatic.conf", "[commands]\napply_updates = no\n")
				prev := f.handlers["systemctl"]
				f.on("systemctl", func(args []string) (string, error) {
					if args[0] == "is-enabled" && args[1] == "dnf-automatic.timer" {
						return "enabled\n", nil
					}
					return prev(args)
				})
			},
			want: map[string]Status{IDAutoUpdates: StatusFail},
		},
		{
			name: "rhel with dnf-automatic installing",
			setup: func(f *fakeSys) {
				f.put("/etc/os-release", rockyRelease)
				f.put("/etc/dnf/automatic.conf", "[commands]\napply_updates = yes\n")
				prev := f.handlers["systemctl"]
				f.on("systemctl", func(args []string) (string, error) {
					if args[0] == "is-enabled" && args[1] == "dnf-automatic.timer" {
						return "enabled\n", nil
					}
					return prev(args)
				})
			},
			want: map[string]Status{IDAutoUpdates: StatusPass},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := linuxHost(t)
			tc.setup(f)
			rep, err := CheckHost(context.Background(), f)
			if err != nil {
				t.Fatal(err)
			}
			got := statuses(rep)
			for id, want := range tc.want {
				if got[id] != want {
					c, _ := rep.Find(id)
					t.Errorf("%s = %s, want %s (current %q)", id, got[id], want, c.Current)
				}
			}
		})
	}
}

func winHost(t *testing.T, facts string) *fakeSys {
	f := newFakeSys(t, "windows")
	f.on("powershell.exe", func(args []string) (string, error) { return "\ufeff" + facts + "\r\n", nil })
	return f
}

func TestREQ_DET034_WindowsChecks(t *testing.T) {
	tests := []struct {
		name  string
		facts string
		want  map[string]Status
	}{
		{
			name:  "secure workstation",
			facts: `{"firewall":[{"name":"Domain","enabled":"True"},{"name":"Private","enabled":"True"},{"name":"Public","enabled":"True"}],"defender":{"realtime":true,"antivirus":true},"bitlocker":{"source":"volume","protection":"On","status":"FullyEncrypted"},"smb1":false,"smb1_client":false,"rdp_deny":1}`,
			want:  map[string]Status{"windows.firewall": StatusPass, "windows.defender_realtime": StatusPass, "windows.bitlocker": StatusPass, "windows.smb1": StatusPass, "windows.rdp_nla": StatusPass},
		},
		{
			name:  "seeded misconfigurations",
			facts: `{"firewall":[{"name":"Domain","enabled":"True"},{"name":"Private","enabled":"True"},{"name":"Public","enabled":"False"}],"defender":{"realtime":false,"antivirus":true},"bitlocker":{"source":"shell","code":2},"smb1":true,"smb1_client":true,"rdp_deny":0,"rdp_nla":0}`,
			want:  map[string]Status{"windows.firewall": StatusFail, "windows.defender_realtime": StatusFail, "windows.bitlocker": StatusFail, "windows.smb1": StatusFail, "windows.rdp_nla": StatusFail},
		},
		{
			name:  "standard user: some settings unreadable",
			facts: `{"firewall":[{"name":"Domain","enabled":"True"},{"name":"Private","enabled":"True"},{"name":"Public","enabled":"True"}],"defender_error":"Access denied","bitlocker":{"source":"shell","code":1},"smb1_error":"Access denied","smb1_client":false,"rdp_deny":0,"rdp_nla":1}`,
			want:  map[string]Status{"windows.firewall": StatusPass, "windows.defender_realtime": StatusUnknown, "windows.bitlocker": StatusPass, "windows.smb1": StatusPass, "windows.rdp_nla": StatusPass},
		},
		{
			name:  "suspended bitlocker and smb1 via registry",
			facts: `{"firewall":[],"firewall_error":"x","bitlocker":{"source":"shell","code":5},"smb1_reg":1}`,
			want:  map[string]Status{"windows.firewall": StatusUnknown, "windows.bitlocker": StatusFail, "windows.smb1": StatusFail, "windows.rdp_nla": StatusUnknown},
		},
		{
			name:  "powershell output unreadable",
			facts: `not json`,
			want:  map[string]Status{"windows.firewall": StatusUnknown, "windows.defender_realtime": StatusUnknown, "windows.bitlocker": StatusUnknown, "windows.smb1": StatusUnknown, "windows.rdp_nla": StatusUnknown},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := CheckHost(context.Background(), winHost(t, tc.facts))
			if err != nil {
				t.Fatal(err)
			}
			got := statuses(rep)
			for id, want := range tc.want {
				if got[id] != want {
					t.Errorf("%s = %s, want %s", id, got[id], want)
				}
			}
		})
	}
}

func TestREQ_DET034_MacOSChecks(t *testing.T) {
	tests := []struct {
		name                string
		fv, fw, gk          string
		wantFV, wantFW, wGK Status
	}{
		{"secure", "FileVault is On.\n", "Firewall is enabled. (State = 1)\n", "assessments enabled\n", StatusPass, StatusPass, StatusPass},
		{"seeded", "FileVault is Off.\n", "Firewall is disabled. (State = 0)\n", "assessments disabled\n", StatusFail, StatusFail, StatusFail},
		{"block all", "Encryption in progress: Percent completed = 40\n", "Firewall is blocking all non-essential incoming connections. (State = 2)\n", "assessments enabled\n", StatusPass, StatusPass, StatusPass},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeSys(t, "darwin")
			f.on("fdesetup status", func([]string) (string, error) { return tc.fv, nil })
			f.on(socketFilterFW+" --getglobalstate", func([]string) (string, error) { return tc.fw, nil })
			f.on("spctl --status", func([]string) (string, error) { return tc.gk, nil })
			rep, err := CheckHost(context.Background(), f)
			if err != nil {
				t.Fatal(err)
			}
			got := statuses(rep)
			if got["macos.filevault"] != tc.wantFV || got["macos.firewall"] != tc.wantFW || got["macos.gatekeeper"] != tc.wGK {
				t.Fatalf("got %v", got)
			}
		})
	}
}

// readOnlyCommand lists the programs `harden check` may run.
func readOnlyCommand(cmd string) bool {
	for _, p := range []string{"sshd -T", "systemctl is-active", "systemctl is-enabled", "ufw status", "apt-config dump",
		"powershell.exe -NoProfile -NonInteractive -Command", "fdesetup status", socketFilterFW + " --getglobalstate", "spctl --status",
		socketFilterFW + " --getstealthmode", "csrutil status", "defaults read ", "sysadminctl -screenLock status", "launchctl print-disabled system", "lsof -nP",
		"apt-get -s ", "dnf -q -C updateinfo list", "sudo -V"} {
		if strings.HasPrefix(cmd, p) {
			return true
		}
	}
	return false
}

func TestREQ_DET034_CheckModeMakesZeroChanges(t *testing.T) {
	hosts := map[string]*fakeSys{
		"linux":   linuxHost(t),
		"windows": winHost(t, `{"rdp_deny":0,"rdp_nla":0}`),
		"darwin":  newFakeSys(t, "darwin"),
	}
	for name, f := range hosts {
		t.Run(name, func(t *testing.T) {
			before := snapshot(t, f.root)
			if _, err := CheckHost(context.Background(), f); err != nil {
				t.Fatal(err)
			}
			if len(f.writes)+len(f.removes) != 0 {
				t.Fatalf("check mode changed files: writes=%v removes=%v", f.writes, f.removes)
			}
			for _, c := range f.ran {
				if !readOnlyCommand(c) {
					t.Fatalf("check mode ran a command that is not read-only: %q", c)
				}
			}
			if after := snapshot(t, f.root); after != before {
				t.Fatal("files differ after check mode")
			}
		})
	}
	// The PowerShell script only reads.
	for _, bad := range []string{"Set-", "Enable-", "Disable-", "New-ItemProperty", "Remove-", "reg add", "sc.exe config", "Start-", "Stop-"} {
		if strings.Contains(windowsScript, bad) {
			t.Fatalf("windows check script contains a write command %q", bad)
		}
	}
}

func snapshot(t *testing.T, root string) string {
	var sb strings.Builder
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		fmt.Fprintf(&sb, "%s=%s\n", p, sha(b))
		return nil
	})
	return sb.String()
}

func newTestEngine(t *testing.T, f *fakeSys) *Engine {
	return &Engine{Sys: f, Dir: t.TempDir(), Now: func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) }}
}

func planAll(t *testing.T, e *Engine, only ...string) Plan {
	t.Helper()
	rep, err := CheckHost(context.Background(), e.Sys)
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.PlanFixes(context.Background(), rep, only)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestREQ_FIX018_ApplyThenUndoRestoresExactly(t *testing.T) {
	ctx := context.Background()
	f := linuxHost(t)
	origSSHD, origApt := f.get(sshdConfigPath), f.get(aptAutoPath)
	e := newTestEngine(t, f)

	p := planAll(t, e, IDSSHRootLogin, IDSSHPasswordLogin, IDAutoUpdates)
	if len(p.Changes) != 3 {
		t.Fatalf("expected 3 changes, got %d (skipped %+v)", len(p.Changes), p.Skipped)
	}
	for _, c := range p.Changes {
		if !strings.Contains(c.Diff, "+ ") || len(c.Files) != 1 {
			t.Fatalf("change %s has no visible diff:\n%s", c.ID, c.Diff)
		}
	}
	if len(f.writes) != 0 {
		t.Fatal("planning wrote files")
	}
	b, err := e.Apply(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range b.Changes {
		if c.Status != ChangeApplied {
			t.Fatalf("%s: %s (%s)", c.ID, c.Status, c.Detail)
		}
	}
	rep, _ := CheckHost(ctx, f)
	for _, id := range []string{IDSSHRootLogin, IDSSHPasswordLogin, IDAutoUpdates} {
		if c, _ := rep.Find(id); c.Status != StatusPass {
			t.Fatalf("after apply %s = %s (%s)", id, c.Status, c.Current)
		}
	}
	// Backups and the undo record are private.
	if runtimeSupportsModes() {
		fi, err := os.Stat(filepath.Join(e.Dir, b.ID, "manifest.json"))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("manifest mode %v %v", fi, err)
		}
	}

	u, err := e.Undo(ctx, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if u.UndoneAt.IsZero() {
		t.Fatal("batch not marked undone")
	}
	if got := f.get(sshdConfigPath); got != origSSHD {
		t.Fatalf("sshd_config not restored exactly:\n%s", got)
	}
	if got := f.get(aptAutoPath); got != origApt {
		t.Fatalf("20auto-upgrades not restored exactly:\n%s", got)
	}
	if _, err := e.Undo(ctx, "", false); !errors.Is(err, ErrNothingToUndo) {
		t.Fatalf("second undo: %v", err)
	}
}

func TestREQ_FIX018_NewFileRemovedOnUndo(t *testing.T) {
	ctx := context.Background()
	f := linuxHost(t)
	os.Remove(f.p(aptAutoPath))
	e := newTestEngine(t, f)
	p := planAll(t, e, IDAutoUpdates)
	if len(p.Changes) != 1 || p.Changes[0].Files[0].Existed {
		t.Fatalf("plan %+v", p)
	}
	if _, err := e.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.get(aptAutoPath), `Unattended-Upgrade "1"`) {
		t.Fatal("file not written")
	}
	if _, err := e.Undo(ctx, "", false); err != nil {
		t.Fatal(err)
	}
	if f.get(aptAutoPath) != "<missing>" {
		t.Fatal("a file Kestiro created must be removed by undo")
	}
}

func TestREQ_FIX018_SeededLockoutAutoReverted(t *testing.T) {
	tests := []struct {
		name  string
		seed  func(f *fakeSys)
		check string
	}{
		{
			name:  "ssh rejects the new configuration",
			check: IDSSHPasswordLogin,
			seed: func(f *fakeSys) {
				f.on("sshd -t -f /etc/ssh/sshd_config", func([]string) (string, error) {
					return "", errors.New("exit status 255: /etc/ssh/sshd_config line 2: Bad configuration option")
				})
			},
		},
		{
			name:  "ssh stops after reload",
			check: IDSSHPasswordLogin,
			seed: func(f *fakeSys) {
				prev := f.handlers["systemctl"]
				state := "active"
				f.on("systemctl", func(args []string) (string, error) {
					switch {
					case args[0] == "reload" && args[1] == "ssh":
						if strings.Contains(f.get(sshdConfigPath), "PasswordAuthentication no") {
							state = "failed" // the seeded lockout
						} else {
							state = "active"
						}
						return "", nil
					case args[0] == "is-active" && args[1] == "ssh":
						return state + "\n", nil
					}
					return prev(args)
				})
			},
		},
		{
			name:  "another setting keeps root login on",
			check: IDSSHRootLogin,
			seed: func(f *fakeSys) {
				f.on("sshd -T", func([]string) (string, error) { return "permitrootlogin yes\n", nil })
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f := linuxHost(t)
			orig := f.get(sshdConfigPath)
			e := newTestEngine(t, f)
			p := planAll(t, e, tc.check)
			if len(p.Changes) != 1 {
				t.Fatalf("plan %+v", p)
			}
			tc.seed(f)
			b, err := e.Apply(ctx, p)
			if err != nil {
				t.Fatal(err)
			}
			c := b.Changes[0]
			if c.Status != ChangeReverted || !strings.HasPrefix(c.Detail, "Undone automatically") {
				t.Fatalf("status %s detail %q", c.Status, c.Detail)
			}
			if got := f.get(sshdConfigPath); got != orig {
				t.Fatalf("file not restored after failed health check:\n%s", got)
			}
			if _, err := e.Undo(ctx, "", false); !errors.Is(err, ErrNothingToUndo) {
				t.Fatalf("a reverted change must not be undone again: %v", err)
			}
		})
	}
}

func TestREQ_FIX018_PrechecksPreventLockout(t *testing.T) {
	tests := []struct {
		name  string
		setup func(f *fakeSys)
		skip  string
	}{
		{"no ssh key for the user", func(f *fakeSys) { os.Remove(f.p("/home/admin/.ssh/authorized_keys")) }, IDSSHPasswordLogin},
		{"comment-only authorized_keys", func(f *fakeSys) { f.put("/home/admin/.ssh/authorized_keys", "# none yet\n") }, IDSSHPasswordLogin},
		{"root over ssh without sudo", func(f *fakeSys) {
			delete(f.env, "SUDO_USER")
			f.env["USER"] = "root"
			f.env["SSH_CONNECTION"] = "203.0.113.9 51515 198.51.100.4 22"
		}, IDSSHRootLogin},
		{"no other sudo user", func(f *fakeSys) { f.put("/etc/group", "root:x:0:\nsudo:x:27:\n") }, IDSSHRootLogin},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := linuxHost(t)
			tc.setup(f)
			p := planAll(t, newTestEngine(t, f))
			for _, c := range p.Changes {
				if c.CheckID == tc.skip {
					t.Fatalf("%s must be skipped", tc.skip)
				}
			}
			found := false
			for _, s := range p.Skipped {
				if s.CheckID == tc.skip && s.Reason != "" {
					found = true
				}
			}
			if !found {
				t.Fatalf("no skip reason for %s: %+v", tc.skip, p.Skipped)
			}
		})
	}
}

func TestUndoLeavesLaterEditsAlone(t *testing.T) {
	ctx := context.Background()
	f := linuxHost(t)
	orig := f.get(sshdConfigPath)
	e := newTestEngine(t, f)
	b, err := e.Apply(ctx, planAll(t, e, IDSSHRootLogin))
	if err != nil || b.Changes[0].Status != ChangeApplied {
		t.Fatalf("apply: %v %+v", err, b.Changes)
	}
	f.put(sshdConfigPath, f.get(sshdConfigPath)+"Banner /etc/issue.net\n")
	_, err = e.Undo(ctx, "", false)
	if core.CodeOf(err) != core.ExitPartial {
		t.Fatalf("expected partial undo, got %v", err)
	}
	if !strings.Contains(f.get(sshdConfigPath), "Banner") {
		t.Fatal("undo overwrote a later edit")
	}
	if _, err := e.Undo(ctx, b.ID, true); err != nil {
		t.Fatalf("forced undo: %v", err)
	}
	if f.get(sshdConfigPath) != orig {
		t.Fatal("forced undo did not restore the backup")
	}
}

func TestApplyGuards(t *testing.T) {
	ctx := context.Background()
	f := linuxHost(t)
	e := newTestEngine(t, f)
	p := planAll(t, e)
	f.rootUser = false
	if _, err := e.Apply(ctx, p); core.CodeOf(err) != core.ExitRefused {
		t.Fatalf("non-root apply: %v", err)
	}
	w := newTestEngine(t, winHost(t, `{}`))
	if _, err := w.Apply(ctx, p); core.CodeOf(err) != core.ExitRefused || !strings.Contains(err.Error(), "administrator") {
		t.Fatalf("windows apply without administrator rights: %v", err)
	}
	other := newTestEngine(t, newFakeSys(t, "plan9"))
	if _, err := other.PlanFixes(ctx, Report{}, nil); !errors.Is(err, ErrApplyUnsupported) {
		t.Fatalf("plan on another system: %v", err)
	}
	if _, err := other.Apply(ctx, Plan{}); !errors.Is(err, ErrApplyUnsupported) {
		t.Fatalf("apply on another system: %v", err)
	}
	f.rootUser = true
	rep, _ := CheckHost(ctx, f)
	if _, err := e.PlanFixes(ctx, rep, []string{"linux.nope"}); core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("unknown id: %v", err)
	}
	// The plan is stale if the file changes before apply.
	f.put(sshdConfigPath, stockSSHD+"# edited\n")
	b, err := e.Apply(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	skipped := 0
	for _, c := range b.Changes {
		for _, x := range c.Files {
			if x.Path == sshdConfigPath {
				skipped++
				if c.Status != ChangeSkipped {
					t.Fatalf("stale plan applied: %+v", c)
				}
			}
		}
	}
	if skipped == 0 {
		t.Fatal("the plan changes no SSH setting, so this shows nothing")
	}
}

func TestSetSSHDirective(t *testing.T) {
	in := []byte("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n")
	a := setSSHDirective(in, "PermitRootLogin", "no")
	b := setSSHDirective(a, "PasswordAuthentication", "no")
	c := setSSHDirective(b, "PermitRootLogin", "no")
	if !bytes.Equal(b, c) {
		t.Fatal("setting the same value twice changed the file")
	}
	want := sshMarkBegin + "\nPermitRootLogin no\nPasswordAuthentication no\n" + sshMarkEnd + "\n" + string(in)
	if string(b) != want {
		t.Fatalf("got\n%s\nwant\n%s", b, want)
	}
	d := lineDiff("/etc/ssh/sshd_config", in, a)
	for _, s := range []string{"+ " + sshMarkBegin, "+ PermitRootLogin no", "  Include /etc/ssh/sshd_config.d/*.conf"} {
		if !strings.Contains(d, s) {
			t.Fatalf("diff missing %q:\n%s", s, d)
		}
	}
}

func TestReportScoreAndFailOn(t *testing.T) {
	r := Report{Checks: []Check{
		{Status: StatusPass, Severity: core.SevHigh},
		{Status: StatusFail, Severity: core.SevHigh},
		{Status: StatusFail, Severity: core.SevLow},
		{Status: StatusUnknown, Severity: core.SevHigh},
	}}
	r.tally()
	if r.Score != 33 || r.Passed != 1 || r.Failed != 2 || r.Unknown != 1 {
		t.Fatalf("%+v", r)
	}
	if r.FailedAtOrAbove(core.SevHigh) != 1 || r.FailedAtOrAbove(core.SevLow) != 2 {
		t.Fatal("FailedAtOrAbove")
	}
}

func TestUnsupportedOS(t *testing.T) {
	if _, err := CheckHost(context.Background(), newFakeSys(t, "plan9")); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("got %v", err)
	}
}

func runtimeSupportsModes() bool { return filepath.Separator == '/' }
