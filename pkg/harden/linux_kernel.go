// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

const (
	idMandatoryAccess = "linux.program_limits"
	idCryptoPolicy    = "linux.crypto_policy"
	idAuditLog        = "linux.audit_log"
	idTimeSync        = "linux.time_sync"
)

// kernelSetting is one value under /proc/sys.
type kernelSetting struct {
	key  string // as in sysctl.conf
	want string // the value Kestiro writes
	ok   string // values that are fine, separated by spaces
}

// kernelRule groups settings that protect against the same thing.
type kernelRule struct {
	id, title string
	sev       core.Severity
	settings  []kernelSetting
	why       string
}

var kernelRules = []kernelRule{
	{"linux.kernel_memory", "Programs are loaded at random memory addresses", core.SevHigh,
		[]kernelSetting{{"kernel.randomize_va_space", "2", "2"}},
		"With fixed addresses, one memory flaw in a program is much easier to turn into a break-in."},
	{"linux.kernel_links", "Links in shared folders cannot be used to trick programs", core.SevMedium,
		[]kernelSetting{{"fs.protected_symlinks", "1", "1"}, {"fs.protected_hardlinks", "1", "1"}},
		"A user can place a link in /tmp that makes a program of root overwrite another file."},
	{"linux.kernel_trace", "Programs cannot read the memory of other programs", core.SevMedium,
		[]kernelSetting{{"kernel.yama.ptrace_scope", "1", "1 2 3"}},
		"One hacked program can read passwords and keys out of every other program of the same user."},
	{"linux.kernel_addresses", "Kernel addresses and messages are hidden from users", core.SevLow,
		[]kernelSetting{{"kernel.kptr_restrict", "1", "1 2"}, {"kernel.dmesg_restrict", "1", "1"}},
		"These addresses help an attacker who already has an account here to become root."},
	{"linux.kernel_bpf", "Only root can load programs into the kernel", core.SevMedium,
		[]kernelSetting{{"kernel.unprivileged_bpf_disabled", "1", "1 2"}},
		"Many flaws that give root start with a normal user loading a small program into the kernel."},
	{"linux.kernel_dumps", "Crashed root programs do not leave readable memory files", core.SevLow,
		[]kernelSetting{{"fs.suid_dumpable", "0", "0 2"}},
		"The memory file of a program that ran as root can hold passwords."},
	{"linux.net_syncookies", "The machine keeps answering during a connection flood", core.SevMedium,
		[]kernelSetting{{"net.ipv4.tcp_syncookies", "1", "1 2"}},
		"Without SYN cookies a small flood of half-open connections can take services offline."},
	{"linux.net_redirects", "Other machines cannot change network routes", core.SevMedium,
		[]kernelSetting{{"net.ipv4.conf.all.accept_redirects", "0", "0"}, {"net.ipv4.conf.default.accept_redirects", "0", "0"},
			{"net.ipv6.conf.all.accept_redirects", "0", "0"}, {"net.ipv6.conf.default.accept_redirects", "0", "0"},
			{"net.ipv4.conf.all.send_redirects", "0", "0"}, {"net.ipv4.conf.default.send_redirects", "0", "0"}},
		"A machine on the same network can send a redirect message and read traffic on its way."},
	{"linux.net_source_route", "Senders cannot choose the way of their packets", core.SevMedium,
		[]kernelSetting{{"net.ipv4.conf.all.accept_source_route", "0", "0"}, {"net.ipv4.conf.default.accept_source_route", "0", "0"},
			{"net.ipv6.conf.all.accept_source_route", "0", "0 -1"}, {"net.ipv6.conf.default.accept_source_route", "0", "0 -1"}},
		"Packets that choose their own way can get around a firewall."},
	// 2 (loose) also stops made-up sender addresses, and unlike 1 it keeps
	// VPNs and machines with several network cards working.
	{"linux.net_spoofing", "Packets with a false sender address are dropped", core.SevMedium,
		[]kernelSetting{{"net.ipv4.conf.all.rp_filter", "2", "1 2"}, {"net.ipv4.conf.default.rp_filter", "2", "1 2"}},
		"False sender addresses are used to hide attacks and to reach services that trust local addresses."},
	{"linux.net_broadcast", "Messages to everyone on the network are not answered", core.SevLow,
		[]kernelSetting{{"net.ipv4.icmp_echo_ignore_broadcasts", "1", "1"}, {"net.ipv4.icmp_ignore_bogus_error_responses", "1", "1"}},
		"This machine can be used to flood another one."},
}

func kernelIDs(area string) []string {
	var out []string
	for _, r := range kernelRules {
		if strings.HasPrefix(r.id, "linux."+area+"_") {
			out = append(out, r.id)
		}
	}
	return out
}

func kernelRuleOf(id string) (kernelRule, bool) {
	for _, r := range kernelRules {
		if r.id == id {
			return r, true
		}
	}
	return kernelRule{}, false
}

func kernelPath(key string) string { return "/proc/sys/" + strings.ReplaceAll(key, ".", "/") }

// kernelDropIn is the file that keeps a change after a restart. Its name
// sorts after 99-sysctl.conf, so it wins.
func kernelDropIn(id string) string {
	return "/etc/sysctl.d/99-zz-kestiro-" + strings.ReplaceAll(strings.TrimPrefix(id, "linux."), "_", "-") + ".conf"
}

func readKernel(sys System, key string) (string, bool) {
	b, err := sys.ReadFile(kernelPath(key))
	if err != nil {
		return "", false
	}
	return strings.Join(strings.Fields(string(b)), " "), true
}

// wrong lists the settings that exist here and have an unsafe value.
func (r kernelRule) wrong(sys System) (wrong []kernelSetting, items []string, known int) {
	for _, s := range r.settings {
		v, ok := readKernel(sys, s.key)
		if !ok {
			continue
		}
		known++
		if !strings.Contains(" "+s.ok+" ", " "+v+" ") {
			wrong = append(wrong, s)
			items = append(items, s.key+" = "+v)
		}
	}
	return wrong, items, known
}

func kernelChecks(h *linuxFacts, area string) []Check {
	var out []Check
	for _, r := range kernelRules {
		if !strings.HasPrefix(r.id, "linux."+area+"_") {
			continue
		}
		var want []string
		for _, s := range r.settings {
			want = append(want, s.key+" = "+s.want)
		}
		c := Check{ID: r.id, Title: r.title, Severity: r.sev, Expected: strings.Join(want, ", "),
			Fix: "Write these lines to " + kernelDropIn(r.id) + " and run: sudo sysctl --system"}
		_, items, known := r.wrong(h.sys)
		switch {
		case known == 0:
			c.Status, c.Detail = StatusNotApplicable, "This kernel does not have the setting."
		case len(items) > 0:
			c.Status, c.Items, c.Current, c.Detail, c.AutoFix = StatusFail, items, strings.Join(items, ", "), r.why, true
		default:
			c.Status, c.Current = StatusPass, "Set"
		}
		out = append(out, c)
	}
	return out
}

// mandatoryAccessCheck: AppArmor or SELinux limit what each program may do,
// whatever user it runs as.
func mandatoryAccessCheck(h *linuxFacts) []Check {
	c := Check{ID: idMandatoryAccess, Title: "The system limits what each program may do", Severity: core.SevMedium, Expected: "AppArmor on, or SELinux enforcing",
		Fix: "Debian and Ubuntu: sudo apt install apparmor && sudo systemctl enable --now apparmor. Red Hat family: set SELINUX=enforcing in /etc/selinux/config, run sudo setenforce 1 and watch for refusals."}
	apparmor := strings.TrimSpace(h.read("/sys/module/apparmor/parameters/enabled")) == "Y"
	enforce := strings.TrimSpace(h.read("/sys/fs/selinux/enforce"))
	switch {
	case apparmor:
		c.Status, c.Current = StatusPass, "AppArmor is on"
	case enforce == "1":
		c.Status, c.Current = StatusPass, "SELinux is enforcing"
	case enforce == "0":
		c.Status, c.Current = StatusFail, "SELinux only reports and does not block"
		c.Detail = "SELinux writes down what it would refuse, but lets it happen."
	default:
		c.Status, c.Current = StatusFail, "Neither AppArmor nor SELinux is on"
		c.Detail = "A hacked service can use every file and program that its user can use."
	}
	return []Check{c}
}

func cryptoPolicyCheck(h *linuxFacts) []Check {
	c := Check{ID: idCryptoPolicy, Title: "The system does not allow outdated encryption", Severity: core.SevMedium, Expected: "Policy DEFAULT, FUTURE or FIPS",
		Fix:    "Run: sudo update-crypto-policies --set DEFAULT, then restart the machine.",
		ByName: "Very old programs and devices may no longer connect to this machine. A restart makes every program use it."}
	v := ""
	for _, l := range strings.Split(h.read("/etc/crypto-policies/config"), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			v = l
		}
	}
	switch {
	case v == "":
		c.Status, c.Detail = StatusNotApplicable, "This system has no system-wide encryption policy."
	case strings.HasPrefix(v, "LEGACY") || strings.Contains(v, "SHA1"):
		c.Status, c.Current, c.AutoFix = StatusFail, "Policy "+v, true
		c.Detail = "Every program on this machine accepts encryption with known weaknesses."
	default:
		c.Status, c.Current = StatusPass, "Policy "+v
	}
	return []Check{c}
}

// timeServices keep the clock right, in the order Kestiro prefers them.
var timeServices = []string{"chronyd.service", "chrony.service", "systemd-timesyncd.service", "ntpsec.service", "ntp.service", "ntpd.service", "openntpd.service"}

func recordChecks(h *linuxFacts) []Check {
	a := Check{ID: idAuditLog, Title: "Security events are recorded", Severity: core.SevLow, Expected: "auditd is running",
		Fix: "Install the audit service: sudo apt install auditd (Debian, Ubuntu) or sudo dnf install audit, then: sudo systemctl enable --now auditd"}
	switch active, _ := unitState(h.ctx, h.sys, "auditd.service"); {
	case active:
		a.Status, a.Current = StatusPass, "auditd is running"
	case unitExists(h.sys, "auditd.service"):
		a.Status, a.Current, a.AutoFix = StatusFail, "auditd is installed but not running", true
	default:
		a.Status, a.Current = StatusFail, "auditd is not installed"
	}
	if a.Status == StatusFail {
		a.Detail = "After a break-in there is no record of who did what."
	}
	t := Check{ID: idTimeSync, Title: "The clock is kept right", Severity: core.SevLow, Expected: "One time service is running",
		Fix: "Run: sudo systemctl enable --now systemd-timesyncd (or chronyd)"}
	installed := ""
	for _, u := range timeServices {
		if active, _ := unitState(h.ctx, h.sys, u); active {
			t.Status, t.Current = StatusPass, u+" is running"
			break
		}
		if installed == "" && unitExists(h.sys, u) {
			installed = u
		}
	}
	if t.Status == "" {
		t.Status, t.Current = StatusFail, "No time service is running"
		t.Detail = "With a wrong clock, certificates stop working and the order of events in logs is wrong."
		t.AutoFix = installed != ""
	}
	if exists(h.sys, "/.dockerenv") || exists(h.sys, "/run/.containerenv") {
		for _, c := range []*Check{&a, &t} { // the machine that runs the container does both
			if c.Status == StatusFail {
				c.Status, c.AutoFix, c.Detail = StatusNotApplicable, false, "This is a container. Check the machine that runs it."
			}
		}
	}
	return []Check{a, t}
}

var unitFolders = []string{"/etc/systemd/system/", "/run/systemd/system/", "/usr/lib/systemd/system/", "/lib/systemd/system/"}

func unitExists(sys System, unit string) bool {
	for _, d := range unitFolders {
		if exists(sys, d+unit) {
			return true
		}
	}
	return false
}

// unitState asks systemd about a unit that is installed.
func unitState(ctx context.Context, sys System, unit string) (active, enabled bool) {
	if !unitExists(sys, unit) {
		return false, false
	}
	out, _ := sys.Run(ctx, "systemctl", "is-active", unit)
	active = strings.TrimSpace(out) == "active"
	out, _ = sys.Run(ctx, "systemctl", "is-enabled", unit)
	return active, strings.TrimSpace(out) == "enabled"
}
