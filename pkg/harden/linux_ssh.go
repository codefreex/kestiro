// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

const (
	idSSHEmptyPasswords = "linux.ssh_empty_passwords"
	idSSHHostBased      = "linux.ssh_host_trust"
	idSSHUserEnv        = "linux.ssh_user_environment"
	idSSHMaxTries       = "linux.ssh_max_tries"
	idSSHGrace          = "linux.ssh_login_time"
	idSSHIdle           = "linux.ssh_idle_sessions"
	idSSHForwarding     = "linux.ssh_x11_forwarding"
	idSSHCrypto         = "linux.ssh_weak_encryption"
)

// sshRule is one setting of the SSH server with a safe value.
type sshRule struct {
	id, title string
	sev       core.Severity
	key       string // as written in sshd_config
	def       string // what sshd uses when nothing is set
	want      string // the value Kestiro writes
	ok        func(v string) bool
	why       string
}

func upTo(max int) func(string) bool {
	return func(v string) bool { n := seconds(v); return n > 0 && n <= max }
}

func isNo(v string) bool { return firstField(v) == "no" }

// seconds reads an sshd time ("120", "2m", "1h30m"), or -1.
func seconds(v string) int {
	v = firstField(v)
	if n, err := strconv.Atoi(v); err == nil {
		return n
	}
	total, num := 0, ""
	for _, r := range v {
		if r >= '0' && r <= '9' {
			num += string(r)
			continue
		}
		n, err := strconv.Atoi(num)
		unit := map[rune]int{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[r]
		if err != nil || unit == 0 {
			return -1
		}
		total, num = total+n*unit, ""
	}
	if num != "" || total == 0 {
		return -1
	}
	return total
}

var sshRules = []sshRule{
	{idSSHEmptyPasswords, "SSH refuses accounts without a password", core.SevHigh, "PermitEmptyPasswords", "no", "no", isNo,
		"An account without a password can log in over the network."},
	{idSSHHostBased, "SSH does not trust other machines by name", core.SevMedium, "HostbasedAuthentication", "no", "no", isNo,
		"Anyone who takes over a trusted machine can log in here without a key or a password."},
	{idSSHUserEnv, "SSH users cannot set their own environment", core.SevMedium, "PermitUserEnvironment", "no", "no", isNo,
		"A user can set variables such as LD_PRELOAD at login and get around limits on their account."},
	{idSSHMaxTries, "SSH ends a connection after a few wrong logins", core.SevLow, "MaxAuthTries", "6", "4", upTo(4),
		"More tries for each connection make guessing passwords faster and quieter."},
	{idSSHGrace, "SSH closes connections that do not log in", core.SevLow, "LoginGraceTime", "120", "60", upTo(60),
		"Connections that wait at the login keep a slot each. With enough of them nobody else can log in."},
	{idSSHIdle, "SSH closes sessions whose other end is gone", core.SevLow, "ClientAliveInterval", "0", "300", upTo(900),
		"A session that stays open after its computer is gone can be taken over by whoever finds it."},
	{idSSHForwarding, "SSH does not forward graphical programs", core.SevLow, "X11Forwarding", "no", "no", isNo,
		"X11 forwarding lets a compromised server read the keyboard and screen of the people who connect to it."},
}

// weakSSH are algorithms with known weaknesses that an SSH server may still
// offer. Each one is taken out; the server's other choices stay.
var weakSSH = map[string][]string{
	"Ciphers":       {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc", "rijndael-cbc@lysator.liu.se"},
	"MACs":          {"hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-sha1", "hmac-sha1-96", "hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com", "umac-64@openssh.com", "umac-64-etm@openssh.com", "hmac-ripemd160"},
	"KexAlgorithms": {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"},
}

var weakSSHKeys = []string{"Ciphers", "MACs", "KexAlgorithms"}

// weakOffered lists the weak algorithms the server offers for one setting.
func weakOffered(st sshdState, key string) []string {
	var out []string
	for _, a := range strings.Split(st.Values[strings.ToLower(key)], ",") {
		a = strings.TrimSpace(a)
		for _, w := range weakSSH[key] {
			if a == w {
				out = append(out, a)
			}
		}
	}
	return out
}

var sshMoreIDs = func() []string {
	out := []string{idSSHCrypto}
	for _, r := range sshRules {
		out = append(out, r.id)
	}
	return out
}()

func sshMoreChecks(h *linuxFacts) []Check {
	st := h.ssh()
	var out []Check
	for _, r := range sshRules {
		c := Check{ID: r.id, Title: r.title, Severity: r.sev, Expected: r.key + " " + r.want,
			Fix: "Set \"" + r.key + " " + r.want + "\" in /etc/ssh/sshd_config and reload SSH."}
		if !st.Installed {
			c.Status, c.Detail = StatusNotApplicable, "The SSH server is not installed."
			out = append(out, c)
			continue
		}
		v, set := st.Values[strings.ToLower(r.key)]
		c.Current = r.key + " " + v
		if !set {
			v, c.Current = r.def, r.key+" "+r.def+" (default)"
		}
		if r.ok(v) {
			c.Status = StatusPass
		} else {
			c.Status, c.Detail, c.AutoFix = StatusFail, r.why, true
		}
		out = append(out, c)
	}
	c := Check{ID: idSSHCrypto, Title: "SSH offers only strong encryption", Severity: core.SevMedium,
		Expected: "No CBC, RC4, MD5 or SHA-1 based algorithms",
		Fix:      "Take the weak algorithms out in /etc/ssh/sshd_config, for example \"Ciphers -aes128-cbc,3des-cbc\", and reload SSH. Very old clients may stop connecting."}
	switch {
	case !st.Installed:
		c.Status, c.Detail = StatusNotApplicable, "The SSH server is not installed."
	case st.Source != "sshd -T":
		c.Status, c.Detail = StatusUnknown, "The list of algorithms can only be read as root. Run with sudo."
	default:
		var weak []string
		for _, k := range weakSSHKeys {
			weak = append(weak, weakOffered(st, k)...)
		}
		c.Status, c.Current = StatusPass, "No weak algorithms offered"
		if len(weak) > 0 {
			c.Status, c.AutoFix, c.Items = StatusFail, true, weak
			c.Current = "Weak algorithms offered: " + strings.Join(weak, ", ")
			c.Detail = "These algorithms have known weaknesses. Current SSH programs do not need them."
		}
	}
	return append(out, c)
}
