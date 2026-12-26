// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"bufio"
	"context"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// Linux paths and check ids.
const (
	sshdConfigPath = "/etc/ssh/sshd_config"
	aptAutoPath    = "/etc/apt/apt.conf.d/20auto-upgrades"

	IDSSHRootLogin     = "linux.ssh_root_login"
	IDSSHPasswordLogin = "linux.ssh_password_login"
	IDAutoUpdates      = "linux.automatic_updates"
	IDFirewall         = "linux.firewall"
)

// linuxGroup is a set of checks that read the same facts. ids lists what it
// answers, so one item can be read again after a change.
type linuxGroup struct {
	area string
	ids  []string
	run  func(h *linuxFacts) []Check
}

func linuxGroups() []linuxGroup {
	return []linuxGroup{
		{"Access", []string{IDSSHRootLogin, IDSSHPasswordLogin}, func(h *linuxFacts) []Check {
			return []Check{sshRootCheck(h.ssh()), sshPasswordCheck(h.ssh())}
		}},
		{"Access", sshMoreIDs, sshMoreChecks},
		{"Access", []string{idSudoNoPassword, idSudoPty, idSudoFiles}, sudoChecks},
		{"Access", []string{idExtraRoot, idEmptyPasswords, idPasswordHashing}, accountChecks},
		{"Updates", []string{IDAutoUpdates}, func(h *linuxFacts) []Check { return []Check{autoUpdatesCheck(h.ctx, h.sys)} }},
		{"Updates", []string{idPendingUpdates}, pendingUpdatesCheck},
		{"Updates", []string{idRestartNeeded}, restartCheck},
		{"Updates", []string{idReleaseSupported}, releaseCheck},
		{"Network", []string{IDFirewall}, func(h *linuxFacts) []Check { return []Check{linuxFirewallCheck(h.ctx, h.sys)} }},
		{"Network", []string{idOpenPorts, idDatabaseExposed, idAdminExposed, idOldServices, idDebuggerExposed}, portChecks},
		{"Network", kernelIDs("net"), func(h *linuxFacts) []Check { return kernelChecks(h, "net") }},
		{"Kernel", kernelIDs("kernel"), func(h *linuxFacts) []Check { return kernelChecks(h, "kernel") }},
		{"Kernel", []string{idMandatoryAccess}, mandatoryAccessCheck},
		{"Files", []string{idAccountFiles, idSSHFiles, idCronFiles, idWorldWritable, idTmpSticky, idDockerSocket}, fileChecks},
		{"Encryption", []string{idCertificates, idKeyFiles}, certificateChecks},
		{"Encryption", []string{idCryptoPolicy}, cryptoPolicyCheck},
		{"Web servers", []string{idNginxVersion, idNginxTLS, idNginxListing}, nginxChecks},
		{"Web servers", []string{idApacheVersion, idApacheTLS, idApacheTrace, idApacheListing}, apacheChecks},
		{"Web servers", []string{idPHPSettings, idPHPPools}, phpChecks},
		{"Web servers", []string{idAppsAsRoot}, appsAsRootCheck},
		{"Databases", []string{idRedis, idPostgres, idMySQL, idMongo, idElastic}, databaseChecks},
		{"Records", []string{idAuditLog, idTimeSync}, recordChecks},
	}
}

func linuxChecks(ctx context.Context, sys System) []Check {
	h := &linuxFacts{ctx: ctx, sys: sys}
	var out []Check
	for _, g := range linuxGroups() {
		for _, c := range g.run(h) {
			c.Area = g.area
			out = append(out, c)
		}
	}
	bench, col := linuxBenchmark(sys)
	refer(out, bench, col)
	return out
}

// linuxCheck reads one item again, with nothing kept from before.
func linuxCheck(ctx context.Context, sys System, id string) (Check, bool) {
	for _, g := range linuxGroups() {
		for _, i := range g.ids {
			if i != id {
				continue
			}
			for _, c := range g.run(&linuxFacts{ctx: ctx, sys: sys}) {
				if c.ID == id {
					return c, true
				}
			}
		}
	}
	return Check{}, false
}

// linuxFacts is what several checks read, each fact once.
type linuxFacts struct {
	ctx context.Context
	sys System

	sshRead   bool
	sshState  sshdState
	portsRead bool
	ports     []Listener
	portsErr  error
	procsRead bool
	procs     []process
}

func (h *linuxFacts) ssh() sshdState {
	if !h.sshRead {
		h.sshRead, h.sshState = true, readSSHD(h.ctx, h.sys)
	}
	return h.sshState
}

func (h *linuxFacts) listeners() ([]Listener, error) {
	if !h.portsRead {
		h.portsRead = true
		h.ports, h.portsErr = linuxListeners(h.sys, h.processes())
	}
	return h.ports, h.portsErr
}

func (h *linuxFacts) processes() []process {
	if !h.procsRead {
		h.procsRead, h.procs = true, readProcesses(h.sys)
	}
	return h.procs
}

// read returns a file's text, or "" when it cannot be read.
func (h *linuxFacts) read(p string) string {
	b, err := h.sys.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

func exists(sys System, p string) bool { _, err := sys.Stat(p); return err == nil }

// sshdState is the effective sshd configuration.
type sshdState struct {
	Installed bool
	Values    map[string]string // lower-case keys, first value wins
	Source    string            // "sshd -T" or "config files"
	Err       string
	// Addresses are where the server listens ("0.0.0.0:22").
	Addresses []string
}

func findSSHD(sys System) string {
	if p, err := sys.LookPath("sshd"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"} {
		if _, err := sys.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// runSSHD lets the SSH server check its files (-t) or print its settings (-T).
// Where SSH is started on demand, as on Ubuntu, the server refuses even that
// until the first connection, because its empty folder below /run is not there
// yet. It then gets one that only it can see, so nothing on the machine changes.
func runSSHD(ctx context.Context, sys System, bin string, args ...string) (string, error) {
	out, err := sys.Run(ctx, bin, args...)
	if err == nil || !strings.Contains(err.Error(), "privilege separation directory: /run/sshd") {
		return out, err
	}
	const inside = `mount -t tmpfs tmpfs /run && mkdir -m 755 /run/sshd && exec "$0" "$@"`
	return sys.Run(ctx, "unshare", append([]string{"--mount", "/bin/sh", "-c", inside, bin}, args...)...)
}

func readSSHD(ctx context.Context, sys System) sshdState {
	st := sshdState{Values: map[string]string{}}
	bin := findSSHD(sys)
	_, cfgErr := sys.Stat(sshdConfigPath)
	if bin == "" && cfgErr != nil {
		return st
	}
	st.Installed = true
	if sys.IsRoot() && bin != "" {
		// sshd -T prints the effective configuration, after includes and defaults.
		if out, err := runSSHD(ctx, sys, bin, "-T"); err == nil {
			sc := bufio.NewScanner(strings.NewReader(out))
			for sc.Scan() {
				k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), " ")
				if ok && k == "listenaddress" {
					st.Addresses = append(st.Addresses, strings.TrimSpace(v))
				}
				if ok {
					k = strings.ToLower(k)
					if _, seen := st.Values[k]; !seen {
						st.Values[k] = strings.TrimSpace(v)
					}
				}
			}
			if len(st.Values) > 0 {
				st.Source = "sshd -T"
				return st
			}
		}
	}
	st.Source = "config files"
	if err := parseSSHDFile(sys, sshdConfigPath, st.Values, 0); err != nil {
		st.Err = err.Error()
	}
	return st
}

// parseSSHDFile follows sshd_config rules: the first value of a keyword
// wins, Include is expanded in place, and lines inside Match blocks are
// conditional so they do not count as global values.
func parseSSHDFile(sys System, p string, vals map[string]string, depth int) error {
	if depth > 8 {
		return nil
	}
	b, err := sys.ReadFile(p)
	if err != nil {
		return err
	}
	inMatch := false
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val := splitDirective(line)
		key = strings.ToLower(key)
		switch key {
		case "match":
			inMatch = !strings.EqualFold(strings.TrimSpace(val), "all")
			continue
		case "include":
			if inMatch {
				continue
			}
			for _, pat := range strings.Fields(val) {
				if !strings.HasPrefix(pat, "/") {
					pat = path.Join("/etc/ssh", pat)
				}
				files, _ := sys.Glob(pat)
				sort.Strings(files)
				for _, f := range files {
					_ = parseSSHDFile(sys, f, vals, depth+1)
				}
			}
			continue
		}
		if inMatch || key == "" {
			continue
		}
		if _, seen := vals[key]; !seen {
			vals[key] = strings.Trim(strings.TrimSpace(val), `"`)
		}
	}
	return nil
}

func splitDirective(line string) (string, string) {
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return line, ""
	}
	rest := strings.TrimLeft(line[i:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	return line[:i], strings.TrimSpace(rest)
}

func sshRootCheck(st sshdState) Check {
	c := Check{
		ID: IDSSHRootLogin, Title: "SSH does not allow logging in as root", Severity: core.SevHigh,
		Expected: "PermitRootLogin no",
		Fix:      "Set \"PermitRootLogin no\" in /etc/ssh/sshd_config and reload SSH, after making sure another user can log in and use sudo.",
		AutoFix:  true,
	}
	if !st.Installed {
		c.Status, c.AutoFix, c.Detail = StatusNotApplicable, false, "The SSH server is not installed."
		return c
	}
	v, ok := st.Values["permitrootlogin"]
	if !ok {
		v = "prohibit-password (default)"
	}
	c.Current = "PermitRootLogin " + v
	switch firstField(v) {
	case "no":
		c.Status, c.AutoFix = StatusPass, false
	case "prohibit-password", "without-password", "forced-commands-only":
		c.Status, c.Severity = StatusFail, core.SevLow
		c.Detail = "Root can still log in with a key. Logging in as a named user and using sudo leaves a clearer trail."
	default:
		c.Status = StatusFail
		c.Detail = "Root can log in over SSH with a password, the most attacked account on the internet."
	}
	return c
}

func firstField(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return strings.ToLower(f[0])
	}
	return ""
}

func sshPasswordCheck(st sshdState) Check {
	c := Check{
		ID: IDSSHPasswordLogin, Title: "SSH accepts keys only, not passwords", Severity: core.SevMedium,
		Expected: "PasswordAuthentication no",
		Fix:      "Add your public key to ~/.ssh/authorized_keys, test a key login, then set \"PasswordAuthentication no\" in /etc/ssh/sshd_config and reload SSH.",
		AutoFix:  true,
	}
	if !st.Installed {
		c.Status, c.AutoFix, c.Detail = StatusNotApplicable, false, "The SSH server is not installed."
		return c
	}
	v, ok := st.Values["passwordauthentication"]
	if !ok {
		v = "yes (default)"
	}
	c.Current = "PasswordAuthentication " + v
	if firstField(v) == "no" {
		// With PAM, the server can ask for the same password as a question.
		if firstField(st.Values["kbdinteractiveauthentication"]) != "yes" || firstField(st.Values["usepam"]) == "no" {
			c.Status, c.AutoFix = StatusPass, false
			return c
		}
		c.Current += ", but KbdInteractiveAuthentication yes also asks for the password"
	}
	c.Status = StatusFail
	c.Detail = "Password logins can be guessed by automated attacks."
	return c
}

// osRelease reads /etc/os-release into lower-case keys.
func osRelease(sys System) map[string]string {
	m := map[string]string{}
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		b, err := sys.ReadFile(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		for sc.Scan() {
			k, v, ok := strings.Cut(sc.Text(), "=")
			if ok {
				m[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"'`)
			}
		}
		break
	}
	return m
}

func distroFamily(sys System) string {
	rel := osRelease(sys)
	ids := " " + rel["id"] + " " + rel["id_like"] + " "
	switch {
	case strings.Contains(ids, " debian ") || strings.Contains(ids, " ubuntu "):
		return "debian"
	case strings.Contains(ids, " rhel ") || strings.Contains(ids, " fedora ") || strings.Contains(ids, " centos "):
		return "rhel"
	case strings.Contains(ids, " suse ") || strings.Contains(ids, " opensuse "):
		return "suse"
	}
	if _, err := sys.Stat("/etc/debian_version"); err == nil {
		return "debian"
	}
	if _, err := sys.Stat("/etc/redhat-release"); err == nil {
		return "rhel"
	}
	return rel["id"]
}

var aptPeriodicRe = regexp.MustCompile(`(?i)APT::Periodic::Unattended-Upgrade\s+"([^"]*)"`)

// aptUnattendedValue returns the effective APT::Periodic::Unattended-Upgrade.
func aptUnattendedValue(ctx context.Context, sys System) (string, bool) {
	if _, err := sys.LookPath("apt-config"); err == nil {
		if out, err := sys.Run(ctx, "apt-config", "dump"); err == nil {
			if m := aptPeriodicRe.FindAllStringSubmatch(out, -1); len(m) > 0 {
				return m[len(m)-1][1], true
			}
			return "", true
		}
	}
	files, _ := sys.Glob("/etc/apt/apt.conf.d/*")
	sort.Strings(files)
	val, found := "", false
	for _, f := range files {
		b, err := sys.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "//") || strings.HasPrefix(l, "#") {
				continue
			}
			if m := aptPeriodicRe.FindStringSubmatch(l); m != nil {
				val, found = m[1], true // later files override earlier ones
			}
		}
	}
	return val, found
}

func unattendedInstalled(sys System) bool {
	for _, p := range []string{"/usr/bin/unattended-upgrade", "/usr/bin/unattended-upgrades"} {
		if _, err := sys.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func autoUpdatesCheck(ctx context.Context, sys System) Check {
	c := Check{
		ID: IDAutoUpdates, Title: "Security updates install automatically", Severity: core.SevMedium,
		Expected: "Automatic security updates: on",
	}
	switch distroFamily(sys) {
	case "debian":
		c.Fix = "Install and turn on unattended upgrades: sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"
		if !unattendedInstalled(sys) {
			c.Status, c.Current = StatusFail, "unattended-upgrades is not installed"
			c.Detail = "Without it, security fixes wait until someone updates by hand."
			return c
		}
		v, _ := aptUnattendedValue(ctx, sys)
		if v == "" {
			v = "0"
		}
		c.Current = `APT::Periodic::Unattended-Upgrade "` + v + `"`
		if v != "0" {
			c.Status = StatusPass
			return c
		}
		c.Status, c.AutoFix = StatusFail, true
		c.Detail = "unattended-upgrades is installed but turned off."
		return c
	case "rhel":
		c.Fix = "Install dnf-automatic, set apply_updates = yes in /etc/dnf/automatic.conf and run: sudo systemctl enable --now dnf-automatic.timer"
		enabled := ""
		for _, timer := range []string{"dnf-automatic-install.timer", "dnf-automatic.timer", "dnf5-automatic.timer"} {
			if out, err := sys.Run(ctx, "systemctl", "is-enabled", timer); err == nil && strings.TrimSpace(out) == "enabled" {
				enabled = timer
				break
			}
		}
		c.AutoFix = exists(sys, dnfAutoPath)
		if enabled == "" {
			c.Status, c.Current = StatusFail, "No automatic update timer is enabled"
			c.Detail = "Security fixes wait until someone updates by hand."
			return c
		}
		if enabled == "dnf-automatic-install.timer" {
			c.Status, c.Current, c.AutoFix = StatusPass, enabled+" enabled", false
			return c
		}
		b, err := sys.ReadFile("/etc/dnf/automatic.conf")
		if err == nil && regexp.MustCompile(`(?m)^\s*apply_updates\s*=\s*(yes|true|1)\b`).Match(b) {
			c.Status, c.Current, c.AutoFix = StatusPass, enabled+" enabled, apply_updates = yes", false
			return c
		}
		c.Status, c.Current = StatusFail, enabled+" enabled, but updates are only downloaded"
		c.Detail = "Set apply_updates = yes in /etc/dnf/automatic.conf so updates are installed."
		return c
	}
	c.Status = StatusUnknown
	c.Detail = "Automatic update settings for this Linux distribution are not checked yet."
	return c
}

func linuxFirewallCheck(ctx context.Context, sys System) Check {
	c := Check{
		ID: IDFirewall, Title: "A firewall is active", Severity: core.SevHigh,
		Expected: "ufw, firewalld or nftables active",
		Fix:      "Allow SSH first, then turn on a firewall, for example: sudo ufw allow OpenSSH && sudo ufw enable",
		ByName:   "The firewall blocks every port that nothing uses at that moment.",
	}
	var active []string
	checked := false
	if sys.IsRoot() {
		if _, err := sys.LookPath("ufw"); err == nil {
			if out, err := sys.Run(ctx, "ufw", "status"); err == nil {
				checked = true
				if strings.Contains(strings.ToLower(out), "status: active") {
					active = append(active, "ufw")
				}
			}
		}
	} else if b, err := sys.ReadFile("/etc/ufw/ufw.conf"); err == nil {
		checked = true
		if regexp.MustCompile(`(?m)^\s*ENABLED\s*=\s*yes`).Match(b) {
			active = append(active, "ufw")
		}
	}
	if _, err := sys.LookPath("systemctl"); err == nil {
		for _, unit := range []string{"firewalld", "nftables"} {
			out, _ := sys.Run(ctx, "systemctl", "is-active", unit)
			out = strings.TrimSpace(out)
			if out != "" {
				checked = true
			}
			if out == "active" {
				active = append(active, unit)
			}
		}
	}
	if len(active) > 0 {
		c.Status, c.Current = StatusPass, strings.Join(active, ", ")+" active"
		return c
	}
	if !checked {
		c.Status = StatusUnknown
		c.Detail = "Could not tell whether a firewall is running. Run with sudo for a complete check."
		return c
	}
	c.Status, c.Current = StatusFail, "No firewall active"
	c.Detail = "Every listening service on this machine can be reached from the network."
	_, ufw := sys.LookPath("ufw")
	_, fwd := sys.LookPath("firewall-offline-cmd")
	c.AutoFix = sys.IsRoot() && (ufw == nil || fwd == nil)
	return c
}
