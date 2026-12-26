// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	sudoDropIn    = "/etc/sudoers.d/kestiro-hardening"
	dnfAutoPath   = "/etc/dnf/automatic.conf"
	apacheExtra   = "zz-kestiro-"
	nginxSafeTLS  = "TLSv1.2 TLSv1.3"
	apacheSafeTLS = "-all +TLSv1.2 +TLSv1.3"
)

// managedFile says whether apply ever edits this file, and so whether undo
// may write it. Undo runs with full rights and reads its record from the
// Kestiro folder, so a record that names any other file is refused.
func managedFile(p string) bool {
	if path.Clean(p) != p {
		return false
	}
	if loginFile(p) {
		return true
	}
	for _, r := range kernelRules {
		if p == kernelDropIn(r.id) {
			return true
		}
	}
	for _, pat := range []string{sshdConfigPath, aptAutoPath, sudoDropIn, dnfAutoPath,
		nginxConf, "/etc/nginx/*/*", "/etc/nginx/*/*/*", "/etc/letsencrypt/options-ssl-nginx.conf", "/etc/letsencrypt/options-ssl-apache.conf",
		"/etc/apache2/apache2.conf", "/etc/apache2/*/*", "/etc/httpd/conf/httpd.conf", "/etc/httpd/*/*.conf",
		"/etc/php/*/fpm/php.ini", "/etc/php/*/apache2/php.ini", "/etc/php.ini",
		"/etc/redis/*.conf", "/etc/redis.conf", "/etc/valkey/*.conf",
		"/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/my.cnf.d/*.cnf", "/etc/mysql/*/*.cnf"} {
		if ok, _ := path.Match(pat, p); ok {
			return true
		}
	}
	return false
}

// toolFile says whether a firewall program writes this file. Undo may put
// these back too.
func toolFile(p string) bool {
	for _, pat := range []string{"/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/firewalld/zones/*.xml", "/etc/firewalld/zones/*.xml.old"} {
		if ok, _ := path.Match(pat, p); ok && path.Clean(p) == p {
			return true
		}
	}
	return false
}

// planner collects the parts of one change.
type planner struct {
	e    *Engine
	ctx  context.Context
	read readFunc
	// kernel has the kernel values after the changes planned so far.
	kernel map[string]string
	c      Check
	ch     Change
	err    error
}

func (p *planner) then(steps ...string) { p.ch.Commands = append(p.ch.Commands, steps...) }

// edit plans a change of one file. fn gets the text and returns the new one.
func (p *planner) edit(file string, perm fs.FileMode, fn func(string) string) {
	if p.err != nil {
		return
	}
	if !managedFile(file) {
		p.err = fmt.Errorf("%s is outside the folders Kestiro edits", file)
		return
	}
	before, existed, mode, err := p.read(file)
	if err != nil {
		p.err = fmt.Errorf("read %s: %w", file, err)
		return
	}
	if !existed {
		mode = perm
	}
	after := []byte(fn(string(before)))
	if string(after) == string(before) {
		return
	}
	f := newFileChange(file, before, existed, mode, after)
	f.edit = func(b []byte) []byte { return []byte(fn(string(b))) }
	p.ch.Files = append(p.ch.Files, f)
	p.ch.Diff += lineDiff(file, before, after)
}

// set plans a change of one setting.
func (p *planner) set(id, after string) {
	if p.err != nil {
		return
	}
	s := Setting{ID: id, After: after}
	kind, name, _ := strings.Cut(id, ":")
	before, err := settingKinds[kind].read(p.ctx, p.e.Sys, name)
	if err != nil {
		p.err = fmt.Errorf("read %s: %w", id, err)
		return
	}
	if kind == "kernel" || kind == "ufw-kernel" {
		if v, ok := p.kernel[name]; ok {
			before = v
		}
		p.kernel[name] = after
	}
	if before == after {
		return
	}
	s.Before = before
	if _, _, err := s.kind(); err != nil {
		p.err = fmt.Errorf("%s is %q now, which Kestiro cannot restore", id, before)
		return
	}
	p.ch.Settings = append(p.ch.Settings, s)
}

// planMore plans the change for a failing check. A reason says why there is
// none.
func (e *Engine) planMore(ctx context.Context, c Check, read readFunc, kernel map[string]string) (Change, string) {
	p := &planner{e: e, ctx: ctx, read: read, kernel: kernel, c: c, ch: Change{ID: c.ID[strings.Index(c.ID, ".")+1:], CheckID: c.ID, Title: c.Title, Status: ChangePlanned}}
	reason := ""
	switch e.Sys.OS() {
	case "linux":
		reason = p.linux()
	case "windows":
		reason = p.windows()
	case "darwin":
		p.darwin()
	}
	switch {
	case p.err != nil:
		return Change{}, "The change could not be prepared: " + p.err.Error() + ". " + c.Fix
	case reason != "":
		return Change{}, reason
	case len(p.ch.Files)+len(p.ch.Settings) == 0:
		return Change{}, byHand(c)
	}
	p.then("check that the item is in order now")
	return p.ch, ""
}

func (p *planner) linux() (reason string) {
	sys, id := p.e.Sys, p.c.ID
	for _, r := range sshRules {
		if r.id == id {
			p.ch.Title = "Set " + r.key + " " + r.want + " for SSH"
			p.ssh(r.key, r.want)
			return ""
		}
	}
	if r, ok := kernelRuleOf(id); ok {
		wrong, _, _ := r.wrong(sys)
		p.edit(kernelDropIn(id), 0o644, func(string) string {
			s := "# Added by Kestiro hardening (undo: kestiro harden undo)\n"
			for _, w := range r.settings {
				if _, ok := readKernel(sys, w.key); ok {
					s += w.key + " = " + w.want + "\n"
				}
			}
			return s
		})
		for _, w := range wrong {
			p.set("kernel:"+w.key, w.want)
		}
		return ""
	}
	switch id {
	case idSSHCrypto:
		p.ch.Title = "Stop offering weak SSH encryption"
		st := readSSHD(p.ctx, sys)
		for _, k := range weakSSHKeys {
			if len(weakOffered(st, k)) == 0 {
				continue
			}
			var keep []string
			for _, a := range strings.Split(st.Values[strings.ToLower(k)], ",") {
				if a = strings.TrimSpace(a); !oneOf(a, weakSSH[k]...) {
					keep = append(keep, a)
				}
			}
			if len(keep) == 0 {
				return "This SSH server offers no strong algorithm for " + k + ". Update OpenSSH first."
			}
			p.ssh(k, strings.Join(keep, ","))
		}
	case idSudoPty:
		p.ch.Title = "Give each sudo command its own terminal"
		p.edit(sudoDropIn, 0o440, func(string) string {
			return "# Added by Kestiro hardening (undo: kestiro harden undo)\nDefaults use_pty\n"
		})
		p.then("visudo -c (check the sudo rules)")
	case idSudoNoPassword:
		return p.sudoPassword()
	case idPasswordHashing:
		p.passwordHashing()
	case idCryptoPolicy:
		p.cryptoPolicy()
	case idPHPPools:
		return p.phpPools()
	case idPostgres:
		p.postgresLogins()
	case idMongo:
		return p.yamlSwitch(mongoConf, "security.authorization", "enabled", "Turn the logins of MongoDB on", "MongoDB")
	case idElastic:
		return p.yamlSwitch(elasticConf, "xpack.security.enabled", "true", "Turn the logins of Elasticsearch on", "Elasticsearch")
	case idEmptyPasswords:
		p.ch.Title = "Lock accounts without a password: " + strings.Join(p.c.Items, ", ")
		for _, u := range p.c.Items {
			if u == p.e.loginUser() || u == "root" {
				return "The account " + u + " has no password and you may need it to log in. Set one with: sudo passwd " + u
			}
			p.set("account:"+u, "locked")
		}
	case idAccountFiles, idSudoFiles, idSSHFiles, idCronFiles, idWorldWritable, idTmpSticky, idDockerSocket, idKeyFiles:
		kind := "permissions:"
		if id == idTmpSticky {
			kind = "shared-folder:"
		}
		for _, m := range problemsOf(sys, id) {
			p.set(kind+m.path, modeText(m.want, m.wantUID, m.gid))
		}
	case idOldServices:
		p.ch.Title = "Turn off old services"
		for _, u := range oldUnits {
			if active, enabled := unitState(p.ctx, sys, u); active || enabled {
				p.set("service:"+u, "off")
			}
		}
	case idAuditLog:
		p.ch.Title = "Start the audit service"
		p.set("service:auditd.service", "on")
	case idTimeSync:
		for _, u := range timeServices {
			if unitExists(sys, u) {
				p.ch.Title = "Start the time service " + u
				p.set("service:"+u, "on")
				break
			}
		}
	case IDAutoUpdates: // Red Hat family; Debian has its own plan
		p.ch.Title = "Turn on automatic updates (dnf-automatic)"
		p.edit(dnfAutoPath, 0o644, func(s string) string { return setINI(s, "commands", "apply_updates", "yes") })
		if unitExists(sys, "dnf-automatic.timer") {
			p.set("service:dnf-automatic.timer", "on")
		}
	case IDFirewall:
		return p.firewall()
	case idNginxVersion:
		p.ch.Title = "Hide the nginx version"
		p.nginx("server_tokens", func(v string) string { return "off" }, true)
	case idNginxTLS:
		p.ch.Title = "Turn off outdated encryption in nginx"
		p.nginx("ssl_protocols", func(v string) string {
			if len(oldTLS(v)) > 0 {
				return nginxSafeTLS
			}
			return v
		}, false)
	case idNginxListing:
		p.ch.Title = "Turn off file lists in nginx"
		p.nginx("autoindex", func(string) string { return "off" }, false)
	case idApacheVersion, idApacheTrace:
		text := "ServerTokens Prod\nServerSignature Off\n"
		name := "version"
		if id == idApacheTrace {
			text, name = "TraceEnable Off\n", "trace"
		}
		_, _, extra := apacheMain(sys)
		p.edit(extra+"/"+apacheExtra+name+".conf", 0o644, func(string) string {
			return "# Added by Kestiro hardening (undo: kestiro harden undo)\n" + text
		})
		p.webSteps("the Apache settings", "Apache")
	case idApacheTLS:
		p.ch.Title = "Turn off outdated encryption in Apache"
		p.apache("sslprotocol", func(v string) string {
			if apacheOldTLS(v) {
				return apacheSafeTLS
			}
			return v
		})
	case idApacheListing:
		p.ch.Title = "Turn off file lists in Apache"
		p.apache("options", withoutIndexes)
	case idPHPSettings:
		p.ch.Title = "Hide PHP errors and the PHP version from visitors"
		for _, f := range phpInis(sys) {
			p.edit(f, 0o644, func(s string) string {
				for _, k := range phpWrong {
					def := "On"
					if k == "allow_url_include" {
						def = "Off"
					}
					if iniOn(iniValue(s, k, def)) {
						s = setINI(s, "PHP", k, "Off")
					}
				}
				return s
			})
		}
		p.then("restart PHP-FPM and reload Apache where they run", "confirm they are still running")
	case idRedis:
		p.ch.Title = "Let Redis refuse other machines without a password"
		for _, f := range redisConfigs(sys) {
			p.edit(f, 0o640, func(s string) string {
				return regexp.MustCompile(`(?mi)^([ \t]*protected-mode[ \t]+)no[ \t]*$`).ReplaceAllString(s, "${1}yes")
			})
		}
		p.then("restart Redis")
	case idMySQL:
		p.ch.Title = "Turn the logins of MySQL back on"
		for _, f := range mysqlConfigs(sys) {
			p.edit(f, 0o644, func(s string) string { return skipGrant.ReplaceAllString(s, "# $0") })
		}
		p.then("restart the database")
	}
	return ""
}

func (p *planner) webSteps(what, name string) {
	p.then("check "+what, "reload "+name, "confirm "+name+" is still running")
}

// ssh sets a directive in the Kestiro block of sshd_config.
func (p *planner) ssh(key, value string) {
	if n := len(p.ch.Files); n > 0 { // a second directive in the same change
		f := &p.ch.Files[n-1]
		prev := f.edit
		f.edit = func(b []byte) []byte { return setSSHDirective(prev(b), key, value) }
		*f = FileChange{Path: f.Path, Existed: true, Mode: f.Mode, BeforeSHA: f.BeforeSHA, before: f.before, after: f.edit(f.before), edit: f.edit}
		f.AfterSHA = sha(f.after)
		p.ch.Diff = lineDiff(f.Path, f.before, f.after)
		return
	}
	p.edit(sshdConfigPath, 0o600, func(s string) string { return string(setSSHDirective([]byte(s), key, value)) })
	p.ch.NeedsConfirm = true
	p.then("sshd -t (check the new configuration)", "reload the SSH service", "confirm SSH is running and answers")
}

func (p *planner) nginx(key string, value func(string) string, add bool) {
	lines, _ := nginxLines(p.e.Sys)
	re := regexp.MustCompile(`(?m)^([^#\n]*?\b` + key + `[ \t]+)([^;{}#\n]*)(;)`)
	change := func(s string) string {
		return re.ReplaceAllStringFunc(s, func(m string) string {
			g := re.FindStringSubmatch(m)
			return g[1] + value(g[2]) + g[3]
		})
	}
	done, found := map[string]bool{}, false
	for _, l := range lines {
		if l.key != key {
			continue
		}
		found = true
		if !done[l.file] {
			done[l.file] = true
			p.edit(l.file, 0o644, change)
		}
	}
	if add && !found {
		http := regexp.MustCompile(`(?m)^([ \t]*http[ \t]*\{)`)
		p.edit(nginxConf, 0o644, func(s string) string {
			done := false
			return http.ReplaceAllStringFunc(s, func(m string) string {
				if done {
					return m
				}
				done = true
				return m + "\n\t" + key + " " + value("") + "; # added by Kestiro hardening"
			})
		})
	}
	p.webSteps("the nginx settings", "nginx")
}

func (p *planner) apache(key string, value func(string) string) {
	re := regexp.MustCompile(`(?mi)^([ \t]*` + key + `[ \t]+)(.*)$`)
	done := map[string]bool{}
	for _, l := range apacheLines(p.e.Sys) {
		if !strings.EqualFold(l.key, key) || done[l.file] {
			continue
		}
		done[l.file] = true
		p.edit(l.file, 0o644, func(s string) string {
			return re.ReplaceAllStringFunc(s, func(m string) string {
				g := re.FindStringSubmatch(m)
				return g[1] + value(strings.TrimRight(g[2], " \t\r"))
			})
		})
	}
	p.webSteps("the Apache settings", "Apache")
}

// withoutIndexes takes "Indexes" out of an Apache Options value.
func withoutIndexes(v string) string {
	var keep []string
	for _, o := range strings.Fields(v) {
		switch strings.ToLower(o) {
		case "indexes":
		case "+indexes":
			keep = append(keep, "-Indexes")
		case "all":
			keep = append(keep, "FollowSymLinks", "Includes", "ExecCGI")
		default:
			keep = append(keep, o)
		}
	}
	if len(keep) == 0 {
		return "None"
	}
	return strings.Join(keep, " ")
}

// setINI sets a key inside a section, or adds the section.
func setINI(text, section, key, value string) string {
	lines := strings.Split(text, "\n")
	in, at := section == "", -1
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") {
			in = strings.EqualFold(strings.Trim(t, "[]"), section)
			if in {
				at = i
			}
			continue
		}
		if k, _, ok := strings.Cut(t, "="); in && ok && strings.TrimSpace(k) == key {
			lines[i] = key + " = " + value
			return strings.Join(lines, "\n")
		}
	}
	add := []string{key + " = " + value}
	if at < 0 {
		return strings.TrimRight(text, "\n") + "\n\n[" + section + "]\n" + add[0] + "\n"
	}
	lines = append(lines[:at+1], append(add, lines[at+1:]...)...)
	return strings.Join(lines, "\n")
}

// firewall turns on ufw or firewalld, after opening every port that is in
// use now, so nothing that works today stops working.
func (p *planner) firewall() string {
	sys := p.e.Sys
	ports, err := linuxListeners(sys, nil)
	if err != nil {
		return "The list of open ports could not be read, so a firewall could cut off something you use. " + p.c.Fix
	}
	open := map[string]bool{}
	for _, a := range sshPorts(readSSHD(p.ctx, sys)) {
		open[a+"/tcp"] = true
	}
	if len(open) == 0 {
		open["22/tcp"] = true
	}
	var left []string
	for _, l := range ports {
		if !l.Public || l.Port >= 32768 || l.Proto == "udp" && (l.Port == 68 || l.Port == 546) {
			continue
		}
		key := fmt.Sprintf("%d/%s", l.Port, l.Proto)
		if s, known := knownPorts[key]; known {
			left = appendOnce(left, s.name+" ("+key+")")
			continue
		}
		open[key] = true
	}
	kind, on := "", func() {}
	if _, err := sys.LookPath("ufw"); err == nil {
		kind, on = "ufw-port:", func() {
			for _, v := range ufwKernel(sys) {
				p.set("ufw-kernel:"+v[0], v[1])
			}
			p.set("ufw:firewall", "on")
		}
		p.ch.Title = "Turn on the firewall (ufw)"
		p.ch.ToolFiles = []FileChange{{Path: "/etc/ufw/user.rules"}, {Path: "/etc/ufw/user6.rules"}}
	} else if _, err := sys.LookPath("firewall-offline-cmd"); err == nil && unitExists(sys, "firewalld.service") {
		kind, on = "firewalld-port:", func() { p.set("service:firewalld.service", "on") }
		p.ch.Title = "Turn on the firewall (firewalld)"
		if zone, err := sys.Run(p.ctx, "firewall-offline-cmd", "--get-default-zone"); err == nil {
			file := "/etc/firewalld/zones/" + strings.TrimSpace(zone) + ".xml"
			if toolFile(file) {
				p.ch.ToolFiles = []FileChange{{Path: file}, {Path: file + ".old"}}
			}
		}
	} else {
		return "No firewall program is installed. " + p.c.Fix
	}
	for _, k := range sortedKeys(open) {
		p.set(kind+k, "open")
	}
	on()
	p.ch.NeedsConfirm = true
	if len(left) > 0 {
		p.ch.Detail = "Other machines can no longer reach: " + strings.Join(left, ", ")
		p.then("from then on, other machines can no longer reach " + strings.Join(left, ", "))
	}
	p.then("confirm the firewall is on and SSH answers")
	return ""
}

// ufwKernel lists the kernel values that ufw sets when it is turned on. It
// does not put them back when it is turned off, so Kestiro does that.
func ufwKernel(sys System) [][2]string {
	b, err := sys.ReadFile("/etc/ufw/sysctl.conf")
	if err != nil {
		return nil
	}
	var out [][2]string
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		k, v = strings.ReplaceAll(strings.TrimSpace(k), "/", "."), strings.TrimSpace(v)
		if !ok || !ufwKernelName.MatchString(k) || !smallValue.MatchString(v) {
			continue
		}
		if _, ok := readKernel(sys, k); ok {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

var ufwKernelName = regexp.MustCompile(`^net\.ipv[46]\.(conf\.(all|default)\.(accept_redirects|send_redirects|accept_source_route|rp_filter|log_martians)|icmp_[a-z_]{3,40}|tcp_(syncookies|sack))$`)

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (p *planner) windows() (reason string) {
	id := p.c.ID
	if r, ok := winRuleOf(id); ok {
		for _, g := range r.regs {
			p.reg(g)
		}
		if r.restart {
			p.then("restart Windows when it suits you; the change works from then on")
		}
		return ""
	}
	switch id {
	case "windows.firewall":
		out, err := powershell(p.ctx, p.e.Sys, winRemoteDesktopRule)
		if err != nil || out != "fine" {
			return "Remote Desktop is on, and no firewall rule lets it in. Turning the firewall on now would lock out everyone who works over Remote Desktop. First run as administrator: Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752'"
		}
		p.ch.Title = "Turn on the Windows firewall"
		p.ch.NeedsConfirm = true
		for _, n := range []string{"Domain", "Private", "Public"} {
			p.set("windows-firewall:"+n, "on")
		}
	case "windows.smb1":
		p.ch.Title = "Turn off SMBv1 file sharing"
		p.set("windows:smb1", "off")
	case "windows.rdp_nla":
		p.ch.Title = "Ask for a login before a Remote Desktop session starts"
		p.set("registry:"+winNLA, "1")
	case idWinGuest:
		p.ch.Title = "Turn off the guest account"
		p.set("windows:guest", "off")
	case idWinLockout:
		p.ch.Title = "Lock an account for a while after 10 wrong passwords"
		p.set("windows:lockout", "10")
	case idWinOldTLS:
		p.ch.Title = "Turn off outdated encryption"
		for _, o := range winOldTLS {
			for _, i := range p.c.Items {
				if strings.HasPrefix(i, o) {
					p.set("registry:"+winSchannel+o+`\Server|Enabled`, "0")
				}
			}
		}
		p.then("restart Windows when it suits you; the change works from then on")
	}
	return ""
}

// winRemoteDesktopRule prints "fine" when Remote Desktop is off or when the
// firewall lets it in.
const winRemoteDesktopRule = `$t = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
if ((Get-ItemProperty -Path $t).fDenyTSConnections -eq 1) { 'fine' } else {
$port = [string](Get-ItemProperty -Path ($t + '\WinStations\RDP-Tcp')).PortNumber
if (@(Get-NetFirewallPortFilter -Protocol TCP | Where-Object { $_.LocalPort -contains $port } | Get-NetFirewallRule | Where-Object { [string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Inbound' -and [string]$_.Action -eq 'Allow' }).Count -gt 0) { 'fine' } else { 'blocked' } }`

// reg sets a registry value unless it is fine already.
func (p *planner) reg(g winReg) {
	if p.err != nil {
		return
	}
	now, err := settingKinds["registry"].read(p.ctx, p.e.Sys, g.key())
	if err != nil {
		p.err = err
		return
	}
	v := now
	if strings.HasPrefix(now, notSet) {
		v = g.def
	}
	if !strings.Contains(" "+g.ok+" ", " "+v+" ") {
		p.set("registry:"+g.key(), fmt.Sprint(g.want))
	}
}

func (p *planner) darwin() {
	switch p.c.ID {
	case "macos.firewall":
		p.ch.Title = "Turn on the macOS firewall"
		p.set("mac-firewall:globalstate", "on")
	case idMacStealth:
		p.set("mac-firewall:stealthmode", "on")
	case "macos.gatekeeper":
		p.set("mac-gatekeeper:checks", "on")
	case idMacUpdates:
		for _, k := range macUpdateKeys {
			if !macOn(macDefault(p.ctx, p.e.Sys, macUpdateDomain, k.key, k.def)) {
				p.set("mac-preference:"+macUpdateDomain+"|"+k.key, "1")
			}
		}
	case idMacGuest:
		p.set("mac-preference:"+macLoginDomain+"|GuestEnabled", "0")
	case idMacRemoteLogin, idMacSharing, idMacRemoteEvents:
		for _, i := range p.c.Items {
			p.set("mac-service:"+firstWord(i), "off")
		}
		p.ch.NeedsConfirm = p.c.ID == idMacRemoteLogin
	}
}

// ---------------------------------------------------------------- after a change

// sshPorts lists the ports of the SSH server.
func sshPorts(st sshdState) []string {
	var out []string
	for _, a := range st.Addresses {
		out = appendOnce(out, a[strings.LastIndex(a, ":")+1:])
	}
	if len(out) == 0 && st.Values["port"] != "" {
		out = []string{firstField(st.Values["port"])}
	}
	return out
}

// sshAnswerer connects to an SSH server and reads its greeting.
type sshAnswerer interface {
	SSHAnswers(ctx context.Context, addr string) error
}

// sshAnswers connects to the SSH server of this machine as a client would.
func (e *Engine) sshAnswers(ctx context.Context) error {
	d, ok := e.Sys.(sshAnswerer)
	if !ok {
		return nil
	}
	st := readSSHD(ctx, e.Sys)
	for _, a := range st.Addresses {
		a = strings.NewReplacer("0.0.0.0:", "127.0.0.1:", "[::]:", "[::1]:").Replace(a)
		if err := d.SSHAnswers(ctx, a); err != nil {
			return fmt.Errorf("the SSH server does not answer on %s after the change: %v", a, err)
		}
		return nil
	}
	return nil
}

// serviceOf names the service that reads the files of a check: the command
// that tests its settings, its units, and whether a restart is needed.
func serviceOf(sys System, id string) (test []string, units []string, restart bool) {
	switch id {
	case idNginxVersion, idNginxTLS, idNginxListing:
		return []string{"nginx", "-t"}, []string{"nginx.service"}, false
	case idApacheVersion, idApacheTLS, idApacheTrace, idApacheListing:
		if _, err := sys.LookPath("apache2ctl"); err == nil {
			return []string{"apache2ctl", "configtest"}, []string{"apache2.service"}, false
		}
		return []string{"httpd", "-t"}, []string{"httpd.service"}, false
	case idPHPSettings, idPHPPools:
		units = []string{"php-fpm.service", "apache2.service"}
		for _, d := range unitFolders {
			for _, u := range globAll(sys, d+"php*-fpm.service") {
				units = appendOnce(units, path.Base(u))
			}
		}
		return nil, units, false
	case idRedis:
		return nil, []string{"redis-server.service", "redis.service", "valkey.service", "valkey-server.service"}, true
	case idMySQL:
		return nil, []string{"mysql.service", "mysqld.service", "mariadb.service"}, true
	case idPostgres:
		units = []string{"postgresql.service"}
		for _, d := range unitFolders {
			for _, u := range globAll(sys, d+"postgresql-[0-9]*.service") {
				units = appendOnce(units, path.Base(u))
			}
		}
		return nil, units, false
	case idMongo:
		return nil, []string{"mongod.service"}, true
	case idElastic:
		return nil, []string{"elasticsearch.service"}, true
	case idSudoPty, idSudoNoPassword:
		// With a file named, it checks the rules in every file and leaves out
		// the rights, which sudo itself takes more lightly.
		return []string{"visudo", "-c", "-f", "/etc/sudoers"}, nil, false
	}
	return nil, nil, false
}

// moreSteps are the steps of every change without steps of its own.
func (e *Engine) moreSteps(ctx context.Context, c Change, applying bool) steps {
	test, units, restart := serviceOf(e.Sys, c.CheckID)
	var running []string
	for _, u := range units {
		if ok, _ := e.serviceActive(ctx, u); ok {
			running = append(running, u)
		}
	}
	s := steps{running: running}
	if len(test) > 0 {
		s.validate = func(ctx context.Context) error {
			if _, err := e.Sys.Run(ctx, test[0], test[1:]...); err != nil {
				return fmt.Errorf("the new settings were not accepted: %v", err)
			}
			return nil
		}
	}
	verb := "reload"
	if restart {
		verb = "restart"
	}
	if len(running) > 0 {
		s.reload = func(ctx context.Context) error {
			for _, u := range running {
				v := verb
				if strings.HasPrefix(u, "php") {
					// PHP-FPM can die when it is asked to reload twice in a
					// row, and a reload does not say whether it came back.
					v = "restart"
				}
				_, err := e.Sys.Run(ctx, "systemctl", v, u)
				if err != nil && v == "restart" {
					// systemd refuses after a few starts in a short time.
					_, _ = e.Sys.Run(ctx, "systemctl", "reset-failed", u)
					_, err = e.Sys.Run(ctx, "systemctl", v, u)
				}
				if err != nil {
					return fmt.Errorf("could not %s %s: %v", v, u, err)
				}
			}
			return nil
		}
	}
	if c.CheckID == idCryptoPolicy {
		s.reload = e.useCryptoPolicy
	}
	s.health = func(ctx context.Context) error {
		for _, u := range running {
			if ok, state := e.serviceActive(ctx, u); !ok {
				return fmt.Errorf("%s is not running after the change (%s)", u, state)
			}
		}
		if oneOf(c.CheckID, IDFirewall, idCryptoPolicy) {
			if err := e.sshAnswers(ctx); err != nil {
				return err
			}
		}
		if !applying {
			return nil
		}
		now, ok := e.recheck(ctx, c.CheckID)
		if ok && now.Status == StatusFail {
			return fmt.Errorf("the item is still not in order (%s); another setting may override it", now.Current)
		}
		return nil
	}
	return s
}

// recheck reads one item again.
func (e *Engine) recheck(ctx context.Context, id string) (Check, bool) {
	if e.Sys.OS() == "linux" {
		return linuxCheck(ctx, e.Sys, id)
	}
	rep, err := CheckHost(ctx, e.Sys)
	if err != nil {
		return Check{}, false
	}
	return rep.Find(id)
}

// openPorts lists the ports in use, so a change that stops a service by
// accident is noticed. High ports come and go by themselves.
func (e *Engine) openPorts() map[string]bool {
	if e.Sys.OS() != "linux" {
		return nil
	}
	ls, err := linuxListeners(e.Sys, nil)
	if err != nil {
		return nil
	}
	m := map[string]bool{}
	for _, l := range ls {
		if l.Proto == "tcp" && l.Port < 32768 {
			m[fmt.Sprint(l.Port)] = true
		}
	}
	return m
}

// portsLost waits a few seconds for every port of before to be open again.
func (e *Engine) portsLost(ctx context.Context, before map[string]bool) error {
	var lost []string
	for try := 0; try < 20; try++ {
		lost = nil
		now := e.openPorts()
		for _, p := range sortedKeys(before) {
			if !now[p] {
				lost = append(lost, p)
			}
		}
		if len(lost) == 0 {
			return nil
		}
		if err := wait(ctx, 250*time.Millisecond); err != nil {
			return err
		}
	}
	return fmt.Errorf("nothing answers on port %s any more", strings.Join(lost, ", "))
}

func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ---------------------------------------------------------------- confirm

// Session names the SSH connection this program runs in, or gives "" at the
// machine itself. sudo hides the SSH variables, so the parents of this program
// are looked up. Below tmux and screen no parent is an SSH server, but the
// variables are still there.
func Session(sys System) string {
	id, _ := session(sys)
	return id
}

// session also gives how many seconds the machine was up when the connection
// was opened, or 0 when that is not known.
func session(sys System) (id string, since float64) {
	id = sys.Getenv("SSH_CONNECTION")
	switch sys.OS() {
	case "linux":
		next := procField(sys, "/proc/self/status", "PPid")
		for i := 0; i < 64 && next != "" && next != "0"; i++ {
			dir := "/proc/" + next
			if env, err := sys.ReadFile(dir + "/environ"); err == nil && id == "" {
				for _, v := range strings.Split(string(env), "\x00") {
					if s, ok := strings.CutPrefix(v, "SSH_CONNECTION="); ok {
						id = s
					}
				}
			}
			if n := procField(sys, dir+"/status", "Name"); strings.HasPrefix(n, "sshd") {
				if id == "" {
					id = "sshd " + next
				}
				return id, startedAt(sys, dir)
			}
			next = procField(sys, dir+"/status", "PPid")
		}
	case "darwin":
		next := strconv.Itoa(os.Getppid())
		for i := 0; id == "" && i < 64 && next != "0"; i++ {
			out, err := sys.Run(context.Background(), "ps", "-o", "ppid=,comm=", "-p", next)
			f := strings.Fields(out)
			if err != nil || len(f) < 2 {
				break
			}
			if strings.HasPrefix(path.Base(f[1]), "sshd") {
				id = "sshd " + next
			}
			next = f[0]
		}
	}
	return id, 0
}

// startedAt reads how many seconds the machine was up when a process started.
func startedAt(sys System, dir string) float64 {
	b, err := sys.ReadFile(dir + "/stat")
	if err != nil {
		return 0
	}
	// The name of the program is in brackets and may hold spaces.
	s := string(b)
	f := strings.Fields(s[strings.LastIndex(s, ")")+1:])
	if len(f) < 20 {
		return 0
	}
	ticks, _ := strconv.ParseFloat(f[19], 64)
	return ticks / 100 // Linux tells programs 100 ticks a second on every kind of machine
}

// upTime is how many seconds the machine is up. Unlike the clock it never
// jumps. It is 0 when it is not known.
func upTime(sys System) float64 {
	b, err := sys.ReadFile("/proc/uptime")
	f := strings.Fields(string(b))
	if err != nil || len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

func procField(sys System, file, key string) string {
	b, err := sys.ReadFile(file)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, _ := strings.Cut(l, ":"); k == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

var (
	errSameSession = errors.New("open a second connection to this machine first and run the command there: that shows that you can still log in")
	errOldSession  = errors.New("this connection was opened before the change, so it does not show that you can still log in. Open a new SSH connection to this machine and run the command there, outside tmux and screen")
	errNoConfirm   = errors.New("nothing is waiting for a confirmation")
)

// Confirm keeps the changes of a batch that would otherwise be undone by
// themselves. It must come from another session than the one that made them.
func (e *Engine) Confirm(ctx context.Context, id string) (Batch, error) {
	hist, err := e.History()
	if err == nil && len(hist) > 0 {
		var release func()
		if release, err = e.alone(ctx, 30*time.Second); err == nil {
			defer release()
			hist, err = e.History()
		}
	}
	if err != nil {
		return Batch{}, err
	}
	for i := range hist {
		b := &hist[i]
		if id != "" && b.ID != id || b.ConfirmBy.IsZero() || !b.ConfirmedAt.IsZero() || !b.UndoneAt.IsZero() || !hasApplied(*b) {
			continue
		}
		if slices.ContainsFunc(b.Changes, func(c Change) bool { return c.Status == ChangeStarted }) {
			return *b, fmt.Errorf("the run was cut off in the middle of a change. Put it back with: kestiro harden undo %s", b.ID)
		}
		here, since := session(e.Sys)
		if b.Session != "" && b.Session == here {
			return *b, errSameSession
		}
		// After a restart of the machine every connection is a new one.
		if up := upTime(e.Sys); b.Session != "" && here != "" && b.UpAt > 0 && up >= b.UpAt && since < b.UpAt {
			return *b, errOldSession
		}
		if err := validateBatch(*b, filepath.Join(e.Dir, b.ID)); err != nil {
			return *b, err
		}
		b.ConfirmedAt = e.now()
		if err := e.save(*b); err != nil {
			return *b, err
		}
		e.cancelUndo(ctx, b.ID)
		return *b, nil
	}
	return Batch{}, errNoConfirm
}

// UndoUnconfirmed undoes the changes of a batch that need a confirmation and
// have none. Other changes of the batch stay.
func (e *Engine) UndoUnconfirmed(ctx context.Context, id string) (Batch, error) {
	hist, err := e.History()
	if err != nil {
		return Batch{}, err
	}
	for _, b := range hist {
		if b.ID == id && (!b.ConfirmedAt.IsZero() || !b.UndoneAt.IsZero()) {
			e.cancelUndo(ctx, id)
			return b, ErrNothingToUndo
		}
	}
	// The command that makes the changes may still be at work.
	return e.undo(ctx, id, false, 15*time.Minute, func(c Change) bool { return c.NeedsConfirm })
}
