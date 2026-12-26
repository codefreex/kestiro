// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	loginDefsPath    = "/etc/login.defs"
	cryptoPolicyFile = "/etc/crypto-policies/config"
	mongoConf        = "/etc/mongod.conf"
	elasticConf      = "/etc/elasticsearch/elasticsearch.yml"
)

// onlyYou says why a person has to make the change.
var onlyYou = map[string]string{
	idExtraRoot:        "Only you can tell whether this account is meant to be there, so Kestiro leaves it alone.",
	idPasswordHashing:  "Only the owners of the accounts can choose their new passwords.",
	idOpenPorts:        "Only you can tell which other machines need these ports, so Kestiro does not close them.",
	idDatabaseExposed:  "Only you can tell which other machines use the database, so Kestiro does not close its port.",
	idAdminExposed:     "Only you can tell who uses this control port, so Kestiro does not close it.",
	idDebuggerExposed:  "The port is opened by the start command of your own program, which Kestiro does not rewrite.",
	idAppsAsRoot:       "Your program needs an account and files of its own first, which Kestiro cannot choose for you.",
	idCertificates:     "A new certificate comes from the provider that issued the old one.",
	idPendingUpdates:   "An update cannot be taken back exactly, so Kestiro does not install it.",
	idRestartNeeded:    "Kestiro never restarts the machine.",
	idReleaseSupported: "Moving to a new release cannot be taken back.",
	idMandatoryAccess:  "Turning this on can stop programs that work today.",

	"windows.defender_realtime": "Another protection program may be in charge here, which only you can tell.",
	"windows.bitlocker":         "Encrypting a drive gives you a recovery key, which only you should see and keep.",
	idWinPorts:                  "Only you can tell which other machines need these ports, so Kestiro does not close them.",

	"macos.filevault": "Encrypting a disk gives you a recovery key, which only you should see and keep.",
	idMacSIP:          "macOS lets a person change this only from its recovery system.",
	idMacAutoLogin:    "To undo this, Kestiro would have to keep your password, which it never does.",
	idMacScreenLock:   "macOS lets only the signed-in person change this, with their password.",
	idMacPorts:        "Only you can tell which other machines need these ports, so Kestiro does not close them.",
}

// byHand is the text for an item that Kestiro does not change.
func byHand(c Check) string {
	why := onlyYou[c.ID]
	if why == "" {
		why = "Kestiro does not change this automatically."
	}
	return why + " " + c.Fix
}

// passwordHashing sets the method for new passwords.
func (p *planner) passwordHashing() {
	p.ch.Title = "Store new passwords with SHA-512"
	p.edit(loginDefsPath, 0o644, func(s string) string {
		return hashMethod.ReplaceAllString(s, "${1}SHA512")
	})
}

var hashMethod = regexp.MustCompile(`(?mi)^([ \t]*ENCRYPT_METHOD[ \t]+)(?:MD5|DES)\b`)

// sudoPassword removes NOPASSWD from rules that give every command. A user
// without a password would lose sudo for good, so each must have one.
func (p *planner) sudoPassword() string {
	sys := p.e.Sys
	p.ch.Title = "Let sudo ask for a password"
	lines, _, _ := sudoLines(sys)
	var files []string
	for _, l := range lines {
		if !sudoAllNoPass.MatchString(l.text) {
			if strings.HasPrefix(l.text, "Defaults") && strings.Contains(l.text, "!authenticate") {
				return "The line \"" + l.text + "\" in " + l.file + " turns the password off for a whole group of rules. " + p.c.Fix
			}
			continue
		}
		who, _, _ := strings.Cut(l.text, " ")
		who, _, _ = strings.Cut(who, "\t")
		for _, u := range strings.Split(who, ",") {
			users, ok := sudoWho(sys, u)
			if !ok {
				return "Kestiro cannot tell which people the rule for " + u + " in " + l.file + " is about. " + p.c.Fix
			}
			for _, name := range users {
				if home, _ := passwdEntry(sys, name); home == "" {
					return "The account " + name + " in " + l.file + " is not one of this machine. If nobody needs the line, remove it with: sudo visudo -f " + l.file
				}
				if name != "root" && !hasPassword(sys, name) {
					return "The account " + name + " has no password, so it would lose sudo. Set one first with: sudo passwd " + name
				}
			}
		}
		files = appendOnce(files, l.file)
	}
	for _, f := range files {
		p.edit(f, 0o440, func(s string) string {
			ls := strings.Split(s, "\n")
			for i, l := range ls {
				if t := strings.TrimSpace(l); !strings.HasPrefix(t, "#") && sudoAllNoPass.MatchString(t) {
					ls[i] = noPassTag.ReplaceAllString(l, "")
				}
			}
			return strings.Join(ls, "\n")
		})
	}
	p.ch.NeedsConfirm = true
	p.then("visudo -c (check the sudo rules)")
	return ""
}

var noPassTag = regexp.MustCompile(`NOPASSWD[ \t]*:[ \t]*`)

// sudoWho lists the accounts that a name in a sudo rule stands for.
func sudoWho(sys System, who string) ([]string, bool) {
	group, isGroup := strings.CutPrefix(who, "%")
	if !userName.MatchString(group) || strings.ToUpper(group) == group {
		return nil, false // an alias, a number, a network group, ALL
	}
	if !isGroup {
		return []string{who}, true
	}
	var users []string
	gid := ""
	groups, err := sys.ReadFile("/etc/group")
	if err != nil {
		return nil, false
	}
	for _, l := range strings.Split(string(groups), "\n") {
		if f := strings.Split(strings.TrimSpace(l), ":"); len(f) == 4 && f[0] == group {
			gid = f[2]
			for _, u := range strings.Split(f[3], ",") {
				if u != "" {
					users = append(users, u)
				}
			}
		}
	}
	accounts, err := sys.ReadFile("/etc/passwd")
	if err != nil || gid == "" {
		return users, err == nil
	}
	for _, l := range strings.Split(string(accounts), "\n") {
		if f := strings.Split(l, ":"); len(f) >= 7 && f[3] == gid {
			users = appendOnce(users, f[0])
		}
	}
	return users, true
}

// hasPassword says whether an account has a password that works.
func hasPassword(sys System, name string) bool {
	b, err := sys.ReadFile("/etc/shadow")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) > 1 && f[0] == name {
			return strings.HasPrefix(f[1], "$") || len(f[1]) == 13 && !strings.ContainsAny(f[1], "!*")
		}
	}
	return false
}

// cryptoPolicy goes back to the normal policy of the Red Hat family.
func (p *planner) cryptoPolicy() {
	p.ch.Title = "Use the system's normal encryption policy"
	p.edit(cryptoPolicyFile, 0o644, func(s string) string {
		ls := strings.Split(s, "\n")
		for i, l := range ls {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				ls[i] = "DEFAULT"
			}
		}
		return strings.Join(ls, "\n")
	})
	p.ch.NeedsConfirm = true // very old SSH programs may no longer connect
	p.then("update-crypto-policies (use the policy)", "check that the SSH server accepts its settings and answers")
}

// phpPools lets PHP-FPM take local connections only, as a normal user.
func (p *planner) phpPools() string {
	p.ch.Title = "Let PHP-FPM take local connections only"
	user := ""
	for _, u := range []string{"www-data", "apache", "nginx"} {
		if home, _ := passwdEntry(p.e.Sys, u); home != "" {
			user = u
			break
		}
	}
	for _, f := range phpPools(p.e.Sys) {
		t := p.e.fileText(f)
		if oneOf(iniValue(t, "user", ""), "root", "0") && user == "" {
			return "There is no account for web servers that PHP-FPM could use. " + p.c.Fix
		}
		p.edit(f, 0o644, func(s string) string {
			if oneOf(iniValue(s, "user", ""), "root", "0") {
				s = replaceINI(s, "user", user)
			}
			if l := iniValue(s, "listen", ""); poolIsOpen(s, l) {
				s = replaceINI(s, "listen", "127.0.0.1:"+l[strings.LastIndex(l, ":")+1:])
			}
			return s
		})
	}
	p.then("restart PHP-FPM", "confirm PHP-FPM is still running")
	return ""
}

func (e *Engine) fileText(p string) string {
	b, _ := e.Sys.ReadFile(p)
	return string(b)
}

// poolIsOpen says whether a PHP-FPM pool takes connections from anywhere.
func poolIsOpen(text, listen string) bool {
	if listen == "" || strings.HasPrefix(listen, "/") || iniValue(text, "listen.allowed_clients", "") != "" {
		return false
	}
	host := listen[:max(0, strings.LastIndex(listen, ":"))]
	return !oneOf(host, "127.0.0.1", "[::1]", "localhost")
}

// replaceINI changes every line that sets key and leaves the rest alone.
func replaceINI(text, key, value string) string {
	ls := strings.Split(text, "\n")
	for i, l := range ls {
		if k, _, ok := strings.Cut(l, "="); ok && strings.TrimSpace(k) == key {
			ls[i] = strings.TrimRight(k, " \t") + " = " + value
		}
	}
	return strings.Join(ls, "\n")
}

// postgresLogins replaces "trust" by a login: the password over the network,
// the name of the system account on this machine.
func (p *planner) postgresLogins() {
	p.ch.Title = "Let PostgreSQL ask for a login"
	for _, f := range postgresRules(p.e.Sys) {
		network := "scram-sha-256"
		if strings.Contains(f, "/9.") { // not known before version 10
			network = "md5"
		}
		p.edit(f, 0o640, func(s string) string {
			ls := strings.Split(s, "\n")
			for i, l := range ls {
				rule, at := trustAt(l)
				if at < 0 {
					continue
				}
				method := network
				if rule == "local" {
					method = "peer"
				}
				ls[i] = l[:at] + method + l[at+len("trust"):]
			}
			return strings.Join(ls, "\n")
		})
	}
	p.then("reload PostgreSQL", "confirm PostgreSQL is still running")
}

func postgresRules(sys System) []string {
	return globAll(sys, "/etc/postgresql/*/*/pg_hba.conf", "/var/lib/pgsql/data/pg_hba.conf", "/var/lib/pgsql/*/data/pg_hba.conf")
}

var word = regexp.MustCompile(`\S+`)

// trustAt finds the word "trust" where a rule of pg_hba.conf names its
// method, and the kind of the rule.
func trustAt(line string) (rule string, at int) {
	line, _, _ = strings.Cut(line, "#")
	w := word.FindAllStringIndex(line, -1)
	if len(w) < 4 {
		return "", -1
	}
	get := func(i int) string { return line[w[i][0]:w[i][1]] }
	rule = get(0)
	m := 3
	if rule != "local" {
		if m = 4; len(w) < 5 {
			return "", -1
		}
		if a := get(3); strings.Count(a, ".") == 3 && !strings.Contains(a, "/") && len(w) > 5 {
			m = 5 // address and mask in two columns
		}
	}
	if get(m) != "trust" {
		return rule, -1
	}
	return rule, w[m][0]
}

// yamlSwitch sets one value in a YAML file and leaves everything else as it
// is, comments too.
func (p *planner) yamlSwitch(file, key, value, title, name string) string {
	p.ch.Title = title
	if _, ok := setYAML(p.e.fileText(file), key, value); !ok {
		return "Kestiro cannot change " + file + " safely the way it is written. " + p.c.Fix
	}
	p.edit(file, 0o644, func(s string) string {
		out, _ := setYAML(s, key, value)
		return out
	})
	p.then("restart "+name, "confirm "+name+" is still running")
	return ""
}

// setYAML sets key ("security.authorization") to value. It says no when the
// result would not read back as wanted.
func setYAML(text, key, value string) (string, bool) {
	var doc yaml.Node
	if yaml.Unmarshal([]byte(text), &doc) != nil {
		return text, false
	}
	out := text
	switch {
	case len(doc.Content) == 0: // empty, or comments only
		out = endLine(text) + yamlLines(key, value, "")
	case len(doc.Content) > 1 || doc.Content[0].Kind != yaml.MappingNode || doc.Content[0].Style&yaml.FlowStyle != 0:
		return text, false
	default:
		k, v, rest := yamlFind(doc.Content[0], key)
		ls := strings.Split(text, "\n")
		switch {
		case v == nil:
			out = endLine(text) + yamlLines(key, value, "")
		case rest == "" && v.Kind == yaml.ScalarNode && v.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0 && v.Line > 0:
			l := ls[v.Line-1]
			old := l[v.Column-1:]
			quoted := old != "" && strings.ContainsRune(`"'`, rune(old[0]))
			switch {
			case quoted:
				if n := strings.IndexByte(old[1:], old[0]); n >= 0 {
					old = old[n+2:]
				}
			default:
				old = strings.TrimPrefix(old, v.Value)
			}
			ls[v.Line-1] = l[:v.Column-1] + value + old
			out = strings.Join(ls, "\n")
		case rest != "" && v.Kind == yaml.MappingNode && v.Style&yaml.FlowStyle == 0 && len(v.Content) > 0:
			indent := strings.Repeat(" ", v.Content[0].Column-1)
			ls = slices.Insert(ls, k.Line, strings.TrimSuffix(yamlLines(rest, value, indent), "\n"))
			out = strings.Join(ls, "\n")
		default:
			return text, false
		}
	}
	got, ok := yamlAt(out, key)
	if !ok || fmt.Sprint(got) != value {
		return text, false
	}
	return out, true
}

// yamlFind walks to key as far as it is there. rest is what is missing.
func yamlFind(m *yaml.Node, key string) (k, v *yaml.Node, rest string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		name := m.Content[i].Value
		if name == key {
			return m.Content[i], m.Content[i+1], ""
		}
		if tail, ok := strings.CutPrefix(key, name+"."); ok {
			if sub := m.Content[i+1]; sub.Kind == yaml.MappingNode {
				if k, v, rest := yamlFind(sub, tail); v != nil {
					return k, v, rest
				}
			}
			return m.Content[i], m.Content[i+1], tail
		}
	}
	return nil, nil, key
}

func yamlLines(key, value, indent string) string {
	s := ""
	parts := strings.Split(key, ".")
	for i, k := range parts {
		s += indent + strings.Repeat("  ", i) + k + ":"
		if i == len(parts)-1 {
			s += " " + value
		}
		s += "\n"
	}
	return s
}

func endLine(s string) string {
	if s != "" && !strings.HasSuffix(s, "\n") {
		return s + "\n"
	}
	return s
}

// loginFile says whether these changes ever edit a file.
func loginFile(p string) bool {
	if oneOf(p, loginDefsPath, cryptoPolicyFile, mongoConf, elasticConf, "/etc/sudoers") {
		return true
	}
	for _, pat := range []string{"/etc/sudoers.d/*", "/etc/php/*/fpm/pool.d/*.conf", "/etc/php-fpm.d/*.conf",
		"/etc/postgresql/*/*/pg_hba.conf", "/var/lib/pgsql/data/pg_hba.conf", "/var/lib/pgsql/*/data/pg_hba.conf"} {
		if ok, _ := path.Match(pat, p); ok {
			return true
		}
	}
	return false
}

// useCryptoPolicy builds the system-wide encryption settings from the policy
// file and lets the SSH server read them.
func (e *Engine) useCryptoPolicy(ctx context.Context) error {
	if _, err := e.Sys.Run(ctx, "update-crypto-policies"); err != nil {
		return fmt.Errorf("could not use the encryption policy: %v", err)
	}
	unit, _ := e.sshUnit(ctx)
	if ok, _ := e.serviceActive(ctx, unit); !ok {
		return nil
	}
	bin := findSSHD(e.Sys)
	if bin == "" {
		bin = "sshd"
	}
	if _, err := runSSHD(ctx, e.Sys, bin, "-t", "-f", sshdConfigPath); err != nil {
		return fmt.Errorf("the SSH server does not accept the encryption policy: %v", err)
	}
	if _, err := e.Sys.Run(ctx, "systemctl", "reload", unit); err != nil {
		return fmt.Errorf("could not reload the SSH service: %v", err)
	}
	return nil
}
