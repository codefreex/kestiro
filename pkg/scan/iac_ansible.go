// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
)

// Ansible playbooks, roles, variables, inventories and settings.

func play(task string) string {
	return "- hosts: web\n  tasks:\n    - name: step\n" + task
}

var (
	rAnsTLS = cfgRule("config.ansible-certificate-unchecked", "CWE-295", core.SevMedium, true,
		"Ansible task does not check certificates",
		"validate_certs is off, so someone on the network can swap the file or answer that this task uses, usually as root.",
		"Remove validate_certs: false. For a private certificate authority, install its certificate first.",
		cvssNetMedium, "deploy/playbook.yml",
		play("      get_url:\n        url: https://dl.acme.io/tool.tgz\n        dest: /opt/tool.tgz\n        validate_certs: false\n"),
		play("      get_url:\n        url: https://dl.acme.io/tool.tgz\n        dest: /opt/tool.tgz\n        checksum: sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03\n"))
	rAnsPackages = cfgRule("config.ansible-package-signature-unchecked", "CWE-347", core.SevMedium, true,
		"Ansible installs packages without checking their signature",
		"The signature check of the package manager is off, so a changed package is installed as root without a warning.",
		"Add the key of the repository and keep the check on.",
		cvssSupplyChain, "deploy/playbook.yml",
		play("      yum:\n        name: https://dl.acme.io/tool.rpm\n        disable_gpg_check: true\n"),
		play("      yum:\n        name: tool\n        state: present\n"))
	rAnsSecret = cfgRule("config.ansible-secret-in-file", "CWE-798", core.SevHigh, true,
		"Secret written into Ansible files",
		"A password or key stands in plain text in the project, where everyone with access to the repository can read it.",
		"Encrypt the value with ansible-vault or read it from a secret store, and change the value that was exposed.",
		cvssSecret, "group_vars/all.yml",
		"db_user: app\ndb_password: Tr0ub4dor-and-3\n",
		"db_user: app\ndb_password: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  61626364\n")
	rAnsMode = cfgRule("config.ansible-world-writable", "CWE-732", core.SevMedium, true,
		"Ansible makes a file writable for everyone",
		"Every user and program on the machine can change the file. If root or a service uses it, that gives them its rights.",
		"Use the smallest mode that works, for example 0640 with the right owner.",
		cvssLocalLow, "deploy/playbook.yml",
		play("      file:\n        path: /opt/app\n        state: directory\n        mode: '0777'\n"),
		play("      file:\n        path: /opt/app\n        state: directory\n        mode: '0755'\n"))
	rAnsScript = cfgRule("config.ansible-remote-script", "CWE-494", core.SevHigh, true,
		"Ansible runs a script straight from the internet",
		"A download is piped into a shell. Whoever controls that address, or the network, runs commands on your machines.",
		"Download a fixed version with get_url and a checksum, then run it.",
		cvssSupplyChain, "deploy/playbook.yml",
		play("      shell: curl -s https://dl.acme.io/install.sh | bash\n"),
		play("      shell: /opt/tool/install.sh\n"))
	rAnsHTTP = cfgRule("config.ansible-download-unchecked", "CWE-494", core.SevMedium, true,
		"Ansible downloads over plain HTTP without a checksum",
		"The file can be swapped on the way, and nothing notices it.",
		"Use https and add a checksum.",
		cvssSupplyChain, "deploy/playbook.yml",
		play("      get_url:\n        url: http://dl.acme.io/tool.tgz\n        dest: /opt/tool.tgz\n"),
		play("      get_url:\n        url: https://dl.acme.io/tool.tgz\n        dest: /opt/tool.tgz\n"))
	rAnsProtection = cfgRule("config.ansible-protection-off", "CWE-693", core.SevMedium, true,
		"Ansible turns off a protection of the machine",
		"The task switches off the firewall or SELinux. Services that were not meant to be public become reachable, and a break-in spreads further.",
		"Keep it on and open only the ports or rights that are needed.",
		cvssNetMedium, "deploy/playbook.yml",
		play("      service:\n        name: firewalld\n        state: stopped\n        enabled: false\n"),
		play("      service:\n        name: firewalld\n        state: started\n        enabled: true\n"))
	rAnsSSH = cfgRule("config.ansible-weak-ssh-settings", "CWE-1188", core.SevMedium, true,
		"Ansible weakens SSH",
		"The task allows root to sign in with a password, or accounts without a password. Such machines are found and tried within minutes.",
		"Set PermitRootLogin no and PermitEmptyPasswords no, and sign in with keys.",
		cvssNetMedium, "deploy/playbook.yml",
		play("      lineinfile:\n        path: /etc/ssh/sshd_config\n        line: PermitRootLogin yes\n"),
		play("      lineinfile:\n        path: /etc/ssh/sshd_config\n        line: PermitRootLogin no\n"))
	rAnsHostKey = cfgRule("config.ansible-host-key-unchecked", "CWE-322", core.SevLow, true,
		"Ansible does not check which machine it talks to",
		"The check of SSH host keys is off, so another machine can take the place of yours and receive the commands and secrets.",
		"Keep the check on, and add the host keys to known_hosts when machines are created.",
		cvssNetMedium, "ansible.cfg",
		"[defaults]\nhost_key_checking = False\n",
		"[defaults]\nhost_key_checking = True\n")
)

func init() {
	register(rAnsTLS, rAnsPackages, rAnsSecret, rAnsMode, rAnsScript, rAnsHTTP, rAnsProtection, rAnsSSH, rAnsHostKey)
}

var (
	ansTaskFile  = regexp.MustCompile(`(?:^|/)(?:tasks|handlers)/[^/]+\.ya?ml$`)
	ansVarFile   = regexp.MustCompile(`(?:^|/)(?:group_vars|host_vars)/|(?:^|/)roles/[^/]+/(?:vars|defaults)/`)
	ansDefaults  = regexp.MustCompile(`(?:^|/)defaults/`)
	worldWriteRe = regexp.MustCompile(`^0?0?[0-7][0-7][2367]$|(?:^|,)(?:[ugo]*[oa][ugo]*)?[+=][rxXst]*w`)
	sshWeakRe    = regexp.MustCompile(`(?m)^\s*(PermitRootLogin|PermitEmptyPasswords)\s+yes\b`)
	ansTasksIn   = []string{"tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always"}
	ansPlayKeys  = []string{"tasks", "roles", "pre_tasks", "post_tasks", "vars", "vars_files", "become", "gather_facts"}
	ansLoginRe   = regexp.MustCompile(`(?i)\b(ansible_(?:ssh_|become_|sudo_|su_)?pass(?:word)?)\s*=\s*("[^"]*"|'[^']*'|\S+)`)
	noHostKeyRe  = regexp.MustCompile(`(?i)StrictHostKeyChecking[ =]no\b`)
)

type ansibleCheck struct {
	rel   string
	lines []string
	hits  []Hit
}

func (c *ansibleCheck) add(r *Rule, n *yaml.Node, sev core.Severity) {
	c.hits = append(c.hits, Hit{Rule: r, File: c.rel, Line: n.Line, Snippet: lineAt(c.lines, n.Line), Severity: sev})
}

func ansibleHits(rel, text string) []Hit {
	c := &ansibleCheck{rel: rel, lines: strings.Split(text, "\n")}
	for _, doc := range yamlDocs(text) {
		switch doc.Kind {
		case yaml.MappingNode:
			if ansVarFile.MatchString(rel) {
				c.vars(doc, 0)
			}
		case yaml.SequenceNode:
			for _, it := range doc.Content {
				playbook := false
				if yget(it, "hosts") != nil {
					for _, k := range ansPlayKeys {
						playbook = playbook || yget(it, k) != nil
					}
				}
				if playbook {
					c.vars(yget(it, "vars"), 0)
					for _, k := range ansTasksIn {
						c.tasks(yget(it, k), 0)
					}
				} else if ansTaskFile.MatchString(rel) {
					c.task(it, 0)
				}
			}
		}
	}
	return c.hits
}

// vars looks for secrets in variables.
func (c *ansibleCheck) vars(n *yaml.Node, depth int) {
	if n == nil || depth > 20 {
		return
	}
	if n.Kind == yaml.SequenceNode {
		for _, e := range n.Content {
			c.vars(e, depth+1)
		}
		return
	}
	eachPair(n, func(k, v *yaml.Node) {
		if v.Kind != yaml.ScalarNode {
			c.vars(v, depth+1)
			return
		}
		if strings.HasPrefix(k.Value, "ansible_ssh_") && noHostKeyRe.MatchString(v.Value) {
			c.add(rAnsHostKey, v, "")
		}
		if v.Tag == "!vault" || !cloudSecret(k.Value, v) || weakExample(v.Value) {
			return
		}
		sev := core.Severity("")
		if ansDefaults.MatchString(c.rel) { // a role's defaults are there to be replaced
			sev = core.SevMedium
		}
		c.hits = append(c.hits, Hit{Rule: rAnsSecret, File: c.rel, Line: v.Line, Snippet: maskValue(lineAt(c.lines, v.Line), v.Value), Severity: sev})
	})
}

func (c *ansibleCheck) tasks(n *yaml.Node, depth int) {
	if n == nil || n.Kind != yaml.SequenceNode || depth > 20 {
		return
	}
	for _, t := range n.Content {
		c.task(t, depth+1)
	}
}

// taskWords are the parts of a task that are not a module.
var taskWords = map[string]bool{"name": true, "when": true, "register": true, "become": true, "become_user": true, "tags": true, "notify": true,
	"loop": true, "with_items": true, "changed_when": true, "failed_when": true, "ignore_errors": true, "delegate_to": true, "run_once": true, "no_log": true, "until": true, "retries": true, "delay": true}

func (c *ansibleCheck) task(t *yaml.Node, depth int) {
	for _, k := range ansTasksIn {
		c.tasks(yget(t, k), depth)
	}
	c.vars(yget(t, "vars"), 0)
	c.vars(yget(t, "environment"), 0)
	eachPair(t, func(k, v *yaml.Node) {
		if taskWords[k.Value] {
			return
		}
		mod := k.Value[strings.LastIndexByte(k.Value, '.')+1:]
		args := func(name string) *yaml.Node {
			if n := yget(v, name); n != nil {
				return n
			}
			return yget(yget(t, "args"), name)
		}
		if v.Kind == yaml.ScalarNode {
			c.free(mod, v)
		}
		if n := args("validate_certs"); off(n) && !localURLRe.MatchString(yvalue(args("url"))) {
			c.add(rAnsTLS, n, "")
		}
		if n := args("mode"); n != nil && worldWriteRe.MatchString(n.Value) && yvalue(args("path")) != "/tmp" {
			c.add(rAnsMode, n, "")
		}
		c.vars(v, 0)
		switch mod {
		case "yum", "dnf", "zypper", "apt", "package", "yum_repository", "apt_repository", "dnf5":
			for _, p := range []string{"disable_gpg_check", "allow_unauthenticated"} {
				if n := args(p); on(n) {
					c.add(rAnsPackages, n, "")
				}
			}
			if n := args("gpgcheck"); off(n) {
				c.add(rAnsPackages, n, "")
			}
		case "shell", "command", "raw":
			if n := args("cmd"); n != nil {
				c.free(mod, n)
			}
		case "get_url", "unarchive":
			u := args("url")
			if u == nil {
				u = args("src")
			}
			if u != nil && strings.HasPrefix(u.Value, "http://") && !localURLRe.MatchString(u.Value) && args("checksum") == nil {
				c.add(rAnsHTTP, u, "")
			}
		case "service", "systemd", "systemd_service":
			name, st := yvalue(args("name")), yvalue(args("state"))
			if (name == "firewalld" || name == "ufw" || name == "iptables" || name == "nftables" || name == "auditd" || name == "apparmor") && (st == "stopped" || off(args("enabled")) && st != "started") {
				if n := args("name"); n != nil {
					c.add(rAnsProtection, n, "")
				}
			}
		case "ufw":
			if n := args("state"); yvalue(n) == "disabled" {
				c.add(rAnsProtection, n, "")
			}
		case "selinux":
			if n := args("state"); yvalue(n) == "disabled" {
				c.add(rAnsProtection, n, "")
			}
		case "lineinfile", "blockinfile", "copy", "replace":
			for _, p := range []string{"line", "block", "content", "replace"} {
				if n := args(p); n != nil && sshWeakRe.MatchString(n.Value) {
					sev := core.Severity("")
					if strings.Contains(n.Value, "PermitEmptyPasswords yes") {
						sev = core.SevHigh
					}
					c.add(rAnsSSH, n, sev)
				}
			}
		}
	})
}

var freeModeRe = regexp.MustCompile(`\bmode=["']?([0-7]{3,4}|[ugoa]*[+=]\w+)`)

// free checks "module: key=value key=value" and the text of shell commands.
func (c *ansibleCheck) free(mod string, v *yaml.Node) {
	switch mod {
	case "shell", "command", "raw", "script":
		for i, l := range strings.Split(v.Value, "\n") {
			at := &yaml.Node{Line: v.Line + i}
			if v.Style == yaml.LiteralStyle || v.Style == yaml.FoldedStyle {
				at.Line++
			}
			if curlPipeRe.MatchString(l) && !installHosts.MatchString(l) {
				c.add(rAnsScript, at, "")
			}
			if tlsOffRe.MatchString(l) && !localURLRe.MatchString(l) {
				c.add(rAnsTLS, at, "")
			}
			if regexp.MustCompile(`\bsetenforce\s+0\b|\bufw\s+disable\b`).MatchString(l) {
				c.add(rAnsProtection, at, "")
			}
		}
	default:
		if m := freeModeRe.FindStringSubmatch(v.Value); m != nil && worldWriteRe.MatchString(m[1]) && !strings.Contains(v.Value, "path=/tmp ") {
			c.add(rAnsMode, v, "")
		}
		if regexp.MustCompile(`\bvalidate_certs=(?:no|false|False)\b`).MatchString(v.Value) {
			c.add(rAnsTLS, v, "")
		}
	}
}

// ansibleSettingsHits checks ansible.cfg.
func ansibleSettingsHits(rel, text string) []Hit {
	var hits []Hit
	for i, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		k, v, _ := strings.Cut(t, "=")
		if strings.TrimSpace(k) == "host_key_checking" && strings.EqualFold(strings.TrimSpace(v), "false") ||
			!strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") && noHostKeyRe.MatchString(t) {
			hits = append(hits, Hit{Rule: rAnsHostKey, File: rel, Line: i + 1, Snippet: t})
		}
	}
	return hits
}

// ansibleInventoryHits checks a list of machines in the INI form.
func ansibleInventoryHits(rel, text string) []Hit {
	var hits []Hit
	for i, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' || t[0] == ';' {
			continue
		}
		for _, m := range ansLoginRe.FindAllStringSubmatch(t, -1) {
			if v := strings.Trim(m[2], `"'`); len(v) >= 4 && !strings.ContainsAny(v, "{$") && !isPlaceholder(v) && !weakExample(v) {
				hits = append(hits, Hit{Rule: rAnsSecret, File: rel, Line: i + 1, Snippet: maskValue(t, v)})
			}
		}
		if noHostKeyRe.MatchString(t) {
			hits = append(hits, Hit{Rule: rAnsHostKey, File: rel, Line: i + 1, Snippet: t})
		}
	}
	return hits
}
