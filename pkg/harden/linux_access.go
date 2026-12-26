// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

const (
	idSudoNoPassword  = "linux.sudo_without_password"
	idSudoPty         = "linux.sudo_terminal"
	idSudoFiles       = "linux.sudo_file_permissions"
	idExtraRoot       = "linux.extra_root_accounts"
	idEmptyPasswords  = "linux.empty_passwords"
	idPasswordHashing = "linux.password_hashing"
)

// sudoLine is one rule and the file it is in.
type sudoLine struct{ file, text string }

// sudoLines are the rules of /etc/sudoers and the files it includes, with
// continued lines joined and comments removed.
func sudoLines(sys System) (lines []sudoLine, files []string, readable bool) {
	var walk func(p string, depth int)
	walk = func(p string, depth int) {
		if depth > 6 {
			return
		}
		b, err := sys.ReadFile(p)
		if err != nil {
			return
		}
		readable = true
		files = append(files, p)
		text := strings.ReplaceAll(string(b), "\\\n", " ")
		for _, l := range strings.Split(text, "\n") {
			l = strings.TrimSpace(l)
			word, rest := splitDirective(l)
			switch word {
			case "@includedir", "#includedir":
				found, _ := sys.Glob(path.Join(absoluteFrom("/etc", rest), "*"))
				sort.Strings(found)
				for _, f := range found {
					// sudo skips names with a dot and backup copies.
					if n := path.Base(f); !strings.Contains(n, ".") && !strings.HasSuffix(n, "~") {
						walk(f, depth+1)
					}
				}
				continue
			case "@include", "#include":
				walk(absoluteFrom("/etc", strings.Trim(rest, `"`)), depth+1)
				continue
			}
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			if i := strings.Index(l, " #"); i > 0 {
				l = strings.TrimSpace(l[:i])
			}
			lines = append(lines, sudoLine{p, l})
		}
	}
	walk("/etc/sudoers", 0)
	return lines, files, readable
}

func absoluteFrom(base, p string) string {
	if p = strings.TrimSpace(p); !strings.HasPrefix(p, "/") {
		p = path.Join(base, p)
	}
	return path.Clean(p)
}

var (
	sudoAllNoPass = regexp.MustCompile(`NOPASSWD\s*:(?:[^:]*[,\s])?\s*ALL\s*(?:,|$)`)
	sudoVersionRe = regexp.MustCompile(`Sudo version (\d+)\.(\d+)\.(\d+)`)
)

func sudoChecks(h *linuxFacts) []Check {
	np := Check{ID: idSudoNoPassword, Title: "sudo asks for a password", Severity: core.SevMedium,
		Expected: "No rule that gives every command without a password",
		Fix:      "Give the user a password first (sudo passwd <user>), or they lose sudo. Then open the file with \"sudo visudo -f <file>\" and remove NOPASSWD, or list only the commands that need it.",
		ByName:   "People who use sudo here type their password from then on, and scripts that use sudo stop working.",
	}
	pty := Check{ID: idSudoPty, Title: "sudo gives each command its own terminal", Severity: core.SevLow,
		Expected: "Defaults use_pty",
		Fix:      "Add the line \"Defaults use_pty\" with: sudo visudo -f " + sudoDropIn,
	}
	perm := Check{ID: idSudoFiles, Title: "Only root can change the sudo rules", Severity: core.SevHigh,
		Expected: "Owned by root, not writable by others",
		Fix:      "Run: sudo chown root:root <file> && sudo chmod 440 <file>",
	}
	if !exists(h.sys, "/etc/sudoers") {
		for _, c := range []*Check{&np, &pty, &perm} {
			c.Status, c.Detail = StatusNotApplicable, "sudo is not installed."
		}
		return []Check{np, pty, perm}
	}
	lines, _, readable := sudoLines(h.sys)
	if !readable {
		np.Status, np.Detail = StatusUnknown, "The sudo rules can only be read as root. Run with sudo."
		pty.Status, pty.Detail = StatusUnknown, np.Detail
	} else {
		usePty := false
		for _, l := range lines {
			if w, rest := splitDirective(l.text); w == "Defaults" {
				for _, o := range strings.Split(rest, ",") {
					switch strings.TrimSpace(o) {
					case "use_pty":
						usePty = true
					case "!use_pty":
						usePty = false
					case "!authenticate":
						np.Items = append(np.Items, l.file+": "+l.text)
					}
				}
				continue
			}
			if sudoAllNoPass.MatchString(l.text) {
				np.Items = append(np.Items, l.file+": "+strings.Join(strings.Fields(l.text), " "))
			}
		}
		np.Status, np.Current = StatusPass, "Every rule asks for a password or names its commands"
		if len(np.Items) > 0 {
			np.Status, np.AutoFix = StatusFail, true
			np.Current = listOf(np.Items, 4)
			np.Detail = "Whoever gets into this account, for example through a stolen key, is root at once."
		}
		pty.Status, pty.Current = StatusPass, "use_pty is on"
		if !usePty && !sudoAtLeast(h, 1, 9, 14) { // on by default since 1.9.14
			pty.Status, pty.Current, pty.AutoFix = StatusFail, "use_pty is not set", true
			pty.Detail = "A program started with sudo can leave something behind that types commands into the user's terminal."
		}
	}
	setModeResult(&perm, problemsOf(h.sys, idSudoFiles))
	if perm.Status == StatusFail {
		perm.Detail = "Whoever can write to these files can give themselves every right on this machine."
	}
	return []Check{np, pty, perm}
}

func sudoAtLeast(h *linuxFacts, want ...int) bool {
	out, err := h.sys.Run(h.ctx, "sudo", "-V")
	if err != nil {
		return false
	}
	m := sudoVersionRe.FindStringSubmatch(out)
	if m == nil {
		return false
	}
	for i, w := range want {
		if v := atoi(m[i+1]); v != w {
			return v > w
		}
	}
	return true
}

// atoi reads the digits at the start of a text.
func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' || n > 1e9 {
			return n
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func accountChecks(h *linuxFacts) []Check {
	root := Check{ID: idExtraRoot, Title: "root is the only account with full rights", Severity: core.SevCritical,
		Expected: "Only root has the user number 0",
		Fix:      "If you do not know the account, treat the machine as broken into. Otherwise give it its own number: sudo usermod -u <new number> <user>",
	}
	var extra []string
	for _, l := range strings.Split(h.read("/etc/passwd"), "\n") {
		if f := strings.Split(l, ":"); len(f) >= 7 && f[2] == "0" && f[0] != "root" {
			extra = append(extra, f[0])
		}
	}
	root.Status, root.Current = StatusPass, "Only root"
	if len(extra) > 0 {
		root.Status, root.Items = StatusFail, extra
		root.Current = "Also: " + strings.Join(extra, ", ")
		root.Detail = "An account with the user number 0 is root under another name. Attackers add one to come back later."
	}

	empty := Check{ID: idEmptyPasswords, Title: "No account can log in without a password", Severity: core.SevCritical,
		Expected: "Every account has a password or is locked",
		Fix:      "Lock the account (sudo passwd -l <user>) or give it a password (sudo passwd <user>).",
	}
	hash := Check{ID: idPasswordHashing, Title: "Passwords are stored with a strong method", Severity: core.SevMedium,
		Expected: "yescrypt, bcrypt or SHA-512",
		Fix:      "Set ENCRYPT_METHOD to YESCRYPT or SHA512 in /etc/login.defs, then change the password of each account listed.",
	}
	shadow, err := h.sys.ReadFile("/etc/shadow")
	if err != nil {
		d := "The password file can only be read as root. Run with sudo."
		empty.Status, empty.Detail, hash.Status, hash.Detail = StatusUnknown, d, StatusUnknown, d
		return []Check{root, empty, hash}
	}
	for _, l := range strings.Split(string(shadow), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 2 || f[0] == "" {
			continue
		}
		p := f[1]
		switch {
		case p == "":
			empty.Items = append(empty.Items, f[0])
		case strings.HasPrefix(p, "$1$") || strings.HasPrefix(p, "$md5"):
			hash.Items = append(hash.Items, f[0]+" (MD5)")
		case len(p) == 13 && !strings.ContainsAny(p, "$!*"):
			hash.Items = append(hash.Items, f[0]+" (DES)")
		}
	}
	empty.Status, empty.Current = StatusPass, "None found"
	if len(empty.Items) > 0 {
		empty.Status, empty.AutoFix = StatusFail, true
		empty.Current = "Without a password: " + strings.Join(empty.Items, ", ")
		empty.Detail = "Anyone who knows the name can log in at the machine, and over the network if a service allows it."
	}
	hash.Status, hash.Current = StatusPass, "No weak password records"
	if m := loginDefs(h, "ENCRYPT_METHOD"); strings.EqualFold(m, "MD5") || strings.EqualFold(m, "DES") {
		hash.AutoFix = len(hash.Items) == 0 // the passwords themselves are up to people
		hash.Items = append(hash.Items, "/etc/login.defs: new passwords use "+strings.ToUpper(m))
	}
	if len(hash.Items) > 0 {
		hash.Status, hash.Current = StatusFail, strings.Join(hash.Items, ", ")
		hash.Detail = "If someone copies the password file, passwords stored like this are found quickly."
	}
	return []Check{root, empty, hash}
}

func loginDefs(h *linuxFacts, key string) string {
	for _, l := range strings.Split(h.read("/etc/login.defs"), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == key {
			return f[1]
		}
	}
	return ""
}

// listOf joins the first n entries and says how many are left out.
func listOf(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:n], ", "), len(items)-n)
}
