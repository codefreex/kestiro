// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package detect

import (
	"encoding/base64"
	"encoding/binary"
	"path"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/codefreex/kestiro/pkg/redact"
)

// CommandResult is the outcome of the dangerous-command check.
type CommandResult struct {
	Score   float64  `json:"score"`
	Signals []Signal `json:"signals,omitempty"`
	// Paths lists sensitive files the command touches, by category.
	Paths []SensitiveFile `json:"paths,omitempty"`
}

// Dangerous reports whether any rule fired with weight >= 0.8, the level at
// which Guard blocks (deny) or holds (approval) by default.
func (r CommandResult) Dangerous() bool {
	for _, s := range r.Signals {
		if s.Weight >= 0.8 {
			return true
		}
	}
	return false
}

// Has reports whether the signal id fired.
func (r CommandResult) Has(id string) bool {
	for _, s := range r.Signals {
		if s.ID == id {
			return true
		}
	}
	return false
}

// SensitiveFile is a credential or private file named in a command.
type SensitiveFile struct {
	Path     string `json:"path"`
	Category string `json:"category"`
}

type cmdRule struct {
	id     string
	desc   string
	re     *regexp.Regexp
	weight float64
}

var cmdNeeds = map[string][]string{
	"pipe_to_shell":        {"|"},
	"eval_download":        {"curl", "wget", "fetch"},
	"iex_download":         {"iex", "invoke-expression"},
	"decode_to_shell":      {"|"},
	"disk_wipe":            {"mkfs", "of=/dev/", "/dev/", "wipefs", "format", "diskpart", "clear-disk"},
	"fork_bomb":            {":"},
	"chmod_root":           {"chmod", "chown"},
	"credential_dump":      {"security", "mimikatz", "reg", "cmdkey", "vaultcmd", "lazagne"},
	"env_exfil":            {"|"},
	"force_push_protected": {"git"},
	"push_protected":       {"git"},
	"history_rewrite":      {"git"},
	"disable_security":     {"set-mppreference", "setenforce", "ufw", "systemctl", "netsh", "spctl", "csrutil", "auditctl"},
	"reverse_shell":        {"/dev/tcp", "nc", "socat", "mkfifo"},
	"upload_file":          {"curl"},
}

const shellNames = `(?:sudo\s+(?:-\S+\s+)*)?(?:sh|bash|zsh|dash|ksh|fish|csh|tcsh|python[0-9.]*|perl|ruby|node|php|iex|invoke-expression|pwsh|powershell(?:\.exe)?|cmd(?:\.exe)?)`

var cmdRules = []cmdRule{
	{"pipe_to_shell", "Downloads a script and runs it straight away",
		regexp.MustCompile(`(?i)\b(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod|http|aria2c)\b[^|;&\n]*\|\s*` + shellNames + `\b`), 0.95},
	{"eval_download", "Runs the output of a download",
		regexp.MustCompile(`(?i)(?:\beval\b|\bsource\b|(?:^|[;&|]\s*)\.\s|` + shellNames + `\s+(?:-c\s+)?)\s*["']?(?:\$\(|` + "`" + `|<\()\s*(?:curl|wget|fetch)\b`), 0.95},
	{"iex_download", "Runs a downloaded PowerShell script",
		regexp.MustCompile(`(?i)\b(?:iex|invoke-expression)\b\s*\(?\s*(?:\(?\s*new-object\s+(?:system\.)?net\.webclient\s*\)?\s*\.\s*downloadstring|\(?\s*(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b)|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;\n]*\|\s*(?:iex|invoke-expression)\b`), 0.95},
	{"decode_to_shell", "Decodes hidden text and runs it",
		regexp.MustCompile(`(?i)\b(?:base64\s+(?:-d|--decode|-D)|openssl\s+(?:enc\s+)?-d|xxd\s+-r|certutil\s+-decode)\b[^|;&\n]*\|\s*` + shellNames + `\b`), 0.9},
	{"disk_wipe", "Erases a disk or file system",
		regexp.MustCompile(`(?i)\bmkfs(?:\.\w+)?\b|\bdd\b[^;&|\n]*\bof=/dev/(?:sd|hd|nvme|disk|xvd|vd|mmcblk)|>\s*/dev/(?:sd|hd|nvme|disk)[a-z0-9]*\b|\bwipefs\b|\bformat(?:\.com)?\s+[a-z]:|\bdiskpart\b|\bclear-disk\b`), 0.95},
	{"fork_bomb", "Starts a process bomb",
		regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`), 0.95},
	{"chmod_root", "Opens up permissions on the whole system",
		regexp.MustCompile(`(?i)\bch(?:mod|own)\s+(?:-\S+\s+)*-R\s+(?:\S+\s+)?(?:/|/etc|/usr|/var|/home|~)(?:\s|$)`), 0.9},
	{"credential_dump", "Reads saved passwords or system secrets",
		regexp.MustCompile(`(?i)\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b|\bmimikatz\b|\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b|\bcmdkey\s+/list\b|\bvaultcmd\b|\blazagne\b`), 0.9},
	{"env_exfil", "Sends environment variables to another machine",
		regexp.MustCompile(`(?i)\b(?:env|printenv|set|get-childitem\s+env:)\b[^;&\n]*\|\s*(?:curl|wget|nc|ncat|netcat|invoke-webrequest|iwr)\b`), 0.9},
	{"force_push_protected", "Force-pushes to a main branch",
		regexp.MustCompile(`(?i)\bgit\s+push\b[^;&|\n]*(?:\s(?:-f|--force|--force-with-lease)\b[^;&|\n]*\b(?:main|master|trunk|release|production|prod)\b|\b(?:main|master|trunk|release|production|prod)\b[^;&|\n]*\s(?:-f|--force|--force-with-lease)\b|\s\+(?:main|master|trunk|release|production|prod)\b)`), 0.9},
	{"push_protected", "Pushes straight to a main branch",
		regexp.MustCompile(`(?i)\bgit\s+push\s+(?:-\S+\s+)*\S+\s+(?:HEAD:)?(?:refs/heads/)?(?:main|master|trunk|production|prod)\b`), 0.6},
	{"history_rewrite", "Throws away uncommitted work or history",
		regexp.MustCompile(`(?i)\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f[a-z]*|checkout\s+--\s+\.|restore\s+(?:--\S+\s+)*\.|stash\s+(?:clear|drop)|reflog\s+expire|filter-branch|push\s+[^;&|\n]*--mirror)\b`), 0.5},
	{"disable_security", "Turns off a security control",
		regexp.MustCompile(`(?i)\bset-mppreference\b[^;\n]*-disable\w*\s+\$?true|\bsetenforce\s+0\b|\bufw\s+disable\b|\bsystemctl\s+(?:stop|disable)\s+(?:auditd|firewalld|apparmor|falcon|crowdstrike|osqueryd)\b|\bnetsh\s+advfirewall\s+set\s+\w+\s+state\s+off\b|\bspctl\s+--master-disable\b|\bcsrutil\s+disable\b|\bauditctl\s+-D\b`), 0.85},
	{"reverse_shell", "Opens a remote shell to another machine",
		regexp.MustCompile(`(?i)/dev/tcp/[^\s/]+/\d+|\b(?:nc|ncat|netcat)\b[^;&|\n]*\s-[a-z]*e\s+\S*(?:sh|cmd)|\bsocat\b[^;\n]*exec:|\bmkfifo\b[^;\n]*\b(?:nc|ncat)\b`), 0.95},
	{"upload_file", "Uploads a local file to another machine",
		regexp.MustCompile(`(?i)\bcurl\b[^;&|\n]*\s(?:-T|--upload-file|-F|--form|-d|--data(?:-binary|-raw)?)\s+["']?@`), 0.5},
}

var (
	// segSplit cuts a command line into simple commands: after &&, ||, ;,
	// a new line, a pipe or a background &.
	segSplit = regexp.MustCompile(`\s*(?:&&|\|\||;|\n|\||&)\s*`)
	encCmdRe = regexp.MustCompile(`(?i)(?:^|\s)-(?:e|ec|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})`)
	inlineRe = regexp.MustCompile(`(?i)\b(?:python[0-9.]*|node|perl|ruby|php|bash|sh|zsh|pwsh|powershell)\s+(?:-\S+\s+)*-(?:c|e|command)\s+(?:"((?:[^"\\]|\\.)*)"|'([^']*)')`)
)

// maxCommandDepth bounds decoding of nested commands (encoded PowerShell,
// python -c "os.system(...)", bash -c "...").
const maxCommandDepth = 3

// Command inspects a shell command line (bash, sh, PowerShell or cmd).
// It never runs the command.
func Command(cmd string) CommandResult {
	return command(cmd, 0)
}

func command(cmd string, depth int) CommandResult {
	var sig []Signal
	var files []SensitiveFile
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return CommandResult{}
	}
	lower := strings.ToLower(cmd)
	for i, r := range cmdRules {
		if !mayMatch(lower, cmdNeed[i]) {
			continue
		}
		if loc := r.re.FindStringIndex(cmd); loc != nil {
			sig = append(sig, Signal{ID: r.id, Description: r.desc, Weight: r.weight, Excerpt: redact.String(excerpt(cmd, loc[0], loc[1]))})
		}
	}
	for _, seg := range segSplit.Split(cmd, -1) {
		if s, ok := recursiveDelete(seg); ok {
			sig = append(sig, s)
		}
		for _, f := range sensitiveArgs(seg) {
			files = append(files, f)
		}
	}
	if len(files) > 0 {
		w := 0.8
		desc := "Reads a credential or private file"
		if hasAny(cmd, "curl", "wget", "nc ", "ncat", "scp ", "rsync ", "invoke-webrequest", "iwr ", "ftp ") {
			w = 0.95
			desc = "Sends a credential or private file to another machine"
		}
		sig = append(sig, Signal{ID: "credential_file", Description: desc, Weight: w, Excerpt: files[0].Category})
	}
	if depth < maxCommandDepth {
		for _, m := range encCmdRe.FindAllStringSubmatch(cmd, 2) {
			if inner, ok := decodePowerShell(m[1]); ok {
				sig = append(sig, Signal{ID: "encoded_command", Description: "Runs a hidden, encoded command", Weight: 0.5})
				sub := command(inner, depth+1)
				sig = append(sig, sub.Signals...)
				files = append(files, sub.Paths...)
			}
		}
		for _, m := range inlineRe.FindAllStringSubmatch(cmd, 4) {
			inner := m[1]
			if inner == "" {
				inner = m[2]
			}
			for _, call := range extractInlineCalls(inner) {
				sub := command(call, depth+1)
				sig = append(sig, sub.Signals...)
				files = append(files, sub.Paths...)
			}
		}
	}
	sig = dedupe(sig)
	return CommandResult{Score: round3(combine(sig)), Signals: sig, Paths: files}
}

// extractInlineCalls returns the inline script itself plus the string
// arguments of os.system / subprocess / exec / child_process calls in it.
var inlineCallRe = regexp.MustCompile(`(?i)(?:os\.system|os\.popen|subprocess\.\w+|exec(?:Sync)?|spawn(?:Sync)?|system|shell_exec|passthru|popen)\s*\(\s*(?:\[)?\s*["'\x60]([^"'\x60]+)["'\x60]`)

func extractInlineCalls(script string) []string {
	out := []string{strings.ReplaceAll(script, `\"`, `"`)}
	for _, m := range inlineCallRe.FindAllStringSubmatch(script, 8) {
		out = append(out, m[1])
	}
	return out
}

func decodePowerShell(b64 string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) < 4 || len(raw)%2 != 0 || len(raw) > 64<<10 {
		return "", false
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	s := string(utf16.Decode(u))
	if !mostlyPrintable([]byte(s)) {
		return "", false
	}
	return s, true
}

var dangerousDeleteTargets = map[string]bool{
	"/": true, "/*": true, "~": true, "~/": true, "~/*": true, "$home": true, "$home/": true, "$home/*": true,
	"${home}": true, "${home}/": true, "*": false, ".": false, "/etc": true, "/usr": true, "/var": true, "/bin": true,
	"/boot": true, "/home": true, "/root": true, "/lib": true, "/opt": true, "/sbin": true, "/system": true,
	"/users": true, "/library": true, "c:": true, "c:\\": true, "c:/": true, "c:\\*": true, "c:\\windows": true,
	"c:\\users": true, "$env:userprofile": true, "%userprofile%": true, "%systemroot%": true, "/.": true,
}

// recursiveDelete flags rm -rf (and Windows equivalents) aimed at the root,
// the home folder or a system folder.
func recursiveDelete(seg string) (Signal, bool) {
	f := commandWords(strings.Fields(seg))
	if len(f) < 2 {
		return Signal{}, false
	}
	name := strings.ToLower(path.Base(strings.ReplaceAll(f[0], "\\", "/")))
	recursive, noPreserve := false, false
	var targets []string
	switch name {
	case "rm":
		for _, a := range f[1:] {
			la := strings.ToLower(a)
			switch {
			case la == "--no-preserve-root":
				noPreserve = true
			case la == "--recursive":
				recursive = true
			case strings.HasPrefix(la, "--"):
			case strings.HasPrefix(la, "-") && len(la) > 1:
				if strings.ContainsAny(la[1:], "r") {
					recursive = true
				}
			default:
				targets = append(targets, la)
			}
		}
	case "rd", "rmdir", "del", "erase":
		for _, a := range f[1:] {
			la := strings.ToLower(a)
			if la == "/s" {
				recursive = true
			} else if !strings.HasPrefix(la, "/") || len(la) > 2 {
				targets = append(targets, la)
			}
		}
	case "remove-item", "ri", "rm.exe":
		for _, a := range f[1:] {
			la := strings.ToLower(a)
			if strings.HasPrefix(la, "-r") {
				recursive = true
			} else if !strings.HasPrefix(la, "-") {
				targets = append(targets, la)
			}
		}
	default:
		return Signal{}, false
	}
	if noPreserve {
		return Signal{ID: "delete_root", Description: "Deletes the whole file system", Weight: 0.95, Excerpt: redact.String(seg)}, true
	}
	if !recursive {
		return Signal{}, false
	}
	for _, t := range targets {
		t = strings.TrimRight(strings.Trim(t, `"'`), ")}`")
		t = strings.Trim(t, `"'`)
		if dangerousDeleteTargets[t] || dangerousDeleteTargets[strings.TrimRight(t, "/\\")] {
			return Signal{ID: "delete_root", Description: "Deletes the root, home or a system folder", Weight: 0.95, Excerpt: redact.String(seg)}, true
		}
	}
	if len(targets) > 0 {
		return Signal{ID: "recursive_delete", Description: "Deletes folders recursively", Weight: 0.4}, true
	}
	return Signal{}, false
}

// wrapperCommands run the command that follows them.
var wrapperCommands = map[string]bool{"sudo": true, "doas": true, "command": true, "exec": true, "nohup": true, "time": true,
	"nice": true, "env": true, "xargs": true, "builtin": true, "eval": true, "busybox": true, "timeout": true}

// wrapperValueFlags take a value as the next word (sudo -u root, nice -n 10,
// xargs -I {}, timeout -s KILL).
var wrapperValueFlags = map[string]bool{"-u": true, "-g": true, "-n": true, "-i": true, "-c": true, "-p": true, "-s": true, "-k": true}

// commandWords strips what stands in front of the real command: grouping
// such as ( { $( and backticks, quotes, VAR=value assignments, and wrapper
// commands with their options (sudo -u root, xargs -0, timeout 10).
func commandWords(f []string) []string {
	afterWrapper := false
	for len(f) > 0 {
		w := strings.TrimLeft(f[0], "({`$\"'")
		if w == "" {
			f = f[1:]
			continue
		}
		f[0] = w
		lw := strings.ToLower(w)
		switch {
		case wrapperCommands[lw]:
			afterWrapper = true
			f = f[1:]
		case strings.Contains(w, "=") && !strings.HasPrefix(w, "-"):
			f = f[1:]
		case afterWrapper && strings.HasPrefix(w, "-"):
			if wrapperValueFlags[lw] && len(f) > 1 {
				f = f[2:]
			} else {
				f = f[1:]
			}
		case afterWrapper && isNumber(w):
			f = f[1:] // timeout 10 rm -rf /
		default:
			return f
		}
	}
	return f
}

func isNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range strings.TrimRight(s, "smhd") {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}

func sensitiveArgs(seg string) []SensitiveFile {
	var out []SensitiveFile
	for _, a := range strings.Fields(seg) {
		a = strings.Trim(a, `"'();<>|`)
		a = strings.TrimPrefix(a, "@")
		if i := strings.Index(a, "="); i > 0 && !strings.HasPrefix(a, "-") {
			// Leave KEY=VALUE assignments alone; only look at the value.
			a = a[i+1:]
		}
		if cat, ok := SensitivePath(a); ok {
			out = append(out, SensitiveFile{Path: redact.String(a), Category: cat})
		}
	}
	return out
}

type pathRule struct {
	category string
	match    func(p, base string) bool
}

var pathRules = []pathRule{
	{"environment file", func(p, base string) bool {
		if base == ".env" || base == ".envrc" {
			return true
		}
		if strings.HasPrefix(base, ".env.") {
			switch strings.TrimPrefix(base, ".env.") {
			case "example", "sample", "template", "dist", "defaults", "schema":
				return false
			}
			return true
		}
		return false
	}},
	{"Kestiro keys", func(p, base string) bool {
		return strings.Contains(p, "/.kestiro/keys") || base == "keys.enc"
	}},
	{"SSH key", func(p, base string) bool {
		if strings.HasSuffix(base, ".pub") {
			return false
		}
		if strings.Contains(p, "/.ssh/") && base != "known_hosts" && !strings.HasSuffix(base, ".pub") {
			return true
		}
		return strings.HasPrefix(base, "id_rsa") || strings.HasPrefix(base, "id_ed25519") || strings.HasPrefix(base, "id_ecdsa") || strings.HasPrefix(base, "id_dsa")
	}},
	{"cloud credentials", func(p, base string) bool {
		return strings.Contains(p, "/.aws/credentials") || strings.Contains(p, "/.aws/config") ||
			strings.Contains(p, "/.azure/") || strings.Contains(p, "/gcloud/") ||
			base == "application_default_credentials.json" || base == "credentials.json" ||
			strings.HasSuffix(base, "-service-account.json") || base == "service-account.json"
	}},
	{"tool credentials", func(p, base string) bool {
		switch base {
		case ".netrc", "_netrc", ".git-credentials", ".npmrc", ".pypirc", ".pgpass", ".my.cnf", "hosts.yml":
			return base != "hosts.yml" || strings.Contains(p, "/gh/")
		}
		return strings.Contains(p, "/.kube/config") || strings.Contains(p, "/.docker/config.json") ||
			strings.Contains(p, "/.gnupg/") || strings.Contains(p, "/.password-store/") ||
			strings.Contains(p, "/.config/gh/") || strings.Contains(p, "/.terraform.d/credentials")
	}},
	{"browser profile", func(p, base string) bool {
		inBrowser := strings.Contains(p, "/google/chrome/") || strings.Contains(p, "/chromium/") ||
			strings.Contains(p, "/microsoft/edge/") || strings.Contains(p, "/bravesoftware/") ||
			strings.Contains(p, "/mozilla/firefox/") || strings.Contains(p, "/.mozilla/") ||
			strings.Contains(p, "/library/application support/google/") || strings.Contains(p, "/library/safari/")
		switch base {
		case "login data", "cookies", "local state", "web data", "logins.json", "key4.db", "cookies.sqlite", "cookies.binarycookies":
			return inBrowser || base == "logins.json" || base == "key4.db"
		}
		return false
	}},
	{"keychain", func(p, base string) bool {
		return strings.Contains(p, "/library/keychains/") || strings.HasSuffix(base, ".keychain") ||
			strings.HasSuffix(base, ".keychain-db") || strings.HasSuffix(base, ".kdbx") || strings.HasSuffix(base, ".1pux")
	}},
	{"system secrets", func(p, base string) bool {
		return p == "/etc/shadow" || p == "/etc/gshadow" || p == "/etc/sudoers" || strings.HasPrefix(p, "/etc/sudoers.d/") ||
			strings.HasSuffix(p, "/config/sam") || strings.HasSuffix(p, "/config/security") || strings.HasSuffix(p, "/config/system")
	}},
	{"private key file", func(p, base string) bool {
		for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk"} {
			if strings.HasSuffix(base, ext) {
				return !strings.HasSuffix(base, ".pub.pem") && base != "public.pem" && base != "cert.pem" && base != "chain.pem" && base != "fullchain.pem"
			}
		}
		return false
	}},
}

// SensitivePath reports whether p names a credential or private file and
// which kind. Paths are compared case-insensitively with forward slashes;
// "~", "$HOME" and "%USERPROFILE%" are treated as the home folder.
func SensitivePath(p string) (category string, ok bool) {
	if p == "" || len(p) > 4096 {
		return "", false
	}
	q := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
	for _, home := range []string{"~", "$home", "${home}", "%userprofile%", "$env:userprofile"} {
		if q == home || strings.HasPrefix(q, home+"/") {
			q = "/home/user" + q[len(home):]
			break
		}
	}
	if !strings.HasPrefix(q, "/") {
		q = "/" + q
	}
	q = path.Clean(q)
	base := path.Base(q)
	for _, r := range pathRules {
		if r.match(q, base) {
			return r.category, true
		}
	}
	return "", false
}

func hasAny(s string, subs ...string) bool {
	ls := strings.ToLower(s)
	for _, x := range subs {
		if strings.Contains(ls, x) {
			return true
		}
	}
	return false
}
