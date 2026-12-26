// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
)

// Category groups rules by the kind of attack they catch.
type Category string

const (
	CatSQLi      Category = "sql_injection"
	CatXSS       Category = "cross_site_scripting"
	CatTraversal Category = "path_traversal"
	CatCmdi      Category = "command_injection"
	CatSSRF      Category = "server_side_request_forgery"
	CatXXE       Category = "xml_external_entity"
	CatSmuggling Category = "request_smuggling"
	CatBot       Category = "bot"
	CatRate      Category = "rate_limit"
	CatTempRule  Category = "temporary_block_rule"
	CatTripwire  Category = "tripwire"
	CatHost      Category = "host_activity"
	CatAbuse     Category = "account_abuse"
	CatDeserial  Category = "unsafe_deserialization"
	CatTemplate  Category = "template_injection"
)

// Categories lists every category in display order.
var Categories = []Category{CatSQLi, CatXSS, CatTraversal, CatCmdi, CatSSRF, CatXXE,
	CatSmuggling, CatBot, CatRate, CatTempRule, CatTripwire, CatHost, CatAbuse, CatDeserial, CatTemplate}

// Label is the customer-facing name of a category.
func (c Category) Label() string {
	switch c {
	case CatSQLi:
		return "SQL injection"
	case CatXSS:
		return "Cross-site scripting"
	case CatTraversal:
		return "Path traversal"
	case CatCmdi:
		return "Command injection"
	case CatSSRF:
		return "Server-side request forgery"
	case CatXXE:
		return "XML external entity"
	case CatSmuggling:
		return "Request smuggling"
	case CatBot:
		return "Bot or scanner"
	case CatRate:
		return "Too many requests"
	case CatTempRule:
		return "Temporary block rule"
	case CatTripwire:
		return "Tripwire"
	case CatHost:
		return "Host activity"
	case CatAbuse:
		return "Account abuse"
	case CatDeserial:
		return "Unsafe stored object"
	case CatTemplate:
		return "Template injection"
	}
	return string(c)
}

// ParseCategory accepts a category name or a short alias (sqli, xss, ...).
func ParseCategory(s string) (Category, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "sqli", "sql", "sql_injection", "sql-injection":
		return CatSQLi, true
	case "xss", "cross_site_scripting", "cross-site-scripting":
		return CatXSS, true
	case "traversal", "path_traversal", "path-traversal", "lfi":
		return CatTraversal, true
	case "cmdi", "command", "command_injection", "command-injection", "rce":
		return CatCmdi, true
	case "ssrf", "server_side_request_forgery":
		return CatSSRF, true
	case "xxe", "xml_external_entity":
		return CatXXE, true
	case "smuggling", "request_smuggling":
		return CatSmuggling, true
	case "bot", "bots", "scanner":
		return CatBot, true
	case "rate", "rate_limit", "ratelimit":
		return CatRate, true
	case "deserialization", "unsafe_deserialization":
		return CatDeserial, true
	case "template", "template_injection", "ssti":
		return CatTemplate, true
	}
	return "", false
}

// Input is one value taken from a request.
type Input struct {
	Where string // path, query, form, json, multipart, cookie, header, body
	Name  string // parameter, cookie or header name (lower case for headers)
	Value string
}

// Rule is one built-in detection rule.
type Rule struct {
	ID       string        `json:"id"`
	Category Category      `json:"category"`
	Severity core.Severity `json:"severity"`
	Title    string        `json:"title"`
	// MonitorOnly rules are recorded but never block.
	MonitorOnly bool `json:"monitor_only,omitempty"`

	where func(Input) bool
	match func(Input, norm) (string, bool)
}

// Hit is a rule that matched one input.
type Hit struct {
	RuleID      string        `json:"rule_id"`
	Category    Category      `json:"category"`
	Severity    core.Severity `json:"severity"`
	Title       string        `json:"title"`
	Where       string        `json:"where"`
	Name        string        `json:"name,omitempty"`
	Sample      string        `json:"sample,omitempty"`
	MonitorOnly bool          `json:"monitor_only,omitempty"`
	TempRuleID  string        `json:"temp_rule_id,omitempty"`
}

// ---------------------------------------------------------------------------
// Input selectors

func whereIn(ws ...string) func(Input) bool {
	return func(in Input) bool {
		for _, w := range ws {
			if in.Where == w {
				return true
			}
		}
		return false
	}
}

func textInputs(extraHeaders ...string) func(Input) bool {
	return func(in Input) bool {
		switch in.Where {
		case "path", "query", "form", "json", "multipart", "cookie", "body", "query_name":
			return true
		case "header":
			for _, h := range extraHeaders {
				if in.Name == h {
					return true
				}
			}
		}
		return false
	}
}

// ---------------------------------------------------------------------------
// SQL injection

var (
	reSQLUnion = regexp.MustCompile(`\bunion(?:\s+(?:all|distinct))?\s*\(?\s*select\b`)
	// A closed quote followed by a logical operator and a comparison.
	reSQLQuoteLogic = regexp.MustCompile(`['"\x60]\s*\)*\s*(?:\b(?:or|and|xor)\b|\|\||&&)\s*\(*\s*(?:(?:'[^']{0,40}'|"[^"]{0,40}"|[\w.]+)\s*(?:=|<>|!=|<=|>=|<|>|\blike\b|\bregexp\b|\bin\s*\(|\bis\s+(?:not\s+)?null\b|\bbetween\b)|(?:true|false)\b|not\s+)`)
	reSQLTaut       = regexp.MustCompile(`(?:\b(?:or|and|xor)\b|\|\||&&)\s+\(?\s*('[^']*'|"[^"]*"|-?\d+(?:\.\d+)?|[a-z_]\w*)\s*(=|<>|!=|>=|<=|>|<|\blike\b)\s*('[^']*'|"[^"]*"|-?\d+(?:\.\d+)?|[a-z_]\w*)`)
	reSQLComment    = regexp.MustCompile(`['"\x60]\s*\)*\s*(?:--\s*-?|#|;\s*--|/\*)\s*$`)
	reSQLStacked    = regexp.MustCompile(`;\s*(?:drop\s+(?:table|database|schema|view|function|procedure|user|index)\b|delete\s+from\b|insert\s+into\b|update\s+[\w.\x60"\[\]]+\s+set\b|truncate\s+(?:table\s+)?\w|alter\s+(?:table|user|database)\b|create\s+(?:table|user|function|procedure|trigger)\b|exec(?:ute)?\s+(?:master\.|xp_|sp_)|shutdown\b|declare\s+@|grant\s+(?:all|select|insert|update|delete)\b)`)
	reSQLStackedSel = regexp.MustCompile(`['"\d)]\s*;\s*select\b`)
	reSQLTime       = regexp.MustCompile(`(?:['")\d,(;*/+-]|\b(?:or|and|xor|select|if|then|else|when|case|rlike)\b|\|\||&&)\s*\(?\s*(?:sleep\s*\(\s*\d|pg_sleep\s*\(\s*\d|benchmark\s*\(\s*\d+\s*,|waitfor\s+(?:delay|time)\s+'|dbms_pipe\.receive_message\s*\(|dbms_lock\.sleep\s*\(|randomblob\s*\(\s*\d{6,})`)
	reSQLSchema     = regexp.MustCompile(`\b(?:information_schema|pg_catalog|pg_shadow|sqlite_master|sqlite_schema|mysql\.user|sys\.(?:objects|tables|columns|databases)|all_tables|all_tab_columns|user_tables|sysobjects|syscolumns|msysobjects)\b`)
	reSQLKeyword    = regexp.MustCompile(`\b(?:select|from|union)\b`)
	reSQLFunc       = regexp.MustCompile(`\b(?:extractvalue|updatexml)\s*\(|\bload_file\s*\(|\binto\s+(?:out|dump)file\b|\bxp_cmdshell\b|\butl_(?:http|inaddr)\.\w+\s*\(|@@(?:version|datadir|hostname|basedir)\b|\b(?:char|chr)\s*\(\s*\d+\s*\)\s*(?:\+|\|\|)\s*(?:char|chr)\s*\(|\bconcat(?:_ws)?\s*\(\s*0x[0-9a-f]{2,}`)
)

func sqlTautology(_ Input, n norm) (string, bool) {
	for _, m := range reSQLTaut.FindAllStringSubmatch(n.sql, 8) {
		l, op, r := unquote(m[1]), m[2], unquote(m[3])
		lq, rq := isLiteral(m[1]), isLiteral(m[3])
		switch op {
		case "=", "like":
			if l == r && (lq && rq || !lq && !rq) {
				return m[0], true
			}
		case "<>", "!=":
			if lq && rq && l != r {
				return m[0], true
			}
		case ">", "<", ">=", "<=":
			a, e1 := strconv.ParseFloat(l, 64)
			b, e2 := strconv.ParseFloat(r, 64)
			if e1 == nil && e2 == nil {
				if (op == ">" && a > b) || (op == "<" && a < b) || (op == ">=" && a >= b) || (op == "<=" && a <= b) {
					return m[0], true
				}
			}
		}
	}
	return "", false
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') {
		return s[1 : len(s)-1]
	}
	return s
}

func isLiteral(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '\'' || s[0] == '"' {
		return true
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func reMatch(re *regexp.Regexp, pick func(norm) string) func(Input, norm) (string, bool) {
	return func(_ Input, n norm) (string, bool) {
		if m := re.FindString(pick(n)); m != "" {
			return m, true
		}
		return "", false
	}
}

func pickSQL(n norm) string     { return n.sql }
func pickLower(n norm) string   { return n.lower }
func pickCompact(n norm) string { return n.compact }

// ---------------------------------------------------------------------------
// Cross-site scripting

const eventHandlers = `on(?:abort|activate|afterprint|animation\w*|auxclick|before\w+|blur|canplay\w*|change|click|close|contextmenu|copy|cuechange|cut|dblclick|drag\w*|drop|durationchange|emptied|ended|error|focus\w*|formdata|hashchange|input|invalid|key\w+|load\w*|message|mouse\w+|offline|online|page\w+|paste|pause|play\w*|pointer\w+|popstate|progress|ratechange|reset|resize|scroll\w*|search|seek\w+|select\w*|show|stalled|start|storage|submit|suspend|timeupdate|toggle|touch\w+|transition\w+|unload|volumechange|waiting|wheel|begin|end|repeat|finish|bounce)`

var (
	reXSSScript    = regexp.MustCompile(`<\s*/?\s*script\b`)
	reXSSHandler   = regexp.MustCompile(`<[a-z][a-z0-9:-]*\b[^>]*?[\s/"'\x60]` + eventHandlers + `\s*=`)
	reXSSAttrBreak = regexp.MustCompile(`["'\x60][\s/]+(?:[a-z][a-z-]*[\s/]+){0,3}` + eventHandlers + `\s*=`)
	reXSSScheme    = regexp.MustCompile(`(?:^|[=("'\x60,]|url\()(?:javascript|vbscript|livescript):|(?:^|[=("'\x60]|url\()data:(?:text/html|image/svg\+xml|application/(?:xhtml|x-javascript|javascript|ecmascript))`)
	reXSSTag       = regexp.MustCompile(`<\s*(?:iframe|frame|frameset|object|embed|applet|base|isindex|xmp|template|math|meta\b[^>]*http-equiv|link\b[^>]*\brel\s*=\s*["']?import)\b`)
	reXSSStyle     = regexp.MustCompile(`:\s*expression\s*\(|-moz-binding\s*:|\bbehavior\s*:\s*url|@import\s*["']?\s*(?:javascript|data):|\bsrcdoc\s*=|\{\{[^}]*constructor\s*\.\s*constructor|\$\{\s*(?:alert|prompt|confirm)\s*\(`)
)

// ---------------------------------------------------------------------------
// Path traversal

var (
	reDotDot    = regexp.MustCompile(`(?:^\.\.+[/;]|/\.\.+(?:[/;?#]|$))`)
	reSensitive = regexp.MustCompile(`(?:^|/)(?:etc/(?:passwd|shadow|group|hosts|sudoers|issue|crontab)|proc/(?:self|\d+)/(?:environ|cmdline|maps|mem|fd|cwd|root|status)|(?:[a-z]:/)?windows/(?:win\.ini|system\.ini|system32)|boot\.ini|\.ssh/(?:id_[a-z0-9]+|authorized_keys|known_hosts)|\.aws/credentials|web-inf/(?:web\.xml|classes)|\.git/(?:config|head|index)|\.htpasswd|\.env(?:\.local|\.production|\.development)?)(?:$|[^a-z0-9_.-])`)
)

func traversalForm(n norm) string {
	return strings.ToLower(strings.ReplaceAll(n.decoded, `\`, "/"))
}

func matchDotDot(_ Input, n norm) (string, bool) {
	if m := reDotDot.FindString(traversalForm(n)); m != "" {
		return m, true
	}
	return "", false
}

func matchSensitive(_ Input, n norm) (string, bool) {
	if m := reSensitive.FindString(traversalForm(n)); m != "" {
		return m, true
	}
	return "", false
}

func matchNUL(_ Input, n norm) (string, bool) {
	if n.hadNUL {
		return "%00", true
	}
	return "", false
}

// ---------------------------------------------------------------------------
// Command injection

var (
	noArgCommands = toSet("id", "whoami", "uname", "ifconfig", "ipconfig", "hostname", "pwd", "env",
		"printenv", "ps", "netstat", "ls", "dir", "set", "ver", "systeminfo", "tasklist", "getuid")
	argCommands = toSet("cat", "type", "more", "less", "head", "tail", "ls", "dir", "wget", "curl",
		"nc", "ncat", "netcat", "telnet", "ssh", "scp", "tftp", "socat", "bash", "sh", "zsh", "ksh",
		"dash", "csh", "python", "python2", "python3", "perl", "ruby", "php", "node", "lua",
		"powershell", "pwsh", "cmd", "ping", "nslookup", "dig", "host", "rm", "del", "chmod",
		"chown", "touch", "mkfifo", "base64", "xterm", "kill", "sleep", "timeout", "uname",
		"certutil", "bitsadmin", "find", "grep", "awk", "sed", "echo", "printf", "cp", "mv")
	fileCommands = toSet("cat", "type", "more", "less", "head", "tail", "rm", "del", "chmod",
		"chown", "touch", "cp", "mv", "base64")
	netCommands = toSet("wget", "curl", "nc", "ncat", "netcat", "telnet", "ssh", "scp", "tftp",
		"socat", "ping", "nslookup", "dig", "host", "certutil", "bitsadmin")
	numCommands = toSet("sleep", "ping", "kill", "timeout")

	reCmdSubst   = regexp.MustCompile("\\$\\(\\s*([a-z][\\w./-]*)|\\x60\\s*([a-z][\\w./-]*)[^\\x60]*\\x60|\\$\\{ifs\\}|\\$ifs\\$|\\{(?:cat|ls|wget|curl|nc|bash|sh|id|ping),[^}]+\\}")
	reCmdShell   = regexp.MustCompile(`(?:^|[\s;|&\x60'"(])(?:/usr)?(?:/bin/)?(?:ba|z|k|da|tc|c)?sh\s+-[ic]\b|/dev/(?:tcp|udp)/|\bnc(?:at)?\s+(?:-\w+\s+)*-e\s|\bcmd(?:\.exe)?\s+/[ck]\s|\bpowershell(?:\.exe)?\s+(?:-\w+\s+)*-(?:e|en|enc|encodedcommand|c|command|nop|noprofile|w|windowstyle|ep|executionpolicy)\b|\bpython[23]?\s+-c\s+['"]|\bperl\s+-e\s|\bphp\s+-r\s|\bmkfifo\s|\b(?:curl|wget)\s[^|;]*\|\s*(?:ba|z)?sh\b|\bbase64\s+-d\s*\|\s*(?:ba)?sh\b`)
	reShellshock = regexp.MustCompile(`\(\)\s*\{\s*:?\s*;?\s*\}\s*;`)
	reIPv4ish    = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$`)
	reFileExt    = regexp.MustCompile(`\.[a-z0-9]{1,5}$`)
	reDomainish  = regexp.MustCompile(`^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?$`)
)

func toSet(ss ...string) map[string]bool {
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return m
}

// cmdToken strips a leading path and quotes from a command word.
func cmdToken(w string) string {
	w = strings.Trim(w, `"'`)
	if i := strings.LastIndexAny(w, `/\`); i >= 0 {
		w = w[i+1:]
	}
	w = strings.TrimSuffix(w, ".exe")
	return w
}

func splitWord(s string) (word, rest string) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t;|&`\n\r)$<>")
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

func looksArg(cmd, arg string) bool {
	if arg == "" {
		return false
	}
	switch arg[0] {
	case '-', '/', '~', '$', '\\', '%', '>', '<', '`':
		return true
	}
	if strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") || strings.Contains(arg, "://") ||
		strings.Contains(arg, "/") || reIPv4ish.MatchString(arg) {
		return true
	}
	if numCommands[cmd] {
		if _, err := strconv.Atoi(arg); err == nil {
			return true
		}
	}
	if fileCommands[cmd] && reFileExt.MatchString(arg) {
		return true
	}
	if netCommands[cmd] && reDomainish.MatchString(arg) {
		return true
	}
	return false
}

func matchCmdChain(_ Input, n norm) (string, bool) {
	s := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(n.decoded), "\r", "\n"), "\t", " ")
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != ';' && c != '|' && c != '&' && c != '\n' && c != '`' {
			continue
		}
		j := i + 1
		for j < len(s) && (s[j] == '|' || s[j] == '&' || s[j] == ';') {
			j++
		}
		rest := strings.TrimLeft(s[j:], " ")
		if strings.HasPrefix(rest, "sudo ") {
			rest = strings.TrimLeft(rest[5:], " ")
		}
		w, after := splitWord(rest)
		tok := cmdToken(w)
		if tok == "" {
			continue
		}
		frag := strings.TrimSpace(s[i:min(len(s), j+len(rest)-len(after)+40)])
		if noArgCommands[tok] {
			a := strings.TrimLeft(after, " ")
			if a == "" || strings.ContainsRune(";|&#`\n)", rune(a[0])) || a[0] == '-' {
				return frag, true
			}
		}
		if argCommands[tok] {
			arg, _ := splitWord(after)
			if looksArg(tok, arg) {
				return frag, true
			}
		}
	}
	return "", false
}

func matchCmdSubst(_ Input, n norm) (string, bool) {
	s := strings.ToLower(n.decoded)
	for _, m := range reCmdSubst.FindAllStringSubmatch(s, 4) {
		tok := m[1]
		if tok == "" {
			tok = m[2]
		}
		if tok == "" { // ${IFS} or brace expansion
			return m[0], true
		}
		t := cmdToken(tok)
		if noArgCommands[t] || argCommands[t] || strings.HasPrefix(tok, "/") {
			return m[0], true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// Server-side request forgery

var (
	reScheme      = regexp.MustCompile(`^([a-z][a-z0-9+.\-]{1,15}):`)
	reHostish     = regexp.MustCompile(`^(?:\[[0-9a-f:.]+\]|[a-z0-9.\-]+)(?::\d{1,5})?(?:[/?#]|$)`)
	reWildcardDNS = regexp.MustCompile(`(\d{1,3}[.\-]\d{1,3}[.\-]\d{1,3}[.\-]\d{1,3})\.(?:nip\.io|sslip\.io|xip\.io)$`)

	dangerousSchemes = toSet("file", "gopher", "dict", "ldap", "ldaps", "tftp", "jar", "netdoc",
		"phar", "expect", "php", "glob", "ogg", "zip", "rar", "jdbc", "sftp")
	webSchemes = toSet("http", "https", "ws", "wss", "ftp")
	// Parameter names whose value the server is likely to fetch.
	fetchNames = []string{"url", "uri", "link", "src", "source", "dest", "destination", "target",
		"host", "domain", "endpoint", "proxy", "fetch", "load", "feed", "image", "img", "avatar",
		"icon", "webhook", "hook", "callback", "remote", "server", "site", "address", "path", "file", "document"}
	// Parameter names that usually hold a browser redirect, not a fetch.
	redirectNames = toSet("redirect", "redirect_uri", "redirect_url", "redirecturi", "redirecturl",
		"return", "return_to", "returnto", "return_url", "returnurl", "next", "continue", "goto",
		"state", "relaystate", "post_logout_redirect_uri", "success_url", "cancel_url", "back", "ref")
	internalSuffixes = []string{".internal", ".local", ".localdomain", ".lan", ".intranet", ".corp",
		".home.arpa", ".cluster.local", ".svc"}
)

func fetchName(name string) bool {
	n := strings.ToLower(name)
	if strings.HasSuffix(n, "url") || strings.HasSuffix(n, "uri") {
		return true
	}
	for _, f := range fetchNames {
		if n == f || strings.HasSuffix(n, "_"+f) || strings.HasSuffix(n, "-"+f) ||
			strings.HasPrefix(n, f+"_") || strings.HasSuffix(n, f) && len(n) > len(f) && n[len(n)-len(f)-1] == '.' {
			return true
		}
	}
	return false
}

// parseLooseIPv4 reads the inet_aton forms attackers use to hide an
// address: 2130706433, 0x7f000001, 0177.0.0.1, 127.1.
func parseLooseIPv4(h string) (netip.Addr, bool) {
	parts := strings.Split(h, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return netip.Addr{}, false
		}
		base := 10
		switch {
		case strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X"):
			base, p = 16, p[2:]
		case len(p) > 1 && p[0] == '0':
			base, p = 8, p[1:]
		}
		v, err := strconv.ParseUint(p, base, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var out uint64
	last := len(vals) - 1
	for i := 0; i < last; i++ {
		if vals[i] > 255 {
			return netip.Addr{}, false
		}
		out |= vals[i] << (24 - 8*uint(i))
	}
	maxLast := uint64(1)<<(32-8*uint(last)) - 1
	if vals[last] > maxLast {
		return netip.Addr{}, false
	}
	out |= vals[last]
	return netip.AddrFrom4([4]byte{byte(out >> 24), byte(out >> 16), byte(out >> 8), byte(out)}), true
}

// hostClass says why a host is not a public address ("" when it is).
func hostClass(host string) assets.AddrClass {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	if h == "" {
		return ""
	}
	if assets.IsMetadataHost(h) {
		return assets.ClassMetadata
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "localtest.me" ||
		strings.HasSuffix(h, ".localtest.me") || h == "ip6-localhost" || h == "ip6-loopback" {
		return assets.ClassLoopback
	}
	if m := reWildcardDNS.FindStringSubmatch(h); m != nil {
		h = strings.ReplaceAll(m[1], "-", ".")
	}
	if ip := net.ParseIP(h); ip != nil {
		if c := assets.ClassifyIP(ip); c != assets.ClassPublic {
			return c
		}
		return ""
	}
	if a, ok := parseLooseIPv4(h); ok {
		if c := assets.ClassifyIP(net.IP(a.AsSlice())); c != assets.ClassPublic {
			return c
		}
		return ""
	}
	for _, s := range internalSuffixes {
		if strings.HasSuffix(h, s) {
			return assets.ClassPrivate
		}
	}
	return ""
}

func matchSSRF(in Input, n norm) (string, bool) {
	v := strings.TrimSpace(n.decoded)
	if v == "" || len(v) > 4096 {
		return "", false
	}
	lv := strings.ToLower(strings.ReplaceAll(v, `\`, "/"))
	redirect := redirectNames[strings.ToLower(in.Name)]
	var host string
	m := reScheme.FindStringSubmatch(lv)
	if m != nil && !dangerousSchemes[m[1]] && !webSchemes[m[1]] {
		if rest := lv[len(m[0]):]; rest != "" && rest[0] >= '0' && rest[0] <= '9' {
			m = nil // host:port, not a scheme
		} else {
			return "", false
		}
	}
	if m != nil {
		scheme := m[1]
		if dangerousSchemes[scheme] {
			return truncate(v, 80), true
		}
		u, err := url.Parse(lv)
		if err != nil {
			return "", false
		}
		host = u.Hostname()
		if host == "" && u.Opaque != "" { // http:169.254.169.254
			host = strings.TrimLeft(u.Opaque, "/")
			if i := strings.IndexAny(host, "/?#:"); i >= 0 {
				host = host[:i]
			}
		}
	} else if strings.HasPrefix(lv, "//") {
		u, err := url.Parse("http:" + lv)
		if err != nil {
			return "", false
		}
		host = u.Hostname()
	} else if fetchName(in.Name) && reHostish.MatchString(lv) && strings.ContainsAny(lv, ".:[") {
		u, err := url.Parse("http://" + lv)
		if err != nil {
			return "", false
		}
		host = u.Hostname()
	} else {
		return "", false
	}
	c := hostClass(host)
	switch {
	case c == "":
		return "", false
	case c == assets.ClassMetadata:
		return truncate(v, 80), true
	case redirect:
		return "", false
	}
	return truncate(v, 80), true
}

func matchSSRFMetadata(in Input, n norm) (string, bool) {
	frag, ok := matchSSRF(in, n)
	if !ok {
		return "", false
	}
	lv := strings.ToLower(n.decoded)
	if m := reScheme.FindStringSubmatch(lv); m != nil && dangerousSchemes[m[1]] {
		return "", false // reported by ssrf.scheme
	}
	u, err := url.Parse(strings.ReplaceAll(lv, `\`, "/"))
	h := ""
	if err == nil {
		h = u.Hostname()
	}
	if h == "" {
		if u2, err := url.Parse("http://" + strings.TrimPrefix(lv, "//")); err == nil {
			h = u2.Hostname()
		}
	}
	if hostClass(h) == assets.ClassMetadata {
		return frag, true
	}
	return "", false
}

func matchSSRFScheme(_ Input, n norm) (string, bool) {
	lv := strings.ToLower(strings.TrimSpace(n.decoded))
	if m := reScheme.FindStringSubmatch(lv); m != nil && dangerousSchemes[m[1]] {
		return truncate(n.decoded, 80), true
	}
	return "", false
}

func matchSSRFInternal(in Input, n norm) (string, bool) {
	if _, meta := matchSSRFMetadata(in, n); meta {
		return "", false
	}
	if _, sch := matchSSRFScheme(in, n); sch {
		return "", false
	}
	return matchSSRF(in, n)
}

// ---------------------------------------------------------------------------
// XML external entities

var reXXE = regexp.MustCompile(`<!doctype[^>]*\[[\s\S]*<!entity\s+%?\s*[\w.-]+\s+(?:system|public)\b|<!entity\s+%?\s*[\w.-]+\s+(?:system|public)\s+["'](?:file|http|https|ftp|php|expect|jar|netdoc|gopher):`)

// ---------------------------------------------------------------------------
// Bots and scanners

var scannerAgents = []string{"sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "acunetix",
	"netsparker", "wpscan", "dirbuster", "gobuster", "feroxbuster", "ffuf", "fuzz faster u fool",
	"wfuzz", "hydra", "havij", "w3af", "openvas", "arachni", "skipfish", "jaeles", "zmeu",
	"morfeus", "jorgee", "commix", "xsstrike", "dirsearch", "whatweb", "joomscan", "nessus",
	"qualys", "burpcollaborator", "interactsh", "nimbostratus", "cgichk", "sitelockspider"}

func matchScanner(in Input, n norm) (string, bool) {
	for _, s := range scannerAgents {
		if strings.Contains(n.lower, s) {
			return s, true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// The rule table

var builtinRules = []*Rule{
	{ID: "sqli.union", Category: CatSQLi, Severity: core.SevHigh, Title: "SQL injection: UNION SELECT",
		where: textInputs("user-agent", "referer"), match: reMatch(reSQLUnion, pickSQL)},
	{ID: "sqli.quote_logic", Category: CatSQLi, Severity: core.SevHigh, Title: "SQL injection: quote break-out with a condition",
		where: textInputs("user-agent", "referer"), match: reMatch(reSQLQuoteLogic, pickSQL)},
	{ID: "sqli.tautology", Category: CatSQLi, Severity: core.SevHigh, Title: "SQL injection: always-true condition",
		where: textInputs("user-agent", "referer"), match: sqlTautology},
	{ID: "sqli.comment", Category: CatSQLi, Severity: core.SevHigh, Title: "SQL injection: quote followed by a comment",
		where: textInputs("user-agent", "referer"), match: reMatch(reSQLComment, pickLower)},
	{ID: "sqli.stacked", Category: CatSQLi, Severity: core.SevCritical, Title: "SQL injection: extra statement",
		where: textInputs("user-agent", "referer"), match: func(in Input, n norm) (string, bool) {
			if m := reSQLStacked.FindString(n.sql); m != "" {
				return m, true
			}
			if m := reSQLStackedSel.FindString(n.sql); m != "" {
				return m, true
			}
			return "", false
		}},
	{ID: "sqli.time_delay", Category: CatSQLi, Severity: core.SevHigh, Title: "SQL injection: time delay probe",
		where: textInputs("user-agent", "referer"), match: reMatch(reSQLTime, pickSQL)},
	{ID: "sqli.schema", Category: CatSQLi, Severity: core.SevHigh, Title: "SQL injection: database catalog lookup",
		where: textInputs("user-agent", "referer"), match: func(in Input, n norm) (string, bool) {
			if m := reSQLSchema.FindString(n.sql); m != "" && reSQLKeyword.MatchString(n.sql) {
				return m, true
			}
			return "", false
		}},
	{ID: "sqli.function", Category: CatSQLi, Severity: core.SevHigh, Title: "SQL injection: database function abuse",
		where: textInputs("user-agent", "referer"), match: reMatch(reSQLFunc, pickSQL)},

	{ID: "xss.script", Category: CatXSS, Severity: core.SevHigh, Title: "Cross-site scripting: script tag",
		where: textInputs("user-agent", "referer"), match: reMatch(reXSSScript, pickLower)},
	{ID: "xss.event_handler", Category: CatXSS, Severity: core.SevHigh, Title: "Cross-site scripting: HTML tag with an event handler",
		where: textInputs("user-agent", "referer"), match: reMatch(reXSSHandler, pickLower)},
	{ID: "xss.attribute", Category: CatXSS, Severity: core.SevHigh, Title: "Cross-site scripting: attribute break-out",
		where: textInputs("user-agent", "referer"), match: reMatch(reXSSAttrBreak, pickLower)},
	{ID: "xss.scheme", Category: CatXSS, Severity: core.SevHigh, Title: "Cross-site scripting: script address",
		where: textInputs("referer"), match: reMatch(reXSSScheme, pickCompact)},
	{ID: "xss.tag", Category: CatXSS, Severity: core.SevMedium, Title: "Cross-site scripting: dangerous HTML tag",
		where: textInputs("user-agent", "referer"), match: reMatch(reXSSTag, pickLower)},
	{ID: "xss.style", Category: CatXSS, Severity: core.SevMedium, Title: "Cross-site scripting: style or template expression",
		where: textInputs(), match: reMatch(reXSSStyle, pickLower)},

	{ID: "traversal.dotdot", Category: CatTraversal, Severity: core.SevHigh, Title: "Path traversal: ../ sequence",
		where: whereIn("path", "query", "form", "json", "multipart", "multipart_filename", "cookie"), match: matchDotDot},
	{ID: "traversal.sensitive_file", Category: CatTraversal, Severity: core.SevHigh, Title: "Path traversal: request for a sensitive file",
		where: whereIn("path", "query", "form", "json", "multipart", "multipart_filename", "cookie"), match: matchSensitive},
	{ID: "traversal.null_byte", Category: CatTraversal, Severity: core.SevMedium, Title: "Path traversal: NUL byte",
		where: whereIn("path", "query", "form", "json", "multipart_filename", "cookie"), match: matchNUL},

	{ID: "cmdi.chain", Category: CatCmdi, Severity: core.SevCritical, Title: "Command injection: chained shell command",
		where: whereIn("query", "form", "json", "multipart", "cookie", "body", "multipart_filename"), match: matchCmdChain},
	{ID: "cmdi.substitution", Category: CatCmdi, Severity: core.SevCritical, Title: "Command injection: shell substitution",
		where: textInputs("user-agent", "referer"), match: matchCmdSubst},
	{ID: "cmdi.shell", Category: CatCmdi, Severity: core.SevCritical, Title: "Command injection: shell or reverse shell",
		where: textInputs("user-agent", "referer"), match: reMatch(reCmdShell, pickLower)},
	{ID: "cmdi.shellshock", Category: CatCmdi, Severity: core.SevCritical, Title: "Command injection: Shellshock header",
		where: func(in Input) bool { return in.Where == "header" || in.Where == "cookie" }, match: reMatch(reShellshock, pickLower)},

	{ID: "ssrf.metadata", Category: CatSSRF, Severity: core.SevCritical, Title: "Server-side request forgery: cloud metadata address",
		where: whereIn("query", "form", "json", "multipart"), match: matchSSRFMetadata},
	{ID: "ssrf.scheme", Category: CatSSRF, Severity: core.SevHigh, Title: "Server-side request forgery: file or gopher address",
		where: whereIn("query", "form", "json", "multipart"), match: matchSSRFScheme},
	{ID: "ssrf.internal", Category: CatSSRF, Severity: core.SevHigh, Title: "Server-side request forgery: internal address",
		where: whereIn("query", "form", "json", "multipart"), match: matchSSRFInternal},

	{ID: "xxe.entity", Category: CatXXE, Severity: core.SevHigh, Title: "XML external entity declaration",
		where: whereIn("body", "form", "json", "multipart", "query"), match: reMatch(reXXE, pickLower)},

	{ID: "bot.scanner", Category: CatBot, Severity: core.SevMedium, Title: "Known attack scanner",
		where: func(in Input) bool { return in.Where == "header" && in.Name == "user-agent" }, match: matchScanner},
}

// Rules returns the built-in rules (read only).
func Rules() []Rule {
	out := make([]Rule, 0, len(builtinRules)+4)
	for _, r := range builtinRules {
		out = append(out, *r)
	}
	out = append(out, ruleNoAgent, ruleRate, ruleSmuggling, ruleSmugglingConn)
	return out
}

// Special rules raised outside the input loop.
var (
	ruleNoAgent = Rule{ID: "bot.no_user_agent", Category: CatBot, Severity: core.SevLow,
		Title: "Request without a browser or client name", MonitorOnly: true}
	ruleRate = Rule{ID: "rate.limit", Category: CatRate, Severity: core.SevMedium,
		Title: "Too many requests from one client"}
	ruleSmuggling = Rule{ID: "smuggling.ambiguous_length", Category: CatSmuggling, Severity: core.SevHigh,
		Title: "Request smuggling: conflicting body length headers"}
	ruleSmugglingConn = Rule{ID: "smuggling.malformed", Category: CatSmuggling, Severity: core.SevHigh,
		Title: "Request smuggling: malformed framing refused"}
)

// RuleByID finds a built-in rule.
func RuleByID(id string) (Rule, bool) {
	for _, r := range Rules() {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// Scan runs every built-in rule over the inputs. disabled lists rule IDs or
// categories to skip.
func Scan(inputs []Input, disabled map[string]bool) []Hit {
	var hits []Hit
	for _, in := range inputs {
		if in.Value == "" {
			continue
		}
		var n *norm
		for _, r := range builtinRules {
			if disabled[r.ID] || disabled[string(r.Category)] || !r.where(in) {
				continue
			}
			if n == nil {
				nn := normalize(in.Value)
				n = &nn
			}
			if frag, ok := r.match(in, *n); ok {
				hits = append(hits, Hit{RuleID: r.ID, Category: r.Category, Severity: r.Severity,
					Title: r.Title, Where: in.Where, Name: in.Name, Sample: sample(frag), MonitorOnly: r.MonitorOnly})
			}
		}
	}
	return hits
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
