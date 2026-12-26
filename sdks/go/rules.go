// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protect

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// The rule file every Kestiro library shares (sdks/spec/rules.json).
//
//go:embed rules.json
var builtinRules []byte

const rulesFormat = "kestiro-app-rules/1"

type requestRule struct {
	ID          string   `json:"id"`
	Category    string   `json:"category"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	In          []string `json:"in"`
	Headers     []string `json:"headers"`
	Check       string   `json:"check"`
	Form        string   `json:"form"`
	Re          []string `json:"re"`
	Needs       []string `json:"needs"`
	Also        string   `json:"also"`
	MonitorOnly bool     `json:"monitor_only"`

	in      map[string]bool
	headers map[string]bool
	re      []*regexp.Regexp
	also    *regexp.Regexp
}

type callRule struct {
	ID          string `json:"id"`
	Call        string `json:"call"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	MonitorOnly bool   `json:"monitor_only"`
}

// Rules is a loaded rule file.
type Rules struct {
	Format    string `json:"format"`
	Version   int64  `json:"version"`
	Published string `json:"published"`
	Limits    struct {
		Value  int `json:"value"`
		Total  int `json:"total"`
		Inputs int `json:"inputs"`
		Depth  int `json:"depth"`
	} `json:"limits"`
	Entities map[string]string   `json:"entities"`
	Request  []*requestRule      `json:"request"`
	Calls    []*callRule         `json:"calls"`
	Lists    map[string][]string `json:"lists"`
	Patterns map[string]string   `json:"patterns"`
	Strict   map[string]*struct {
		Form string `json:"form"`
		Re   string `json:"re"`
		re   *regexp.Regexp
	} `json:"strict"`

	calls map[string]*callRule
	sets  map[string]map[string]bool
	pat   map[string]*regexp.Regexp

	// Browsers send the same headers with every request. Header values that
	// matched nothing are remembered, so they are checked once.
	cleanMu sync.RWMutex
	clean   map[string]struct{}
}

const maxClean = 2000

// ParseRules reads and checks a rule file.
func ParseRules(b []byte) (*Rules, error) {
	var r Rules
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	if r.Format != rulesFormat {
		return nil, fmt.Errorf("read rules: unknown format %q", r.Format)
	}
	if len(r.Request) == 0 || len(r.Calls) == 0 || r.Limits.Value <= 0 || r.Limits.Total <= 0 {
		return nil, errors.New("read rules: the file is not complete")
	}
	toSet := func(l []string) map[string]bool {
		m := make(map[string]bool, len(l))
		for _, s := range l {
			m[s] = true
		}
		return m
	}
	for _, q := range r.Request {
		q.in, q.headers = toSet(q.In), toSet(q.Headers)
		for _, p := range q.Re {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("read rules: %s: %w", q.ID, err)
			}
			q.re = append(q.re, re)
		}
		if q.Also != "" {
			re, err := regexp.Compile(q.Also)
			if err != nil {
				return nil, fmt.Errorf("read rules: %s: %w", q.ID, err)
			}
			q.also = re
		}
	}
	r.calls = map[string]*callRule{}
	for _, c := range r.Calls {
		r.calls[c.ID] = c
	}
	r.sets = map[string]map[string]bool{}
	for k, l := range r.Lists {
		r.sets[k] = toSet(l)
	}
	r.pat = map[string]*regexp.Regexp{}
	for k, p := range r.Patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("read rules: pattern %s: %w", k, err)
		}
		r.pat[k] = re
	}
	for k, s := range r.Strict {
		re, err := regexp.Compile(s.Re)
		if err != nil {
			return nil, fmt.Errorf("read rules: strict %s: %w", k, err)
		}
		s.re = re
	}
	return &r, nil
}

// Input is one value taken from a request.
type Input struct {
	Where string `json:"where"` // path, query, query_name, form, json, multipart, multipart_filename, cookie, header, body
	Name  string `json:"name,omitempty"`
	Value string `json:"value"`
}

// Hit is a rule that matched.
type Hit struct {
	Rule        string
	Category    string
	Severity    string
	Title       string
	Call        string // set for a dangerous call: sql, shell, file, web, deserialize, template
	Where       string
	Name        string
	Sample      string
	MonitorOnly bool
	TempRule    string
}

func (q *requestRule) covers(in Input) bool {
	if in.Where == "header" {
		return q.headers["*"] || q.headers[in.Name]
	}
	return q.in[in.Where]
}

// plain reports a value no rule can match: letters, digits, - and _ only.
func plain(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ScanRequest runs the request rules over the inputs.
func (r *Rules) ScanRequest(inputs []Input) []Hit {
	var hits []Hit
	total := 0
	for i, in := range inputs {
		if i >= r.Limits.Inputs || total >= r.Limits.Total {
			break
		}
		if in.Value == "" || plain(in.Value) {
			continue
		}
		total += min(len(in.Value), r.Limits.Value)
		key := ""
		if in.Where == "header" && len(in.Value) < 512 {
			key = in.Name + ":" + in.Value
			r.cleanMu.RLock()
			_, ok := r.clean[key]
			r.cleanMu.RUnlock()
			if ok {
				continue
			}
		}
		before := len(hits)
		var n *norm
		for _, q := range r.Request {
			if !q.covers(in) {
				continue
			}
			if n == nil {
				x := r.normalize(in.Value)
				n = &x
			}
			if m, ok := r.matchRequest(q, in, n); ok {
				hits = append(hits, Hit{Rule: q.ID, Category: q.Category, Severity: q.Severity, Title: q.Title,
					Where: in.Where, Name: in.Name, Sample: clip(m, 200), MonitorOnly: q.MonitorOnly})
			}
		}
		if key != "" && len(hits) == before {
			r.cleanMu.Lock()
			if len(r.clean) >= maxClean || r.clean == nil {
				r.clean = map[string]struct{}{}
			}
			r.clean[key] = struct{}{}
			r.cleanMu.Unlock()
		}
	}
	return hits
}

func (r *Rules) matchRequest(q *requestRule, in Input, n *norm) (string, bool) {
	if len(q.Needs) > 0 {
		// Most values hold none of the text a rule needs, so this short test
		// saves the pattern.
		text, found := n.form(q.Form), false
		for _, s := range q.Needs {
			if strings.Contains(text, s) {
				found = true
				break
			}
		}
		if !found {
			return "", false
		}
	}
	switch q.Check {
	case "":
		text := n.form(q.Form)
		for _, re := range q.re {
			if m := re.FindString(text); m != "" {
				return m, q.also == nil || q.also.MatchString(text)
			}
		}
		return "", false
	case "sql_tautology":
		return r.sqlTautology(n.sql)
	case "null_byte":
		return "%00", n.hadNUL
	case "command_chain":
		return r.commandChain(n.decoded)
	case "command_substitution":
		return r.commandSubstitution(n.decoded)
	case "scanner_agent":
		for _, s := range r.Lists["scanner_agents"] {
			if strings.Contains(n.lower, s) {
				return s, true
			}
		}
	case "address_metadata", "address_scheme", "address_internal":
		kind, m := r.addressIn(in.Name, n.decoded)
		return m, kind != "" && "address_"+kind == q.Check
	}
	return "", false
}

func (r *Rules) sqlTautology(s string) (string, bool) {
	unquote := func(s string) string {
		if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') {
			return s[1 : len(s)-1]
		}
		return s
	}
	literal := func(s string) bool {
		if s[0] == '\'' || s[0] == '"' {
			return true
		}
		_, err := strconv.ParseFloat(s, 64)
		return err == nil
	}
	for _, m := range r.pat["sql_comparison"].FindAllStringSubmatch(s, 8) {
		l, op, x := unquote(m[1]), m[2], unquote(m[3])
		ll, xl := literal(m[1]), literal(m[3])
		switch op {
		case "=", "like":
			if l == x && ll == xl {
				return m[0], true
			}
		case "<>", "!=":
			if ll && xl && l != x {
				return m[0], true
			}
		default:
			a, e1 := strconv.ParseFloat(l, 64)
			b, e2 := strconv.ParseFloat(x, 64)
			if e1 == nil && e2 == nil && (op == ">" && a > b || op == "<" && a < b || op == ">=" && a >= b || op == "<=" && a <= b) {
				return m[0], true
			}
		}
	}
	return "", false
}

var (
	reIPv4ish   = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$`)
	reFileExt   = regexp.MustCompile(`\.[a-z0-9]{1,5}$`)
	reDomainish = regexp.MustCompile(`^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?$`)
	reDigits    = regexp.MustCompile(`^[+-]?\d+$`)
)

func commandWord(w string) string {
	w = strings.Trim(w, `"'`)
	if i := strings.LastIndexAny(w, `/\`); i >= 0 {
		w = w[i+1:]
	}
	return strings.TrimSuffix(w, ".exe")
}

func splitWord(s string) (word, rest string) {
	s = strings.TrimLeft(s, " \t")
	if i := strings.IndexAny(s, " \t;|&`\n\r)$<>"); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}

func (r *Rules) looksArgument(cmd, arg string) bool {
	if arg == "" {
		return false
	}
	if strings.IndexByte("-/~$\\%><`", arg[0]) >= 0 {
		return true
	}
	if strings.Contains(arg, "/") || reIPv4ish.MatchString(arg) {
		return true
	}
	return r.sets["number_commands"][cmd] && reDigits.MatchString(arg) ||
		r.sets["file_commands"][cmd] && reFileExt.MatchString(arg) ||
		r.sets["net_commands"][cmd] && reDomainish.MatchString(arg)
}

func (r *Rules) commandChain(decoded string) (string, bool) {
	s := strings.NewReplacer("\r", "\n", "\t", " ").Replace(asciiLower(decoded))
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
		tok := commandWord(w)
		if tok == "" {
			continue
		}
		if r.sets["no_arg_commands"][tok] {
			a := strings.TrimLeft(after, " ")
			if a == "" || strings.IndexByte(";|&#`\n)-", a[0]) >= 0 {
				return clip(s[i:], 60), true
			}
		}
		if r.sets["arg_commands"][tok] {
			if arg, _ := splitWord(after); r.looksArgument(tok, arg) {
				return clip(s[i:], 60), true
			}
		}
	}
	return "", false
}

func (r *Rules) commandSubstitution(decoded string) (string, bool) {
	for _, m := range r.pat["shell_substitution"].FindAllStringSubmatch(asciiLower(decoded), 4) {
		tok := m[1]
		if tok == "" {
			tok = m[2]
		}
		if tok == "" {
			return m[0], true
		}
		t := commandWord(tok)
		if r.sets["no_arg_commands"][t] || r.sets["arg_commands"][t] || strings.HasPrefix(tok, "/") {
			return m[0], true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// Addresses

var (
	reScheme      = regexp.MustCompile(`^([a-z][a-z0-9+.\-]{1,15}):`)
	reHostish     = regexp.MustCompile(`^(?:\[[0-9a-f:.]+\]|[a-z0-9.\-]+)(?::\d{1,5})?(?:[/?#]|$)`)
	metadataHosts = map[string]bool{"metadata": true, "metadata.google.internal": true, "metadata.goog": true,
		"instance-data": true, "instance-data.ec2.internal": true}
	metadataAddrs = []string{"169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200", "fd00:ec2::254", "fd00:ec2::23"}
	internalNets  = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "198.18.0.0/15", "127.0.0.0/8",
		"169.254.0.0/16", "0.0.0.0/8", "192.0.0.0/24", "224.0.0.0/3", "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8"}
	metadataSet = map[netip.Addr]bool{}
	internalSet []netip.Prefix
)

func init() {
	for _, a := range metadataAddrs {
		metadataSet[netip.MustParseAddr(a)] = true
	}
	for _, p := range internalNets {
		internalSet = append(internalSet, netip.MustParsePrefix(p))
	}
}

// looseIPv4 reads the forms inet_aton accepts: 2130706433, 0x7f000001,
// 0177.0.0.1 and 127.1.
func looseIPv4(h string) (netip.Addr, bool) {
	parts := strings.Split(h, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var out uint64
	for i, p := range parts {
		base := 10
		switch {
		case strings.HasPrefix(p, "0x"):
			base, p = 16, p[2:]
		case len(p) > 1 && p[0] == '0':
			base, p = 8, p[1:]
		}
		v, err := strconv.ParseUint(p, base, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		if i < len(parts)-1 {
			if v > 255 {
				return netip.Addr{}, false
			}
			out |= v << (24 - 8*uint(i))
		} else {
			if v > uint64(1)<<(32-8*uint(i))-1 {
				return netip.Addr{}, false
			}
			out |= v
		}
	}
	return netip.AddrFrom4([4]byte{byte(out >> 24), byte(out >> 16), byte(out >> 8), byte(out)}), true
}

// addressClass sorts an IP address: "metadata", "internal" or "" (public).
func addressClass(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	if metadataSet[a] {
		return "metadata"
	}
	if a.Is6() {
		b := a.As16()
		var v4 []byte
		switch {
		case b[0] == 0 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b: // NAT64
			v4 = b[12:16]
		case b[0] == 0x20 && b[1] == 0x02: // 6to4
			v4 = b[2:6]
		}
		if v4 != nil {
			if c := addressClass(netip.AddrFrom4([4]byte(v4))); c != "" {
				return c
			}
		}
	}
	for _, p := range internalSet {
		if p.Contains(a) {
			return "internal"
		}
	}
	return ""
}

// hostClass sorts a host name without looking it up.
func (r *Rules) hostClass(host string) string {
	h := strings.TrimSuffix(asciiLower(strings.TrimSpace(host)), ".")
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	if h == "" {
		return ""
	}
	if metadataHosts[h] {
		return "metadata"
	}
	for _, n := range r.Lists["loopback_names"] {
		if h == n || strings.HasSuffix(h, "."+n) {
			return "internal"
		}
	}
	for _, d := range r.Lists["wildcard_dns"] {
		if strings.HasSuffix(h, "."+d) {
			p := strings.FieldsFunc(strings.TrimSuffix(h, "."+d), func(c rune) bool { return c == '.' || c == '-' })
			if len(p) >= 4 {
				h = strings.Join(p[len(p)-4:], ".")
			}
		}
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return addressClass(a)
	}
	if a, ok := looseIPv4(h); ok {
		return addressClass(a)
	}
	for _, s := range r.Lists["internal_suffixes"] {
		if strings.HasSuffix(h, s) {
			return "internal"
		}
	}
	return ""
}

// hostOf returns the host of an address that names its scheme, with \ read
// as / as web clients do.
func hostOf(address string) string {
	s := address
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimLeft(strings.ReplaceAll(s, `\`, "/"), "/")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.IndexByte(s, ']'); i > 0 {
			return asciiLower(s[1:i])
		}
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	if u, err := url.PathUnescape(s); err == nil {
		s = u
	}
	return strings.TrimSuffix(asciiLower(s), ".")
}

func (r *Rules) fetchName(name string) bool {
	n := asciiLower(name)
	if strings.HasSuffix(n, "url") || strings.HasSuffix(n, "uri") {
		return true
	}
	for _, f := range r.Lists["fetch_names"] {
		if n == f || strings.HasSuffix(n, "_"+f) || strings.HasSuffix(n, "-"+f) || strings.HasSuffix(n, "."+f) || strings.HasPrefix(n, f+"_") {
			return true
		}
	}
	return false
}

// addressIn looks for an internal address in a request value. kind is
// metadata, scheme, internal or "".
func (r *Rules) addressIn(name, decoded string) (kind, match string) {
	v := strings.TrimSpace(decoded)
	if v == "" || len(v) > 4096 {
		return "", ""
	}
	lv := asciiLower(strings.ReplaceAll(v, `\`, "/"))
	host := ""
	m := reScheme.FindStringSubmatch(lv)
	if m != nil && !r.sets["dangerous_schemes"][m[1]] && !r.sets["web_schemes"][m[1]] {
		rest := lv[len(m[0]):]
		if rest == "" || rest[0] < '0' || rest[0] > '9' {
			return "", ""
		}
		m = nil // host:port, not a scheme
	}
	switch {
	case m != nil && r.sets["dangerous_schemes"][m[1]]:
		return "scheme", clip(v, 80)
	case m != nil:
		host = hostOf(lv)
	case strings.HasPrefix(lv, "//"):
		host = hostOf("http:" + lv)
	case r.fetchName(name) && reHostish.MatchString(lv) && strings.ContainsAny(lv, ".:["):
		host = hostOf("http://" + lv)
	default:
		return "", ""
	}
	switch r.hostClass(host) {
	case "metadata":
		return "metadata", clip(v, 80)
	case "internal":
		if !r.sets["redirect_names"][asciiLower(name)] {
			return "internal", clip(v, 80)
		}
	}
	return "", ""
}
