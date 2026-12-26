// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package assets is the authorized asset registry (ENT-011) and the single
// scope check every live-testing engine must call before it sends a packet
// (DSK-003, 04 section 5.5, 09 section 4).
//
// A target can be tested only when it belongs to a registered asset whose
// ownership was proven within the last 30 days, by a DNS TXT record
// "kestiro-verify=<token>" or a file at /.well-known/kestiro-verify.txt.
// Cloud metadata addresses are always refused. Loopback, private and
// link-local addresses are refused unless the asset is a local lab that was
// registered and proven on this machine, and never on Kestiro Cloud workers
// (GAP-083). Host names are resolved once and the address is pinned, so a
// DNS answer that changes between the check and the test (DNS rebinding)
// cannot redirect traffic.
package assets

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

// Kind of asset (06 data model).
type Kind string

const (
	KindDomain       Kind = "domain"
	KindHost         Kind = "host"
	KindURL          Kind = "url"
	KindCloudAccount Kind = "cloud_account"
	KindDB           Kind = "db"
	KindStore        Kind = "store"
	KindAgent        Kind = "agent"
)

// Kinds lists every kind in display order.
var Kinds = []Kind{KindDomain, KindHost, KindURL, KindCloudAccount, KindDB, KindStore, KindAgent}

// ParseKind accepts a kind name in any case ("cloud-account" is accepted too).
func ParseKind(s string) (Kind, error) {
	k := Kind(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "-", "_"))
	for _, v := range Kinds {
		if k == v {
			return k, nil
		}
	}
	return "", fmt.Errorf("unknown asset kind %q (use domain, host, url, cloud_account, db, store or agent)", s)
}

// Label is the customer-facing name of a kind.
func (k Kind) Label() string {
	switch k {
	case KindDomain:
		return "Domain"
	case KindHost:
		return "Host"
	case KindURL:
		return "Web address"
	case KindCloudAccount:
		return "Cloud account"
	case KindDB:
		return "Database"
	case KindStore:
		return "Store"
	case KindAgent:
		return "AI agent"
	}
	return string(k)
}

// Env is the environment class of an asset. It decides what testing may do.
type Env string

const (
	EnvLab        Env = "lab"
	EnvStaging    Env = "staging"
	EnvProduction Env = "production"
)

// ParseEnv accepts an environment name in any case.
func ParseEnv(s string) (Env, error) {
	switch e := Env(strings.ToLower(strings.TrimSpace(s))); e {
	case EnvLab, EnvStaging, EnvProduction:
		return e, nil
	case "prod":
		return EnvProduction, nil
	case "stage":
		return EnvStaging, nil
	}
	return "", fmt.Errorf("unknown environment %q (use lab, staging or production)", s)
}

// Label is the customer-facing environment name.
func (e Env) Label() string {
	switch e {
	case EnvLab:
		return "Lab"
	case EnvStaging:
		return "Staging"
	case EnvProduction:
		return "Production"
	}
	return string(e)
}

// ProofMethod records how ownership was proven.
type ProofMethod string

const (
	ProofNone      ProofMethod = ""
	ProofDNS       ProofMethod = "dns_txt"
	ProofFile      ProofMethod = "https_file"
	ProofCloudRole ProofMethod = "cloud_role"
	ProofExternal  ProofMethod = "external"
)

// Label is the customer-facing proof name.
func (p ProofMethod) Label() string {
	switch p {
	case ProofDNS:
		return "DNS record"
	case ProofFile:
		return "Website file"
	case ProofCloudRole:
		return "Cloud read-only role"
	case ProofExternal:
		return "Connected app"
	}
	return "None"
}

// ReverifyAfter is how long an ownership proof stays valid (SEC-002).
const ReverifyAfter = 30 * 24 * time.Hour

// VerifyFilePath is where the website-file proof lives.
const VerifyFilePath = "/.well-known/kestiro-verify.txt"

// TXTPrefix starts the DNS proof record and the file content.
const TXTPrefix = "kestiro-verify="

// Asset is one registered target the user says they own.
type Asset struct {
	ID            string      `json:"id"`
	Kind          Kind        `json:"kind"`
	Value         string      `json:"value"`
	Env           Env         `json:"env"`
	Scheme        string      `json:"scheme,omitempty"`
	Host          string      `json:"host,omitempty"`
	Port          int         `json:"port,omitempty"`
	Path          string      `json:"path,omitempty"`
	Token         string      `json:"token"`
	ProofMethod   ProofMethod `json:"proof_method,omitempty"`
	VerifiedAt    time.Time   `json:"verified_at,omitzero"`
	LastCheckedAt time.Time   `json:"last_checked_at,omitzero"`
	LastError     string      `json:"last_error,omitempty"`
	MachineID     string      `json:"-"`
	CreatedAt     time.Time   `json:"created_at"`
}

// ExpiresAt is when the current proof stops counting (zero if never proven).
func (a Asset) ExpiresAt() time.Time {
	if a.VerifiedAt.IsZero() {
		return time.Time{}
	}
	return a.VerifiedAt.Add(ReverifyAfter)
}

// ProofRecord is the exact DNS TXT value / file line that proves this asset.
func (a Asset) ProofRecord() string { return TXTPrefix + a.Token }

// Status of an asset at a moment, for this machine.
type Status string

const (
	StatusVerified     Status = "verified"
	StatusUnverified   Status = "unverified"
	StatusExpired      Status = "expired"
	StatusOtherMachine Status = "other_machine"
)

// Label is the customer-facing status text.
func (s Status) Label() string {
	switch s {
	case StatusVerified:
		return "Verified"
	case StatusUnverified:
		return "Not verified"
	case StatusExpired:
		return "Proof expired, verify again"
	case StatusOtherMachine:
		return "Lab on another machine"
	}
	return string(s)
}

// StatusAt computes the status for a machine at a time.
func (a Asset) StatusAt(now time.Time, machineID string) Status {
	if a.Env == EnvLab && (a.MachineID == "" || a.MachineID != machineID) {
		return StatusOtherMachine
	}
	if a.VerifiedAt.IsZero() || a.ProofMethod == ProofNone {
		return StatusUnverified
	}
	if !now.Before(a.ExpiresAt()) {
		return StatusExpired
	}
	return StatusVerified
}

// HasNetworkLocation reports whether the asset is reachable by host name or IP.
func (a Asset) HasNetworkLocation() bool { return a.Host != "" }

// Target is a parsed thing someone wants to test.
type Target struct {
	Raw    string `json:"raw"`
	Scheme string `json:"scheme,omitempty"`
	Host   string `json:"host,omitempty"`
	Port   int    `json:"port,omitempty"`
	Path   string `json:"path,omitempty"`
	IP     net.IP `json:"ip,omitempty"`
	// Ident is a non-network identifier, e.g. "aws:123456789012".
	Ident string `json:"ident,omitempty"`
	// HadCredentials is set when user:password was stripped from a URL.
	HadCredentials bool `json:"-"`
}

// String renders the target without credentials.
func (t Target) String() string {
	if t.Ident != "" {
		return t.Ident
	}
	h := t.Host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if t.Port != 0 {
		h += ":" + strconv.Itoa(t.Port)
	}
	if t.Scheme != "" {
		return t.Scheme + "://" + h + t.Path
	}
	return h + t.Path
}

// EffectivePort returns the port, or the scheme default.
func (t Target) EffectivePort() int { return effectivePort(t.Scheme, t.Port) }

func effectivePort(scheme string, port int) int {
	if port != 0 {
		return port
	}
	switch scheme {
	case "http", "ws":
		return 80
	case "https", "wss", "":
		return 443
	}
	return 0
}

var cloudPrefixes = []string{"aws:", "gcp:", "azure:"}

// ParseTarget turns user input into a Target. It accepts URLs
// (https://host:port/path), host names, host:port, IP addresses and cloud
// account identifiers (aws:123456789012, gcp:project-id, azure:<subscription>).
func ParseTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	t := Target{Raw: s}
	if s == "" {
		return t, fmt.Errorf("the target is empty")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return t, fmt.Errorf("%q contains spaces; give one host name, address or web address", redactURL(s))
	}
	low := strings.ToLower(s)
	for _, p := range cloudPrefixes {
		if strings.HasPrefix(low, p) && !strings.Contains(s, "//") {
			id := s[len(p):]
			if id == "" || strings.ContainsAny(id, "/@?#") {
				return t, fmt.Errorf("%q is not a valid cloud account (use for example aws:123456789012)", s)
			}
			t.Ident = p + id
			return t, nil
		}
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return t, fmt.Errorf("%q is not a valid web address", redactURL(s))
		}
		if u.User != nil {
			t.HadCredentials = true
			u.User = nil
		}
		t.Scheme = strings.ToLower(u.Scheme)
		host := u.Hostname()
		if host == "" {
			return t, fmt.Errorf("%q has no host name", u.String())
		}
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return t, fmt.Errorf("%q has an invalid port", u.String())
			}
			t.Port = n
		}
		path := u.EscapedPath()
		if path == "/" {
			path = ""
		}
		t.Path = strings.TrimRight(path, "/")
		if t.Path != "" && !strings.HasPrefix(t.Path, "/") {
			t.Path = "/" + t.Path
		}
		return finishHost(t, host)
	}
	host := s
	if strings.ContainsAny(s, "/?#@") {
		return t, fmt.Errorf("%q is not a host name; use a full web address such as https://%s", redactURL(s), redactURL(s))
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return t, fmt.Errorf("%q has an invalid port", s)
		}
		host, t.Port = h, n
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	}
	return finishHost(t, host)
}

func finishHost(t Target, host string) (Target, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		return t, fmt.Errorf("%q: addresses with a zone (%%) are not supported", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		t.IP = ip
		t.Host = ip.String()
		return t, nil
	}
	if err := validHostname(host); err != nil {
		return t, err
	}
	t.Host = host
	return t, nil
}

// validHostname enforces RFC 1123 names and refuses numeric look-alikes such
// as 2852039166 or 0xa9fea9fe that some resolvers turn into IP addresses.
func validHostname(h string) error {
	if h == "" {
		return fmt.Errorf("the host name is empty")
	}
	if len(h) > 253 {
		return fmt.Errorf("the host name is too long")
	}
	for _, r := range h {
		if r > 127 {
			return fmt.Errorf("%q contains non-ASCII letters; use its xn-- (punycode) form", h)
		}
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return fmt.Errorf("%q is not a valid host name", h)
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("%q is not a valid host name", h)
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return fmt.Errorf("%q is not a valid host name", h)
			}
		}
	}
	last := labels[len(labels)-1]
	if isNumericLike(last) {
		return fmt.Errorf("%q looks like an IP address written in an unusual form; write it as a normal address", h)
	}
	return nil
}

func isNumericLike(l string) bool {
	if strings.HasPrefix(l, "0x") {
		return true
	}
	for _, c := range l {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// redactURL masks "user:password@" in a web address or bare host so error
// messages and the history never repeat a password the user typed.
func redactURL(s string) string {
	prefix, rest := "", s
	if i := strings.Index(s, "://"); i >= 0 {
		prefix, rest = s[:i+3], s[i+3:]
	}
	if j := strings.IndexByte(rest, '@'); j >= 0 && !strings.ContainsAny(rest[:j], "/?#") {
		return prefix + "***@" + rest[j+1:]
	}
	return s
}

// InferKind guesses the kind from a target when the user did not say.
func InferKind(t Target) Kind {
	switch {
	case t.Ident != "":
		return KindCloudAccount
	case t.Scheme != "" && isDBScheme(t.Scheme):
		return KindDB
	case t.Scheme != "" && t.Path != "":
		return KindURL
	case t.Scheme != "":
		return KindHost
	case t.IP != nil, t.Port != 0:
		return KindHost // an address, or name:port, is one host
	default:
		return KindDomain
	}
}

func isDBScheme(s string) bool {
	switch s {
	case "postgres", "postgresql", "mysql", "mariadb", "mongodb", "mongodb+srv", "redis", "rediss", "sqlserver", "mssql":
		return true
	}
	return false
}

// canonicalValue is the stored, unique form of an asset.
func canonicalValue(k Kind, t Target) string {
	switch k {
	case KindCloudAccount:
		return t.Ident
	case KindDomain:
		return t.Host
	case KindHost:
		h := t.Host
		if strings.Contains(h, ":") {
			h = "[" + h + "]"
		}
		if t.Port != 0 {
			h += ":" + strconv.Itoa(t.Port)
		}
		return h
	}
	return t.String()
}

// pathCovers reports whether target path p is inside asset path base.
//
// Servers differ in how they read a path: some decode %2e%2e or %2f, some
// treat a backslash as a separator, most collapse "/../". The target must be
// inside the asset both as written and after that normalisation, so
// "/app/../admin" or "/app/%2e%2e/admin" cannot leave a registered "/app".
func pathCovers(base, p string) bool {
	if base == "" {
		return true
	}
	return rawPathCovers(base, p) && rawPathCovers(normPath(base), normPath(p))
}

func rawPathCovers(base, p string) bool {
	if base == "" {
		return true
	}
	return p == base || strings.HasPrefix(p, base+"/")
}

// normPath decodes a path (repeatedly, to catch double encoding), turns
// backslashes into slashes and removes dot segments. "" stands for the root.
func normPath(p string) string {
	dec := p
	for range 3 {
		next, err := url.PathUnescape(dec)
		if err != nil || next == dec {
			break
		}
		dec = next
	}
	dec = strings.ReplaceAll(dec, `\`, "/")
	c := path.Clean("/" + dec)
	if c == "/" {
		return ""
	}
	return c
}

// hasDotSegment reports whether a path contains "." or ".." segments,
// in any encoding normPath understands.
func hasDotSegment(p string) bool {
	dec := p
	for range 3 {
		next, err := url.PathUnescape(dec)
		if err != nil || next == dec {
			break
		}
		dec = next
	}
	for _, seg := range strings.FieldsFunc(dec, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// covers reports whether asset a includes target t, and how specific the
// match is (higher is more specific, 0 means no match).
func (a Asset) covers(t Target) int {
	if a.Kind == KindCloudAccount || t.Ident != "" {
		if a.Kind == KindCloudAccount && t.Ident != "" && strings.EqualFold(a.Value, t.Ident) {
			return 4
		}
		return 0
	}
	if a.Host == "" || t.Host == "" {
		return 0
	}
	switch a.Kind {
	case KindDomain:
		if t.Host == a.Host {
			return 2
		}
		// A DNS proof on the domain covers its sub-domains; a file proof
		// only proves the one host that served it.
		if a.ProofMethod == ProofDNS && strings.HasSuffix(t.Host, "."+a.Host) {
			return 1
		}
		return 0
	case KindHost:
		if t.Host != a.Host {
			return 0
		}
		if a.Port != 0 && t.EffectivePort() != a.Port && t.Port != a.Port {
			return 0
		}
		return 3
	default: // url, db, store, agent with a network location
		if t.Host != a.Host {
			return 0
		}
		if a.Port != 0 || a.Scheme != "" {
			if effectivePort(a.Scheme, a.Port) != effectivePort(firstNonEmpty(t.Scheme, a.Scheme), t.Port) {
				return 0
			}
		}
		if a.Path != "" && !pathCovers(a.Path, t.Path) {
			return 0
		}
		return 4
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
