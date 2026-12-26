// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/cvss"
	"github.com/codefreex/kestiro/pkg/redact"
)

// FingerprintVersion is mixed into every fingerprint so the algorithm can
// change later without silent collisions.
const FingerprintVersion = "kst-fp-v1"

var cweRe = regexp.MustCompile(`(?i)\bcwe[-_/ :]?0*([0-9]{1,5})\b`)

// NormalizeCWE extracts "CWE-<n>" from forms such as "CWE-089",
// "external/cwe/cwe-89" or "CWE-89: Improper ...". Empty when none.
func NormalizeCWE(s string) string {
	m := cweRe.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	return "CWE-" + m[1]
}

// RuleClass is the class part of a fingerprint (DET-021): the CWE when known,
// so findings from different scanners about the same weakness meet, otherwise
// the finding kind plus the scanner's rule id.
//
// Dependency findings are keyed by advisory (rule id), because many
// advisories share one CWE and one manifest file.
func RuleClass(cwe, kind, ruleID string) string {
	if strings.EqualFold(strings.TrimSpace(kind), "deps") && strings.TrimSpace(ruleID) != "" {
		return "deps:" + strings.ToLower(strings.TrimSpace(ruleID))
	}
	if c := NormalizeCWE(cwe); c != "" {
		return c
	}
	r := strings.ToLower(strings.TrimSpace(ruleID))
	k := strings.ToLower(strings.TrimSpace(kind))
	if r == "" {
		r = "unknown"
	}
	if k != "" {
		return k + ":" + r
	}
	return "rule:" + r
}

// NormalizePath turns a file reference (absolute path, file:// URI, or path
// relative to the project) into a forward-slash path relative to root when
// the file is inside root.
func NormalizePath(root, p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if i := strings.Index(p, "://"); i > 0 && !strings.HasPrefix(strings.ToLower(p), "file:") {
		return p // a URL (web findings) stays as reported
	}
	if strings.HasPrefix(strings.ToLower(p), "file:") {
		if u, err := url.Parse(p); err == nil {
			p = u.Path
			if u.Host != "" && u.Host != "localhost" {
				p = "//" + u.Host + p
			}
			// file:///C:/x parses to "/C:/x" on any OS.
			if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
				p = p[1:]
			}
		}
	} else if dec, err := url.PathUnescape(p); err == nil && strings.Contains(p, "%") {
		p = dec
	}
	native := filepath.FromSlash(p)
	if root != "" && filepath.IsAbs(native) {
		if rel, err := filepath.Rel(root, native); err == nil && !strings.HasPrefix(rel, "..") {
			p = rel
		}
	}
	p = filepath.ToSlash(p)
	if !strings.HasPrefix(p, "/") && !(len(p) > 1 && p[1] == ':') {
		p = path.Clean(p)
		p = strings.TrimPrefix(p, "./")
	}
	return p
}

// normalizeLine collapses whitespace and masks secrets, so formatting changes
// and secret values never reach a fingerprint.
func normalizeLine(s string) string {
	return strings.Join(strings.Fields(redact.String(s)), " ")
}

// lineKey picks the most stable description of where a finding is: the text
// of its first line read from the project (same for every scanner), else the
// first non-empty line of the reported snippet, else the line number.
func lineKey(src string, snippet string, startLine int) string {
	if n := normalizeLine(src); n != "" {
		return "t:" + n
	}
	for _, l := range strings.Split(snippet, "\n") {
		if n := normalizeLine(l); n != "" {
			return "t:" + n
		}
	}
	if startLine > 0 {
		return "l:" + strconv.Itoa(startLine)
	}
	return "l:0"
}

var pkgSepRe = regexp.MustCompile(`[-_.]+`)

// depsPackageKey is the location part of a dependency finding's fingerprint:
// the package name, read from a snippet such as "lodash@4.17.20",
// "@babel/core@7.0.0" or a bare "lodash". Dependency scanners disagree on
// the line (a lockfile line, the manifest, or none at all), but they agree
// on the advisory and the package, so keying on those lets an imported
// Dependabot alert meet Kestiro's own finding (DET-023), and a version bump
// that is still vulnerable stays the same finding. Empty when class is not
// a dependency class or the snippet does not look like a package.
func depsPackageKey(class, snippet string) string {
	if !strings.HasPrefix(class, "deps:") {
		return ""
	}
	var s string
	for _, l := range strings.Split(snippet, "\n") {
		if s = strings.TrimSpace(l); s != "" {
			break
		}
	}
	if s == "" || strings.ContainsAny(s, " \t\"'{}[],;=<>") {
		return ""
	}
	if i := strings.LastIndex(s, "@"); i > 0 {
		s = s[:i]
	}
	// PEP 503 style: case and runs of - _ . do not distinguish packages.
	name := pkgSepRe.ReplaceAllString(strings.ToLower(normalizeLine(s)), "-")
	if name == "" || name == "-" {
		return ""
	}
	return name
}

// depsSnippet returns a one-line "name@version" package snippet with each
// part redacted on its own, when the snippet is exactly that and the
// version starts like a version (digit, or v and a digit). Anything else
// (including something that is really an e-mail address) is left to the
// normal redaction.
func depsSnippet(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n\"'{}[],;=<>") {
		return "", false
	}
	i := strings.LastIndex(s, "@")
	if i <= 0 || i == len(s)-1 {
		return "", false
	}
	name, ver := s[:i], s[i+1:]
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	if !(digit(ver[0]) || (len(ver) > 1 && (ver[0] == 'v' || ver[0] == 'V') && digit(ver[1]))) {
		return "", false
	}
	return redact.String(name) + "@" + redact.String(ver), true
}

// DataFlowHash hashes the ordered steps of a data flow (file:line or symbol
// names). Empty when there is no flow.
func DataFlowHash(steps []string) string {
	if len(steps) == 0 {
		return ""
	}
	h := sha256.New()
	for _, s := range steps {
		h.Write([]byte(strings.TrimSpace(s)))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// Fingerprint is the stable identity of a finding (DET-021): rule class +
// normalized location + data-flow hash. LocationKey is the same without the
// flow, used to join findings from tools that report no flow.
func Fingerprint(class, file, line, flowHash string) string {
	return hashParts(FingerprintVersion, class, file, line, flowHash)
}

// LocationKey is Fingerprint without the data-flow part.
func LocationKey(class, file, line string) string {
	return hashParts(FingerprintVersion+"/loc", class, file, line)
}

func hashParts(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sourceLines caches file lines read during one ingest.
type sourceLines struct {
	root  string
	files map[string][]string
	norm  map[string][]string // normalizeLine of every line, filled on demand
}

// occurrence returns how many lines before line n (1-based) of rel have the
// same normalized text as line n. Two identical flawed lines in one file
// (for example the same unsafe call pasted twice) then get different
// fingerprints, while a flaw that only moves keeps its own: the count
// changes only when an identical line is added or removed above it.
func (s *sourceLines) occurrence(rel string, n int) int {
	target := normalizeLine(s.line(rel, n))
	if target == "" {
		return 0
	}
	norm, ok := s.norm[rel]
	if !ok {
		lines := s.files[rel]
		norm = make([]string, len(lines))
		for i, l := range lines {
			norm[i] = normalizeLine(l)
		}
		if s.norm == nil {
			s.norm = map[string][]string{}
		}
		s.norm[rel] = norm
	}
	k := 0
	for i := 0; i < n-1 && i < len(norm); i++ {
		if norm[i] == target {
			k++
		}
	}
	return k
}

const maxSourceBytes = 4 << 20

// line returns line n (1-based) of rel inside root, or "" when unavailable.
// It never reads outside root.
func (s *sourceLines) line(rel string, n int) string {
	if s == nil || s.root == "" || rel == "" || n <= 0 {
		return ""
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "..") || (len(rel) > 1 && rel[1] == ':') {
		return ""
	}
	lines, ok := s.files[rel]
	if !ok {
		lines = readLines(filepath.Join(s.root, filepath.FromSlash(rel)), s.root)
		if s.files == nil {
			s.files = map[string][]string{}
		}
		s.files[rel] = lines
	}
	if n > len(lines) {
		return ""
	}
	return lines[n-1]
}

func readLines(p, root string) []string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return nil
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	if rel, err := filepath.Rel(rootAbs, abs); err != nil || strings.HasPrefix(rel, "..") {
		return nil
	}
	// A symbolic link inside the project may point outside it: check where
	// the file really is before reading it.
	if realRoot, err := filepath.EvalSymlinks(rootAbs); err == nil {
		realFile, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil
		}
		if rel, err := filepath.Rel(realRoot, realFile); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil
		}
		abs = realFile
	}
	st, err := os.Stat(abs)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxSourceBytes {
		return nil
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// ---------------------------------------------------------------------------
// Severity: CVSS 4.0 vector and the Kestiro context score (DET-022).

var cvss4Mandatory = []struct {
	key    string
	values string
}{
	{"AV", "NALP"}, {"AC", "LH"}, {"AT", "NP"}, {"PR", "NLH"}, {"UI", "NPA"},
	{"VC", "HLN"}, {"VI", "HLN"}, {"VA", "HLN"}, {"SC", "HLN"}, {"SI", "HLN"}, {"SA", "HLN"},
}

var cvss4Optional = map[string][]string{
	"E": {"X", "A", "P", "U"}, "CR": {"X", "H", "M", "L"}, "IR": {"X", "H", "M", "L"}, "AR": {"X", "H", "M", "L"},
	"MAV": {"X", "N", "A", "L", "P"}, "MAC": {"X", "L", "H"}, "MAT": {"X", "N", "P"}, "MPR": {"X", "N", "L", "H"},
	"MUI": {"X", "N", "P", "A"}, "MVC": {"X", "H", "L", "N"}, "MVI": {"X", "H", "L", "N"}, "MVA": {"X", "H", "L", "N"},
	"MSC": {"X", "H", "L", "N"}, "MSI": {"X", "S", "H", "L", "N"}, "MSA": {"X", "S", "H", "L", "N"},
	"S": {"X", "N", "P"}, "AU": {"X", "N", "Y"}, "R": {"X", "A", "U", "I"}, "V": {"X", "D", "C"},
	"RE": {"X", "L", "M", "H"}, "U": {"X", "Clear", "Green", "Amber", "Red"},
}

// ValidateCVSS4 checks a CVSS v4.0 vector string: prefix, all eleven base
// metrics in order with legal values, optional metrics legal and not
// repeated. It does not compute the numeric score.
func ValidateCVSS4(v string) error {
	if v == "" {
		return nil
	}
	if !strings.HasPrefix(v, "CVSS:4.0/") {
		return invalid("CVSS vector must start with CVSS:4.0/")
	}
	parts := strings.Split(strings.TrimPrefix(v, "CVSS:4.0/"), "/")
	if len(parts) < len(cvss4Mandatory) {
		return invalid("CVSS vector is missing base metrics")
	}
	seen := map[string]bool{}
	for i, p := range parts {
		k, val, ok := strings.Cut(p, ":")
		if !ok || k == "" || val == "" {
			return invalid("CVSS vector part %q is not metric:value", p)
		}
		if seen[k] {
			return invalid("CVSS metric %s appears twice", k)
		}
		seen[k] = true
		if i < len(cvss4Mandatory) {
			m := cvss4Mandatory[i]
			if k != m.key {
				return invalid("CVSS base metric %d must be %s, found %s", i+1, m.key, k)
			}
			if len(val) != 1 || !strings.Contains(m.values, val) {
				return invalid("CVSS metric %s has an unknown value %s", k, val)
			}
			continue
		}
		allowedVals, ok := cvss4Optional[k]
		if !ok {
			return invalid("CVSS metric %s is not a CVSS 4.0 metric", k)
		}
		good := false
		for _, a := range allowedVals {
			if a == val {
				good = true
			}
		}
		if !good {
			return invalid("CVSS metric %s has an unknown value %s", k, val)
		}
	}
	return nil
}

// ValidateCVSS checks a CVSS 4.0 vector, or a 3.0 or 3.1 one that an advisory
// published.
func ValidateCVSS(v string) error {
	if strings.HasPrefix(v, "CVSS:3.") {
		if _, _, _, ok := cvss.Score3(v); !ok {
			return invalid("the CVSS vector is not a complete CVSS 3 vector")
		}
		return nil
	}
	return ValidateCVSS4(v)
}
