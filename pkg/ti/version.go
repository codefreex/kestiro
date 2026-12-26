// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"strconv"
	"strings"
	"unicode"
)

// Ecosystem names follow OSV (https://ossf.github.io/osv-schema/).
const (
	EcoNPM       = "npm"
	EcoPyPI      = "PyPI"
	EcoGo        = "Go"
	EcoCrates    = "crates.io"
	EcoPackagist = "Packagist"
	EcoRubyGems  = "RubyGems"
	EcoMaven     = "Maven"
	EcoNuGet     = "NuGet"
)

// NormalizeEcosystem maps the many spellings used by feeds (GitHub uses
// "pip", "rust", "composer") to the OSV name. Unknown names are returned
// unchanged.
func NormalizeEcosystem(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "npm", "node", "javascript":
		return EcoNPM
	case "pypi", "pip", "python":
		return EcoPyPI
	case "go", "golang":
		return EcoGo
	case "crates.io", "cargo", "rust", "crates":
		return EcoCrates
	case "packagist", "composer", "php":
		return EcoPackagist
	case "rubygems", "gem", "ruby", "gems":
		return EcoRubyGems
	case "maven", "java", "gradle":
		return EcoMaven
	case "nuget", ".net", "dotnet":
		return EcoNuGet
	}
	return strings.TrimSpace(s)
}

// NormalizePackage returns the comparable form of a package name in an
// ecosystem: PyPI names follow PEP 503, case-insensitive registries are
// lower-cased, Go module paths and Maven coordinates keep their case.
func NormalizePackage(eco, name string) string {
	name = strings.TrimSpace(name)
	switch NormalizeEcosystem(eco) {
	case EcoPyPI:
		name = strings.ToLower(name)
		var b strings.Builder
		prevSep := false
		for _, r := range name {
			if r == '-' || r == '_' || r == '.' {
				if !prevSep {
					b.WriteByte('-')
				}
				prevSep = true
				continue
			}
			prevSep = false
			b.WriteRune(r)
		}
		return b.String()
	case EcoNPM, EcoCrates, EcoPackagist, EcoRubyGems, EcoNuGet:
		return strings.ToLower(name)
	}
	return name
}

// part is one piece of a version after the numeric release.
type part struct {
	num   bool
	n     int64
	word  string
	rank  int // for words: negative = pre-release, positive = post-release
	isBig bool
	big   string // numbers too large for int64 compare as strings
}

type parsedVersion struct {
	epoch   int64
	release []string // numeric strings (no leading zeros except "0")
	class   int      // -1 pre-release, 0 final, 1 post-release
	parts   []part
}

// wordRank orders the qualifiers used across ecosystems.
func wordRank(w string) (int, bool) {
	switch w {
	case "snapshot":
		return -5, true
	case "dev":
		return -4, true
	case "alpha", "a":
		return -3, true
	case "beta", "b", "milestone", "m":
		return -2, true
	case "rc", "cr", "c", "pre", "preview":
		return -1, true
	case "ga", "final", "release":
		return 0, true
	case "post", "rev", "r", "sp", "p", "patch", "pl":
		return 1, true
	}
	return -1, false
}

func trimZeros(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// parseVersion splits a version string into a release and qualifiers. It
// accepts semantic versions, PEP 440, Go module versions (with a leading v),
// Maven, RubyGems and NuGet styles well enough to order them.
func parseVersion(eco, v string) parsedVersion {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "=")
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	// Build metadata never affects order (semver, PEP 440 local versions).
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	v = strings.ToLower(v)
	var pv parsedVersion
	if eco == EcoPyPI {
		if i := strings.IndexByte(v, '!'); i > 0 {
			if e, err := strconv.ParseInt(v[:i], 10, 64); err == nil {
				pv.epoch = e
			}
			v = v[i+1:]
		}
	}
	// Release: dot-separated numbers.
	i := 0
	for i < len(v) {
		j := i
		for j < len(v) && v[j] >= '0' && v[j] <= '9' {
			j++
		}
		if j == i {
			break
		}
		pv.release = append(pv.release, trimZeros(v[i:j]))
		i = j
		if i < len(v) && v[i] == '.' && i+1 < len(v) && v[i+1] >= '0' && v[i+1] <= '9' {
			i++
			continue
		}
		break
	}
	rest := v[i:]
	if rest == "" {
		return pv
	}
	semverPre := strings.HasPrefix(rest, "-") && eco != EcoPyPI
	// Tokenize the rest into numbers and words.
	var toks []string
	cur := strings.Builder{}
	curDigit := false
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range rest {
		switch {
		case r == '.' || r == '-' || r == '_' || r == '~':
			flush()
		case unicode.IsDigit(r):
			if cur.Len() > 0 && !curDigit {
				flush()
			}
			curDigit = true
			cur.WriteRune(r)
		default:
			if cur.Len() > 0 && curDigit {
				flush()
			}
			curDigit = false
			cur.WriteRune(r)
		}
	}
	flush()
	for _, t := range toks {
		if t[0] >= '0' && t[0] <= '9' {
			n, err := strconv.ParseInt(t, 10, 64)
			if err != nil {
				pv.parts = append(pv.parts, part{num: true, isBig: true, big: trimZeros(t)})
			} else {
				pv.parts = append(pv.parts, part{num: true, n: n})
			}
			continue
		}
		r, _ := wordRank(t)
		if r == 0 {
			continue // "final", "ga", "release" mean the release itself
		}
		pv.parts = append(pv.parts, part{word: t, rank: r})
	}
	switch {
	case len(pv.parts) == 0:
		pv.class = 0
	case semverPre:
		pv.class = -1
	case !pv.parts[0].num && pv.parts[0].rank < 0:
		pv.class = -1
	default:
		pv.class = 1
	}
	return pv
}

func cmpNumStr(a, b string) int {
	a, b = trimZeros(a), trimZeros(b)
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func cmpPart(a, b part) int {
	switch {
	case a.num && b.num:
		as, bs := a.big, b.big
		if !a.isBig {
			as = strconv.FormatInt(a.n, 10)
		}
		if !b.isBig {
			bs = strconv.FormatInt(b.n, 10)
		}
		return cmpNumStr(as, bs)
	case a.num && !b.num:
		return -1 // semver: numeric identifiers sort before words
	case !a.num && b.num:
		return 1
	}
	if a.rank != b.rank {
		if a.rank < b.rank {
			return -1
		}
		return 1
	}
	return strings.Compare(a.word, b.word)
}

// CompareVersions orders two versions of a package in an ecosystem:
// -1 if a < b, 0 if equal, 1 if a > b.
func CompareVersions(eco, a, b string) int {
	eco = NormalizeEcosystem(eco)
	pa, pb := parseVersion(eco, a), parseVersion(eco, b)
	if pa.epoch != pb.epoch {
		if pa.epoch < pb.epoch {
			return -1
		}
		return 1
	}
	n := len(pa.release)
	if len(pb.release) > n {
		n = len(pb.release)
	}
	for i := 0; i < n; i++ {
		x, y := "0", "0"
		if i < len(pa.release) {
			x = pa.release[i]
		}
		if i < len(pb.release) {
			y = pb.release[i]
		}
		if c := cmpNumStr(x, y); c != 0 {
			return c
		}
	}
	if pa.class != pb.class {
		if pa.class < pb.class {
			return -1
		}
		return 1
	}
	for i := 0; i < len(pa.parts) || i < len(pb.parts); i++ {
		if i >= len(pa.parts) {
			return -1
		}
		if i >= len(pb.parts) {
			return 1
		}
		if c := cmpPart(pa.parts[i], pb.parts[i]); c != 0 {
			return c
		}
	}
	return 0
}

// Constraint is one comparison such as ">= 1.2.0".
type constraint struct {
	op string
	v  string
}

// parseConstraints reads GitHub-style ranges: ">= 1.0.0, < 1.2.3", "< 2.0",
// "= 1.0.1". Conditions separated by commas must all hold.
func parseConstraints(expr string) []constraint {
	var out []constraint
	for _, raw := range strings.Split(expr, ",") {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		op := ""
		for _, o := range []string{">=", "<=", "!=", "==", ">", "<", "="} {
			if strings.HasPrefix(s, o) {
				op = o
				break
			}
		}
		v := strings.TrimSpace(s[len(op):])
		if op == "" || op == "==" {
			op = "="
		}
		out = append(out, constraint{op: op, v: v})
	}
	return out
}

func satisfies(eco, v string, cs []constraint) bool {
	if len(cs) == 0 {
		return false
	}
	for _, c := range cs {
		r := CompareVersions(eco, v, c.v)
		ok := false
		switch c.op {
		case ">=":
			ok = r >= 0
		case ">":
			ok = r > 0
		case "<=":
			ok = r <= 0
		case "<":
			ok = r < 0
		case "=":
			ok = r == 0
		case "!=":
			ok = r != 0
		}
		if !ok {
			return false
		}
	}
	return true
}
