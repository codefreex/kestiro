// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Ecosystems (OSV names).
const (
	NPM       = "npm"
	PyPI      = "PyPI"
	Go        = "Go"
	Maven     = "Maven"
	Crates    = "crates.io"
	Packagist = "Packagist"
)

// ParseEcosystem accepts npm, pypi, go, maven, crates.io or packagist.
func ParseEcosystem(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "npm", "node", "js", "javascript":
		return NPM, nil
	case "pypi", "pip", "python", "py":
		return PyPI, nil
	case "go", "golang", "gomod":
		return Go, nil
	case "maven", "java", "gradle":
		return Maven, nil
	case "crates.io", "crates", "cargo", "rust":
		return Crates, nil
	case "packagist", "composer", "php":
		return Packagist, nil
	}
	return "", fmt.Errorf("unknown package ecosystem %q (use npm, pypi, go, maven, crates.io or packagist)", s)
}

var reNonAlnum = regexp.MustCompile(`[-_.]+`)

// NormalizeName gives the comparable form of a package name: lower case for
// npm, and PEP 503 normalisation for PyPI.
func NormalizeName(eco, name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if eco == PyPI || eco == Packagist {
		n = reNonAlnum.ReplaceAllString(n, "-")
	}
	return n
}

// ---------------------------------------------------------------------------
// Semantic versions (npm)

type semver struct {
	nums [3]int64
	pre  []string
}

var reSemver = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

func parseSemver(s string) (semver, bool) {
	m := reSemver.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return semver{}, false
	}
	var v semver
	for i := 0; i < 3; i++ {
		n, err := strconv.ParseInt(m[i+1], 10, 64)
		if err != nil {
			return semver{}, false
		}
		v.nums[i] = n
	}
	if m[4] != "" {
		v.pre = strings.Split(m[4], ".")
	}
	return v, true
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func compareSemver(a, b semver) int {
	for i := 0; i < 3; i++ {
		if c := cmpInt(a.nums[i], b.nums[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		x, ex := strconv.ParseInt(a.pre[i], 10, 64)
		y, ey := strconv.ParseInt(b.pre[i], 10, 64)
		switch {
		case ex == nil && ey == nil:
			if c := cmpInt(x, y); c != 0 {
				return c
			}
		case ex == nil:
			return -1
		case ey == nil:
			return 1
		default:
			if c := strings.Compare(a.pre[i], b.pre[i]); c != 0 {
				return c
			}
		}
	}
	return cmpInt(int64(len(a.pre)), int64(len(b.pre)))
}

// IsPrerelease reports whether a version is a pre-release.
func IsPrerelease(eco, v string) bool {
	if eco == PyPI {
		p, ok := parsePEP440(v)
		return ok && (p.pre != math.MaxInt64 || p.dev != math.MaxInt64)
	}
	s, ok := parseSemver(v)
	return ok && len(s.pre) > 0
}

// ---------------------------------------------------------------------------
// PEP 440 versions (PyPI)

type pep440 struct {
	epoch   int64
	release []int64
	pre     int64 // phase*1e9+n; MaxInt64 when absent; MinInt64 for dev-only releases
	post    int64 // MinInt64 when absent
	dev     int64 // MaxInt64 when absent
}

var rePEP440 = regexp.MustCompile(`(?i)^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|rc|c|pre|preview)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?\s*$`)

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func parsePEP440(s string) (pep440, bool) {
	m := rePEP440.FindStringSubmatch(s)
	if m == nil {
		return pep440{}, false
	}
	v := pep440{epoch: atoi64(m[1]), pre: math.MaxInt64, post: math.MinInt64, dev: math.MaxInt64}
	for _, p := range strings.Split(m[2], ".") {
		v.release = append(v.release, atoi64(p))
	}
	for len(v.release) > 1 && v.release[len(v.release)-1] == 0 {
		v.release = v.release[:len(v.release)-1]
	}
	if m[3] != "" {
		phase := int64(0)
		switch strings.ToLower(m[3]) {
		case "b", "beta":
			phase = 1
		case "rc", "c", "pre", "preview":
			phase = 2
		}
		v.pre = phase*1_000_000_000 + atoi64(m[4])
	}
	if m[5] != "" {
		v.post = atoi64(m[5])
	} else if m[6] != "" {
		v.post = atoi64(m[7])
	}
	if m[8] != "" {
		v.dev = atoi64(m[9])
		if m[3] == "" && m[5] == "" && m[6] == "" {
			v.pre = math.MinInt64 // 1.0.dev1 sorts before 1.0a1
		}
	}
	return v, true
}

func comparePEP440(a, b pep440) int {
	if c := cmpInt(a.epoch, b.epoch); c != 0 {
		return c
	}
	for i := 0; i < len(a.release) || i < len(b.release); i++ {
		var x, y int64
		if i < len(a.release) {
			x = a.release[i]
		}
		if i < len(b.release) {
			y = b.release[i]
		}
		if c := cmpInt(x, y); c != 0 {
			return c
		}
	}
	if c := cmpInt(a.pre, b.pre); c != 0 {
		return c
	}
	if c := cmpInt(a.post, b.post); c != 0 {
		return c
	}
	return cmpInt(a.dev, b.dev)
}

// Compare orders two versions of an ecosystem. ok is false when either
// version cannot be read.
func Compare(eco, a, b string) (int, bool) {
	if eco == PyPI {
		x, ok1 := parsePEP440(a)
		y, ok2 := parsePEP440(b)
		if !ok1 || !ok2 {
			return 0, false
		}
		return comparePEP440(x, y), true
	}
	x, ok1 := parseSemver(a)
	y, ok2 := parseSemver(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	return compareSemver(x, y), true
}

// SameVersion compares versions for equality, using normalisation for PyPI.
func SameVersion(eco, a, b string) bool {
	if a == b {
		return true
	}
	c, ok := Compare(eco, a, b)
	return ok && c == 0
}
