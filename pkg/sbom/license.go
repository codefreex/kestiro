// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sbom

import (
	"encoding/json"
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// Class is how restrictive a licence is.
type Class string

const (
	ClassPermissive      Class = "permissive"
	ClassPublicDomain    Class = "public-domain"
	ClassWeakCopyleft    Class = "weak-copyleft"
	ClassStrongCopyleft  Class = "strong-copyleft"
	ClassNetworkCopyleft Class = "network-copyleft"
	ClassSourceAvailable Class = "source-available"
	ClassProprietary     Class = "proprietary"
	ClassUnknown         Class = "unknown"
)

// ClassText describes a class in plain words.
func ClassText(c Class) string {
	switch c {
	case ClassPermissive:
		return "Permissive"
	case ClassPublicDomain:
		return "Public domain"
	case ClassWeakCopyleft:
		return "Weak copyleft (share changes to the library)"
	case ClassStrongCopyleft:
		return "Strong copyleft (GPL family)"
	case ClassNetworkCopyleft:
		return "Network copyleft (applies to hosted services)"
	case ClassSourceAvailable:
		return "Source-available, not open source"
	case ClassProprietary:
		return "Proprietary"
	}
	return "Unknown"
}

var restrictiveness = map[Class]int{ClassPublicDomain: 0, ClassPermissive: 1, ClassUnknown: 2, ClassWeakCopyleft: 3, ClassSourceAvailable: 4, ClassStrongCopyleft: 5, ClassNetworkCopyleft: 6, ClassProprietary: 7}

var classOf = map[string]Class{
	"MIT": ClassPermissive, "MIT-0": ClassPermissive, "Apache-2.0": ClassPermissive, "BSD-2-Clause": ClassPermissive, "BSD-3-Clause": ClassPermissive,
	"BSD-3-Clause-Clear": ClassPermissive, "ISC": ClassPermissive, "0BSD": ClassPermissive, "Zlib": ClassPermissive, "Python-2.0": ClassPermissive,
	"PSF-2.0": ClassPermissive, "BlueOak-1.0.0": ClassPermissive, "Artistic-2.0": ClassPermissive, "BSL-1.0": ClassPermissive, "X11": ClassPermissive,
	"PostgreSQL": ClassPermissive, "OpenSSL": ClassPermissive, "Ruby": ClassPermissive, "HPND": ClassPermissive, "NCSA": ClassPermissive,
	"Unicode-DFS-2016": ClassPermissive, "Unicode-3.0": ClassPermissive, "W3C": ClassPermissive, "CC-BY-4.0": ClassPermissive, "CC-BY-3.0": ClassPermissive,
	"AFL-3.0": ClassPermissive, "MS-PL": ClassPermissive, "UPL-1.0": ClassPermissive, "WTFPL": ClassPermissive,
	// A font under it may be shipped with any software; only a changed font keeps the licence.
	"OFL-1.1":   ClassPermissive,
	"Unlicense": ClassPublicDomain, "CC0-1.0": ClassPublicDomain,
	"LGPL-2.0-only": ClassWeakCopyleft, "LGPL-2.0-or-later": ClassWeakCopyleft, "LGPL-2.1-only": ClassWeakCopyleft, "LGPL-2.1-or-later": ClassWeakCopyleft,
	"LGPL-3.0-only": ClassWeakCopyleft, "LGPL-3.0-or-later": ClassWeakCopyleft, "MPL-2.0": ClassWeakCopyleft, "MPL-1.1": ClassWeakCopyleft,
	"EPL-1.0": ClassWeakCopyleft, "EPL-2.0": ClassWeakCopyleft, "CDDL-1.0": ClassWeakCopyleft, "CDDL-1.1": ClassWeakCopyleft, "EUPL-1.2": ClassWeakCopyleft,
	"CPL-1.0": ClassWeakCopyleft, "MS-RL": ClassWeakCopyleft, "CC-BY-SA-4.0": ClassWeakCopyleft,
	"GPL-2.0-only": ClassStrongCopyleft, "GPL-2.0-or-later": ClassStrongCopyleft, "GPL-3.0-only": ClassStrongCopyleft, "GPL-3.0-or-later": ClassStrongCopyleft,
	"AGPL-3.0-only": ClassNetworkCopyleft, "AGPL-3.0-or-later": ClassNetworkCopyleft, "SSPL-1.0": ClassNetworkCopyleft, "OSL-3.0": ClassNetworkCopyleft,
	"BUSL-1.1": ClassSourceAvailable, "Elastic-2.0": ClassSourceAvailable, "CC-BY-NC-4.0": ClassSourceAvailable, "CC-BY-NC-SA-4.0": ClassSourceAvailable,
	"Commons-Clause": ClassSourceAvailable, "PolyForm-Noncommercial-1.0.0": ClassSourceAvailable, "PolyForm-Small-Business-1.0.0": ClassSourceAvailable,
	"UNLICENSED": ClassProprietary,
}

var aliases = map[string]string{
	"mit license": "MIT", "the mit license": "MIT", "mit/x11": "MIT", "expat": "MIT",
	"apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache 2": "Apache-2.0", "apache license 2.0": "Apache-2.0", "apache license, version 2.0": "Apache-2.0",
	"apache software license": "Apache-2.0", "apache license version 2.0": "Apache-2.0", "asl 2.0": "Apache-2.0", "apache2": "Apache-2.0", "the apache software license, version 2.0": "Apache-2.0",
	"bsd": "BSD-3-Clause", "new bsd license": "BSD-3-Clause", "bsd license": "BSD-3-Clause", "3-clause bsd license": "BSD-3-Clause", "bsd-3": "BSD-3-Clause",
	"simplified bsd license": "BSD-2-Clause", "bsd-2": "BSD-2-Clause", "freebsd": "BSD-2-Clause",
	"isc license": "ISC", "isc license (iscl)": "ISC",
	"gpl": "GPL-3.0-or-later", "gplv2": "GPL-2.0-only", "gpl-2.0": "GPL-2.0-only", "gpl-2.0+": "GPL-2.0-or-later", "gpl v2": "GPL-2.0-only", "gpl2": "GPL-2.0-only",
	"gplv3": "GPL-3.0-only", "gpl-3.0": "GPL-3.0-only", "gpl-3.0+": "GPL-3.0-or-later", "gpl v3": "GPL-3.0-only", "gpl3": "GPL-3.0-only",
	"gnu general public license v2 (gplv2)": "GPL-2.0-only", "gnu general public license v3 (gplv3)": "GPL-3.0-only", "gnu gpl v3": "GPL-3.0-only",
	"gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later", "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
	"lgpl": "LGPL-2.1-or-later", "lgpl-2.1": "LGPL-2.1-only", "lgpl-3.0": "LGPL-3.0-only", "lgplv3": "LGPL-3.0-only", "lgplv2.1": "LGPL-2.1-only", "lgpl-2.1+": "LGPL-2.1-or-later",
	"gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only", "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.0-or-later",
	"gnu library or lesser general public license (lgpl)": "LGPL-2.1-or-later",
	"agpl": "AGPL-3.0-or-later", "agpl-3.0": "AGPL-3.0-only", "agplv3": "AGPL-3.0-only", "agpl-3.0+": "AGPL-3.0-or-later", "gnu affero general public license v3": "AGPL-3.0-only",
	"gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
	"mpl 2.0": "MPL-2.0", "mpl-2": "MPL-2.0", "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0", "mozilla public license 2.0": "MPL-2.0",
	"python software foundation license": "PSF-2.0", "psf": "PSF-2.0", "psfl": "PSF-2.0",
	"public domain": "Unlicense", "the unlicense": "Unlicense", "unlicense": "Unlicense", "cc0": "CC0-1.0", "cc0 1.0 universal": "CC0-1.0",
	"zlib license": "Zlib", "zlib/libpng": "Zlib", "boost software license 1.0": "BSL-1.0", "boost": "BSL-1.0",
	"eclipse public license 2.0": "EPL-2.0", "eclipse public license - v 2.0": "EPL-2.0", "eclipse public license 1.0": "EPL-1.0", "epl-2": "EPL-2.0",
	"sspl": "SSPL-1.0", "server side public license": "SSPL-1.0", "busl-1.1": "BUSL-1.1", "business source license 1.1": "BUSL-1.1",
	"elastic license 2.0": "Elastic-2.0", "elv2": "Elastic-2.0", "unlicensed": "UNLICENSED", "proprietary": "UNLICENSED", "commercial": "UNLICENSED",
	"artistic-2": "Artistic-2.0", "wtfpl": "WTFPL", "sil open font license 1.1": "OFL-1.1", "sil open font license 1.1 (ofl-1.1)": "OFL-1.1", "0bsd": "0BSD", "blueoak-1.0.0": "BlueOak-1.0.0",
}

var spdxCanon = func() map[string]string {
	m := map[string]string{}
	for id := range classOf {
		m[strings.ToLower(id)] = id
	}
	for _, id := range []string{"GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "AGPL-3.0", "LGPL-2.0"} {
		m[strings.ToLower(id)] = id + "-only"
	}
	return m
}()

// NormalizeLicense maps common licence names to SPDX identifiers.
func NormalizeLicense(s string) string {
	t := strings.TrimSpace(strings.Trim(strings.TrimSpace(s), "()"))
	if t == "" {
		return ""
	}
	l := strings.ToLower(t)
	if id, ok := spdxCanon[l]; ok {
		return id
	}
	if id, ok := aliases[l]; ok {
		return id
	}
	l = strings.TrimPrefix(l, "license :: osi approved :: ")
	l = strings.TrimPrefix(l, "license :: ")
	if id, ok := aliases[l]; ok {
		return id
	}
	if strings.HasSuffix(l, "+") {
		if id, ok := spdxCanon[strings.TrimSuffix(l, "+")]; ok {
			return strings.TrimSuffix(id, "-only") + "-or-later"
		}
	}
	return t
}

// IsSPDXID reports whether id is a licence identifier this package knows.
func IsSPDXID(id string) bool {
	_, ok := classOf[id]
	return ok && id != "UNLICENSED" && id != "Commons-Clause"
}

var exprSplit = regexp.MustCompile(`\s+(?:OR|or|/)\s+|\s*/\s*`)

// Classify returns the class of a licence or SPDX expression. With OR the
// least restrictive choice counts; with AND the most restrictive.
func Classify(expr string) Class {
	expr = strings.TrimSpace(expr)
	if expr == "" || strings.EqualFold(expr, "NOASSERTION") || strings.EqualFold(expr, "UNKNOWN") {
		return ClassUnknown
	}
	if strings.Contains(strings.ToLower(expr), "see license in") {
		return ClassUnknown
	}
	if strings.Contains(expr, " AND ") {
		worst := ClassPublicDomain
		for _, p := range strings.Split(expr, " AND ") {
			if c := Classify(p); restrictiveness[c] > restrictiveness[worst] {
				worst = c
			}
		}
		return worst
	}
	if strings.Contains(expr, " OR ") || strings.Contains(expr, " or ") || (strings.Contains(expr, "/") && !strings.Contains(strings.ToLower(expr), "zlib/libpng") && !strings.Contains(strings.ToLower(expr), "mit/x11")) {
		best := ClassProprietary
		for _, p := range exprSplit.Split(expr, -1) {
			if c := Classify(p); restrictiveness[c] < restrictiveness[best] {
				best = c
			}
		}
		return best
	}
	base := expr
	if i := strings.Index(base, " WITH "); i > 0 {
		base = base[:i] // exceptions (for example Classpath) only relax terms
	}
	id := NormalizeLicense(base)
	if c, ok := classOf[id]; ok {
		return c
	}
	l := strings.ToLower(base)
	switch {
	case strings.Contains(l, "affero"):
		return ClassNetworkCopyleft
	case strings.Contains(l, "lesser") || strings.Contains(l, "lgpl"):
		return ClassWeakCopyleft
	case strings.Contains(l, "gpl") || strings.Contains(l, "general public license"):
		return ClassStrongCopyleft
	case strings.Contains(l, "mit") && !strings.Contains(l, "commit"), strings.Contains(l, "bsd"), strings.Contains(l, "apache"):
		return ClassPermissive
	}
	return ClassUnknown
}

// ClassifyText guesses the SPDX identifier of a licence file.
func ClassifyText(text string) string {
	t := strings.ToLower(strings.Join(strings.FieldsFunc(text, func(r rune) bool { return unicode.IsSpace(r) }), " "))
	if len(t) > 20000 {
		t = t[:20000]
	}
	has := func(s ...string) bool {
		for _, x := range s {
			if !strings.Contains(t, x) {
				return false
			}
		}
		return true
	}
	switch {
	case has("gnu affero general public license"):
		return "AGPL-3.0-only"
	case has("gnu lesser general public license", "version 3"):
		return "LGPL-3.0-only"
	case has("gnu lesser general public license") || has("gnu library general public license"):
		return "LGPL-2.1-only"
	case has("gnu general public license", "version 3"):
		return "GPL-3.0-only"
	case has("gnu general public license", "version 2"):
		return "GPL-2.0-only"
	case has("server side public license"):
		return "SSPL-1.0"
	case has("business source license"):
		return "BUSL-1.1"
	case has("elastic license 2.0") || has("elastic license", "version 2.0"):
		return "Elastic-2.0"
	case has("mozilla public license", "2.0"):
		return "MPL-2.0"
	case has("apache license", "version 2.0"):
		return "Apache-2.0"
	case has("permission is hereby granted, free of charge"):
		return "MIT"
	case has("redistribution and use in source and binary forms", "neither the name"):
		return "BSD-3-Clause"
	case has("redistribution and use in source and binary forms"):
		return "BSD-2-Clause"
	case has("permission to use, copy, modify, and/or distribute this software for any purpose"):
		return "ISC"
	case has("this is free and unencumbered software released into the public domain"):
		return "Unlicense"
	case has("cc0 1.0 universal"):
		return "CC0-1.0"
	case has("eclipse public license", "2.0"):
		return "EPL-2.0"
	case has("boost software license"):
		return "BSL-1.0"
	}
	return ""
}

// LocalCaches says where installed packages can be read for licences.
type LocalCaches struct {
	Root     string // project folder (node_modules, vendor, virtualenvs)
	GoModDir string
	CargoDir string
	NuGetDir string
	M2Dir    string
}

// DefaultCaches fills cache folders from the environment.
func DefaultCaches(root string) LocalCaches {
	home, _ := os.UserHomeDir()
	c := LocalCaches{Root: root}
	c.GoModDir = os.Getenv("GOMODCACHE")
	if c.GoModDir == "" {
		gp := os.Getenv("GOPATH")
		if gp == "" && home != "" {
			gp = filepath.Join(home, "go")
		}
		if gp != "" {
			c.GoModDir = filepath.Join(filepath.SplitList(gp)[0], "pkg", "mod")
		}
	}
	if ch := os.Getenv("CARGO_HOME"); ch != "" {
		c.CargoDir = ch
	} else if home != "" {
		c.CargoDir = filepath.Join(home, ".cargo")
	}
	if nd := os.Getenv("NUGET_PACKAGES"); nd != "" {
		c.NuGetDir = nd
	} else if home != "" {
		c.NuGetDir = filepath.Join(home, ".nuget", "packages")
	}
	if home != "" {
		c.M2Dir = filepath.Join(home, ".m2", "repository")
	}
	return c
}

// Resolve fills missing licences from installed package metadata. It only
// reads local files and never uses the network.
func Resolve(pkgs []deps.Package, c LocalCaches) int {
	found := 0
	var pyDirs []string
	if c.Root != "" {
		for _, venv := range []string{".venv", "venv", "env", ".env"} {
			for _, pat := range []string{filepath.Join(c.Root, venv, "lib", "python*", "site-packages"), filepath.Join(c.Root, venv, "Lib", "site-packages")} {
				m, _ := filepath.Glob(pat)
				pyDirs = append(pyDirs, m...)
			}
		}
	}
	var composerInstalled map[string]string
	for i := range pkgs {
		p := &pkgs[i]
		if p.License != "" {
			continue
		}
		var lic string
		switch p.Ecosystem {
		case deps.NPM:
			lic = npmLicense(filepath.Join(c.Root, "node_modules", filepath.FromSlash(p.Name), "package.json"))
		case deps.Go:
			if c.GoModDir != "" && p.Name != "stdlib" {
				lic = licenseFileIn(filepath.Join(c.GoModDir, escapeModPath(p.Name)+"@v"+p.Version))
			} else if p.Name == "stdlib" {
				lic = "BSD-3-Clause"
			}
		case deps.Crates:
			if c.CargoDir != "" {
				m, _ := filepath.Glob(filepath.Join(c.CargoDir, "registry", "src", "*", p.Name+"-"+p.Version, "Cargo.toml"))
				for _, f := range m {
					if l := tomlLicense(f); l != "" {
						lic = l
						break
					}
				}
			}
		case deps.PyPI:
			for _, d := range pyDirs {
				if l := pyLicense(d, p.Name, p.Version); l != "" {
					lic = l
					break
				}
			}
		case deps.NuGet:
			if c.NuGetDir != "" {
				low := strings.ToLower(p.Name)
				lic = nuspecLicense(filepath.Join(c.NuGetDir, low, strings.ToLower(p.Version), low+".nuspec"))
			}
		case deps.Maven:
			if c.M2Dir != "" {
				g, a, _ := strings.Cut(p.Name, ":")
				lic = pomLicense(filepath.Join(c.M2Dir, filepath.FromSlash(strings.ReplaceAll(g, ".", "/")), a, p.Version, a+"-"+p.Version+".pom"))
			}
		case deps.Packagist:
			if composerInstalled == nil {
				composerInstalled = composerLicenses(filepath.Join(c.Root, "vendor", "composer", "installed.json"))
			}
			lic = composerInstalled[strings.ToLower(p.Name)]
		}
		if lic != "" {
			p.License = lic
			found++
		}
	}
	return found
}

func readSmall(p string) []byte {
	fi, err := os.Stat(p)
	if err != nil || fi.Size() > 4<<20 {
		return nil
	}
	b, _ := os.ReadFile(p)
	return b
}

func npmLicense(p string) string {
	b := readSmall(p)
	if b == nil {
		return ""
	}
	var pj struct {
		License  json.RawMessage `json:"license"`
		Licenses []struct {
			Type string `json:"type"`
		} `json:"licenses"`
	}
	if json.Unmarshal(b, &pj) != nil {
		return ""
	}
	var s string
	if json.Unmarshal(pj.License, &s) == nil && s != "" {
		return s
	}
	var o struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(pj.License, &o) == nil && o.Type != "" {
		return o.Type
	}
	var types []string
	for _, l := range pj.Licenses {
		types = append(types, l.Type)
	}
	return strings.Join(types, " OR ")
}

// escapeModPath applies the Go module cache case encoding.
func escapeModPath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if unicode.IsUpper(r) {
			b.WriteByte('!')
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(r)
		}
	}
	return filepath.FromSlash(b.String())
}

func licenseFileIn(dir string) string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var names []string
	for _, e := range ents {
		n := strings.ToUpper(e.Name())
		if !e.IsDir() && (strings.HasPrefix(n, "LICENSE") || strings.HasPrefix(n, "LICENCE") || strings.HasPrefix(n, "COPYING")) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		if id := ClassifyText(string(readSmall(filepath.Join(dir, n)))); id != "" {
			return id
		}
	}
	return ""
}

var tomlLicenseRe = regexp.MustCompile(`(?m)^\s*license\s*=\s*"([^"]+)"`)

func tomlLicense(p string) string {
	if m := tomlLicenseRe.FindSubmatch(readSmall(p)); m != nil {
		return strings.ReplaceAll(string(m[1]), "/", " OR ")
	}
	return ""
}

func pyLicense(site, name, version string) string {
	norm := strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToLower(name))
	ents, err := os.ReadDir(site)
	if err != nil {
		return ""
	}
	for _, e := range ents {
		n := strings.ToLower(e.Name())
		if !strings.HasSuffix(n, ".dist-info") {
			continue
		}
		base := strings.TrimSuffix(n, ".dist-info")
		if !strings.HasPrefix(strings.NewReplacer("-", "_", ".", "_").Replace(base), norm+"_") {
			continue
		}
		meta := string(readSmall(filepath.Join(site, e.Name(), "METADATA")))
		var classifiers []string
		for _, l := range strings.Split(meta, "\n") {
			l = strings.TrimRight(l, "\r")
			if l == "" {
				break // end of headers
			}
			switch {
			case strings.HasPrefix(l, "License-Expression:"):
				return strings.TrimSpace(strings.TrimPrefix(l, "License-Expression:"))
			case strings.HasPrefix(l, "Classifier: License ::"):
				classifiers = append(classifiers, NormalizeLicense(strings.TrimPrefix(l, "Classifier: ")))
			case strings.HasPrefix(l, "License:"):
				v := strings.TrimSpace(strings.TrimPrefix(l, "License:"))
				if len(v) < 60 && v != "UNKNOWN" {
					if len(classifiers) == 0 {
						classifiers = append(classifiers, NormalizeLicense(v))
					}
				}
			}
		}
		if len(classifiers) > 0 {
			return strings.Join(classifiers, " OR ")
		}
	}
	return ""
}

func nuspecLicense(p string) string {
	b := readSmall(p)
	if b == nil {
		return ""
	}
	var doc struct {
		Metadata struct {
			License struct {
				Type  string `xml:"type,attr"`
				Value string `xml:",chardata"`
			} `xml:"license"`
		} `xml:"metadata"`
	}
	if xml.Unmarshal(b, &doc) != nil {
		return ""
	}
	if doc.Metadata.License.Type == "expression" {
		return strings.TrimSpace(doc.Metadata.License.Value)
	}
	return ""
}

func pomLicense(p string) string {
	b := readSmall(p)
	if b == nil {
		return ""
	}
	var doc struct {
		Licenses []struct {
			Name string `xml:"name"`
		} `xml:"licenses>license"`
	}
	if xml.Unmarshal(b, &doc) != nil {
		return ""
	}
	var out []string
	for _, l := range doc.Licenses {
		out = append(out, NormalizeLicense(l.Name))
	}
	return strings.Join(out, " OR ")
}

func composerLicenses(p string) map[string]string {
	out := map[string]string{}
	b := readSmall(p)
	if b == nil {
		return out
	}
	type pkg struct {
		Name    string   `json:"name"`
		License []string `json:"license"`
	}
	var wrapped struct {
		Packages []pkg `json:"packages"`
	}
	var list []pkg
	if json.Unmarshal(b, &wrapped) == nil && len(wrapped.Packages) > 0 {
		list = wrapped.Packages
	} else {
		_ = json.Unmarshal(b, &list)
	}
	for _, p := range list {
		out[strings.ToLower(p.Name)] = strings.Join(p.License, " OR ")
	}
	return out
}

// ProjectLicense detects the project's own licence and whether it is
// proprietary (no open-source licence, "UNLICENSED", or a private package).
func ProjectLicense(fsys fs.FS) (string, bool) {
	if b, err := fs.ReadFile(fsys, "package.json"); err == nil {
		var pj struct {
			License json.RawMessage `json:"license"`
			Private bool            `json:"private"`
		}
		if json.Unmarshal(b, &pj) == nil {
			var s string
			_ = json.Unmarshal(pj.License, &s)
			if s != "" {
				id := NormalizeLicense(s)
				return id, Classify(id) == ClassProprietary
			}
		}
	}
	for _, name := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md", "COPYING"} {
		if b, err := fs.ReadFile(fsys, name); err == nil {
			if id := ClassifyText(string(b)); id != "" {
				return id, false
			}
			return "UNLICENSED", true
		}
	}
	for _, f := range []struct{ name, re string }{
		{"pyproject.toml", `(?m)^\s*license\s*=\s*(?:\{\s*text\s*=\s*)?"([^"]+)"`},
		{"Cargo.toml", `(?m)^\s*license\s*=\s*"([^"]+)"`},
		{"composer.json", `"license"\s*:\s*"([^"]+)"`},
	} {
		if b, err := fs.ReadFile(fsys, f.name); err == nil {
			if m := regexp.MustCompile(f.re).FindSubmatch(b); m != nil {
				id := NormalizeLicense(string(m[1]))
				return id, Classify(id) == ClassProprietary
			}
		}
	}
	return "", true
}

// Issue is a dependency licence that conflicts with the project policy.
type Issue struct {
	Package  deps.Package  `json:"package"`
	License  string        `json:"license"`
	Class    Class         `json:"class"`
	Severity core.Severity `json:"severity"`
	Message  string        `json:"message"`
}

// Policy decides how licence classes are judged.
type Policy string

const (
	PolicyAuto        Policy = "auto"
	PolicyProprietary Policy = "proprietary"
	PolicyOpenSource  Policy = "open-source"
)

// ParsePolicy reads --policy.
func ParsePolicy(s string) (Policy, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return PolicyAuto, true
	case "proprietary", "closed", "commercial":
		return PolicyProprietary, true
	case "open-source", "opensource", "oss":
		return PolicyOpenSource, true
	}
	return "", false
}

// Check judges dependency licences. For a proprietary project GPL, AGPL and
// SSPL are flagged as high; for an open-source project copyleft is flagged
// when it would change the project's own terms.
func Check(pkgs []deps.Package, projectLicense string, proprietary bool) []Issue {
	var out []Issue
	projClass := Classify(projectLicense)
	seen := map[string]bool{}
	for _, p := range pkgs {
		if p.Version == "" || seen[p.Key()] {
			continue
		}
		seen[p.Key()] = true
		c := Classify(p.License)
		var sev core.Severity
		var msg string
		switch {
		case proprietary && c == ClassNetworkCopyleft:
			sev, msg = core.SevHigh, "Network copyleft: if your service uses this, you may have to publish your own source code to its users. Not suitable for a proprietary product without legal review."
		case proprietary && c == ClassStrongCopyleft:
			sev, msg = core.SevHigh, "GPL: distributing software that includes this can require releasing your source code under the GPL. Not suitable for a proprietary product without legal review."
		case c == ClassSourceAvailable:
			sev, msg = core.SevMedium, "Source-available licence with use restrictions (for example no competing hosted service or no commercial use). Check the terms fit how you use it."
		case proprietary && c == ClassWeakCopyleft:
			sev, msg = core.SevLow, "Weak copyleft: allowed in proprietary software when used as a separate library; changes to the library itself must be shared."
		case !proprietary && (c == ClassStrongCopyleft || c == ClassNetworkCopyleft) && restrictiveness[projClass] < restrictiveness[c]:
			sev, msg = core.SevMedium, "This copyleft licence is stronger than the project's own ("+projectLicense+"); distributing them together puts the combined work under its terms."
		case c == ClassProprietary:
			sev, msg = core.SevMedium, "The package says it is not licensed for reuse (UNLICENSED or proprietary). Make sure you have the right to use it."
		case c == ClassUnknown && p.Direct && !p.Dev:
			sev, msg = core.SevInfo, "No licence could be found for this direct dependency. Check it before shipping."
		default:
			continue
		}
		if p.Dev && sev.Rank() > core.SevLow.Rank() {
			sev = core.SevLow
			msg += " It is only a development dependency, so it is usually not shipped."
		}
		out = append(out, Issue{Package: p, License: p.License, Class: c, Severity: sev, Message: msg})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity.Rank() > out[j].Severity.Rank() })
	return out
}
