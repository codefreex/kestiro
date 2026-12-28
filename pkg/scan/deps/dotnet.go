// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	pkgItemRe    = regexp.MustCompile(`(?is)<(?:Global)?Package(Reference|Version)\b([^>]*?)(?:/>|>(.*?)</(?:Global)?Package(?:Reference|Version)\s*>)`)
	xmlAttrRe    = regexp.MustCompile(`(?i)\b([a-z]+)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	xmlChildRe   = regexp.MustCompile(`(?is)<(Version|VersionOverride|PrivateAssets)>\s*([^<]*?)\s*<`)
	xmlCommentRe = regexp.MustCompile(`(?s)<!--.*?-->`)
	// NuGet takes the lowest version that is allowed, so "1.2.3" is 1.2.3.
	nugetExactRe = regexp.MustCompile(`^(?:\[\s*)?(\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.\-]+)?)(?:\s*\])?$`)
	msbuildRe    = regexp.MustCompile(`\$\(([\w.\-]+)\)`)
)

// xmlCode blanks the comments and keeps the lines.
func xmlCode(text string) string {
	return xmlCommentRe.ReplaceAllStringFunc(text, func(c string) string { return strings.Repeat("\n", strings.Count(c, "\n")) })
}

// msbuildFile is what a file that many projects share says.
type msbuildFile struct {
	props    map[string]string
	versions map[string]bool // names, in lower case, with a central version
}

var msbuildPropRe = regexp.MustCompile(`<([\w.\-]+)(?:\s[^>]*)?>\s*([^<]*?)\s*</`)

// msbuildProps reads the properties. One with two different values is empty:
// which one counts depends on a condition.
func msbuildProps(code string) map[string]string {
	out, two := map[string]string{}, map[string]bool{}
	for _, m := range msbuildPropRe.FindAllStringSubmatch(code, -1) {
		if old, ok := out[m[1]]; ok && old != m[2] {
			two[m[1]] = true
		}
		out[m[1]] = m[2]
	}
	for n, v := range out {
		if two[n] {
			out[n] = ""
		} else if v == "" {
			delete(out, n)
		}
	}
	return out
}

// msbuildAt reads a shared file once.
func (r *reader) msbuildAt(file string) *msbuildFile {
	m := r.msbuild[file]
	if m == nil {
		code := xmlCode(r.file(file))
		m = &msbuildFile{props: msbuildProps(code), versions: map[string]bool{}}
		for _, g := range pkgItemRe.FindAllStringSubmatch(code, -1) {
			if strings.EqualFold(g[1], "Version") {
				m.versions[strings.ToLower(xmlAttrs(g[2], "")["include"])] = true
			}
		}
		r.msbuild[file] = m
	}
	return m
}

// wellFormed reports where an XML file is broken, for example cut off.
func wellFormed(text string) error {
	for d := xmlDecoder(text); ; {
		if _, err := d.Token(); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
}

var packagesConfigRe = regexp.MustCompile(`(?i)<package\s([^>]*)>`)

// packagesConfig reads the package list of an older .NET project.
func packagesConfig(text string) []Declared {
	text = xmlCode(text)
	var out []Declared
	line, at := 1, 0
	for _, m := range packagesConfigRe.FindAllStringSubmatchIndex(text, -1) {
		line, at = line+strings.Count(text[at:m[0]], "\n"), m[0]
		a := xmlAttrs(text[m[2]:m[3]], "")
		out = append(out, Declared{Ecosystem: NuGet, Name: a["id"], Version: exactly(nugetExactRe, a["version"]), Line: line, Dev: strings.EqualFold(a["developmentdependency"], "true")})
	}
	return out
}

// dotnetDeclared reads the packages of a project file or of the central
// Directory.Packages.props. A project that leaves the version to the central
// file is not listed here a second time.
func (r *reader) dotnetDeclared(dir, text string) []Declared {
	text = xmlCode(text)
	own := msbuildProps(text)
	central, build := r.msbuildAt(r.nearest(dir, "Directory.Packages.props")), r.msbuildAt(r.nearest(dir, "Directory.Build.props"))
	value := func(name string) string {
		for _, props := range []map[string]string{own, central.props, build.props} {
			if v, ok := props[name]; ok {
				return v
			}
		}
		return ""
	}
	var out []Declared
	line, at := 1, 0
	for _, m := range pkgItemRe.FindAllStringSubmatchIndex(text, -1) {
		line, at = line+strings.Count(text[at:m[0]], "\n"), m[0]
		inside := ""
		if m[6] >= 0 {
			inside = text[m[6]:m[7]]
		}
		a := xmlAttrs(text[m[4]:m[5]], inside)
		name := a["include"]
		if name == "" {
			name = a["update"]
		}
		if name == "" || strings.Contains(name, "$(") {
			continue
		}
		v := a["versionoverride"]
		if v == "" {
			v = a["version"]
		}
		d := Declared{Ecosystem: NuGet, Name: name, Line: line, Dev: strings.EqualFold(a["privateassets"], "all"), Central: v == "" && central.versions[strings.ToLower(name)]}
		d.Version = exactly(nugetExactRe, fillIn(msbuildRe, v, func(x string) string { return value(x[2 : len(x)-1]) }))
		out = append(out, d)
	}
	return out
}

func xmlAttrs(tag, inside string) map[string]string {
	out := map[string]string{}
	for _, m := range xmlAttrRe.FindAllStringSubmatch(tag, -1) {
		out[strings.ToLower(m[1])] = strings.TrimSpace(m[2] + m[3])
	}
	for _, m := range xmlChildRe.FindAllStringSubmatch(inside, -1) {
		out[strings.ToLower(m[1])] = m[2]
	}
	return out
}

// pomFile is a pom.xml with what its children take from it.
type pomFile struct {
	pomDoc
	err            error
	props, managed map[string]string
}

func newPom(text string) *pomFile {
	f := &pomFile{props: map[string]string{}, managed: map[string]string{}}
	if f.pomDoc, f.err = readPom(text); f.err != nil {
		return f
	}
	if f.Version == "" {
		f.Version = f.Parent.Version
	}
	if f.Group == "" {
		f.Group = f.Parent.Group
	}
	for k, v := range map[string]string{"project.version": f.Version, "project.groupId": f.Group, "project.parent.version": f.Parent.Version} {
		keep(f.props, k, v)
	}
	for _, e := range f.Properties.Entries {
		keep(f.props, e.XMLName.Local, strings.TrimSpace(e.Value))
	}
	for _, d := range append(slices.Clone(f.Management.Dependency), f.Profiles.Managed...) {
		keep(f.managed, d.Group+":"+d.Artifact, strings.TrimSpace(d.Version))
	}
	return f
}

// parents lists a pom.xml and its parents in the same project. Each parent is
// read once for all of its children.
func (r *reader) parents(file string, own *pomFile) []*pomFile {
	out := []*pomFile{own}
	for i := 0; i < 10 && own.Parent.Artifact != ""; i++ {
		rel := "../pom.xml"
		if own.Parent.Path != nil {
			rel = strings.TrimSpace(*own.Parent.Path)
		}
		if !strings.HasSuffix(rel, ".xml") {
			rel = path.Join(rel, "pom.xml")
		}
		file = path.Join(path.Dir(file), rel)
		up := r.poms[file]
		if up == nil {
			up = newPom(r.file(file))
			r.poms[file] = up
		}
		if up.err != nil || up.Artifact != own.Parent.Artifact {
			break // it comes from a repository
		}
		own = up
		out = append(out, own)
	}
	return out
}

// pom reads a pom.xml. A version may stand in its dependencyManagement or in
// a parent pom.xml of the same project; open lists the packages without one.
func (r *reader) pom(file, text string) (pkgs []Package, open []string, err error) {
	doc := newPom(text)
	if doc.err != nil {
		return nil, nil, doc.err
	}
	chain := r.parents(file, doc)
	prop := func(name string) string {
		for _, f := range chain {
			if v := f.props[name]; v != "" {
				return v
			}
		}
		return ""
	}
	managed := func(name string) string {
		for _, f := range chain {
			if v := f.managed[name]; v != "" {
				return v
			}
		}
		return ""
	}
	// fill leaves a text as it is when it gets too long.
	fill := func(text string) string {
		s := text
		if len(s) > maxValue {
			return strings.TrimSpace(s)
		}
		for i := 0; i < 5 && strings.Contains(s, "${"); i++ {
			size := len(s)
			s = pomVarRe.ReplaceAllStringFunc(s, func(v string) string {
				x := prop(v[2 : len(v)-1])
				if size += len(x); x == "" || size > maxValue {
					return v
				}
				return x
			})
			if size > maxValue {
				return strings.TrimSpace(text)
			}
		}
		return strings.TrimSpace(s)
	}
	lf := newLineFinder(text)
	for _, d := range append(slices.Clone(doc.Dependencies.Dependency), doc.Profiles.Dependency...) {
		group, artifact, v := fill(d.Group), fill(d.Artifact), strings.TrimSpace(d.Version)
		if group == "" || artifact == "" {
			continue
		}
		if v == "" {
			if v = managed(d.Group + ":" + d.Artifact); v == "" {
				v = managed(group + ":" + artifact)
			}
		}
		v = fill(v)
		if len(v) > 2 && v[0] == '[' && v[len(v)-1] == ']' {
			v = strings.TrimSpace(v[1 : len(v)-1]) // [1.2] is exactly 1.2
		}
		if v = mavenExact(v); v == "" || strings.Contains(group+artifact, "${") {
			open = append(open, group+":"+artifact)
			continue
		}
		pkgs = append(pkgs, Package{Ecosystem: Maven, Name: group + ":" + artifact, Version: v, File: file, Line: lf.find("<artifactId>" + d.Artifact + "</artifactId>"), Direct: true, Dev: d.Scope == "test"})
	}
	return pkgs, open, nil
}

var pomVarRe = regexp.MustCompile(`\$\{[^{}]*\}`)

func keep(m map[string]string, k, v string) {
	if _, ok := m[k]; !ok && v != "" {
		m[k] = v
	}
}
