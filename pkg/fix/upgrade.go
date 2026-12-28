// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/verify"
)

// Upgrade is a dependency upgrade candidate (FIX-007).
type Upgrade struct {
	Ecosystem deps.Ecosystem `json:"ecosystem"`
	// Manager is the tool that writes the lock file, for example "pnpm".
	Manager string `json:"manager,omitempty"`
	Name    string `json:"name"`
	From    string `json:"from"`
	To      string `json:"to"`
	// Direct is true when the project names the package itself.
	Direct bool `json:"direct"`
	// Breaking is true for a major version jump (or a minor jump below 1.0),
	// and when the package's release notes name a breaking change.
	Breaking bool   `json:"breaking"`
	Edits    []Edit `json:"-"`
	// Refresh regenerates lock files in isolation (with registry access),
	// starting in the folder Dir; Files are read back from it.
	Refresh string   `json:"refresh,omitempty"`
	Dir     string   `json:"-"`
	Files   []string `json:"-"`
	// Pins are manifests that ask for exactly the new version. The package
	// manager reads them first, so that the lock file gets the smallest safe
	// version and not the newest one that the project's range accepts.
	Pins map[string]string `json:"-"`
	// Moved are the other packages that the new lock file changes.
	Moved []Move `json:"moved,omitempty"`
	// AlsoFixes are the other findings that this version closes.
	AlsoFixes []string `json:"also_fixes,omitempty"`
	// Notes are the package's own release notes between the two versions.
	Notes *ReleaseNotes `json:"notes,omitempty"`

	needsHashes string // the requirements file whose checksums have to change
}

// Move is a package that a new lock file moves to another version.
type Move struct {
	Name string `json:"name"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

// Summary describes the upgrade in plain words.
func (u *Upgrade) Summary() string {
	s := fmt.Sprintf("Upgrade %s from %s to %s, the first version with the fix.", u.Name, u.From, u.To)
	if len(u.AlsoFixes) > 0 {
		s = fmt.Sprintf("Upgrade %s from %s to %s, the first version with every known fix. It also closes %s.", u.Name, u.From, u.To, strings.Join(u.AlsoFixes, ", "))
	}
	if u.Breaking {
		if u.Notes != nil && len(u.Notes.Breaking) > 0 {
			return s + " Its release notes name breaking changes: read them before you merge."
		}
		s += " This is a major version change: check the package's changelog for breaking changes."
	}
	return s
}

// PatchLevel reports whether only the last part of the version changes.
func (u *Upgrade) PatchLevel() bool {
	a, b := strings.Split(cut(strings.TrimPrefix(u.From, "v"), 3), "."), strings.Split(cut(strings.TrimPrefix(u.To, "v"), 3), ".")
	return len(a) == 3 && len(b) == 3 && a[0] == b[0] && a[1] == b[1]
}

// Breaking reports whether moving from a to b crosses a major version (or a
// minor version below 1.0).
func Breaking(a, b string) bool {
	ma, na := majorMinor(a)
	mb, nb := majorMinor(b)
	if ma != mb {
		return true
	}
	return ma == 0 && na != nb
}

func majorMinor(v string) (int, int) {
	v = strings.TrimLeft(strings.TrimSpace(v), "v^~=<> ")
	parts := strings.SplitN(v, ".", 3)
	m, _ := strconv.Atoi(parts[0])
	n := 0
	if len(parts) > 1 {
		n, _ = strconv.Atoi(strings.SplitN(parts[1], "-", 2)[0])
	}
	return m, n
}

// PlanUpgrade builds the upgrade for a dependency finding. It returns nil
// when no fixed version is known or the manifest cannot be edited safely
// (the model candidates then try).
func PlanUpgrade(root string, f *findings.Finding) *Upgrade { return planUpgrade(root, f, "") }

// planUpgrade is PlanUpgrade with a version to move to, when another finding
// in the same package needs a newer one than f does.
func planUpgrade(root string, f *findings.Finding, to string) *Upgrade {
	df := verify.Dependency(root, f)
	if to == "" {
		to = df.Fixed
	}
	to = strings.TrimPrefix(to, "v")
	if !df.Found || !plainVersion.MatchString(to) {
		return nil
	}
	copies := vulnerable(root, f, df)
	if len(copies) == 0 {
		return nil
	}
	from := copies[0]
	if slices.Contains(copies, df.Reported) {
		from = df.Reported
	}
	if verify.CompareVersions(from, to) >= 0 {
		return nil
	}
	dir := path.Dir(f.Location.File)
	if dir == "." {
		dir = ""
	}
	u := &Upgrade{Ecosystem: df.Package.Ecosystem, Name: df.Package.Name, From: from, To: to, Breaking: Breaking(from, to), Dir: dir, Pins: map[string]string{}}
	p := &planner{root: root, file: f.Location.File, dir: dir, u: u, copies: copies, lang: verify.DetectLang(root, f.Location.File), changed: map[string]string{}}
	if p.catalog() {
		p.dir = path.Dir(p.dir) // the build is next to gradle/libs.versions.toml
		if p.dir == "." {
			p.dir = ""
		}
	}
	if !p.plan() {
		return nil
	}
	if !deps.IsManifest(p.file) { // no lock file to write again
		if !u.Direct {
			return nil
		}
		u.Refresh, u.Pins, u.Files = "", nil, nil
	}
	for _, name := range sortedKeys(p.changed) {
		if old := p.read(name); old != p.changed[name] {
			u.Edits = append(u.Edits, Edit{Path: name, Search: old, Replace: p.changed[name]})
		}
	}
	if len(u.Edits) == 0 && u.Refresh == "" {
		return nil
	}
	return u
}

// Package is what a project has of a finding's package now.
type Package = verify.Package

// PackageNow reads the finding's package again.
func PackageNow(ctx context.Context, root string, f *findings.Finding) (Package, error) {
	return verify.PackageNow(ctx, root, f)
}

// vulnerable lists the versions of the finding's package that still have the
// flaw in its file: a lock file can hold several copies.
func vulnerable(root string, f *findings.Finding, df verify.DependencyFacts) []string {
	pkgs, _ := deps.Discover(os.DirFS(root), []string{f.Location.File})
	var out []string
	for _, p := range pkgs {
		if p.Version != "" && deps.SameName(p.Ecosystem, p.Name, df.Package.Name) && !slices.Contains(out, p.Version) && df.HasFlaw(p.Version) {
			out = append(out, p.Version)
		}
	}
	slices.SortFunc(out, verify.CompareVersions)
	return out
}

// moved compares the packages of a lock file before and after, except the one
// that was upgraded.
func moved(before, after []deps.Package, name string) []Move {
	list := func(pkgs []deps.Package) map[string][]string {
		m := map[string][]string{}
		for _, p := range pkgs {
			if p.Name != name && !slices.Contains(m[p.Name], p.Version) {
				m[p.Name] = append(m[p.Name], p.Version)
			}
		}
		return m
	}
	a, b := list(before), list(after)
	all := map[string]bool{}
	for n := range a {
		all[n] = true
	}
	for n := range b {
		all[n] = true
	}
	var out []Move
	for _, n := range sortedKeys(all) {
		x := slices.DeleteFunc(slices.Clone(a[n]), func(v string) bool { return slices.Contains(b[n], v) })
		y := slices.DeleteFunc(slices.Clone(b[n]), func(v string) bool { return slices.Contains(a[n], v) })
		if len(x)+len(y) > 0 {
			out = append(out, Move{Name: n, From: strings.Join(x, ", "), To: strings.Join(y, ", ")})
		}
	}
	return out
}

// ParseRefreshOutput splits the isolated output of a lock refresh into the
// files it printed.
func ParseRefreshOutput(out []byte, sep string, files []string) map[string][]byte {
	parts := bytes.Split(out, []byte(sep+"\n"))
	res := map[string][]byte{}
	// parts[0] is anything printed before the first separator.
	for i, f := range files {
		if i+1 < len(parts) {
			res[f] = parts[i+1]
		}
	}
	return res
}

// RefreshCommand builds the isolated command that regenerates lock files
// and prints each file after a separator.
func RefreshCommand(u *Upgrade, sep string) []string {
	var b strings.Builder
	b.WriteString(`top="$PWD" && `)
	if u.Dir != "" && u.Dir != "." {
		b.WriteString("cd " + quote(u.Dir) + " && ")
	}
	b.WriteString("{ " + u.Refresh + " ; } 1>&2")
	for _, f := range u.Files {
		b.WriteString(` && printf '%s\n' ` + quote(sep) + ` && { cat "$top"/` + quote(f) + " 2>/dev/null || true; }")
	}
	return []string{"sh", "-c", b.String()}
}

// Small reports whether a package only moves by its last version number.
func (m Move) Small() bool {
	return m.From != "" && m.To != "" && (&Upgrade{From: m.From, To: m.To}).PatchLevel()
}
