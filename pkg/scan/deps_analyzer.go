// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/store"
)

var (
	ruleVulnerable = &Rule{
		ID: "deps.vulnerable-package", Kind: KindDeps, CWE: "CWE-1395", Severity: core.SevHigh, Precise: true,
		Title:       "Dependency with a known vulnerability",
		Description: "A package version in a lockfile or manifest has a published security advisory.",
		Remediation: "Upgrade the package to a fixed version and regenerate the lockfile.",
		CVSS:        cvssNetHigh,
		Fixture: &Fixture{Path: "package-lock.json",
			Positive: `{"lockfileVersion":3,"packages":{"":{"dependencies":{"kestiro-fixture-vulnerable":"1.0.0"}},"node_modules/kestiro-fixture-vulnerable":{"version":"1.0.0"}}}`,
			Negative: `{"lockfileVersion":3,"packages":{"":{"dependencies":{"kestiro-fixture-vulnerable":"1.0.1"}},"node_modules/kestiro-fixture-vulnerable":{"version":"1.0.1"}}}`},
	}
	ruleMalicious = &Rule{
		ID: "deps.malicious-package", Kind: KindDeps, CWE: "CWE-506", Severity: core.SevCritical, Precise: true,
		Title:       "Known malicious package",
		Description: "A dependency is listed in the malicious-package database. Installing it may already have run its code on developer machines or build servers.",
		Remediation: "Remove the package, rotate any credentials present on machines that installed it, and check those machines for persistence.",
		CVSS:        cvssSupplyChain,
		Fixture: &Fixture{Path: "package-lock.json",
			Positive: `{"lockfileVersion":3,"packages":{"node_modules/kestiro-fixture-malicious":{"version":"2.0.0"}}}`,
			Negative: `{"lockfileVersion":3,"packages":{"node_modules/kestiro-fixture-clean":{"version":"2.0.0"}}}`},
	}
	ruleTyposquat = &Rule{
		ID: "deps.look-alike-name", Kind: KindDeps, CWE: "CWE-1357", Severity: core.SevMedium,
		Title:       "Package name looks like a popular package",
		Description: "A dependency's name differs from a widely used package by one character or only by separators. Attackers publish such look-alike names (typosquats) to catch typing mistakes and AI suggestions.",
		Remediation: "Check that this is the package you meant. If not, replace it with the real package and treat machines that installed it as possibly compromised.",
		CVSS:        cvssSupplyChain,
		Fixture: &Fixture{Path: "package-lock.json",
			Positive: `{"lockfileVersion":3,"packages":{"node_modules/crossenv":{"version":"1.0.0"}}}`,
			Negative: `{"lockfileVersion":3,"packages":{"node_modules/cross-env":{"version":"7.0.3"}}}`},
	}
	ruleInstallScript = &Rule{
		ID: "deps.install-script", Kind: KindDeps, CWE: "CWE-829", Severity: core.SevLow,
		Title:       "Dependency runs code when installed",
		Description: "This package has an install script, so installing it runs its code with your user's permissions. Most malicious packages use this step.",
		Remediation: "Confirm the package needs an install step. Consider installing with scripts disabled (npm ci --ignore-scripts) and allowing them only for packages you trust.",
		CVSS:        cvssSupplyChain,
		Fixture: &Fixture{Path: "package-lock.json",
			Positive: `{"lockfileVersion":3,"packages":{"node_modules/left-padder":{"version":"0.0.3","hasInstallScript":true}}}`,
			Negative: `{"lockfileVersion":3,"packages":{"node_modules/esbuild":{"version":"0.24.0","hasInstallScript":true}}}`},
	}
)

func init() {
	register(ruleVulnerable, ruleMalicious, ruleTyposquat, ruleInstallScript, ruleOldGo)
}

// ruleOldGo groups the advisories of the Go standard library: one new Go
// version closes all of them.
var ruleOldGo = &Rule{
	ID: "deps.old-go-version", Kind: KindDeps, CWE: "CWE-1395", Severity: core.SevMedium, Precise: true,
	Title:       "Go version with known vulnerabilities",
	Description: "The Go version in go.mod has published security advisories for its standard library. Programs built with it contain that library.",
	Remediation: "Build with a newer Go version.",
	CVSS:        cvssNetHigh,
	Fixture: &Fixture{Path: "go.mod",
		Positive: "module example.org/shop\n\ngo 1.21.0\n",
		Negative: "module example.org/shop\n\ngo 1.99.0\n"},
}

// oldGoHit is one finding for the advisories of the standard library whose
// functions the code does not call by name.
func oldGoHit(p deps.Package, as []deps.Advisory, fix string, imported []string) Hit {
	slices.SortStableFunc(as, func(a, b deps.Advisory) int { return b.Severity.Rank() - a.Severity.Rank() })
	var ids, refs []string
	for _, a := range as {
		ids = append(ids, a.BestID())
		if len(refs) < 6 && len(a.References) > 0 {
			refs = append(refs, a.References[0])
		}
	}
	h := Hit{Rule: ruleOldGo, File: p.File, Line: p.Line, Snippet: "go " + p.Version, References: refs, Confidence: 0.8,
		Title:    fmt.Sprintf("Go %s has %s in its standard library", p.Version, plural(len(as), "known vulnerability")),
		Severity: as[0].Severity}
	if len(imported) == 0 {
		h.Severity = lowerSeverity(h.Severity)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "The standard library of Go %s is affected by %s: %s.", p.Version, plural(len(as), "known vulnerability"), strings.Join(ids[:min(len(ids), 80)], ", "))
	if len(ids) > 80 {
		fmt.Fprintf(&b, " The list is cut after 80 of %d.", len(ids))
	}
	if len(imported) > 0 {
		fmt.Fprintf(&b, " Your code imports %d of the affected packages (%s), but no call of an affected function was found. Another package can still call one.", len(imported), strings.Join(imported[:min(len(imported), 12)], ", "))
	} else {
		b.WriteString(" No import of an affected package was found in your code. Another package can still use one.")
	}
	h.Description = b.String()
	if fix != "" {
		h.Remediation = fmt.Sprintf("Build with Go %s or later: set the go and toolchain lines of %s, and the Go version of the build image and the build job.", fix, p.File)
	}
	return h
}

// DefaultCacheDir is ~/.kestiro/cache/osv.
func DefaultCacheDir() string {
	h, err := store.Home()
	if err != nil {
		return ""
	}
	return filepath.Join(h, "cache", "osv")
}

func advisoryCache(rc *runCtx) string {
	if rc.opts.CacheDir != "" {
		return rc.opts.CacheDir
	}
	return DefaultCacheDir()
}

// readsPackages reports whether the packages of a file are checked. Manifests
// in build output are copies; lock files are read wherever they are.
func readsPackages(f File) bool {
	return !f.Test && (deps.IsManifest(f.Rel) || !f.Built && deps.IsPackageFile(f.Rel))
}

// PackageFiles lists the files of a project whose packages a scan checks.
func PackageFiles(files []File) []string {
	var out []string
	for _, f := range files {
		if readsPackages(f) {
			out = append(out, f.Rel)
		}
	}
	return out
}

// ReadsPackages is the same for one path.
func ReadsPackages(rel string) bool {
	return readsPackages(File{Rel: rel, Test: isTestFile(rel), Built: isBuiltPath(rel)})
}

func depsAnalyzer(rc *runCtx) []Hit {
	manifests := PackageFiles(rc.files)
	system := systemHits(rc)
	if len(manifests) == 0 {
		return append(append(system, siteHits(rc, nil)...), nameHits(rc, nil)...)
	}
	proj := deps.ReadProjectContext(rc.ctx, rc.src.fsys, manifests)
	pkgs := proj.Packages
	if rc.open != "" {
		proj.Open = slices.DeleteFunc(proj.Open, func(o deps.Open) bool { return !rc.reports(o.File) })
	}
	for _, n := range proj.Notes() {
		rc.note("%s", n)
	}
	// The other packages say how one came in; advisories are only asked for
	// those of the open file.
	ask := pkgs
	if rc.open != "" {
		ask = slices.DeleteFunc(slices.Clone(pkgs), func(p deps.Package) bool { return !rc.reports(p.File) })
	}
	src := rc.opts.Advisories
	if src == nil {
		cache := advisoryCache(rc)
		src = deps.Sources{&deps.OSV{CacheDir: cache, Offline: rc.opts.Offline, HTTP: rc.opts.HTTPClient},
			&deps.GitHub{CacheDir: cache, Offline: rc.opts.Offline, HTTP: rc.opts.HTTPClient, Token: os.Getenv("GITHUB_TOKEN")}}
	}
	rc.progress("Looking up advisories for %d packages", len(ask))
	adv, st, err := src.Lookup(rc.ctx, ask)
	if err != nil {
		rc.note("Dependency advisories could not be checked: %v", err)
	}
	for _, n := range st.Notes {
		rc.note("%s", n)
	}
	rc.mu.Lock()
	rc.packages = append(rc.packages, pkgs...)
	rc.unchecked += st.Unchecked
	rc.gaps = proj.Open
	rc.mu.Unlock()

	var srcFiles []string
	for _, f := range rc.files {
		if !f.Test && !f.Built && len(ask) > 0 {
			srcFiles = append(srcFiles, f.Rel)
		}
	}
	ix := deps.BuildImportIndex(srcFiles, rc.src.text)
	graph, installed := deps.NewGraph(pkgs), &deps.Installed{FS: rc.src.fsys}
	if rc.open != "" && rc.root != "" {
		installed.FS = os.DirFS(rc.root) // it knows where the links of a package manager lead
	}
	for _, m := range manifests {
		if d := path.Dir(m); d != "." {
			installed.Dirs = append(installed.Dirs, d)
		}
	}
	old := establishedNames(rc, ask)

	hits := append(append(system, siteHits(rc, pkgs)...), nameHits(rc, pkgs)...)
	reported := map[string]bool{}
	for _, p := range ask {
		var quiet []deps.Advisory
		fix := deps.FixForAll(p.Version, adv[p.Key()])
		affected := map[string]bool{}
		for _, a := range adv[p.Key()] {
			k := p.File + "|" + p.Name + "|" + a.ID
			if reported[k] {
				continue
			}
			reported[k] = true
			r := deps.Through(ix.ReachAdvisory(p, a), p, a, ix, graph, installed)
			if p.Ecosystem == deps.Go && p.Name == "stdlib" && r.State != deps.ReachCalled && r.State != deps.ReachThrough {
				quiet = append(quiet, a)
				if r.State == deps.ReachNotCalled || r.State == deps.ReachImported {
					for _, imp := range a.Imports {
						affected[imp.Path] = affected[imp.Path] || ix.Uses(deps.Package{Ecosystem: deps.Go, Name: imp.Path})
					}
				}
				continue
			}
			hits = append(hits, advisoryHit(p, a, fix, r))
		}
		if len(quiet) > 0 {
			var imported []string
			for n, used := range affected {
				if used {
					imported = append(imported, n)
				}
			}
			slices.Sort(imported)
			hits = append(hits, oldGoHit(p, quiet, fix, imported))
		}
		if look, ok := deps.LookAlike(p.Ecosystem, p.Name); ok && !p.Private && !old[string(p.Ecosystem)+"|"+p.Name] {
			hits = append(hits, Hit{Rule: ruleTyposquat, File: p.File, Line: p.Line, Snippet: p.Name + "@" + p.Version,
				Title:       fmt.Sprintf("%s looks like the popular package %s", p.Name, look),
				Description: ruleTyposquat.Description + fmt.Sprintf(" %s is close to %s.", p.Name, look)})
		}
		if deps.UnusualInstallScript(p) {
			hits = append(hits, Hit{Rule: ruleInstallScript, File: p.File, Line: p.Line, Snippet: p.Name + "@" + p.Version,
				Title: fmt.Sprintf("%s runs code when installed", p.Name)})
		}
	}
	return hits
}

// advisoryHit is the finding for one advisory. fix is the lowest version that
// closes all the known flaws of the package.
func advisoryHit(p deps.Package, a deps.Advisory, fix string, r deps.Reach) Hit {
	h := Hit{Rule: ruleVulnerable, RuleID: a.BestID(), File: p.File, Line: p.Line, Snippet: p.Name + "@" + p.Version,
		Severity: a.Severity, References: a.References, Aliases: deps.OtherNames(a.BestID(), append([]string{a.ID}, a.Aliases...)), Confidence: 0.9}
	if a.Malicious {
		h.Rule = ruleMalicious
		h.RuleID = a.ID
		h.Title = fmt.Sprintf("%s %s is a known malicious package", p.Name, p.Version)
	} else {
		sum := a.Summary
		if deps.SummaryFromDetails(sum, a.Details) {
			sum = "" // the start of the details, often the package's own description
		}
		if sum == "" {
			h.Title = clipTitle(fmt.Sprintf("%s %s has a known vulnerability (%s)", p.Name, p.Version, a.BestID()))
		} else {
			h.Title = clipTitle(fmt.Sprintf("%s %s: %s", p.Name, p.Version, sum))
		}
	}
	if len(a.CWEs) > 0 {
		h.CWE = a.CWEs[0]
	}
	if a.CVSS != "" && findings.ValidateCVSS(a.CVSS) == nil {
		h.CVSS = a.CVSS
	}
	var d strings.Builder
	d.WriteString(fmt.Sprintf("%s %s (%s) is affected by %s.", p.Name, p.Version, p.Ecosystem, a.BestID()))
	if s := strings.TrimSpace(a.Summary); s != "" && !deps.SummaryFromDetails(a.Summary, a.Details) {
		d.WriteString(" " + s)
		if !strings.ContainsAny(s[len(s)-1:], ".!?") {
			d.WriteString(".")
		}
	}
	if a.Score > 0 {
		d.WriteString(fmt.Sprintf(" CVSS score %.1f.", a.Score))
	}
	switch r.State {
	case deps.ReachCalled:
		d.WriteString(fmt.Sprintf(" The vulnerable function %s is called at %s.", r.Symbol, r.Where))
		h.Context.Reachable = true
		h.Confidence = 0.95
	case deps.ReachThrough:
		d.WriteString(fmt.Sprintf(" It comes in through %s, and %s calls the vulnerable function %s (%s).", strings.Join(r.Chain[:len(r.Chain)-1], " > "), r.Chain[len(r.Chain)-2], r.Symbol, r.Where))
		h.Context.Reachable = true
		h.Confidence = 0.8
	case deps.ReachNotCalled:
		d.WriteString(fmt.Sprintf(" Your code imports this package (%s), but no call of the vulnerable %s was found. A call through another name or another package can be missed.", r.Where, nameList(r.Named)))
		h.Confidence = 0.8
	case deps.ReachImported:
		if r.Where != "" {
			d.WriteString(" Your code imports this package (" + r.Where + ").")
		} else {
			d.WriteString(" Your code uses this package.")
		}
		h.Context.Reachable = true
	case deps.ReachNotImported:
		if len(r.Chain) > 1 {
			d.WriteString(" Your code does not import it directly; it comes in through " + strings.Join(r.Chain[:len(r.Chain)-1], " > ") + ".")
		} else if p.Direct {
			d.WriteString(" Your project lists it, but no code that imports it was found.")
		} else {
			d.WriteString(" No code that imports it was found; it probably comes in through another dependency.")
		}
		h.Confidence = 0.7
	}
	if p.Dev && !a.Malicious {
		d.WriteString(" It is a development dependency, so production is less likely to be exposed.")
		h.Severity = lowerSeverity(h.Severity)
	}
	h.Description = d.String()
	if a.Malicious {
		h.Remediation = ruleMalicious.Remediation
	} else if len(a.Fixed) > 0 {
		own := a.FixFor(p.Version)
		if !deps.Newer(own, p.Version) || !deps.Newer(fix, own) {
			fix = own
		}
		h.Remediation = fmt.Sprintf("Upgrade %s to %s or later, then regenerate %s.", p.Name, fix, filepath.Base(p.File))
		if !deps.IsManifest(p.File) {
			h.Remediation = fmt.Sprintf("Upgrade %s to %s or later in %s.", p.Name, fix, filepath.Base(p.File))
		}
		h.Remediation += deps.AloneNote(own, fix)
	} else {
		h.Remediation = fmt.Sprintf("No fixed version of %s is listed yet. Replace or remove it, or limit how untrusted input reaches it.", p.Name)
	}
	return h
}

// nameList writes "function a", "functions a and b" or "functions a, b and 4 others".
func nameList(names []string) string {
	switch n := len(names); {
	case n == 1:
		return "function " + names[0]
	case n == 2:
		return "functions " + names[0] + " and " + names[1]
	case n == 3:
		return "functions " + names[0] + ", " + names[1] + " and " + names[2]
	default:
		return fmt.Sprintf("functions %s, %s and %d others", names[0], names[1], n-2)
	}
}

func lowerSeverity(s core.Severity) core.Severity {
	switch s {
	case core.SevCritical:
		return core.SevHigh
	case core.SevHigh:
		return core.SevMedium
	case core.SevMedium:
		return core.SevLow
	}
	return s
}

func clipTitle(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > 140 {
		return string(r[:139]) + "…"
	}
	return s
}
