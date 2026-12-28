// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

var (
	ruleInvented = &Rule{
		ID: "deps.invented-package", Kind: KindDeps, CWE: "CWE-1357", Severity: core.SevHigh,
		Title:       "Package name that does not exist",
		Description: "A dependency's name is not in the public registry. AI assistants invent names like this, and anyone can register the name and have their code run by everybody who installs the project. If it is a private package, the same risk applies on every computer where the private registry is not set up.",
		Remediation: "Replace it with the package you meant. For a private package, add the private registry to the project's configuration and reserve the name or use a scope that you own.",
		CVSS:        cvssSupplyChain,
		Fixture: &Fixture{Path: "package.json",
			Positive: `{"dependencies":{"kestiro-fixture-invented-helpers":"^1.0.0"}}`,
			Negative: `{"dependencies":{"kestiro-fixture-known":"^1.0.0","kestiro-fixture-invented-here":"file:../here","react":"^19.0.0"}}`},
	}
	ruleNewPackage = &Rule{
		ID: "deps.brand-new-package", Kind: KindDeps, CWE: "CWE-1357", Severity: core.SevMedium,
		Title:       "Package name published very recently",
		Description: "A dependency's name was first published less than 30 days ago. Attackers register names that AI assistants invent or that people mistype, and most malicious packages are found within days.",
		Remediation: "Check who publishes the package and read its code before you install it. Prefer an established package.",
		CVSS:        cvssSupplyChain,
		Fixture: &Fixture{Path: "requirements.txt",
			Positive: "flask==3.0.0\nkestiro-fixture-new-client==0.1.0\n",
			Negative: "flask==3.0.0\nkestiro-fixture-known==0.1.0\n"},
	}
)

func init() { register(ruleInvented, ruleNewPackage) }

// newFor is how long a package name counts as brand new.
const newFor = 30 * 24 * time.Hour

func (rc *runCtx) registry() deps.Registry {
	if rc.opts.Registry != nil {
		return rc.opts.Registry
	}
	if rc.opts.Advisories != nil && !rc.opts.Offline {
		return nil
	}
	cache := rc.opts.CacheDir
	if cache == "" {
		cache = DefaultCacheDir()
	}
	return &deps.PublicRegistries{CacheDir: cache, Offline: rc.opts.Offline, HTTP: rc.opts.HTTPClient}
}

// establishedNames are packages whose names resemble a popular one but that
// have been public for years; they are not reported as look-alikes.
func establishedNames(rc *runCtx, pkgs []deps.Package) map[string]bool {
	out := map[string]bool{}
	reg := rc.registry()
	if reg == nil {
		return out
	}
	var ask []deps.Declared
	for _, p := range pkgs {
		if _, ok := deps.LookAlike(p.Ecosystem, p.Name); ok && !p.Private {
			ask = append(ask, deps.Declared{Ecosystem: p.Ecosystem, Name: p.Name, File: p.File})
		}
	}
	ctx, cancel := context.WithTimeout(rc.ctx, 20*time.Second)
	defer cancel()
	names, _, _ := deps.CheckNames(ctx, reg, ask)
	for _, n := range names {
		if !n.Known || n.Info.Blocked || n.Info.First.IsZero() {
			continue
		}
		// A copy meant to deceive is taken down within days or weeks, and it
		// does not get one release after the other.
		age := time.Since(n.Info.First)
		if n.Info.Versions >= 5 && age > 2*365*24*time.Hour || n.Info.Versions >= 20 && age > 180*24*time.Hour {
			out[string(n.Ecosystem)+"|"+n.Name] = true
		}
	}
	return out
}

// nameHits reports direct dependencies whose name does not exist, is brand
// new, or was taken down by the registry.
func nameHits(rc *runCtx, pkgs []deps.Package) []Hit {
	var files []string
	for _, f := range rc.files {
		if !f.Test && !f.Built {
			files = append(files, f.Rel)
		}
	}
	list := append(deps.DiscoverDeclaredContext(rc.ctx, rc.src.fsys, files), installCommands(rc, files)...)
	list = slices.DeleteFunc(list, func(d deps.Declared) bool { return !rc.reports(d.File) })
	reg := rc.registry()
	if len(list) == 0 || reg == nil {
		return nil
	}
	// A package that the lockfile takes from a private place, or that is a
	// part of this repository, is not looked for in public.
	skip := ownPackages(rc, files)
	for _, p := range pkgs {
		if p.Private {
			skip[string(p.Ecosystem)+"|"+strings.ToLower(p.Name)] = true
		}
	}
	keep := list[:0]
	for _, d := range list {
		if !skip[string(d.Ecosystem)+"|"+strings.ToLower(d.Name)] {
			keep = append(keep, d)
		}
	}
	rc.progress("Checking %d package names", len(keep))
	ctx, cancel := context.WithTimeout(rc.ctx, 45*time.Second)
	defer cancel()
	names, unchecked, last := deps.CheckNames(ctx, reg, keep)
	if unchecked > 0 {
		why := "the registry did not answer"
		if last == nil {
			why = "the project has very many"
		} else if errors.Is(last, deps.ErrNotAsked) {
			why = "Kestiro is offline"
		}
		rc.note("%d direct dependencies were not checked for invented or brand-new names, because %s.", unchecked, why)
	}
	var hits []Hit
	seen := map[string]bool{}
	for _, n := range names {
		k := string(n.Ecosystem) + "|" + n.Name + "|" + n.File
		if !n.Known || seen[k] {
			continue
		}
		h := Hit{File: n.File, Line: n.Line, Snippet: n.Name}
		switch {
		case n.Info.Blocked:
			h.Rule, h.Confidence = ruleMalicious, 0.9
			h.Title = fmt.Sprintf("%s was taken down by the registry", n.Name)
			h.Description = fmt.Sprintf("npm removed the package %s for security reasons and holds the name. Versions that were installed before may have contained malicious code.", n.Name)
		case !n.Info.Exists:
			h.Rule, h.Confidence = ruleInvented, 0.8
			h.Title = clipTitle(fmt.Sprintf("%s does not exist in the %s registry", n.Name, n.Ecosystem))
			if look, ok := deps.LookAlike(n.Ecosystem, n.Name); ok {
				h.Description = ruleInvented.Description + fmt.Sprintf(" The popular package %s has a similar name.", look)
			}
		case !n.Info.First.IsZero() && time.Since(n.Info.First) < newFor:
			h.Rule, h.Confidence = ruleNewPackage, 0.7
			h.Title = clipTitle(fmt.Sprintf("%s was first published on %s", n.Name, n.Info.First.Format("2 Jan 2006")))
		default:
			continue
		}
		seen[k] = true
		hits = append(hits, h)
	}
	return hits
}

var (
	ownNPMRe   = regexp.MustCompile(`(?m)^\s*"name"\s*:\s*"([^"]+)"`)
	ownTOMLRe  = regexp.MustCompile(`(?ms)^\[(?:project|package|tool\.poetry)\]\s*$.*?^\s*name\s*=\s*"([^"]+)"`)
	ownGemRe   = regexp.MustCompile(`(?m)\.name\s*=\s*["']([\w.\-]+)["']`)
	ownCsprojs = regexp.MustCompile(`<PackageId>([^<]+)</PackageId>`)
	ownPyRe    = regexp.MustCompile(`(?m)\bname\s*=\s*["']([\w.\-]+)["']`)
)

// ownPackages are the packages this repository itself contains.
func ownPackages(rc *runCtx, files []string) map[string]bool {
	out := map[string]bool{}
	add := func(eco deps.Ecosystem, re *regexp.Regexp, f string) {
		b, err := rc.src.text(f)
		if err != nil {
			return
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			out[string(eco)+"|"+strings.ToLower(m[1])] = true
		}
	}
	for _, f := range files {
		switch base := path.Base(f); {
		case base == "package.json":
			add(deps.NPM, ownNPMRe, f)
		case base == "pyproject.toml":
			add(deps.PyPI, ownTOMLRe, f)
		case base == "setup.py" || base == "setup.cfg":
			add(deps.PyPI, ownPyRe, f)
		case base == "Cargo.toml":
			add(deps.Crates, ownTOMLRe, f)
		case base == "composer.json":
			add(deps.Packagist, ownNPMRe, f)
		case strings.HasSuffix(base, ".gemspec"):
			add(deps.RubyGems, ownGemRe, f)
		case strings.HasSuffix(base, "proj"):
			add(deps.NuGet, ownCsprojs, f)
			out[string(deps.NuGet)+"|"+strings.ToLower(strings.TrimSuffix(base, filepath.Ext(base)))] = true
		}
	}
	return out
}

var (
	installRe = regexp.MustCompile(`(?m)(?:^|[\s;&|"'\[(])(npm (?:install|i|add)|pnpm (?:add|install)|yarn (?:global )?add|bun add|npx(?: -y| --yes)?|pip3? install|python3? -m pip install|uv (?:pip install|add)|uvx|pipx (?:install|run)|gem install|cargo install|composer (?:global )?require|dotnet add package) +([^\n;&|"'\])#]+)`)
	pkgWordRe = regexp.MustCompile(`^(@?[A-Za-z0-9][\w.\-]*(?:/[\w.\-]+)?)(?:\[[^\]]*\])?(?:(?:[@=<>~!:^]|==).*)?$`)
)

var installEcosystems = []struct {
	prefix string
	eco    deps.Ecosystem
}{{"npm", deps.NPM}, {"pnpm", deps.NPM}, {"yarn", deps.NPM}, {"bun", deps.NPM}, {"npx", deps.NPM}, {"gem", deps.RubyGems}, {"cargo", deps.Crates}, {"composer", deps.Packagist}, {"dotnet", deps.NuGet}}

// takesValue are options whose next word is not a package.
var takesValue = map[string]bool{"-r": true, "--requirement": true, "-c": true, "--constraint": true, "-t": true, "--target": true, "-i": true, "--index-url": true, "--extra-index-url": true, "-f": true, "--find-links": true, "--prefix": true, "--registry": true, "-e": true, "--editable": true, "--version": true, "-v": true, "--root": true, "--git": true, "--path": true, "--branch": true, "--tag": true, "--from": true, "--python": true, "--with": true, "--cache-dir": true, "--platform": true, "--features": true, "--filter": true, "--package": true, "-p": true, "-n": true, "-C": true, "--source": true, "--root-user-action": false,
	"--group": true, "--only-group": true, "--no-group": true, "--extra": true, "--only": true, "--without": true, "--index": true, "--stability": true, "--working-dir": true, "-d": true}

// pipelineValue is a value that the pipeline fills in, such as
// ${{ matrix.version }}.
var pipelineValue = regexp.MustCompile(`\$\{\{[^}\n]*\}\}`)

// ownRepository reports whether composer was told to take a package from
// somewhere else than Packagist.
func ownRepository(text, name string) bool {
	i := strings.Index(text, "composer config repositories")
	return i >= 0 && strings.Contains(text[i:], name+".git") || strings.Contains(text, "composer config repositories."+name)
}

// installCommands reads package names from install commands in Dockerfiles,
// shell scripts and pipeline files.
func installCommands(rc *runCtx, files []string) []deps.Declared {
	var out []deps.Declared
	for _, f := range files {
		base := strings.ToLower(path.Base(f))
		pipeline := strings.HasPrefix(f, ".github/workflows/") || strings.HasPrefix(f, ".circleci/") || base == ".gitlab-ci.yml" || base == "azure-pipelines.yml" || base == "bitbucket-pipelines.yml" || base == "jenkinsfile"
		if !pipeline && !strings.HasPrefix(base, "dockerfile") && !strings.HasSuffix(base, ".dockerfile") && !strings.HasSuffix(base, ".sh") {
			continue
		}
		b, err := rc.src.text(f)
		if err != nil {
			continue
		}
		text := strings.ReplaceAll(strings.ReplaceAll(string(b), "\r\n", "\n"), "\\\n", " \x00") // join continued lines
		text = pipelineValue.ReplaceAllStringFunc(text, func(v string) string { return "$" + strings.Repeat("x", len(v)-1) })
		for _, m := range installRe.FindAllStringSubmatchIndex(text, -1) {
			start := strings.LastIndexByte(text[:m[2]], '\n') + 1
			if strings.HasPrefix(strings.TrimSpace(text[start:m[2]]), "#") || strings.Contains(text[start:m[2]], "echo ") {
				continue
			}
			cmd, args := text[m[2]:m[3]], text[m[4]:m[5]]
			eco := deps.PyPI
			for _, e := range installEcosystems {
				if strings.HasPrefix(cmd, e.prefix) {
					eco = e.eco
					break
				}
			}
			if strings.Contains(args, "--index-url") || strings.Contains(args, "-i http") || strings.Contains(args, "--registry") || strings.Contains(args, "--extra-index-url") || strings.Contains(args, "--source") {
				continue
			}
			line := strings.Count(text[:m[4]], "\n") + strings.Count(text[:m[4]], "\x00") + 1
			skip := false
			for _, w := range strings.FieldsFunc(args, func(r rune) bool { return r == ' ' || r == '\t' || r == '\x00' }) {
				if skip {
					skip = false
					continue
				}
				if strings.HasPrefix(w, "-") {
					skip = takesValue[w]
					continue
				}
				if w == "." || strings.HasPrefix(w, "./") || strings.ContainsAny(w, "$*{}<\\,") || strings.Contains(w, "://") || strings.HasPrefix(w, "git+") {
					if strings.HasPrefix(cmd, "npx") {
						break
					}
					continue
				}
				g := pkgWordRe.FindStringSubmatch(w)
				if g != nil && eco == deps.Packagist && ownRepository(text, g[1]) {
					continue
				}
				if g == nil || eco != deps.Packagist && !strings.HasPrefix(g[1], "@") && strings.Contains(g[1], "/") || hasAnySuffix(g[1], ".whl", ".tgz", ".gz", ".zip", ".txt", ".gem") {
					if strings.HasPrefix(cmd, "npx") {
						break
					}
					continue
				}
				out = append(out, deps.Declared{Ecosystem: eco, Name: g[1], File: f, Line: line})
				if strings.HasPrefix(cmd, "npx") || cmd == "uvx" || cmd == "pipx run" || strings.HasPrefix(cmd, "dotnet") {
					break // the rest are arguments of the program
				}
			}
		}
	}
	return out
}

func hasAnySuffix(s string, suffixes ...string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}
