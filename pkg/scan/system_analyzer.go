// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

const apkFixture = "P:alpine-release\nV:3.99.4-r0\nA:x86_64\no:alpine-base\n\nP:kestiro-fixture-libvuln\nV:%s\nA:x86_64\no:kestiro-fixture-vulnerable\n"

var (
	ruleSystemPackage = &Rule{
		ID: "deps.system-package-outdated", Kind: KindDeps, CWE: "CWE-1395", Severity: core.SevHigh, Precise: true,
		Title:       "System package with known vulnerabilities",
		Description: "A package of the Linux system has published security advisories, and a version with the fixes is available.",
		Remediation: "Build the image again on a current base image, or upgrade the package.",
		CVSS:        cvssNetHigh,
		Fixture: &Fixture{Path: "lib/apk/db/installed",
			Positive: fmt.Sprintf(apkFixture, "1.0.0-r0"), Negative: fmt.Sprintf(apkFixture, "1.0.1-r0")},
	}
	ruleSystemNoFix = &Rule{
		ID: "deps.system-package-no-fix", Kind: KindDeps, CWE: "CWE-1395", Severity: core.SevLow,
		Title:       "System packages with known flaws and no fix yet",
		Description: "The distribution lists flaws in these packages, but has no fixed version. An upgrade does not help today.",
		Remediation: "Remove packages that you do not need, or use a smaller base image. Scan again later: fixes appear as the distribution releases them.",
		CVSS:        cvssLocalLow,
		Fixture: &Fixture{Path: "lib/apk/db/installed",
			Positive: strings.ReplaceAll(fmt.Sprintf(apkFixture, "2.0.0-r0"), "vulnerable", "unfixed"), Negative: fmt.Sprintf(apkFixture, "1.0.1-r0")},
	}
	ruleSystemEnded = &Rule{
		ID: "deps.system-out-of-support", Kind: KindDeps, CWE: "CWE-1104", Severity: core.SevMedium, Precise: true,
		Title:       "The Linux release gets no more security updates",
		Description: "The free security updates for this release have ended. New flaws in its packages stay open, and advisory lists stop naming them.",
		Remediation: "Move the image to a release that still gets updates.",
		CVSS:        cvssNetMedium,
		Fixture: &Fixture{Path: "lib/apk/db/installed",
			Positive: "P:alpine-release\nV:3.14.10-r0\nA:x86_64\n", Negative: fmt.Sprintf(apkFixture, "1.0.1-r0")},
	}
)

func init() { register(ruleSystemPackage, ruleSystemNoFix, ruleSystemEnded) }

// systemHits checks the packages of a Linux image or root folder.
func systemHits(rc *runCtx) []Hit {
	sets, notes := deps.SystemPackages(rc.src.fsys)
	for _, n := range notes {
		rc.note("%s", n)
	}
	var hits []Hit
	for _, set := range sets {
		if !rc.reports(set.Packages[0].File) {
			continue
		}
		hits = append(hits, systemSetHits(rc, set)...)
	}
	return hits
}

func systemSetHits(rc *runCtx, set deps.SystemSet) []Hit {
	rc.mu.Lock()
	rc.packages = append(rc.packages, set.Packages...)
	rc.mu.Unlock()
	d := set.Distro
	var hits []Hit
	if !d.Ended.IsZero() && time.Now().After(d.Ended) {
		hits = append(hits, Hit{Rule: ruleSystemEnded, File: set.Packages[0].File, Line: 1, Snippet: d.ID + "@" + d.Version,
			Title: fmt.Sprintf("%s gets no more security updates since %s", d.Name, d.Ended.Format("2 January 2006"))})
	}
	if !set.Covered {
		rc.note("No advisory list covers %s, so its %d system packages were not checked.", d.Name, len(set.Packages))
		return hits
	}
	rc.progress("Looking up advisories for %d system packages of %s", len(set.Packages), d.Name)
	src := deps.SystemSource{OSV: rc.opts.Advisories}
	if src.OSV == nil {
		cache := advisoryCache(rc)
		src.OSV = &deps.OSV{CacheDir: cache, Offline: rc.opts.Offline, HTTP: rc.opts.HTTPClient}
		src.Amazon = &deps.Amazon{CacheDir: cache, Offline: rc.opts.Offline, HTTP: rc.opts.HTTPClient}
	}
	found, st, err := src.Lookup(rc.ctx, set)
	if err != nil {
		rc.note("The system packages of %s could not be checked: %v", d.Name, err)
	}
	for _, n := range st.Notes {
		rc.note("%s", n)
	}
	rc.mu.Lock()
	rc.unchecked += st.Unchecked
	rc.mu.Unlock()

	var open []string // packages with flaws that have no fix
	openIDs, harmless := 0, 0
	for _, p := range set.Packages {
		var fixed []deps.Advisory
		unfixed := 0
		for _, a := range found[p.Key()] {
			switch {
			case a.NoDanger:
				harmless++
			case deps.SystemFix(d, p.Version, []deps.Advisory{a}) == "":
				unfixed++
			default:
				fixed = append(fixed, a)
			}
		}
		if unfixed > 0 {
			openIDs += unfixed
			open = append(open, fmt.Sprintf("%s (%d)", p.Name, unfixed))
		}
		if len(fixed) > 0 {
			hits = append(hits, systemHit(d, p, fixed))
		}
	}
	if len(open) > 0 {
		list := strings.Join(open[:min(len(open), 40)], ", ")
		if len(open) > 40 {
			list += fmt.Sprintf(" and %d more", len(open)-40)
		}
		hits = append(hits, Hit{Rule: ruleSystemNoFix, File: set.Packages[0].File, Line: 1, Snippet: d.ID + "@" + d.Version,
			Title:       fmt.Sprintf("%s: %s with known flaws and no fix yet", d.Name, plural(len(open), "system package")),
			Description: fmt.Sprintf("%s lists %s in these packages without a fixed version: %s.", d.Name, plural(openIDs, "known flaw"), list)})
	}
	if harmless > 0 {
		rc.note("%s in system packages were left out, because %s says they do not affect security there.", plural(harmless, "advisory"), d.Name)
	}
	return hits
}

func plural(n int, word string) string {
	switch {
	case n == 1:
		return "1 " + word
	case strings.HasSuffix(word, "y"):
		return fmt.Sprintf("%d %sies", n, word[:len(word)-1])
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// systemHit is one finding for a package with all the advisories that an
// upgrade closes.
func systemHit(d deps.Distro, p deps.Package, as []deps.Advisory) Hit {
	sort.SliceStable(as, func(i, j int) bool {
		if x, y := as[i].Severity.Rank(), as[j].Severity.Rank(); x != y {
			return x > y
		}
		return as[i].Score > as[j].Score
	})
	fix := deps.SystemFix(d, p.Version, as)
	var ids, refs []string
	seen := map[string]bool{}
	for _, a := range as {
		names := []string{a.ID}
		for _, al := range a.Aliases {
			if strings.HasPrefix(al, "CVE-") {
				if names[0] == a.ID && !strings.HasPrefix(a.ID, "CVE-") {
					names = nil
				}
				names = append(names, al)
			}
		}
		for _, n := range names {
			if !seen[n] {
				seen[n] = true
				ids = append(ids, n)
			}
		}
		if len(refs) < 6 && len(a.References) > 0 {
			refs = append(refs, a.References[0])
		}
	}
	count := plural(len(ids), "known vulnerability")
	h := Hit{Rule: ruleSystemPackage, File: p.File, Line: p.Line, Snippet: p.Name + "@" + p.Version,
		Title:    clipTitle(fmt.Sprintf("%s %s (%s) has %s", p.Name, p.Version, d.Name, count)),
		Severity: as[0].Severity, References: refs, Confidence: 0.9}
	for _, a := range as {
		if a.CVSS != "" && findings.ValidateCVSS(a.CVSS) == nil {
			h.CVSS = a.CVSS
			break
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s in this %s system is affected by %s: %s.", p.Name, p.Version, d.Name, count, strings.Join(ids[:min(len(ids), 60)], ", "))
	if len(ids) > 60 {
		fmt.Fprintf(&b, " The list is cut after 60 of %d.", len(ids))
	}
	if s := as[0].Summary; s != "" {
		fmt.Fprintf(&b, " The most serious one: %s.", strings.TrimRight(clipTitle(s), "."))
	}
	if len(p.Installed) > 0 && (len(p.Installed) > 1 || p.Installed[0] != p.Name) {
		fmt.Fprintf(&b, " Installed packages that come from it: %s.", strings.Join(p.Installed[:min(len(p.Installed), 20)], ", "))
	}
	b.WriteString(" Whether your program uses the affected part was not checked.")
	h.Description = b.String()
	h.Remediation = fmt.Sprintf("Upgrade %s to %s or later. The simplest way is to build the image again on a current %s base image. %s", p.Name, fix, d.Line(), upgradeLine(d, p))
	return h
}

func upgradeLine(d deps.Distro, p deps.Package) string {
	names := p.Installed
	if len(names) == 0 {
		names = []string{p.Name}
	}
	list := strings.Join(names[:min(len(names), 8)], " ")
	switch d.ID {
	case "debian", "ubuntu":
		return "To upgrade only this: apt-get update && apt-get install --only-upgrade " + list
	case "alpine", "wolfi", "chainguard":
		return "To upgrade only this: apk upgrade " + list
	case "sles", "sled", "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sle_hpc", "sles_sap":
		return "To upgrade only this: zypper update " + list
	}
	return "To upgrade only this: dnf upgrade " + list + " (yum on older systems)."
}
