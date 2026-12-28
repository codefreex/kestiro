// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

const wpPluginFixture = "<?php\n/**\n * Plugin Name: Kestiro Fixture %s\n * Version: %s\n */\n"

var (
	ruleCMSVulnerable = &Rule{
		ID: "deps.site-addon-vulnerable", Kind: KindDeps, CWE: "CWE-1395", Severity: core.SevHigh, Precise: true,
		Title:       "WordPress, Drupal or Joomla part with known vulnerabilities",
		Description: "This version of the site software, or of a plugin, theme, module or extension, has published security advisories.",
		Remediation: "Update it to a fixed version. If there is none, turn it off and delete its files.",
		CVSS:        cvssNetHigh,
		Fixture: &Fixture{Path: "wp-content/plugins/kestiro-fixture-forms/forms.php",
			Positive: fmt.Sprintf(wpPluginFixture, "Forms", "1.0.0"), Negative: fmt.Sprintf(wpPluginFixture, "Forms", "1.0.1")},
	}
	ruleCMSClosed = &Rule{
		ID: "deps.site-addon-withdrawn", Kind: KindDeps, CWE: "CWE-1104", Severity: core.SevMedium, Precise: true,
		Title:       "Plugin was taken out of the WordPress.org directory",
		Description: "WordPress.org closed this plugin, so it gets no more updates from there.",
		Remediation: "Replace the plugin and delete its files. Turning it off is not enough, because its files can still be called.",
		CVSS:        cvssNetMedium,
		Fixture: &Fixture{Path: "wp-content/plugins/kestiro-fixture-closed/closed.php",
			Positive: fmt.Sprintf(wpPluginFixture, "Closed", "1.0.0"), Negative: fmt.Sprintf(wpPluginFixture, "Closed", "9.9.9")},
	}
	ruleCMSEnded = &Rule{
		ID: "deps.site-software-out-of-support", Kind: KindDeps, CWE: "CWE-1104", Severity: core.SevHigh, Precise: true,
		Title:       "The site software gets no more security updates",
		Description: "Support for this major version has ended. New flaws in it stay open.",
		Remediation: "Move the site to a supported major version. Check first that each module or extension has a version for it.",
		CVSS:        cvssNetMedium,
		Fixture: &Fixture{Path: "core/lib/Drupal.php",
			Positive: "<?php\nclass Drupal {\n  const VERSION = '9.5.11';\n}\n", Negative: "<?php\nclass Drupal {\n  const VERSION = '99.1.0';\n}\n"},
	}
)

func init() { register(ruleCMSVulnerable, ruleCMSClosed, ruleCMSEnded) }

// siteHits checks WordPress, Drupal and Joomla and the parts installed in
// them against public advisory lists.
func siteHits(rc *runCtx, pkgs []deps.Package) []Hit {
	files := make([]string, 0, len(rc.files))
	for _, f := range rc.files {
		if !f.Test {
			files = append(files, f.Rel)
		}
	}
	items := deps.FindCMS(files, rc.src.readLimited, pkgs)
	items = slices.DeleteFunc(items, func(c deps.CMSItem) bool { return !rc.reports(c.File) })
	if len(items) == 0 {
		return nil
	}
	// Composer sites were already checked for drupal/* packages.
	composer := map[string]bool{}
	for _, p := range pkgs {
		if p.Ecosystem == deps.Packagist {
			composer[strings.TrimPrefix(p.Name, "drupal/")] = true
		}
	}
	list := items[:0]
	for _, c := range items {
		if c.System != "Drupal" || !composer[c.Slug] {
			list = append(list, c)
		}
	}
	items = list

	src := rc.opts.Sites
	if src == nil && rc.opts.Advisories != nil && !rc.opts.Offline {
		return nil // tests with their own lists
	}
	if src == nil {
		cache := advisoryCache(rc)
		osv := rc.opts.Advisories
		if osv == nil {
			osv = &deps.OSV{CacheDir: cache, Offline: rc.opts.Offline, HTTP: rc.opts.HTTPClient}
		}
		src = &deps.CMSLists{CacheDir: cache, Offline: rc.opts.Offline, HTTP: rc.opts.HTTPClient, OSV: osv,
			WordfenceKey: os.Getenv("WORDFENCE_API_KEY"), NVDKey: os.Getenv("NVD_API_KEY"), Progress: func(s string) { rc.progress("%s", s) }}
	}
	rc.progress("Looking up advisories for %d parts of %s", len(items), systemsOf(items))
	found, st := src.Check(rc.ctx, items)
	for _, n := range st.Notes {
		rc.note("%s", n)
	}
	rc.mu.Lock()
	rc.unchecked += st.Unchecked
	rc.later += st.Later
	for _, c := range items {
		rc.packages = append(rc.packages, c.Package())
	}
	rc.mu.Unlock()

	var hits []Hit
	for _, c := range items {
		base := Hit{File: c.File, Line: c.Line, Snippet: c.Slug + "@" + c.Version}
		if end := c.Ended(); !end.IsZero() && time.Now().After(end) {
			h := base
			h.Rule = ruleCMSEnded
			h.Title = fmt.Sprintf("%s %s gets no more security updates since %s", c.Name, c.Version, end.Format("2 January 2006"))
			hits = append(hits, h)
		}
		a := found[c.Key()]
		if a.Closed != "" {
			h := base
			h.Rule = ruleCMSClosed
			h.Title = clipTitle(fmt.Sprintf("The plugin %s was taken out of the WordPress.org directory", c.Name))
			h.Description = fmt.Sprintf("WordPress.org closed the plugin %s (%s). The reason given is: %s. It gets no more updates from there.", c.Name, c.Slug, strings.TrimRight(a.Closed, "."))
			if h.Severity = core.SevMedium; a.ClosedForSecurity {
				h.Severity = core.SevHigh
			}
			h.References = []string{"https://wordpress.org/plugins/" + c.Slug + "/"}
			hits = append(hits, h)
		}
		if len(a.Advisories) > 0 {
			hits = append(hits, siteHit(base, c, a))
		}
	}
	return hits
}

func systemsOf(items []deps.CMSItem) string {
	var names []string
	seen := map[string]bool{}
	for _, c := range items {
		if !seen[c.System] {
			seen[c.System] = true
			names = append(names, c.System)
		}
	}
	return strings.Join(names, ", ")
}

func siteHit(h Hit, c deps.CMSItem, a deps.CMSAnswer) Hit {
	as := a.Advisories
	worst := as[0]
	var ids, refs, fixes []string
	noFix, after := false, ""
	for _, x := range as {
		if x.Severity.Rank() > worst.Severity.Rank() || x.Severity == worst.Severity && x.Score > worst.Score {
			worst = x
		}
		ids = append(ids, cveOf(x))
		if len(refs) < 6 && len(x.References) > 0 {
			refs = append(refs, x.References[0])
		}
		f := x.FixFor(c.Version)
		if f == "" && x.LastAffected != "" {
			after = deps.NewestVersion([]string{after, x.LastAffected})
		} else if f == "" {
			noFix = true
		}
		fixes = append(fixes, f)
	}
	h.Rule, h.Severity, h.References, h.Confidence = ruleCMSVulnerable, worst.Severity, refs, 0.85
	what := c.System + " " + c.Type
	if c.Type == "core" {
		what = "site software"
	}
	h.Title = clipTitle(fmt.Sprintf("%s %s (%s) has %s", c.Name, c.Version, what, plural(len(as), "known vulnerability")))
	if len(worst.CWEs) > 0 {
		h.CWE = worst.CWEs[0]
	}
	if worst.CVSS != "" && findings.ValidateCVSS(worst.CVSS) == nil {
		h.CVSS = worst.CVSS
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s (%s) is affected by %s.", c.Name, c.Version, what, strings.Join(ids[:min(len(ids), 60)], ", "))
	if worst.Summary != "" {
		fmt.Fprintf(&b, " The most serious one: %s.", strings.TrimRight(clipText(worst.Summary, 400), "."))
	}
	b.WriteString(" Kestiro read the version from the files; it did not check whether the part is switched on.")
	h.Description = b.String()
	best := deps.NewestVersion(fixes)
	switch {
	case !noFix && after != "" && deps.NewestVersion([]string{after, best}) == after:
		h.Remediation = fmt.Sprintf("Update %s to a version newer than %s, which still has a flaw. If there is none, turn it off and delete its files.", c.Name, after)
	case best == "" || noFix:
		h.Remediation = fmt.Sprintf("No fixed version is listed for every flaw. Look for an update of %s. If there is none, turn it off and delete its files.", c.Name)
	default:
		h.Remediation = fmt.Sprintf("Update %s to %s or later. Make a backup first, and test the site after the update.", c.Name, best)
	}
	return h
}

// cveOf prefers the CVE number: people look plugins up by it.
func cveOf(a deps.Advisory) string {
	for _, id := range append([]string{a.ID}, a.Aliases...) {
		if strings.HasPrefix(id, "CVE-") {
			return id
		}
	}
	return a.BestID()
}

func clipText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
