// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

var log4Shell = deps.Advisory{ID: "GHSA-jfh8-c2jp-5v3q", Aliases: []string{"CVE-2021-44228"}, Summary: "Remote code injection in Log4j", Severity: core.SevCritical, Fixed: []string{"2.15.0"}}

func scanDeps(t *testing.T, files map[string]string, o Options) *Result {
	t.Helper()
	fsys := fstest.MapFS{}
	for f, text := range files {
		fsys[f] = &fstest.MapFile{Data: []byte(text)}
	}
	o.FS, o.Kinds, o.Offline = fsys, []Kind{KindDeps}, true
	if o.Advisories == nil {
		o.Advisories = deps.Static{"Maven|org.apache.logging.log4j:log4j-core|2.14.1": {log4Shell}, "npm|lodash|4.17.15": {log4Shell}}
	}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	// The check for invented names is about something else.
	res.Notes = slices.DeleteFunc(res.Notes, func(n string) bool { return strings.Contains(n, "brand-new names") })
	return res
}

// TestREQ_DET005_VulnerablePackageInBuildFile: Log4Shell in a build.gradle
// without a lock file is found, like in a lock file.
func TestREQ_DET005_VulnerablePackageInBuildFile(t *testing.T) {
	res := scanDeps(t, map[string]string{"build.gradle": "dependencies {\n  implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n}\n"}, Options{})
	if len(res.Hits) != 1 {
		t.Fatalf("hits %v, notes %q", ruleIDs(res.Hits), res.Notes)
	}
	h := res.Hits[0]
	if h.File != "build.gradle" || h.Line != 2 || h.Severity != core.SevCritical || !strings.Contains(h.Remediation, "to 2.15.0 or later in build.gradle") {
		t.Errorf("%+v", h)
	}
	if res.CoveragePct >= 100 || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "bring in") {
		t.Errorf("coverage %v, notes %q", res.CoveragePct, res.Notes)
	}
}

// TestREQ_DET005_CoverageCountsUncheckedPackages: a scan does not claim that
// everything was looked at when packages have no exact version.
func TestREQ_DET005_CoverageCountsUncheckedPackages(t *testing.T) {
	js := map[string]string{"package.json": `{"dependencies":{"lodash":"^4.17.15","a":"1.0.0"}}`}
	res := scanDeps(t, js, Options{})
	if res.CoveragePct != 50 || len(res.Hits) != 0 || len(res.Open) != 1 || res.Open[0].Packages != 1 || len(res.Notes) != 1 ||
		!strings.Contains(res.Notes[0], "package.json names 1 package without an exact version, so it was not checked") || !strings.Contains(res.Notes[0], "npm install --package-lock-only") {
		t.Errorf("coverage %v, open %+v, notes %q", res.CoveragePct, res.Open, res.Notes)
	}
	js["package-lock.json"] = `{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.15"},"node_modules/a":{"version":"1.0.0"}}}`
	res = scanDeps(t, js, Options{})
	if res.CoveragePct != 100 || len(res.Hits) != 1 || res.Hits[0].File != "package-lock.json" || len(res.Notes) != 0 {
		t.Errorf("with a lock file: coverage %v, hits %v, notes %q", res.CoveragePct, ruleIDs(res.Hits), res.Notes)
	}
	res = scanDeps(t, js, Options{Files: []string{"package.json"}})
	if res.CoveragePct != 100 || len(res.Hits) != 0 || len(res.Notes) != 0 {
		t.Errorf("only the manifest changed: coverage %v, hits %v, notes %q", res.CoveragePct, ruleIDs(res.Hits), res.Notes)
	}
	// Nothing could be looked up at all.
	res = scanDeps(t, js, Options{Advisories: &deps.OSV{CacheDir: t.TempDir(), Offline: true}})
	if res.CoveragePct != 0 || res.Unchecked != 2 {
		t.Errorf("offline without stored lists: coverage %v, unchecked %d", res.CoveragePct, res.Unchecked)
	}
}

// TestREQ_DET005_ManifestsOutsideTheProject: tests, installed packages and
// build output are left out, as for the rest of the scan.
func TestREQ_DET005_ManifestsOutsideTheProject(t *testing.T) {
	const js = `{"dependencies":{"lodash":"4.17.15","b":"^1"}}`
	res := scanDeps(t, map[string]string{"node_modules/x/package.json": js, "vendor/x/composer.json": js, "test/fixtures/package.json": js, "dist/package.json": js, "tests/app/build.gradle": "api 'a:b:1.0'", "a.txt": ""}, Options{})
	if len(res.Hits)+len(res.Packages)+len(res.Open)+len(res.Notes) != 0 || res.CoveragePct != 100 {
		t.Errorf("hits %v, packages %v, notes %q", ruleIDs(res.Hits), res.Packages, res.Notes)
	}
}

// TestREQ_DET005_CoverageIsNotCompleteWithUnreadFiles: a vulnerable package
// is found where it is written, and a list that was not read lowers the
// coverage.
func TestREQ_DET005_CoverageIsNotCompleteWithUnreadFiles(t *testing.T) {
	const old = "org.apache.logging.log4j:log4j-core:2.14.1"
	const lock = "org.apache.logging.log4j:log4j-core:2.17.1=runtimeClasspath\n"
	for name, files := range map[string]map[string]string{
		"own configuration": {"build.gradle": "dependencies {\n  shade '" + old + "'\n}\n"},
		"variable":          {"build.gradle": "def lib = '" + old + "'\ndependencies {\n  implementation(lib)\n}\n"},
		"other lock file":   {"settings.gradle": "include 'sub'", "gradle.lockfile": lock, "sub/build.gradle": "dependencies {\n  implementation '" + old + "'\n}\n"},
		"folder named bin":  {"package.json": "{}", "package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","bin": {"a":"a.js"}}}}`, "bin/package.json": `{"dependencies":{"lodash":"4.17.15"}}`},
	} {
		if res := scanDeps(t, files, Options{}); len(res.Hits) != 1 || res.CoveragePct >= 100 || len(res.Notes) == 0 {
			t.Errorf("%s: coverage %v, hits %v, notes %q", name, res.CoveragePct, ruleIDs(res.Hits), res.Notes)
		}
	}
	for name, files := range map[string]map[string]string{
		"missing list": {"requirements.txt": "-r gone.txt\nflask==1.0\n"},
		"setup.py":     {"setup.py": "from setuptools import setup\nsetup(install_requires=['django==3.2.0'])\n"},
	} {
		if res := scanDeps(t, files, Options{}); res.CoveragePct >= 100 || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "not checked") {
			t.Errorf("%s: coverage %v, notes %q", name, res.CoveragePct, res.Notes)
		}
	}
}
