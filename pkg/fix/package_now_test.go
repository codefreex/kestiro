// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"strings"
	"testing"
)

func npmLock(copies ...string) string {
	var b strings.Builder
	b.WriteString(`{"name":"shop","lockfileVersion":3,"packages":{"":{"name":"shop"}`)
	for i, v := range copies {
		b.WriteString(`,"node_modules/` + strings.Repeat("a/node_modules/", i) + `minimist":{"version":"` + v + `"}`)
	}
	return b.String() + "}}"
}

// TestREQ_CMP023_OnlyAReadableFileSaysThatAPackageIsGone: a lock file that is
// broken, or that made room for another one, does not close a finding.
func TestREQ_CMP023_OnlyAReadableFileSaysThatAPackageIsGone(t *testing.T) {
	f := depFinding("package-lock.json", "minimist", "1.2.5", "1.2.6")
	for name, c := range map[string]struct {
		files         map[string]string
		found         bool
		flawed, clean string
		unknown       string
	}{
		"as it was":               {files: map[string]string{"package-lock.json": npmLock("1.2.5")}, found: true, flawed: "1.2.5"},
		"upgraded":                {files: map[string]string{"package-lock.json": npmLock("1.2.8")}, found: true, clean: "1.2.8"},
		"one copy is left":        {files: map[string]string{"package-lock.json": npmLock("1.2.8", "1.2.5")}, found: true, flawed: "1.2.5", clean: "1.2.8"},
		"another major version":   {files: map[string]string{"package-lock.json": npmLock("1.2.8", "0.2.4")}, found: true, clean: "0.2.4 1.2.8"},
		"not used any more":       {files: map[string]string{"package-lock.json": npmLock()}},
		"a broken file":           {files: map[string]string{"package-lock.json": "<<<<<<< HEAD\n" + npmLock("1.2.5")}, unknown: "package-lock.json"},
		"now in another file":     {files: map[string]string{"pnpm-lock.yaml": "lockfileVersion: '9.0'\n\npackages:\n\n  minimist@1.2.5:\n    resolution: {integrity: sha512-x}\n"}, found: true, flawed: "1.2.5"},
		"no lock file at all now": {files: map[string]string{"README.md": "hello"}},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := PackageNow(context.Background(), project(t, c.files), f)
			if err != nil {
				t.Fatal(err)
			}
			if p.Found != c.found || strings.Join(p.Flawed, " ") != c.flawed || strings.Join(p.Clean, " ") != c.clean || !strings.Contains(p.Unknown, c.unknown) || c.unknown == "" && p.Unknown != "" {
				t.Fatalf("%+v", p)
			}
		})
	}
}

// A package that left its file may have moved into one that this file names, or
// that a build tool reads with it. Then the flaw is not gone.
func TestAPackageThatMovedIsNotGone(t *testing.T) {
	for name, c := range map[string]struct {
		files              map[string]string
		file, pkg, unknown string
	}{
		"an included list": {files: map[string]string{"requirements.txt": "-r reqs/base.txt\n", "reqs/base.txt": "Django==3.2.0\n"},
			file: "requirements.txt", pkg: "django", unknown: "reqs/base.txt still has version 3.2.0"},
		"a list of versions": {files: map[string]string{"build.gradle": "dependencies {\n implementation libs.log\n}\n",
			"gradle/libs.versions.toml": "[versions]\nv='3.2.0'\n[libraries]\nlog={module='a:b',version.ref='v'}\n"},
			file: "build.gradle", pkg: "a:b", unknown: "gradle/libs.versions.toml still has version 3.2.0"},
		"moved and upgraded": {files: map[string]string{"requirements.txt": "-r reqs/base.txt\n", "reqs/base.txt": "django==3.2.9\n"},
			file: "requirements.txt", pkg: "django"},
		"moved without a version": {files: map[string]string{"requirements.txt": "-r reqs/base.txt\n", "reqs/base.txt": "django\n"},
			file: "requirements.txt", pkg: "django", unknown: "reqs/base.txt"},
		"really gone": {files: map[string]string{"requirements.txt": "-r reqs/base.txt\n", "reqs/base.txt": "flask==3.0.0\n"},
			file: "requirements.txt", pkg: "django"},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := PackageNow(context.Background(), project(t, c.files), depFinding(c.file, c.pkg, "3.2.0", "3.2.9"))
			if err != nil {
				t.Fatal(err)
			}
			if p.Found || !strings.Contains(p.Unknown, c.unknown) || c.unknown == "" && p.Unknown != "" {
				t.Fatalf("%+v", p)
			}
		})
	}
}
