// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify_test

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// realProject is an open-source project at a fixed release. It is downloaded
// for the test and never kept in this repository.
type realProject struct {
	name, repo, ref string
	// sample is a small project of our own, for a package manager with no
	// suitable open-source project. Its packages are real.
	sample map[string]string
	// file is any source file of the package to test.
	file string
	// flaw is a small flawed file added to the copy, and proof the test a
	// model would write for it. The flaw is ours, not the project's.
	flawFile, flaw   string
	proofFile, proof string
	command          []string
	// ownTests replaces the project's own test command ("" keeps it).
	ownTests string
	// ownMayFail names tests of the project that need a network or a root
	// user, so a failure there is reported and not hidden.
	ownMayFail string
	// blocked are the hosts that the package manager asks for and that
	// Kestiro keeps out on purpose. Any other blocked host is an error.
	blocked []string
}

// Each sample has two flaws of the same kind. The proof shows the first one
// ("Hello") and never runs the second ("Bye").
const jsFlaw = "exports.greet = function (name) {\n  return '<p>Hello ' + name + '</p>'\n}\nexports.bye = function (name) {\n  return '<p>Bye ' + name + '</p>'\n}\n"
const tsFlaw = "export const greet = (name: string) => {\n  return '<p>Hello ' + name + '</p>'\n}\nexport const bye = (name: string) => {\n  return '<p>Bye ' + name + '</p>'\n}\n"
const pyFlaw = "def greet(name):\n    return '<p>Hello ' + name + '</p>'\n\n\ndef bye(name):\n    return '<p>Bye ' + name + '</p>'\n"
const cFlaw = "#include <stdio.h>\nstatic void kestiro_greet(char *out, size_t n, const char *name) {\n    snprintf(out, n, \"<p>Hello %s</p>\", name);\n}\n" +
	"static inline void kestiro_bye(char *out, size_t n, const char *name) {\n    snprintf(out, n, \"<p>Bye %s</p>\", name);\n}\n"

var realProjects = []realProject{
	{name: "javascript-npm", repo: "jshttp/cookie", ref: "v0.7.2", file: "index.js", flawFile: "kestiro-flaw.js", flaw: jsFlaw, proofFile: "test/kestiro-proof.js",
		proof:   "var assert = require('assert')\nvar g = require('../kestiro-flaw')\ndescribe('escaping', function () { it('escapes', function () {\n assert.ok(g.greet('<script>').indexOf('<script>') < 0, 'P1' + 'P2') }) })\n",
		command: []string{"npx", "mocha", "test/kestiro-proof.js"}},
	{name: "typescript-pnpm", repo: "unjs/defu", ref: "v6.1.4", file: "src/defu.ts", flawFile: "src/kestiro-flaw.ts",
		flaw: tsFlaw, proofFile: "test/kestiro-proof.test.ts",
		proof:    "import { it, expect } from 'vitest'\nimport { greet } from '../src/kestiro-flaw'\nit('escapes', () => { expect(greet('<script>').includes('<script>'), 'P1' + 'P2').toBe(false) })\n",
		command:  []string{"pnpm", "exec", "vitest", "run", "test/kestiro-proof.test.ts"},
		ownTests: "pnpm exec vitest run"},
	{name: "javascript-yarn-1", repo: "facebook/prop-types", ref: "v15.8.1", file: "index.js", flawFile: "kestiro-flaw.js", flaw: jsFlaw, proofFile: "__tests__/kestiroProof-test.js",
		proof:    "it('escapes', () => { const g = require('../kestiro-flaw'); if (g.greet('<script>').includes('<script>')) throw new Error('P1' + 'P2') })\n",
		command:  []string{"npx", "jest", "__tests__/kestiroProof-test.js"},
		ownTests: "npx jest"},
	{name: "typescript-yarn-3", repo: "reduxjs/redux-thunk", ref: "v3.1.0", file: "src/index.ts", flawFile: "src/kestiroFlaw.ts",
		flaw: tsFlaw, proofFile: "proof/test/test.ts",
		proof:    "import { it, expect } from 'vitest'\nimport { greet } from '../../src/kestiroFlaw'\nit('escapes', () => { expect(greet('<script>').includes('<script>'), 'P1' + 'P2').toBe(false) })\n",
		command:  []string{"yarn", "vitest", "run", "--root", "proof"}, // the project's own settings run ./test/test.ts only
		ownTests: "yarn vitest run"},
	{name: "typescript-yarn-4", repo: "reduxjs/reselect", ref: "v5.1.1", file: "src/index.ts", flawFile: "src/kestiroFlaw.ts",
		flaw: tsFlaw, proofFile: "test/kestiro-proof.spec.ts",
		proof:    "import { greet } from '../src/kestiroFlaw'\nit('escapes', () => { expect(greet('<script>').includes('<script>'), 'P1' + 'P2').toBe(false) })\n",
		command:  []string{"yarn", "vitest", "run", "test/kestiro-proof.spec.ts"},
		ownTests: "yarn vitest run"},
	{name: "typescript-bun", repo: "elysiajs/elysia-cors", ref: "1.2.0", file: "src/index.ts", flawFile: "src/kestiro-flaw.ts",
		flaw: tsFlaw, proofFile: "test/kestiro-proof.test.ts",
		proof:    "import { it, expect } from 'bun:test'\nimport { greet } from '../src/kestiro-flaw'\nit('escapes', () => { if (greet('<script>').includes('<script>')) throw new Error('P1' + 'P2') })\n",
		command:  []string{"bun", "test", "test/kestiro-proof.test.ts"},
		ownTests: "bun test"},
	{name: "python-pip", repo: "pallets/itsdangerous", ref: "2.2.0", file: "src/itsdangerous/signer.py", flawFile: "src/itsdangerous/kestiro_flaw.py", flaw: pyFlaw,
		proofFile: "tests/test_kestiro_proof.py",
		proof:     "from itsdangerous.kestiro_flaw import greet\n\ndef test_escapes():\n    assert '<script>' not in greet('<script>'), 'P1' + 'P2'\n",
		command:   []string{"python", "-m", "pytest", "-q", "tests/test_kestiro_proof.py"}},
	{name: "python-poetry", repo: "python-poetry/cleo", ref: "2.1.0", file: "src/cleo/helpers.py", flawFile: "src/cleo/kestiro_flaw.py", flaw: pyFlaw,
		proofFile: "tests/test_kestiro_proof.py",
		proof:     "from cleo.kestiro_flaw import greet\n\ndef test_escapes():\n    assert '<script>' not in greet('<script>'), 'P1' + 'P2'\n",
		command:   []string{"python", "-m", "pytest", "-q", "tests/test_kestiro_proof.py"}},
	{name: "python-uv", repo: "pallets/click", ref: "8.2.1", file: "src/click/core.py", flawFile: "src/click/kestiro_flaw.py", flaw: pyFlaw,
		proofFile: "tests/test_kestiro_proof.py",
		proof:     "from click.kestiro_flaw import greet\n\ndef test_escapes():\n    assert '<script>' not in greet('<script>'), 'P1' + 'P2'\n",
		command:   []string{"python", "-m", "pytest", "-q", "tests/test_kestiro_proof.py"},
		// test_echo_via_pager fails at random in click 8.2.1 itself: the same
		// happens in the same image without Kestiro (2 to 7 failures a run).
		ownTests: "python -m pytest -q --deselect tests/test_utils.py::test_echo_via_pager"},
	{name: "java-maven", repo: "apache/commons-cli", ref: "rel/commons-cli-1.9.0", file: "src/main/java/org/apache/commons/cli/Option.java",
		flawFile: "src/main/java/org/apache/commons/cli/KestiroFlaw.java",
		flaw:     "package org.apache.commons.cli;\n\nfinal class KestiroFlaw {\n    static String greet(String name) {\n        return \"<p>Hello \" + name + \"</p>\";\n    }\n\n    static String bye(String name) {\n        return \"<p>Bye \" + name + \"</p>\";\n    }\n}\n", proofFile: "src/test/java/org/apache/commons/cli/KestiroProofTest.java",
		proof:   "package org.apache.commons.cli;\n\nimport static org.junit.jupiter.api.Assertions.assertFalse;\nimport org.junit.jupiter.api.Test;\n\nclass KestiroProofTest {\n    @Test\n    void escapes() {\n        assertFalse(KestiroFlaw.greet(\"<script>\").contains(\"<script>\"), \"P1\" + \"P2\");\n    }\n}\n",
		command: []string{"mvn", "-B", "-ntp", "-o", "test", "-Dtest=KestiroProofTest"}},
	{name: "java-gradle", repo: "auth0/java-jwt", ref: "4.5.0", file: "lib/src/main/java/com/auth0/jwt/JWT.java",
		flawFile: "lib/src/main/java/com/auth0/jwt/KestiroFlaw.java",
		flaw:     "package com.auth0.jwt;\n\nfinal class KestiroFlaw {\n    static String greet(String name) {\n        return \"<p>Hello \" + name + \"</p>\";\n    }\n\n    static String bye(String name) {\n        return \"<p>Bye \" + name + \"</p>\";\n    }\n}\n", proofFile: "lib/src/test/java/com/auth0/jwt/KestiroProofTest.java",
		proof:    "package com.auth0.jwt;\n\nimport org.junit.Assert;\nimport org.junit.Test;\n\npublic class KestiroProofTest {\n    @Test\n    public void escapes() {\n        Assert.assertFalse(\"P1\" + \"P2\", KestiroFlaw.greet(\"<script>\").contains(\"<script>\"));\n    }\n}\n",
		command:  []string{"./gradlew", "--no-daemon", "--offline", ":java-jwt:test", "--tests", "com.auth0.jwt.KestiroProofTest"},
		ownTests: "./gradlew --no-daemon --offline :java-jwt:test"},
	{name: "kotlin-gradle", repo: "npryce/hamkrest", ref: "1.8.0.1", file: "src/main/kotlin/com/natpryce/hamkrest/matching.kt",
		flawFile: "src/main/kotlin/com/natpryce/hamkrest/KestiroFlaw.kt",
		flaw:     "package com.natpryce.hamkrest\n\nfun kestiroGreet(name: String): String {\n    return \"<p>Hello \" + name + \"</p>\"\n}\n\nfun kestiroBye(name: String): String {\n    return \"<p>Bye \" + name + \"</p>\"\n}\n", proofFile: "src/test/kotlin/com/natpryce/hamkrest/KestiroProofTest.kt",
		proof:   "package com.natpryce.hamkrest\n\nimport org.junit.Assert\nimport org.junit.Test\n\nclass KestiroProofTest {\n    @Test\n    fun escapes() {\n        Assert.assertFalse(\"P1\" + \"P2\", kestiroGreet(\"<script>\").contains(\"<script>\"))\n    }\n}\n",
		command: []string{"./gradlew", "--no-daemon", "--offline", "test", "--tests", "com.natpryce.hamkrest.KestiroProofTest"}},
	{name: "csharp-dotnet", repo: "ardalis/GuardClauses", ref: "v5.0", file: "src/GuardClauses/Guard.cs", flawFile: "src/GuardClauses/KestiroFlaw.cs",
		flaw: "namespace Ardalis.GuardClauses;\n\npublic static class KestiroFlaw\n{\n    public static string Greet(string name)\n    {\n        return \"<p>Hello \" + name + \"</p>\";\n    }\n\n    public static string Bye(string name)\n    {\n        return \"<p>Bye \" + name + \"</p>\";\n    }\n}\n", proofFile: "test/GuardClauses.UnitTests/KestiroProofTest.cs",
		proof:   "using Ardalis.GuardClauses;\nusing Xunit;\n\nnamespace GuardClauses.UnitTests;\n\npublic class KestiroProofTest\n{\n    [Fact]\n    public void Escapes() => Assert.False(KestiroFlaw.Greet(\"<script>\").Contains(\"<script>\"), \"P1\" + \"P2\");\n}\n",
		command: []string{"dotnet", "test", "--no-restore", "--filter", "KestiroProofTest"}},
	{name: "go", repo: "spf13/cobra", ref: "v1.9.1", file: "command.go", flawFile: "kestiro_flaw.go",
		flaw: "package cobra\n\nfunc kestiroGreet(name string) string {\n\treturn \"<p>Hello \" + name + \"</p>\"\n}\n\nfunc kestiroBye(name string) string {\n\treturn \"<p>Bye \" + name + \"</p>\"\n}\n", proofFile: "kestiro_proof_test.go",
		proof:   "package cobra\n\nimport (\n\t\"strings\"\n\t\"testing\"\n)\n\nfunc TestKestiroProof(t *testing.T) {\n\tif strings.Contains(kestiroGreet(\"<script>\"), \"<script>\") {\n\t\tt.Fatal(\"P1\" + \"P2\")\n\t}\n}\n",
		command: []string{"go", "test", "-count=1", "-run", "TestKestiroProof", "."}},
	{name: "php-composer", repo: "michelf/php-markdown", ref: "2.0.0", file: "Michelf/Markdown.php", flawFile: "Michelf/KestiroFlaw.php",
		flaw: "<?php\n\nnamespace Michelf;\n\nfinal class KestiroFlaw\n{\n    public static function greet(string $name): string\n    {\n        return '<p>Hello ' . $name . '</p>';\n    }\n\n    public static function bye(string $name): string\n    {\n        return '<p>Bye ' . $name . '</p>';\n    }\n}\n", proofFile: "test/unit/KestiroProofTest.php",
		proof:   "<?php\n\nuse Michelf\\KestiroFlaw;\nuse PHPUnit\\Framework\\TestCase;\n\nfinal class KestiroProofTest extends TestCase\n{\n    public function testEscapes(): void\n    {\n        self::assertStringNotContainsString('<script>', KestiroFlaw::greet('<script>'), 'P1' . 'P2');\n    }\n}\n",
		command: []string{"vendor/bin/phpunit", "test/unit/KestiroProofTest.php"},
		blocked: []string{"packagist.org:443"}}, // install statistics
	{name: "ruby-bundler", repo: "jwt/ruby-jwt", ref: "v2.10.1", file: "lib/jwt.rb", flawFile: "lib/jwt/kestiro_flaw.rb",
		flaw: "# frozen_string_literal: true\n\nmodule KestiroFlaw\n  def self.greet(name)\n    \"<p>Hello #{name}</p>\"\n  end\n\n  def self.bye(name)\n    \"<p>Bye #{name}</p>\"\n  end\nend\n", proofFile: "spec/kestiro_proof_spec.rb",
		proof:   "require_relative '../lib/jwt/kestiro_flaw'\n\nRSpec.describe KestiroFlaw do\n  it 'escapes' do\n    expect(KestiroFlaw.greet('<script>')).not_to include('<script>'), 'P1' + 'P2'\n  end\nend\n",
		command: []string{"bundle", "exec", "rspec", "spec/kestiro_proof_spec.rb"}},
	{name: "rust-cargo", repo: "dtolnay/semver", ref: "1.0.26", file: "src/lib.rs", flawFile: "tests/kestiro_flaw/mod.rs",
		flaw: "pub fn greet(name: &str) -> String {\n    format!(\"<p>Hello {}</p>\", name)\n}\n\n#[allow(dead_code)]\npub fn bye(name: &str) -> String {\n    format!(\"<p>Bye {}</p>\", name)\n}\n", proofFile: "tests/kestiro_proof.rs",
		proof:   "mod kestiro_flaw;\n\n#[test]\nfn escapes() {\n    assert!(!kestiro_flaw::greet(\"<script>\").contains(\"<script>\"), \"{}{}\", \"P1\", \"P2\");\n}\n",
		command: []string{"cargo", "test", "--test", "kestiro_proof"}},
	{name: "c-cmake", repo: "DaveGamble/cJSON", ref: "v1.7.18", file: "cJSON.c", flawFile: "kestiro_flaw.h",
		flaw: cFlaw, proofFile: "tests/kestiro_proof.c",
		proof:   "#include <string.h>\n#include \"../kestiro_flaw.h\"\n\nint main(void) {\n    char out[128];\n    kestiro_greet(out, sizeof out, \"<script>\");\n    if (strstr(out, \"<script>\")) {\n        printf(\"%s%s\\n\", \"P1\", \"P2\");\n        return 1;\n    }\n    return 0;\n}\n",
		command: []string{"sh", "-c", "gcc tests/kestiro_proof.c -o /kestiro/home/kestiro_proof && /kestiro/home/kestiro_proof"}},
	{name: "c-make", repo: "zserge/jsmn", ref: "v1.1.0", file: "jsmn.h", flawFile: "kestiro_flaw.h",
		flaw: cFlaw, proofFile: "test/kestiro_proof.c",
		proof:   "#include <string.h>\n#include \"../kestiro_flaw.h\"\n\nint main(void) {\n    char out[128];\n    kestiro_greet(out, sizeof out, \"<script>\");\n    if (strstr(out, \"<script>\")) {\n        printf(\"%s%s\\n\", \"P1\", \"P2\");\n        return 1;\n    }\n    return 0;\n}\n",
		command: []string{"sh", "-c", "gcc test/kestiro_proof.c -o /kestiro/home/kestiro_proof && /kestiro/home/kestiro_proof"}},
	{name: "python-pipenv", file: "app.py", flawFile: "kestiro_flaw.py", flaw: pyFlaw, proofFile: "test_kestiro_proof.py",
		sample: map[string]string{
			"Pipfile":     "[[source]]\nurl = \"https://pypi.org/simple\"\nverify_ssl = true\nname = \"pypi\"\n\n[packages]\nitsdangerous = \"==2.2.0\"\n\n[dev-packages]\npytest = \"==8.3.4\"\n\n[requires]\npython_version = \"3.12\"\n",
			"app.py":      "from itsdangerous import Signer\n\n\ndef sign(value):\n    return Signer('sample').sign(value)\n",
			"test_app.py": "from app import sign\n\n\ndef test_sign():\n    assert sign(b'x').startswith(b'x.')\n"},
		proof:   "from kestiro_flaw import greet\n\ndef test_escapes():\n    assert '<script>' not in greet('<script>'), 'P1' + 'P2'\n",
		command: []string{"python", "-m", "pytest", "-q", "test_kestiro_proof.py"}},
	{name: "cpp-cmake", repo: "jarro2783/cxxopts", ref: "v3.2.1", file: "include/cxxopts.hpp", flawFile: "src/kestiro_flaw.hpp",
		flaw: "#include <string>\ninline std::string kestiro_greet(const std::string &name) {\n    return \"<p>Hello \" + name + \"</p>\";\n}\ninline std::string kestiro_bye(const std::string &name) {\n    return \"<p>Bye \" + name + \"</p>\";\n}\n", proofFile: "test/kestiro_proof.cpp",
		proof:   "#include <iostream>\n#include \"../src/kestiro_flaw.hpp\"\n\nint main() {\n    if (kestiro_greet(\"<script>\").find(\"<script>\") != std::string::npos) {\n        std::cout << \"P1\" << \"P2\" << std::endl;\n        return 1;\n    }\n    return 0;\n}\n",
		command: []string{"sh", "-c", "g++ test/kestiro_proof.cpp -o /kestiro/home/kestiro_proof && /kestiro/home/kestiro_proof"}},
}

// ranLine is a test runner's summary, for the log.
var ranLine = regexp.MustCompile(`(?i)[1-9]\d* (passed|passing|pass$|examples?,|tests? passed)|^ok \([1-9]|ok .+[\d.]+s$|Passed!  -|Tests run: \d+, .*[^s]$|out of [1-9]|# (tests|pass) [1-9]|BUILD SUCCESSFUL|\d+ specs|PASSED`)

// fetchProject downloads and unpacks a release into a new folder.
func fetchProject(t *testing.T, p realProject) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), path.Base(p.repo+p.name))
	if p.sample != nil {
		for name, body := range p.sample {
			writeInto(t, dir, name, body)
		}
		return dir
	}
	resp, err := http.Get("https://codeload.github.com/" + p.repo + "/tar.gz/refs/tags/" + p.ref)
	if err != nil {
		t.Skipf("the project could not be downloaded: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("download %s %s: %s", p.repo, p.ref, resp.Status)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return dir
		}
		if err != nil {
			t.Fatal(err)
		}
		_, rel, ok := strings.Cut(h.Name, "/")
		if !ok || rel == "" || !filepath.IsLocal(rel) {
			continue
		}
		full := filepath.Join(dir, rel)
		switch h.Typeflag {
		case tar.TypeDir:
			err = os.MkdirAll(full, 0o700)
		case tar.TypeReg:
			_ = os.MkdirAll(filepath.Dir(full), 0o700)
			var f *os.File
			if f, err = os.OpenFile(full, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(h.Mode)&0o700|0o600); err == nil {
				_, err = io.Copy(f, tr)
				f.Close()
			}
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestREQ_DET020_RealProjectsInEveryLanguage installs the real packages of a
// real open-source project per language and package manager, runs its own
// tests with no network, then reproduces a flaw and stores a signed proof.
//
// It needs Docker and the internet, and runs only when
// KESTIRO_REAL_PROJECTS is set ("all" or a pattern). The tests a model would
// write come from a scripted local model server: no real model is used.
func TestREQ_DET020_RealProjectsInEveryLanguage(t *testing.T) {
	want := os.Getenv("KESTIRO_REAL_PROJECTS")
	if want == "" {
		t.Skip("set KESTIRO_REAL_PROJECTS=all to run this against real projects (needs Docker and the internet)")
	}
	if want == "all" {
		want = "."
	}
	re := regexp.MustCompile(want)
	pref := os.Getenv("KESTIRO_REAL_SANDBOX")
	ctx := context.Background()
	for _, p := range realProjects {
		if !re.MatchString(p.name) {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			root := fetchProject(t, p)
			t.Setenv("KESTIRO_HOME", t.TempDir())
			sb := &verify.Sandbox{Preference: pref, Log: func(s string) { t.Log(s) }}
			var cmd []string
			if p.ownTests != "" {
				cmd = verify.SplitCommand(p.ownTests)
			}
			start := time.Now()
			c, err := sb.Check(ctx, root, p.file, cmd, false, t.TempDir())
			if err != nil {
				out := ""
				if pe := (*verify.PackagesError)(nil); asPackages(err, &pe) {
					out = pe.Output
				}
				t.Fatalf("check: %v\n%s", err, out)
			}
			info, _ := json.Marshal(c.Packages)
			t.Logf("PROJECT %s %s | %s | image %s | %s | step A+B %.1fs, tests %.1fs, network %s | own tests ran and passed=%v (exit %d)\npackages %s",
				orSample(p.repo), p.ref, c.Project, c.Image, c.Isolation, time.Since(start).Seconds(), c.Seconds, c.Network, c.Passed, c.ExitCode, info)
			if c.Network != string(sandbox.NetworkNone) || c.Packages == nil || !slices.Equal(c.Packages.Blocked, p.blocked) {
				t.Errorf("network %q, packages %s", c.Network, info)
			}
			if c.NoTests {
				t.Errorf("no test of the project's own ran:\n%s", c.Output)
			}
			for _, l := range strings.Split(c.Output, "\n") {
				if ranLine.MatchString(l) {
					t.Logf("OWN TESTS %s", strings.TrimSpace(l))
				}
			}
			if c.Packages != nil && c.Packages.Warning != "" {
				t.Logf("WARNING %s", c.Packages.Warning)
			}
			if !c.Passed {
				if p.ownMayFail == "" {
					t.Errorf("the project's own tests did not pass offline:\n%s", c.Output)
				} else {
					t.Logf("own tests: %s\n%s", p.ownMayFail, c.Output)
				}
			}

			// The proof: add our flawed file, then verify the finding.
			writeInto(t, root, p.flawFile, p.flaw)
			db, err := store.Open(ctx, ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			signer, _ := evidence.NewSigner()
			st := findings.New(db, findings.Options{Trusted: []ed25519.PublicKey{signer.Pub}})
			proj, err := st.EnsureProject(ctx, root, p.name)
			if err != nil {
				t.Fatal(err)
			}
			in := findings.Input{}
			in.Kind, in.RuleID, in.CWE, in.Title = "code", "code/xss-concat", "CWE-79", "User input placed in HTML without escaping"
			in.Severity, in.Label = core.SevHigh, core.LabelLikely
			lineOf := func(text string) int {
				before, _, ok := strings.Cut(p.flaw, text)
				if !ok {
					t.Fatalf("the sample flaw has no line with %s", text)
				}
				return 1 + strings.Count(before, "\n")
			}
			in.Location = core.Location{File: p.flawFile, StartLine: lineOf("<p>Hello")}
			other := in // the flaw that the test below never runs
			other.Title, other.Location.StartLine = "User input placed in the other page", lineOf("<p>Bye")
			res, err := st.Ingest(ctx, proj.ID, "", []findings.Input{in, other}, findings.IngestOptions{})
			if err != nil || len(res.IDs) != 2 {
				t.Fatal(err, res.IDs)
			}
			m := verifytest.NewModel(t, func(mc verifytest.ModelCall) string {
				if _, out, again := strings.Cut(mc.User, "\nOutput:\n"); again {
					t.Errorf("the test did not run cleanly the first time:\n%s", out)
				}
				body := strings.ReplaceAll(strings.ReplaceAll(p.proof, "P1", "KESTIRO_PROOF:"), "P2", verifytest.Nonce(mc.User))
				return verifytest.JSON(map[string]any{"path": p.proofFile, "language": p.name, "command": p.command, "content": body})
			})
			start = time.Now()
			opts := verify.Options{Store: st, ProjectID: proj.ID, Root: root, Model: verifytest.Router(t, m, "claude-test", m, "gpt-test"),
				Sandbox: &verify.Sandbox{Preference: pref, DB: db}, Signer: signer, EvidenceDir: t.TempDir(), TempDir: t.TempDir(), Attempts: 2}
			vr, err := verify.Run(ctx, opts, res.IDs[0])
			if err != nil {
				t.Fatal(err)
			}
			if vr.Outcome != verify.Reproduced || vr.Label != core.LabelVerified {
				b, _ := json.MarshalIndent(vr, "", " ")
				t.Fatalf("proof: %s", b)
			}
			rep := evidence.Verify(vr.Proof, []ed25519.PublicKey{signer.Pub})
			if rep.Result != evidence.Valid || vr.Sandbox.Network != "none" || vr.Sandbox.Packages == nil {
				t.Fatalf("proof bundle: %v %+v", rep.Result, vr.Sandbox)
			}
			if !strings.Contains(vr.Reason, "; it goes through line ") {
				b, _ := os.ReadFile(filepath.Join(vr.Proof, "second-run.txt"))
				t.Errorf("the second run did not say that it stopped at the reported line: %s\n%s", vr.Reason, b)
			}
			t.Logf("REASON %s", vr.Reason)
			took := time.Since(start).Seconds()
			opts.Attempts = 1
			ov, err := verify.Run(ctx, opts, res.IDs[1])
			if err != nil {
				t.Fatal(err)
			}
			if ov.Outcome != verify.Inconclusive || ov.Label != core.LabelLikely || ov.Proof != "" || !strings.Contains(ov.Reason, "the test never gets to line ") {
				t.Errorf("a test of the first flaw was used for the second one: %s, %s: %s", ov.Label, ov.Outcome, ov.Reason)
			}
			t.Logf("OTHER %s | %s", ov.Outcome.Text(), ov.Reason)
			t.Logf("PROOF %s | %s in %.1fs | reused packages=%v | signed proof valid", p.name, vr.Outcome.Text(), took, vr.Sandbox.Packages.Reused)
		})
	}
}

func orSample(repo string) string {
	if repo == "" {
		return "our own small sample"
	}
	return repo
}

func writeInto(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func asPackages(err error, out **verify.PackagesError) bool {
	for err != nil {
		if pe, ok := err.(*verify.PackagesError); ok {
			*out = pe
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
