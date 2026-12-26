// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/verify"
	"github.com/codefreex/kestiro/pkg/verify/verifytest"
)

// realUpgrade is a small project with a real package that has a real, public
// advisory. Its own test uses the package.
type realUpgrade struct {
	name  string
	files map[string]string
	// lock writes the first lock file, with the version that has the flaw.
	lock string
	keep []string // the files that lock writes
	// file, pkg, from and to are what the finding says.
	file, pkg, from, to string
	test                string
	// notes is false when the package has no release notes for these versions.
	notes bool
}

const (
	nodeTest = "const test=require('node:test'),assert=require('node:assert'),_=require('lodash');\ntest('adds',()=>assert.equal(_.sum([1,2]),3));\ntest('trims',()=>assert.equal(_.trim(' a '),'a'));\n"
	nodePkg  = "{\n  \"name\": \"shop\",\n  \"version\": \"1.0.0\",\n  \"private\": true,\n  \"scripts\": {\n    \"test\": \"node --test\"\n  },\n  \"dependencies\": {\n    \"lodash\": \"^4.17.15\"\n  }\n}\n"
	nestPkg  = "{\n  \"name\": \"shop\",\n  \"version\": \"1.0.0\",\n  \"private\": true,\n  \"scripts\": {\n    \"test\": \"node --test\"\n  },\n  \"dependencies\": {\n    \"mkdirp\": \"0.5.5\"\n  }\n}\n"
	nestTest = "const test=require('node:test'),assert=require('node:assert'),m=require('mkdirp');\ntest('loads',()=>assert.equal(typeof m.sync,'function'));\n"
	pyTest   = "import jinja2\n\n\ndef test_render():\n    assert jinja2.Template('hi {{ n }}').render(n='x') == 'hi x'\n"
	pyVenv   = `python -m venv "$PWD/.kestiro-v" && "$PWD/.kestiro-v/bin/pip" install -q `
	junitPom = `<dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId><version>5.10.2</version><scope>test</scope></dependency>`
	javaMain = "package shop;\n\npublic class Names {\n  public static String title(String s) { return org.apache.commons.text.WordUtils.capitalize(s); }\n}\n"
	javaTest = "package shop;\n\nimport static org.junit.jupiter.api.Assertions.assertEquals;\nimport org.junit.jupiter.api.Test;\n\nclass NamesTest {\n  @Test void title() { assertEquals(\"Ada Love\", Names.title(\"ada love\")); }\n}\n"
	jvmProxy = `x="${HTTP_PROXY#http://}"; x="${x%/}"; export JAVA_TOOL_OPTIONS="-Dhttp.proxyHost=${x%:*} -Dhttp.proxyPort=${x##*:} -Dhttps.proxyHost=${x%:*} -Dhttps.proxyPort=${x##*:}"; export GRADLE_USER_HOME="$PWD/.kestiro-g"; `
	getPHP   = `php -r '$o=["http"=>["proxy"=>str_replace("http://","tcp://",rtrim(getenv("HTTPS_PROXY"),"/")),"request_fulluri"=>true]]; exit(copy("https://getcomposer.org/download/latest-2.x/composer.phar", ".kestiro-c", stream_context_create($o))?0:1);' && export COMPOSER_HOME="$PWD/.kestiro-ch" && `
)

var realUpgrades = []realUpgrade{
	{"npm", map[string]string{"package.json": nodePkg, "shop.test.js": nodeTest},
		`cp package.json .p && npm install --package-lock-only --ignore-scripts lodash@4.17.15 && cp .p package.json && npm install --package-lock-only --ignore-scripts`, []string{"package-lock.json"},
		"package-lock.json", "lodash", "4.17.15", "4.17.21", "npm test", false},
	{"npm-nested", map[string]string{"package.json": nestPkg, "shop.test.js": nestTest},
		`cp package.json .p && npm install --package-lock-only --ignore-scripts minimist@1.2.5 && cp .p package.json && npm install --package-lock-only --ignore-scripts`, []string{"package-lock.json"},
		"package-lock.json", "minimist", "1.2.5", "1.2.6", "npm test", true},
	{"pnpm", map[string]string{"package.json": nodePkg, "shop.test.js": nodeTest},
		`npm install --global --prefix "$PWD/.kestiro-n" pnpm@10 && export PATH="$PWD/.kestiro-n/bin:$PATH" npm_config_store_dir="$PWD/.kestiro-s" && cp package.json .p && sed -i 's/\^4.17.15/4.17.15/' package.json && pnpm install --lockfile-only --ignore-scripts && cp .p package.json && pnpm install --lockfile-only --ignore-scripts --no-frozen-lockfile`, []string{"pnpm-lock.yaml"},
		"pnpm-lock.yaml", "lodash", "4.17.15", "4.17.21", "pnpm test", false},
	{"pnpm-nested", map[string]string{"package.json": nestPkg, "shop.test.js": nestTest},
		`npm install --global --prefix "$PWD/.kestiro-n" pnpm@10 && export PATH="$PWD/.kestiro-n/bin:$PATH" npm_config_store_dir="$PWD/.kestiro-s" && cp package.json .p && pnpm add --lockfile-only --ignore-scripts minimist@1.2.5 && cp .p package.json && pnpm install --lockfile-only --ignore-scripts --no-frozen-lockfile`, []string{"pnpm-lock.yaml"},
		"pnpm-lock.yaml", "minimist", "1.2.5", "1.2.6", "pnpm test", true},
	{"yarn1", map[string]string{"package.json": nodePkg, "shop.test.js": nodeTest},
		`export YARN_CACHE_FOLDER="$PWD/.kestiro-y" && cp package.json .p && sed -i 's/\^4.17.15/4.17.15/' package.json && yarn install --ignore-scripts --non-interactive && cp .p package.json && sed -i 's/lodash@4.17.15/lodash@^4.17.15/' yarn.lock && rm -rf node_modules`, []string{"yarn.lock"},
		"yarn.lock", "lodash", "4.17.15", "4.17.21", "yarn test", false},
	{"yarn1-nested", map[string]string{"package.json": nestPkg, "shop.test.js": nestTest},
		`export YARN_CACHE_FOLDER="$PWD/.kestiro-y" && cp package.json .p && yarn add --ignore-scripts --non-interactive minimist@1.2.5 && cp .p package.json && sed -i 's/^minimist@1.2.5, minimist@/minimist@/' yarn.lock && rm -rf node_modules`, []string{"yarn.lock"},
		"yarn.lock", "minimist", "1.2.5", "1.2.6", "yarn test", true},
	{"yarn4", map[string]string{"package.json": strings.Replace(nodePkg, "\"private\"", "\"packageManager\": \"yarn@4.9.2\",\n  \"private\"", 1), ".yarnrc.yml": "nodeLinker: node-modules\n", "shop.test.js": nodeTest},
		`npm install --global --prefix "$PWD/.kestiro-n" @yarnpkg/cli-dist@4.9.2 && export PATH="$PWD/.kestiro-n/bin:$PATH" YARN_GLOBAL_FOLDER="$PWD/.kestiro-y" YARN_HTTP_PROXY="$HTTP_PROXY" YARN_HTTPS_PROXY="$HTTPS_PROXY" YARN_ENABLE_IMMUTABLE_INSTALLS=false && yarn install --mode=update-lockfile && yarn set resolution 'lodash@npm:^4.17.15' npm:4.17.15 && yarn install --mode=update-lockfile`, []string{"yarn.lock"},
		"yarn.lock", "lodash", "4.17.15", "4.17.21", "yarn test", false},
	{"pip", map[string]string{"requirements.txt": "jinja2==3.1.2\nmarkupsafe==2.1.3\n", "test_shop.py": pyTest}, "", nil,
		"requirements.txt", "jinja2", "3.1.2", "3.1.3", "python -m pytest", true},
	{"pip-hashes", map[string]string{"requirements.txt": "", "test_shop.py": pyTest},
		`printf 'jinja2==3.1.2\nmarkupsafe==2.1.3\n' > requirements.in && ` + pyVenv + `pip-tools && "$PWD/.kestiro-v/bin/pip-compile" --cache-dir "$PWD/.kestiro-pc" --generate-hashes --no-header -q -o requirements.txt requirements.in`, []string{"requirements.txt"},
		"requirements.txt", "jinja2", "3.1.2", "3.1.3", "python -m pytest", true},
	{"poetry", map[string]string{"pyproject.toml": "[tool.poetry]\nname = \"shop\"\nversion = \"1.0.0\"\ndescription = \"\"\nauthors = []\npackage-mode = false\n\n[tool.poetry.dependencies]\npython = \">=3.10,<4\"\njinja2 = \"^3.1.2\"\n", "test_shop.py": pyTest},
		pyVenv + `poetry && export POETRY_CACHE_DIR="$PWD/.kestiro-po" && P="$PWD/.kestiro-v/bin/poetry" && cp pyproject.toml .p && sed -i 's/\^3.1.2/3.1.2/' pyproject.toml && $P lock && cp .p pyproject.toml && $P lock`, []string{"poetry.lock"},
		"poetry.lock", "jinja2", "3.1.2", "3.1.3", "python -m pytest", true},
	{"uv", map[string]string{"pyproject.toml": "[project]\nname = \"shop\"\nversion = \"1.0.0\"\nrequires-python = \">=3.10\"\ndependencies = [\n  \"jinja2>=3.1.2,<4\",\n]\n\n[tool.uv]\npackage = false\n", "test_shop.py": pyTest},
		pyVenv + `uv && export UV_CACHE_DIR="$PWD/.kestiro-u" && "$PWD/.kestiro-v/bin/uv" lock --upgrade-package jinja2==3.1.2`, []string{"uv.lock"},
		"uv.lock", "jinja2", "3.1.2", "3.1.3", "python -m pytest", true},
	{"pipenv", map[string]string{"Pipfile": "[[source]]\nurl = \"https://pypi.org/simple\"\nverify_ssl = true\nname = \"pypi\"\n\n[packages]\njinja2 = \"==3.1.2\"\n\n[dev-packages]\n\n[requires]\npython_version = \"3.12\"\n", "test_shop.py": pyTest},
		pyVenv + `pipenv && export WORKON_HOME="$PWD/.kestiro-w" PIPENV_CACHE_DIR="$PWD/.kestiro-pp" PIPENV_IGNORE_VIRTUALENVS=1 && "$PWD/.kestiro-v/bin/pipenv" lock`, []string{"Pipfile.lock"},
		"Pipfile.lock", "jinja2", "3.1.2", "3.1.3", "python -m pytest", true},
	{"go", map[string]string{"go.mod": "module example.com/shop\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.7\n", "shop.go": "package shop\n\nimport \"golang.org/x/text/language\"\n\nfunc Tag(s string) string { return language.Make(s).String() }\n",
		"shop_test.go": "package shop\n\nimport \"testing\"\n\nfunc TestTag(t *testing.T) {\n\tif Tag(\"en-us\") != \"en-US\" {\n\t\tt.Fatal(Tag(\"en-us\"))\n\t}\n}\n"},
		`export GOPATH="$PWD/.kestiro-go" GOFLAGS=-modcacherw && go mod tidy`, []string{"go.sum", "go.mod"},
		"go.mod", "golang.org/x/text", "0.3.7", "0.3.8", "go test ./...", false},
	{"maven", map[string]string{"pom.xml": `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>shop</groupId><artifactId>shop</artifactId><version>1</version>
<properties><maven.compiler.release>17</maven.compiler.release><project.build.sourceEncoding>UTF-8</project.build.sourceEncoding><text.version>1.9</text.version></properties>
<dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>${text.version}</version></dependency>` + junitPom + `</dependencies>
<build><plugins><plugin><artifactId>maven-surefire-plugin</artifactId><version>3.2.5</version></plugin></plugins></build></project>
`, "src/main/java/shop/Names.java": javaMain, "src/test/java/shop/NamesTest.java": javaTest}, "", nil,
		"pom.xml", "org.apache.commons:commons-text", "1.9", "1.10.0", "mvn -B -ntp -o test", false},
	{"gradle", map[string]string{"settings.gradle": "rootProject.name = 'shop'\n", "build.gradle": "plugins { id 'java' }\nrepositories { mavenCentral() }\ndependencyLocking { lockAllConfigurations() }\ndependencies {\n    implementation 'org.apache.commons:commons-text:1.9'\n    testImplementation 'org.junit.jupiter:junit-jupiter:5.10.2'\n    testRuntimeOnly 'org.junit.platform:junit-platform-launcher'\n}\ntest { useJUnitPlatform() }\n",
		"src/main/java/shop/Names.java": javaMain, "src/test/java/shop/NamesTest.java": javaTest},
		jvmProxy + `gradle --no-daemon -q dependencies --write-locks`, []string{"gradle.lockfile"},
		"gradle.lockfile", "org.apache.commons:commons-text", "1.9", "1.10.0", "gradle --no-daemon --offline test", false},
	{"nuget", map[string]string{"shop.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <TargetFramework>net8.0</TargetFramework>\n    <ImplicitUsings>enable</ImplicitUsings>\n    <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>\n  </PropertyGroup>\n  <ItemGroup>\n    <PackageReference Include=\"Newtonsoft.Json\" Version=\"12.0.3\" />\n    <PackageReference Include=\"Microsoft.NET.Test.Sdk\" Version=\"17.0.0\" />\n    <PackageReference Include=\"xunit\" Version=\"2.8.1\" />\n    <PackageReference Include=\"xunit.runner.visualstudio\" Version=\"2.8.1\" />\n  </ItemGroup>\n</Project>\n",
		"ShopTests.cs": "using Xunit;\n\npublic class ShopTests\n{\n    [Fact]\n    public void Writes() => Assert.Equal(\"[1]\", Newtonsoft.Json.JsonConvert.SerializeObject(new[] { 1 }));\n}\n"},
		`export HOME="$PWD/.kestiro-d" NUGET_PACKAGES="$PWD/.kestiro-nu" && mkdir -p "$HOME/.local/share/NuGet/Migrations" && : > "$HOME/.local/share/NuGet/Migrations/1" && dotnet restore`, []string{"packages.lock.json"},
		"packages.lock.json", "Newtonsoft.Json", "12.0.3", "13.0.1", "dotnet test --no-restore", true},
	{"cargo", map[string]string{"Cargo.toml": "[package]\nname = \"shop\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n[dependencies]\nregex = \"1.5\"\n", "src/lib.rs": "pub fn ok(s: &str) -> bool {\n    regex::Regex::new(\"^a+$\").unwrap().is_match(s)\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn matches() {\n        assert!(super::ok(\"aa\"));\n    }\n}\n"},
		`export CARGO_HOME="$PWD/.kestiro-ca" && cargo generate-lockfile && cargo update -p regex --precise 1.5.4`, []string{"Cargo.lock"},
		"Cargo.lock", "regex", "1.5.4", "1.5.5", "cargo test", true},
	{"composer", map[string]string{"composer.json": "{\n    \"name\": \"acme/shop\",\n    \"require\": {\n        \"php\": \">=8.1\",\n        \"guzzlehttp/psr7\": \"^2.4\"\n    },\n    \"require-dev\": {\n        \"phpunit/phpunit\": \"^10.5\"\n    }\n}\n",
		"phpunit.xml":        "<phpunit bootstrap=\"vendor/autoload.php\"><testsuites><testsuite name=\"shop\"><directory>tests</directory></testsuite></testsuites></phpunit>\n",
		"tests/ShopTest.php": "<?php\nuse PHPUnit\\Framework\\TestCase;\n\nfinal class ShopTest extends TestCase\n{\n    public function testHost(): void\n    {\n        $this->assertSame('example.com', (new GuzzleHttp\\Psr7\\Uri('https://example.com/a'))->getHost());\n    }\n}\n"},
		getPHP + `COMPOSER_NO_SECURITY_BLOCKING=1 php .kestiro-c update --with guzzlehttp/psr7:2.4.3 --no-install --no-scripts --ignore-platform-reqs --no-interaction`, []string{"composer.lock"},
		"composer.lock", "guzzlehttp/psr7", "2.4.3", "2.4.5", "vendor/bin/phpunit", true},
	{"bundler", map[string]string{"Gemfile": "source 'https://rubygems.org'\n\ngem 'rack', '~> 2.2'\ngem 'minitest'\ngem 'rake'\n", "Rakefile": "require 'rake/testtask'\nRake::TestTask.new { |t| t.pattern = 'test/*_test.rb' }\n",
		"test/shop_test.rb": "require 'minitest/autorun'\nrequire 'rack'\n\nclass ShopTest < Minitest::Test\n  def test_escape\n    assert_equal '&lt;', Rack::Utils.escape_html('<')\n  end\nend\n"},
		`export GEM_HOME="$PWD/.kestiro-ge" BUNDLE_USER_HOME="$PWD/.kestiro-b" && cp Gemfile .p && sed -i "s/'~> 2.2'/'2.2.3'/" Gemfile && bundle lock && cp .p Gemfile && bundle lock`, []string{"Gemfile.lock"},
		"Gemfile.lock", "rack", "2.2.3", "2.2.3.1", "bundle exec rake test", true},
}

// TestREQ_FIX007_RealPackageManagers upgrades a real vulnerable package with
// each real package manager, against the real registries, and runs the
// project's tests with the new version. Release notes are the real ones.
//
// It needs Docker and the internet, and runs only when
// KESTIRO_REAL_UPGRADES is set ("all" or a pattern). No real model is used:
// the upgrade is planned without one, and a local model server reviews it.
func TestREQ_FIX007_RealPackageManagers(t *testing.T) {
	want := os.Getenv("KESTIRO_REAL_UPGRADES")
	if want == "" {
		t.Skip("set KESTIRO_REAL_UPGRADES=all to run this with real package managers (needs Docker and the internet)")
	}
	if want == "all" {
		want = "."
	}
	re := regexp.MustCompile("^(?:" + want + ")")
	for _, p := range realUpgrades {
		if want != "." && !re.MatchString(p.name) {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			ctx := context.Background()
			t.Setenv("KESTIRO_HOME", t.TempDir())
			fx := newFixture(t, p.files, "claude-fixer", "gpt-checker")
			sb := &verify.Sandbox{Preference: os.Getenv("KESTIRO_REAL_SANDBOX"), DB: fx.db, Log: func(s string) { t.Log(s) }}
			if p.lock != "" {
				lang := verify.DetectLang(fx.root, p.file)
				sep := "-----LOCK-----"
				cmd := "{ " + p.lock + " ; } 1>&2"
				for _, f := range p.keep {
					cmd += " && printf '%s\\n' '" + sep + "' && cat " + f
				}
				if lang.Plan.Manager == "composer" {
					lang.Registries = append(lang.Registries, "getcomposer.org")
				}
				if p.file == "yarn.lock" { // without its lock file this looks like an npm project
					lang.Registries = append(lang.Registries, "registry.yarnpkg.com")
				}
				r, err := sb.ForLang(lang).Run(ctx, verify.RunSpec{Purpose: sandbox.PurposeFix, Dir: fx.root, Cmd: []string{"sh", "-c", cmd}, Lang: lang, Network: true, Online: true, OutputLimit: 32 << 20})
				if err != nil || r.ExitCode != 0 {
					t.Fatalf("the first lock file: %v %d\n%s", err, r.ExitCode, verify.Output(r, 6000))
				}
				for f, b := range fix.ParseRefreshOutput(r.Stdout, sep, p.keep) {
					if err := os.WriteFile(filepath.Join(fx.root, f), b, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				commitAll(t, fx.root)
			}
			before := versionsOf(t, fx.root, p.file)
			if !strings.Contains(before[p.pkg], p.from) {
				t.Fatalf("the project starts with %s %q", p.pkg, before[p.pkg])
			}
			in := findings.Input{}
			in.Kind, in.RuleID, in.Title, in.Severity, in.Label = "deps", "GHSA-real", p.pkg+" "+p.from+": known flaw", core.SevHigh, core.LabelLikely
			in.Location = core.Location{File: p.file, StartLine: 1, Snippet: p.pkg + "@" + p.from}
			in.Remediation = "Upgrade " + p.pkg + " to " + p.to + " or later, then regenerate " + p.file + "."
			id := fx.add(t, in)
			o := fx.options(t)
			o.Sandbox, o.NoPR, o.Candidates, o.Offline, o.TestCmd, o.Registry = sb, true, 1, false, p.test, &fix.Registry{}
			res, err := fix.Run(ctx, o, id)
			if err != nil {
				t.Fatal(err)
			}
			c := res.Candidates[0]
			if res.Outcome != fix.OutcomeReady || c.Source != "upgrade" || c.Upgrade == nil {
				t.Fatalf("%s %s\nnotes %q\n%s", res.Outcome, c.Discarded, res.Notes, c.TestLog)
			}
			if c.Upgrade.To != p.to || c.ProofGone == nil || !*c.ProofGone || !c.TestsPassed || c.Tests == nil || c.Tests.Passed == 0 {
				t.Errorf("to %s, gone %v, tests %v", c.Upgrade.To, c.ProofGone, c.Tests)
			}
			if out, err := exec.Command("git", "-C", fx.root, "checkout", "-q", res.Commit).CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			after := versionsOf(t, fx.root, p.file)
			if after[p.pkg] != p.to {
				t.Errorf("the lock file has %s %q", p.pkg, after[p.pkg])
			}
			if c.Upgrade.Notes == nil || p.notes && len(c.Upgrade.Notes.Releases) == 0 {
				t.Errorf("release notes: %+v", c.Upgrade.Notes)
			}
			moved, _ := json.Marshal(c.Upgrade.Moved)
			notes, _ := json.Marshal(c.Upgrade.Notes)
			t.Logf("UPGRADED %s %s: %s to %s, %s, tests %s, files %v, also moved %s, breaking %v\nnotes %.900s\n%.1500s", p.name, p.pkg, p.from, c.Upgrade.To, res.Isolation, c.Tests, c.Files, moved, c.Breaking, notes, c.Diff)
		})
	}
}

func versionsOf(t *testing.T, root, file string) map[string]string {
	t.Helper()
	pkgs, notes := deps.Discover(os.DirFS(root), []string{file})
	if len(notes) > 0 {
		t.Fatal(notes)
	}
	out := map[string]string{}
	for _, p := range pkgs {
		v := strings.TrimPrefix(p.Version, "v")
		if out[p.Name] != "" && out[p.Name] != v {
			v = out[p.Name] + "," + v
		}
		out[p.Name] = v
	}
	return out
}

func commitAll(t *testing.T, root string) {
	t.Helper()
	for _, a := range [][]string{{"add", "-A"}, {"commit", "-q", "-m", "Lock file"}} {
		if out, err := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.com"}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	_ = verifytest.Head(t, root)
}
