// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

func project(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for n, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func depFinding(file, pkg, from, to string) *findings.Finding {
	f := &findings.Finding{}
	f.Kind, f.Location = "deps", core.Location{File: file, Snippet: pkg + "@" + from}
	f.Remediation = "Upgrade " + pkg + " to " + to + " or later, then regenerate " + file + "."
	return f
}

const (
	gradleLock = "# locks\norg.apache.commons:commons-text:1.9=compileClasspath,runtimeClasspath\nempty=\n"
	nugetLock  = `{"version":1,"dependencies":{"net9.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1"}}}}`
	pnpmLock   = "lockfileVersion: '9.0'\npackages:\n\n  lodash@4.17.15:\n    resolution: {integrity: sha512-x}\n"
	yarn1      = "# yarn lockfile v1\n\n\nlodash@^4.17.15:\n  version \"4.17.15\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz\"\n"
	yarn4      = "__metadata:\n  version: 8\n\n\"lodash@npm:^4.17.15, lodash@npm:~4.17.0\":\n  version: 4.17.15\n  resolution: \"lodash@npm:4.17.15\"\n  languageName: node\n"
	cargoLock  = "version = 3\n\n[[package]]\nname = \"regex\"\nversion = \"1.5.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	gemLock    = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (~> 2.2)\n"
	phpLock    = `{"packages":[{"name":"guzzlehttp/psr7","version":"1.8.3"}],"packages-dev":[]}`
	poetryLock = "[[package]]\nname = \"requests\"\nversion = \"2.30.0\"\n"
	uvLock     = "version = 1\n\n[[package]]\nname = \"requests\"\nversion = \"2.30.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n"
)

// TestREQ_FIX007_EveryPackageManager: the upgrade for each package manager
// asks for the smallest fixed version, keeps the kind of range that the
// project uses, and regenerates the lock file.
func TestREQ_FIX007_EveryPackageManager(t *testing.T) {
	for _, c := range []struct {
		name, manager string
		files         map[string]string
		file          string
		pkg, from, to string
		direct        bool
		want          map[string]string // file -> text it has afterwards
		refresh       []string
	}{
		{"npm", "npm", map[string]string{"package.json": "{\n  \"dependencies\": {\n    \"lodash\": \"~4.17.15\"\n  },\n  \"scripts\": {\"lodash\": \"x\"}\n}\n",
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.15"}}}`}, "package-lock.json", "lodash", "4.17.15", "4.17.21", true,
			map[string]string{"package.json": `"lodash": "~4.17.21"`}, []string{"npm install --package-lock-only --ignore-scripts"}},
		{"npm, two copies", "npm", map[string]string{"package.json": "{\n  \"dependencies\": {\n    \"lodash\": \"^4.17.15\",\n    \"other\": \"1.0.0\"\n  }\n}\n",
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.15"},"node_modules/other/node_modules/lodash":{"version":"4.17.4"}}}`}, "package-lock.json", "lodash", "4.17.15", "4.17.21", true,
			map[string]string{"package.json": "\"overrides\": {\n    \"lodash\": \"$lodash\""}, []string{"4.17.4,4.17.15"}},
		{"npm workspace", "npm", map[string]string{"package.json": "{\n  \"workspaces\": [\"packages/*\"]\n}\n", "packages/a/package.json": "{\"name\":\"a\",\"devDependencies\":{\"lodash\":\"4.17.15\"}}",
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.15"}}}`}, "package-lock.json", "lodash", "4.17.15", "4.17.21", true,
			map[string]string{"packages/a/package.json": `"lodash":"4.17.21"`}, nil},
		{"pnpm", "pnpm", map[string]string{"package.json": "{\"dependencies\":{\"lodash\":\"^4.17.15\"}}", "pnpm-lock.yaml": pnpmLock}, "pnpm-lock.yaml", "lodash", "4.17.15", "4.17.21", true,
			map[string]string{"package.json": `"lodash":"^4.17.21"`}, []string{"pnpm@10", "pnpm install --lockfile-only"}},
		{"pnpm, brought along", "pnpm", map[string]string{"package.json": "{\n  \"name\": \"x\"\n}\n", "pnpm-lock.yaml": pnpmLock}, "pnpm-lock.yaml", "lodash", "4.17.15", "4.17.21", false,
			map[string]string{"package.json": `"lodash@>=4.0.0 <4.17.21": "4.17.21"`}, nil},
		{"pnpm 11, brought along", "pnpm", map[string]string{"package.json": "{\n  \"packageManager\": \"pnpm@11.0.1\"\n}\n", "pnpm-lock.yaml": pnpmLock}, "pnpm-lock.yaml", "lodash", "4.17.15", "4.17.21", false,
			map[string]string{"pnpm-workspace.yaml": "overrides:\n  \"lodash@>=4.0.0 <4.17.21\": \"4.17.21\"\n"}, []string{"pnpm@11.0.1"}},
		{"pnpm catalog", "pnpm", map[string]string{"package.json": "{\"dependencies\":{\"lodash\":\"catalog:\"}}", "pnpm-lock.yaml": pnpmLock, "pnpm-workspace.yaml": "catalog:\n  lodash: ^4.17.15 # utils\n"}, "pnpm-lock.yaml", "lodash", "4.17.15", "4.17.21", true,
			map[string]string{"pnpm-workspace.yaml": "lodash: ^4.17.21 # utils"}, nil},
		{"yarn 1", "yarn", map[string]string{"package.json": "{\"dependencies\":{\"lodash\":\"^4.17.15\"}}", "yarn.lock": yarn1}, "yarn.lock", "lodash", "4.17.15", "4.17.21", true,
			map[string]string{"package.json": `"lodash":"^4.17.21"`}, []string{"yarn install --ignore-scripts"}},
		{"yarn 1, brought along", "yarn", map[string]string{"package.json": "{\n  \"name\": \"x\"\n}", "yarn.lock": yarn1}, "yarn.lock", "lodash", "4.17.15", "4.17.21", false,
			map[string]string{"package.json": "\"resolutions\": {\n    \"lodash\": \"4.17.21\""}, nil},
		{"yarn 4", "yarn", map[string]string{"package.json": "{\"dependencies\":{\"lodash\":\"^4.17.15\"}}", "yarn.lock": yarn4}, "yarn.lock", "lodash", "4.17.15", "4.17.21", true,
			map[string]string{"package.json": `"lodash":"^4.17.21"`}, []string{"yarn set resolution 'lodash@npm:^4.17.21' npm:4.17.21", "--mode=update-lockfile"}},
		{"yarn 4, brought along", "yarn", map[string]string{"package.json": "{\n  \"name\": \"x\"\n}", "yarn.lock": yarn4}, "yarn.lock", "lodash", "4.17.15", "4.17.21", false,
			map[string]string{"package.json": `"lodash@npm:~4.17.0": "4.17.21"`}, nil},
		{"pip", "pip", map[string]string{"requirements.txt": "flask==1.1.4\nRequests[socks] ==2.30.0 ; python_version > '3' # http\n"}, "requirements.txt", "Requests", "2.30.0", "2.31.0", true,
			map[string]string{"requirements.txt": "flask==1.1.4\nRequests[socks] ==2.31.0 ; python_version > '3' # http\n"}, nil},
		{"poetry", "poetry", map[string]string{"pyproject.toml": "[tool.poetry]\nname = \"x\"\n\n[tool.poetry.dependencies]\npython = \"^3.10\"\nrequests = {version = \"^2.30\", extras = [\"socks\"]}\n", "poetry.lock": poetryLock}, "poetry.lock", "requests", "2.30.0", "2.31.0", true,
			map[string]string{"pyproject.toml": `requests = {version = "^2.31.0", extras`}, []string{"poetry lock"}},
		{"poetry, brought along", "poetry", map[string]string{"pyproject.toml": "[tool.poetry]\nname = \"x\"\n\n[tool.poetry.dependencies]\npython = \"^3.10\"\n", "poetry.lock": poetryLock}, "poetry.lock", "requests", "2.30.0", "2.31.0", false,
			nil, []string{pinFile(0)}},
		{"uv", "uv", map[string]string{"pyproject.toml": "[project]\nname = \"x\"\ndependencies = [\n  \"requests>=2.30,<3\",\n  \"requests-mock>=1\",\n]\n", "uv.lock": uvLock}, "uv.lock", "requests", "2.30.0", "2.31.0", true,
			map[string]string{"pyproject.toml": "\"requests>=2.31.0,<3\",\n  \"requests-mock>=1\""}, []string{"uv lock --upgrade-package requests==2.31.0"}},
		{"pipenv", "pipenv", map[string]string{"Pipfile": "[dev-packages]\nrequests = \"*\"\n", "Pipfile.lock": `{"default":{},"develop":{"requests":{"version":"==2.30.0"}}}`}, "Pipfile.lock", "requests", "2.30.0", "2.31.0", true,
			nil, []string{"pipenv upgrade --dev requests==2.31.0"}},
		{"go, brought along", "go", map[string]string{"go.mod": "module m\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/net v0.10.0 // indirect\n)\n"}, "go.mod", "golang.org/x/net", "0.10.0", "0.17.0", false,
			map[string]string{"go.mod": "golang.org/x/net v0.17.0 // indirect"}, []string{"go get golang.org/x/net@v0.17.0 && go mod tidy"}},
		{"maven", "maven", map[string]string{"pom.xml": "<project><properties><other>1.9</other><text.version>1.9</text.version></properties><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>${text.version}</version></dependency></dependencies></project>"},
			"pom.xml", "org.apache.commons:commons-text", "1.9", "1.10.0", true, map[string]string{"pom.xml": "<other>1.9</other><text.version>1.10.0</text.version>"}, nil},
		{"maven, version at the dependency", "maven", map[string]string{"pom.xml": "<project><version>1.9</version><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId>\n<version>1.9</version></dependency></dependencies></project>"},
			"pom.xml", "org.apache.commons:commons-text", "1.9", "1.10.0", true, map[string]string{"pom.xml": "<project><version>1.9</version><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId>\n<version>1.10.0</version>"}, nil},
		{"gradle", "gradle", map[string]string{"build.gradle": "plugins { id 'java' }\ndependencies { implementation 'org.apache.commons:commons-text:1.9' }\n", "gradle.lockfile": gradleLock}, "gradle.lockfile", "org.apache.commons:commons-text", "1.9", "1.10.0", true,
			map[string]string{"build.gradle": "'org.apache.commons:commons-text:1.10.0'"}, []string{"dependencies --update-locks org.apache.commons:commons-text"}},
		{"gradle variable", "gradle", map[string]string{"build.gradle.kts": "plugins { java }\nval textVersion = \"1.9\"\ndependencies { implementation(\"org.apache.commons:commons-text:$textVersion\") }\n", "gradle.lockfile": gradleLock}, "gradle.lockfile", "org.apache.commons:commons-text", "1.9", "1.10.0", true,
			map[string]string{"build.gradle.kts": `textVersion = "1.10.0"`}, nil},
		{"gradle catalog", "gradle", map[string]string{"build.gradle": "plugins { id 'java' }\ndependencies { implementation libs.text }\n", "gradle/libs.versions.toml": "[versions]\ntext = \"1.9\"\n\n[libraries]\ntext = { module = \"org.apache.commons:commons-text\", version.ref = \"text\" }\n", "gradle.lockfile": gradleLock},
			"gradle.lockfile", "org.apache.commons:commons-text", "1.9", "1.10.0", true, map[string]string{"gradle/libs.versions.toml": "text = \"1.10.0\""}, nil},
		{"gradle, brought along", "gradle", map[string]string{"build.gradle": "plugins { id 'java' }\n", "gradle.lockfile": gradleLock}, "gradle.lockfile", "org.apache.commons:commons-text", "1.9", "1.10.0", false,
			map[string]string{"build.gradle": "constraints {\n        implementation(\"org.apache.commons:commons-text:1.10.0\")"}, nil},
		{"nuget", "nuget", map[string]string{"app/app.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <ItemGroup>\n    <PackageReference Include=\"Newtonsoft.Json\" Version=\"12.0.1\" />\n  </ItemGroup>\n</Project>\n", "app/packages.lock.json": nugetLock},
			"app/packages.lock.json", "Newtonsoft.Json", "12.0.1", "13.0.1", true, map[string]string{"app/app.csproj": `Include="Newtonsoft.Json" Version="13.0.1"`}, []string{"dotnet restore app.csproj --use-lock-file --force-evaluate"}},
		{"nuget, central versions", "nuget", map[string]string{"Directory.Packages.props": "<Project>\n  <ItemGroup>\n    <PackageVersion Include=\"Newtonsoft.Json\" Version=\"12.0.1\" />\n  </ItemGroup>\n</Project>\n",
			"app/app.csproj": "<Project>\n  <ItemGroup>\n    <PackageReference Include=\"Newtonsoft.Json\" />\n  </ItemGroup>\n</Project>\n", "app/packages.lock.json": nugetLock},
			"app/packages.lock.json", "Newtonsoft.Json", "12.0.1", "13.0.1", true, map[string]string{"Directory.Packages.props": `Version="13.0.1"`}, nil},
		{"nuget, brought along", "nuget", map[string]string{"app.csproj": "<Project>\n</Project>\n", "packages.lock.json": nugetLock},
			"packages.lock.json", "Newtonsoft.Json", "12.0.1", "13.0.1", false, map[string]string{"app.csproj": `<PackageReference Include="Newtonsoft.Json" Version="13.0.1" />`}, nil},
		{"cargo", "cargo", map[string]string{"Cargo.toml": "[package]\nname = \"x\"\n\n[dependencies]\nregex = { version = \"1.5\", features = [\"std\"] }\nregex-syntax = \"0.6\"\n", "Cargo.lock": cargoLock}, "Cargo.lock", "regex", "1.5.4", "1.5.5", true,
			map[string]string{"Cargo.toml": "regex = { version = \"1.5.5\", features = [\"std\"] }\nregex-syntax = \"0.6\""}, []string{`cp "$top/.kestiro-pin-0" "$top"/Cargo.toml && cargo update -p regex@1.5.4 --precise 1.5.5 && cp "$top/.kestiro-pin-0.own" "$top"/Cargo.toml && cargo update --workspace`}},
		{"cargo, brought along", "cargo", map[string]string{"Cargo.toml": "[package]\nname = \"x\"\n", "Cargo.lock": cargoLock}, "Cargo.lock", "regex", "1.5.4", "1.5.5", false, nil, []string{"--precise 1.5.5"}},
		{"composer", "composer", map[string]string{"composer.json": "{\n    \"require\": {\n        \"guzzlehttp/psr7\": \"^1.7\"\n    }\n}\n", "composer.lock": phpLock}, "composer.lock", "guzzlehttp/psr7", "1.8.3", "1.8.4", true,
			map[string]string{"composer.json": `"guzzlehttp/psr7": "^1.8.4"`}, []string{"composer update guzzlehttp/psr7 --with guzzlehttp/psr7:1.8.4 --with-dependencies"}},
		{"bundler", "bundler", map[string]string{"Gemfile": "source 'https://rubygems.org'\ngem 'rack', '~> 2.2', require: false\n", "Gemfile.lock": gemLock}, "Gemfile.lock", "rack", "2.2.3", "2.2.6.4", true,
			map[string]string{"Gemfile": "gem 'rack', '~> 2.2', '>= 2.2.6.4', require: false"}, []string{"bundle lock --update rack --conservative"}},
		{"bundler, brought along", "bundler", map[string]string{"Gemfile": "source 'https://rubygems.org'\n", "Gemfile.lock": gemLock}, "Gemfile.lock", "rack", "2.2.3", "2.2.6.4", false, nil, []string{pinFile(0)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := project(t, c.files)
			u := PlanUpgrade(dir, depFinding(c.file, c.pkg, c.from, c.to))
			if u == nil {
				t.Fatal("no upgrade planned")
			}
			if u.Manager != c.manager || u.Direct != c.direct || u.To != c.to || u.From != c.from {
				t.Fatalf("%+v", u)
			}
			if len(u.Edits) > 0 {
				if _, err := ApplyEdits(dir, u.Edits, nil); err != nil {
					t.Fatal(err)
				}
			}
			for f, want := range c.want {
				b, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f)))
				if !strings.Contains(string(b), want) {
					t.Errorf("%s:\n%s\nwant %s", f, b, want)
				}
			}
			for _, want := range c.refresh {
				if !strings.Contains(u.Refresh, want) {
					t.Errorf("refresh %s\nwant %s", u.Refresh, want)
				}
			}
			if u.Refresh != "" && !slices.Contains(u.Files, c.file) {
				t.Errorf("the lock file is not read back: %v", u.Files)
			}
			for f, pin := range u.Pins {
				if !strings.Contains(pin, c.to) {
					t.Errorf("%s is not pinned:\n%s", f, pin)
				}
			}
		})
	}
}

// TestUpgradeIsNotGuessed: what cannot be changed safely is left to a person.
func TestUpgradeIsNotGuessed(t *testing.T) {
	npm := `{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.15"}}}`
	for _, c := range []struct {
		name  string
		files map[string]string
		f     *findings.Finding
	}{
		{"from a Git address", map[string]string{"package.json": `{"dependencies":{"lodash":"github:lodash/lodash"}}`, "package-lock.json": npm}, depFinding("package-lock.json", "lodash", "4.17.15", "4.17.21")},
		{"a rule of the project", map[string]string{"package.json": `{"overrides":{"lodash":"4.17.15"}}`, "package-lock.json": npm}, depFinding("package-lock.json", "lodash", "4.17.15", "4.17.21")},
		{"already there", map[string]string{"package.json": `{"dependencies":{"lodash":"4.17.21"}}`, "package-lock.json": strings.Replace(npm, "4.17.15", "4.17.21", 1)}, depFinding("package-lock.json", "lodash", "4.17.15", "4.17.21")},
		{"a version that is a command", map[string]string{"package.json": `{"dependencies":{"lodash":"4.17.15"}}`, "package-lock.json": npm}, depFinding("package-lock.json", "lodash", "4.17.15", "$(id)")},
		{"a name that is a command", map[string]string{"package.json": `{}`, "package-lock.json": strings.Replace(npm, "node_modules/lodash", "node_modules/a;id", 1)}, depFinding("package-lock.json", "a;id", "4.17.15", "4.17.21")},
		{"no fix known", map[string]string{"package.json": `{}`, "package-lock.json": npm}, func() *findings.Finding {
			f := depFinding("package-lock.json", "lodash", "4.17.15", "4.17.21")
			f.Remediation = "No fix is known."
			return f
		}()},
	} {
		if u := PlanUpgrade(project(t, c.files), c.f); u != nil {
			t.Errorf("%s: %+v", c.name, u)
		}
	}
}

// TestREQ_FIX007_EveryCopyCounts: a lock file with a second old copy still has
// the flaw, and an old copy on another major version is another finding.
func TestREQ_FIX007_EveryCopyCounts(t *testing.T) {
	lock := func(a, b string) map[string]string {
		return map[string]string{"package.json": "{}", "package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"` + a + `"},"node_modules/x/node_modules/lodash":{"version":"` + b + `"}}}`}
	}
	f := depFinding("package-lock.json", "lodash", "4.17.15", "4.17.21")
	for _, c := range []struct {
		a, b string
		gone bool
	}{{"4.17.21", "4.17.15", false}, {"4.17.21", "4.17.4", false}, {"4.17.21", "3.10.1", true}, {"4.17.21", "4.18.0", true}} {
		e := &engine{f: f}
		f.Kind = "deps"
		if gone, checked := e.proofGone(t.Context(), project(t, lock(c.a, c.b))); !checked || gone != c.gone {
			t.Errorf("%s and %s: gone=%v checked=%v", c.a, c.b, gone, checked)
		}
	}
}

func TestHashes(t *testing.T) {
	text := "flask==1.0 \\\n    --hash=sha256:aa\nrequests==2.30.0 \\\n    --hash=sha256:bb \\\n    --hash=sha256:cc\n    # via x\nurllib3==1.0 \\\n    --hash=sha256:dd\n"
	got, ok := withHashes(text, "Requests", []string{"11", "22"})
	want := strings.Replace(text, " \\\n    --hash=sha256:bb \\\n    --hash=sha256:cc", " \\\n    --hash=sha256:11 \\\n    --hash=sha256:22", 1)
	if !ok || got != want {
		t.Fatalf("%v\n%s", ok, got)
	}
	u := PlanUpgrade(project(t, map[string]string{"requirements.txt": text}), depFinding("requirements.txt", "requests", "2.30.0", "2.31.0"))
	if u == nil || u.needsHashes != "requirements.txt" {
		t.Fatalf("%+v", u)
	}
}

// TestREQ_FIX007_ManifestWithoutLockFile: a flaw in an exact version is fixed
// in the manifest itself, and no lock file is made that the project never had.
func TestREQ_FIX007_ManifestWithoutLockFile(t *testing.T) {
	for _, c := range []struct {
		file, text, pkg, from, to, want string
	}{
		{"package.json", "{\n  \"dependencies\": {\"lodash\": \"4.17.15\", \"x\": \"^1\"}\n}\n", "lodash", "4.17.15", "4.17.21", `"lodash": "4.17.21", "x": "^1"`},
		{"composer.json", `{"require":{"guzzlehttp/psr7":"1.8.3"}}`, "guzzlehttp/psr7", "1.8.3", "1.8.4", `"guzzlehttp/psr7":"1.8.4"`},
		{"Gemfile", "source 'https://rubygems.org'\ngem 'rack', '2.2.3'\n", "rack", "2.2.3", "2.2.6.4", "gem 'rack', '2.2.6.4'"},
		{"Cargo.toml", "[package]\nname = \"x\"\n\n[dependencies]\nregex = \"=1.5.4\"\n", "regex", "1.5.4", "1.5.5", "regex = \"=1.5.5\""},
		{"pyproject.toml", "[project]\nname = \"x\"\ndependencies = [\"requests==2.30.0\"]\n", "requests", "2.30.0", "2.31.0", `"requests==2.31.0"`},
		{"requirements.in", "requests==2.30.0\n", "requests", "2.30.0", "2.31.0", "requests==2.31.0"},
		{"build.gradle", "dependencies {\n  implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n}\n", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.15.0", "log4j-core:2.15.0'"},
		{"app/build.gradle.kts", "val v = \"2.14.1\"\ndependencies { implementation(\"org.apache.logging.log4j:log4j-core:$v\") }\n", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.15.0", `v = "2.15.0"`},
		{"gradle/libs.versions.toml", "[versions]\nlog4j = \"2.14.1\"\n[libraries]\nlog4j = { module = \"org.apache.logging.log4j:log4j-core\", version.ref = \"log4j\" }\n", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.15.0", `log4j = "2.15.0"`},
		{"app/app.csproj", "<Project>\n  <ItemGroup>\n    <PackageReference Include=\"Newtonsoft.Json\" Version=\"12.0.1\" />\n  </ItemGroup>\n</Project>\n", "Newtonsoft.Json", "12.0.1", "13.0.1", `Version="13.0.1"`},
	} {
		t.Run(c.file, func(t *testing.T) {
			dir := project(t, map[string]string{c.file: c.text})
			f := depFinding(c.file, c.pkg, c.from, c.to)
			f.Remediation = "Upgrade " + c.pkg + " to " + c.to + " or later in " + filepath.Base(c.file) + "."
			u := PlanUpgrade(dir, f)
			if u == nil {
				t.Fatal("no upgrade planned")
			}
			if !u.Direct || u.Refresh != "" || len(u.Files) > 0 || len(u.Edits) != 1 || u.Edits[0].Path != c.file {
				t.Fatalf("%+v", u)
			}
			if _, err := ApplyEdits(dir, u.Edits, nil); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(c.file)))
			if !strings.Contains(string(b), c.want) || strings.Contains(string(b), c.from) {
				t.Errorf("%s", b)
			}
			e := &engine{f: f}
			f.Kind = "deps"
			if gone, checked := e.proofGone(t.Context(), dir); !gone || !checked {
				t.Errorf("gone=%v checked=%v", gone, checked)
			}
		})
	}
	// Files whose change is not worked out are left to a person.
	for file, text := range map[string]string{"Pipfile": "[packages]\nrequests = \"==2.30.0\"\n", "Directory.Packages.props": `<Project><PackageVersion Include="requests" Version="2.30.0" /></Project>`} {
		if u := PlanUpgrade(project(t, map[string]string{file: text}), depFinding(file, "requests", "2.30.0", "2.31.0")); u != nil && len(u.Edits) == 0 {
			t.Errorf("%s: an upgrade that changes nothing: %+v", file, u)
		}
	}
	// A file of the same name in another format is not changed instead.
	for _, c := range []struct{ file, text, other, otherText, pkg, from, to string }{
		{"gems.rb", "gem 'rack', '2.2.3'\n", "Gemfile", "gem 'rack', '2.2.3'\n", "rack", "2.2.3", "2.2.6.4"},
		{"packages.config", `<packages><package id="Newtonsoft.Json" version="12.0.1" /></packages>`, "a.csproj", `<Project><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></Project>`, "Newtonsoft.Json", "12.0.1", "13.0.1"},
	} {
		if u := PlanUpgrade(project(t, map[string]string{c.file: c.text, c.other: c.otherText}), depFinding(c.file, c.pkg, c.from, c.to)); u != nil {
			t.Errorf("%s: %+v", c.file, u.Edits)
		}
	}
}
