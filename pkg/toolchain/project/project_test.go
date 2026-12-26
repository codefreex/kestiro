// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func hosts(p Plan) string {
	var h []string
	for _, x := range p.Hosts {
		h = append(h, x.Name)
	}
	return strings.Join(h, ",")
}

const npmPkg = `{"scripts":{"test":"mocha"},"dependencies":{"x":"1.0.0"}}`

// TestREQ_DET020_EveryPackageManagerIsRecognised: language, manager, image,
// versions and the commands of each supported kind of project.
func TestREQ_DET020_EveryPackageManagerIsRecognised(t *testing.T) {
	cases := []struct {
		name    string
		files   map[string]string
		file    string
		lang    string
		manager string
		image   string
		dir     string
		fetch   string // part of the install command
		test    string // part of the test command
		host    string // a registry that must be allowed
	}{
		{"npm", map[string]string{"package.json": npmPkg, "package-lock.json": "{}"}, "", "javascript", "npm", "node:22", "", "npm ci --ignore-scripts", "npm test", "registry.npmjs.org"},
		{"npm without a lock file", map[string]string{"package.json": npmPkg}, "", "javascript", "npm", "node:22", "", "npm install", "npm test", ""},
		{"pnpm", map[string]string{"package.json": npmPkg, "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}, "", "javascript", "pnpm", "node:22", "", "--frozen-lockfile", "pnpm test", ""},
		{"yarn 1", map[string]string{"package.json": npmPkg, "yarn.lock": "# yarn lockfile v1\n"}, "", "javascript", "yarn", "node:22", "", "--frozen-lockfile", "yarn test", "registry.yarnpkg.com"},
		{"yarn 3 runs on Node.js 20", map[string]string{"package.json": `{"packageManager":"yarn@3.2.4","dependencies":{"x":"1"}}`, "yarn.lock": "__metadata:\n  version: 6\n"}, "", "javascript", "yarn", "node:20", "", "--immutable", "", ""},
		{"yarn kept in the repository", map[string]string{"package.json": npmPkg, ".yarnrc.yml": "yarnPath: .yarn/releases/yarn-3.2.4.cjs\n", "yarn.lock": "__metadata:\n  version: 6\n"}, "", "javascript", "yarn", "node:20", "", "@yarnpkg/cli-dist@3.2.4", "", ""},
		{"yarn 3 from the lock file", map[string]string{"package.json": npmPkg, "yarn.lock": "__metadata:\n  version: 6\n"}, "", "javascript", "yarn", "node:20", "", "@yarnpkg/cli-dist@3 ", "", ""},
		{"yarn 4", map[string]string{"package.json": `{"packageManager":"yarn@4.5.0","dependencies":{"x":"1"}}`, "yarn.lock": "__metadata:\n  version: 8\n"}, "", "javascript", "yarn", "node:22", "", "@yarnpkg/cli-dist@4.5.0", "", ""},
		{"bun", map[string]string{"package.json": `{"dependencies":{"x":"1"}}`, "bun.lock": "{}"}, "", "javascript", "bun", "oven/bun:1", "", "bun install", "bun test", ""},
		{".nvmrc", map[string]string{"package.json": npmPkg, ".nvmrc": "v18.19.0\n"}, "", "javascript", "npm", "node:18", "", "", "", ""},
		{"engines", map[string]string{"package.json": `{"engines":{"node":">=14 <19"},"dependencies":{"x":"1"}}`}, "", "javascript", "npm", "node:18", "", "", "", ""},
		{"npm workspace", map[string]string{"package.json": `{"workspaces":["packages/*"]}`, "package-lock.json": "{}", "packages/api/package.json": npmPkg, "packages/api/src/a.ts": ""},
			"packages/api/src/a.ts", "javascript", "npm", "node:22", "packages/api", "npm ci", "npm test", ""},
		{"pip", map[string]string{"requirements.txt": "flask==3.0.0\n", "app.py": ""}, "", "python", "pip", "python:3.12", "", "-r requirements.txt", "pytest", "files.pythonhosted.org"},
		{"poetry", map[string]string{"pyproject.toml": "[tool.poetry]\nname='x'\n[tool.poetry.dependencies]\npython='^3.10'\n", "poetry.lock": ""}, "", "python", "poetry", "python:3.12", "", "poetry install", "pytest", ""},
		{"uv", map[string]string{"pyproject.toml": "[project]\nname='x'\ndependencies=['flask']\n", "uv.lock": "version = 1\n"}, "", "python", "uv", "python:3.12", "", "uv sync", "pytest", ""},
		{"pipenv", map[string]string{"Pipfile": "[packages]\nflask='*'\n", "Pipfile.lock": "{}"}, "", "python", "pipenv", "python:3.12", "", "pipenv", "pytest", ""},
		{".python-version", map[string]string{"requirements.txt": "x\n", ".python-version": "3.10.4\n"}, "", "python", "pip", "python:3.10", "", "", "", ""},
		{"requires-python", map[string]string{"pyproject.toml": "[project]\nname='x'\nrequires-python='>=3.8,<3.12'\n"}, "", "python", "pip", "python:3.11", "", "", "", ""},
		{"maven", map[string]string{"pom.xml": "<project><properties><java.version>17</java.version></properties></project>"}, "", "java", "maven", "maven:3-eclipse-temurin-17", "", "settings.xml", "mvn", "repo.maven.apache.org"},
		{"gradle module named by its folder", map[string]string{"settings.gradle": "include ':other-name'\nproject(':other-name').projectDir=file('lib')", "gradlew": "", "gradle/wrapper/gradle-wrapper.properties": "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.5-bin.zip\n", "lib/build.gradle": "sourceCompatibility = '1.8'", "lib/src/A.java": ""},
			"lib/src/A.java", "java", "gradle", "eclipse-temurin:17-jdk", "", "-p 'lib' test", "-p lib", "services.gradle.org"},
		{"old gradle gets an older Java", map[string]string{"settings.gradle.kts": "", "gradlew": "", "gradle/wrapper/gradle-wrapper.properties": "gradle-6.9-bin.zip", "build.gradle.kts": "plugins { kotlin(\"jvm\") }"},
			"", "kotlin", "gradle", "eclipse-temurin:11-jdk", "", "", "", ""},
		{"dotnet", map[string]string{"App.sln": "", "global.json": `{"sdk":{"version":"8.0.100"}}`, "src/App/App.csproj": "<TargetFramework>net8.0</TargetFramework>", "src/App/A.cs": ""}, "src/App/A.cs", "dotnet", "dotnet", "mcr.microsoft.com/dotnet/sdk:8.0.100", "*", "restore", "dotnet test", "api.nuget.org"},
		{"go uses the current release", map[string]string{"go.mod": "module x\n\ngo 1.15\n\nrequire example.com/y v1.0.0\n"}, "", "go", "go", "golang:1", "", "go mod download", "go test", "proxy.golang.org"},
		{"composer", map[string]string{"composer.json": `{"require":{"php":"^8.1","a/b":"^1"},"require-dev":{"phpunit/phpunit":"^10"}}`}, "", "php", "composer", "php:8.4-cli", "", "install --no-scripts", "phpunit", "repo.packagist.org"},
		{"composer lock decides PHP", map[string]string{"composer.json": `{"require":{"php":">=7.4","a/b":"^1"}}`, "composer.lock": `{"packages":[{"require":{"php":"~8.1.0 || ~8.2.0"}}]}`}, "", "php", "composer", "php:8.2-cli", "", "", "", ""},
		{"bundler", map[string]string{"Gemfile": "source 'https://rubygems.org'\nruby '3.2.2'\ngem 'rspec'\n", "Gemfile.lock": ""}, "", "ruby", "bundler", "ruby:3.2", "", "bundle", "", "rubygems.org"},
		{"cargo", map[string]string{"Cargo.toml": "[package]\nname='x'\n[dependencies]\nserde='1'\n", "Cargo.lock": ""}, "", "rust", "cargo", "rust:1", "", "cargo", "cargo test", "static.crates.io"},
		{"cmake", map[string]string{"CMakeLists.txt": "project(x C)\nenable_testing()\n"}, "", "c", "cmake", "buildpack-deps:bookworm", "", "", "ctest", ""},
		{"make", map[string]string{"Makefile": "test:\n\t./t\n", "a.c": ""}, "a.c", "c", "make", "buildpack-deps:bookworm", "", "", "make test", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Detect(write(t, tc.files), tc.file)
			if p.Name != tc.lang || p.Manager != tc.manager || p.Image != tc.image {
				t.Errorf("got %s %s on %s, want %s %s on %s (notes %v)", p.Name, p.Manager, p.Image, tc.lang, tc.manager, tc.image, p.Notes)
			}
			if tc.dir != "*" && p.Dir != tc.dir {
				t.Errorf("folder %q, want %q", p.Dir, tc.dir)
			}
			if !strings.Contains(p.Fetch, tc.fetch) {
				t.Errorf("install command: %s", p.Fetch)
			}
			if !strings.Contains(strings.Join(p.Test, " "), tc.test) {
				t.Errorf("test command: %v", p.Test)
			}
			if tc.host != "" && !strings.Contains(hosts(p), tc.host) {
				t.Errorf("registries: %s", hosts(p))
			}
			if p.Describe() == "" {
				t.Error("no description")
			}
		})
	}
}

// A project without dependencies needs no download, unless its package
// manager is not in the image.
func TestREQ_DET020_ProjectsWithoutDependencies(t *testing.T) {
	const scripts = `{"scripts":{"test":"node --test"}}`
	for _, tc := range []struct {
		name  string
		files map[string]string
		fetch string
	}{
		{"npm", map[string]string{"package.json": scripts}, ""},
		{"npm with a lock file", map[string]string{"package.json": scripts, "package-lock.json": "{}"}, ""},
		{"yarn 1", map[string]string{"package.json": scripts, "yarn.lock": ""}, ""},
		{"bun", map[string]string{"package.json": scripts, "bun.lock": "{}"}, ""},
		{"pnpm", map[string]string{"package.json": scripts, "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}, "pnpm@"},
		{"yarn 4", map[string]string{"package.json": scripts, ".yarnrc.yml": "x: 1\n", "yarn.lock": ""}, "@yarnpkg/cli-dist@"},
		{"pnpm without scripts", map[string]string{"package.json": "{}", "pnpm-lock.yaml": ""}, ""},
		{"go", map[string]string{"go.mod": "module x\n\ngo 1.22\n", "x.go": "package x\n"}, ""},
		{"go with vendored packages", map[string]string{"go.mod": "module x\n\ngo 1.22\n\nrequire example.com/y v1.0.0\n", "vendor/modules.txt": "# example.com/y v1.0.0\n"}, ""},
	} {
		p := Detect(write(t, tc.files), "")
		if p.NeedsPackages != (tc.fetch != "") || (p.Fetch == "") != (tc.fetch == "") || !strings.Contains(p.Fetch, tc.fetch) {
			t.Errorf("%s: needs packages %v, install command %q, want %q", tc.name, p.NeedsPackages, p.Fetch, tc.fetch)
		}
		if tc.name != "pnpm without scripts" && len(p.Test) == 0 {
			t.Errorf("%s: no test command", tc.name)
		}
	}
}

// TestREQ_DET020_NearestProjectInAMonorepo: each file gets the tools of the
// project it belongs to.
func TestREQ_DET020_NearestProjectInAMonorepo(t *testing.T) {
	root := write(t, map[string]string{
		"web/package.json": npmPkg, "web/src/a.ts": "",
		"api/pyproject.toml": "[project]\nname='api'\ndependencies=['flask']\n", "api/app/main.py": "",
		"tools/go.mod": "module tools\n\ngo 1.24\n", "tools/cmd/x/main.go": "",
		"native/CMakeLists.txt": "project(n C)\n", "native/src/n.c": "",
	})
	for file, want := range map[string]string{"web/src/a.ts": "javascript web", "api/app/main.py": "python api", "tools/cmd/x/main.go": "go tools", "native/src/n.c": "c native"} {
		if p := Detect(root, file); p.Name+" "+p.Dir != want {
			t.Errorf("%s: %s %s, want %s", file, p.Name, p.Dir, want)
		}
	}
}

// TestREQ_ENT010_ProjectCannotWidenItsRegistries: registries a project names
// in its own files are not reachable because of that. Only known public
// repositories are added, and only for a build that names them.
func TestREQ_ENT010_ProjectCannotWidenItsRegistries(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"npm":    {"package.json": npmPkg, ".npmrc": "registry=https://evil.example/\n", "package-lock.json": `{"packages":{"x":{"resolved":"https://evil.example/x.tgz"}}}`},
		"pip":    {"requirements.txt": "--index-url https://evil.example/simple\nx\n"},
		"maven":  {"pom.xml": "<project><repositories><repository><url>https://evil.example/m2</url></repository></repositories></project>"},
		"gradle": {"build.gradle": "repositories { maven { url 'https://evil.example' } }", "settings.gradle": ""},
		"nuget":  {"a.csproj": "<TargetFramework>net8.0</TargetFramework>", "nuget.config": "<add key='x' value='https://evil.example/v3'/>"},
		"cargo":  {"Cargo.toml": "[dependencies]\nx='1'\n", ".cargo/config.toml": "[registries.x]\nindex='https://evil.example'\n"},
	} {
		if h := hosts(Detect(write(t, files), "")); strings.Contains(h, "evil") || h == "" {
			t.Errorf("%s may reach %s", name, h)
		}
	}
	jc := map[string]string{"build.gradle": "repositories { jcenter() }", "settings.gradle": ""}
	if h := hosts(Detect(write(t, jc), "")); !strings.Contains(h, "jcenter.bintray.com") {
		t.Errorf("a known repository that the build names is missing: %s", h)
	}
}

// TestREQ_DET020_KeyFollowsTheLockFile: installed packages are reused until
// something that decides them changes.
func TestREQ_DET020_KeyFollowsTheLockFile(t *testing.T) {
	root := write(t, map[string]string{"package.json": npmPkg, "package-lock.json": "{}", "src/a.js": "1"})
	key := func() string { p := Detect(root, "src/a.js"); return p.Key(root) }
	first := key()
	set := func(name, body string) {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set("src/a.js", "2")
	if key() != first {
		t.Error("changed source code installed the packages again")
	}
	set("package-lock.json", `{"lockfileVersion":3}`)
	second := key()
	if second == first {
		t.Error("a changed lock file kept the old packages")
	}
	set(".nvmrc", "20")
	if key() == second {
		t.Error("another Node.js version kept the old packages")
	}
}

// TestHostileFilesDoNotReachTheShell: names from the project end up in shell
// commands only as plain words.
func TestHostileFilesDoNotReachTheShell(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"package manager": {"package.json": `{"packageManager":"pnpm@9.0.0;touch /x","dependencies":{"x":"1"}}`, "pnpm-lock.yaml": ""},
		"node version":    {"package.json": npmPkg, ".nvmrc": "22; touch /x"},
		"python version":  {"requirements.txt": "x", ".python-version": "3.12$(touch /x)"},
		"ruby version":    {"Gemfile": "gem 'x'", ".ruby-version": "3.4`touch /x`"},
		"java version":    {"pom.xml": "<project/>", ".java-version": "17 && touch /x"},
		"sdk version":     {"a.csproj": "", "global.json": `{"sdk":{"version":"8.0.100;touch /x"}}`},
		"php version":     {"composer.json": `{"require":{"a/b":"1"},"config":{"platform":{"php":"8.1;touch /x"}}}`},
		"extra":           {"pyproject.toml": "[project]\nname='x'\n[project.optional-dependencies]\n\"test]'; touch /x;'\"=[]\n"},
	} {
		p := Detect(write(t, files), "")
		if all := p.Image + p.Fetch + p.Build + strings.Join(p.Test, " "); strings.Contains(all, "touch") {
			t.Errorf("%s: %s", name, all)
		}
	}
}

func TestUnknownProject(t *testing.T) {
	if p := Detect(write(t, map[string]string{"README.md": "x"}), ""); p.Name != "unknown" && p.Name != "" || p.Fetch != "" {
		t.Fatalf("%+v", p)
	}
}
