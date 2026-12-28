// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// asScan reads a project the way a scan does: only the files whose names are
// known are given.
func asScan(files map[string]string) Project {
	fsys, all := mapFS(files)
	var known []string
	for _, f := range all {
		if IsPackageFile(f) {
			known = append(known, f)
		}
	}
	return ReadProject(fsys, known)
}

type projectCase struct {
	name  string
	files map[string]string
	want  string
}

func runProjects(t *testing.T, cases []projectCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := said(asScan(c.files)); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

func quick(t *testing.T, what string, most time.Duration, do func()) {
	t.Helper()
	start := time.Now()
	do()
	if d := time.Since(start); d > most {
		t.Fatalf("%s took %s", what, d)
	}
}

// TestREQ_DET005_WorkspacePatternsAreFast: many ** in a pattern do not hang a
// scan.
func TestREQ_DET005_WorkspacePatternsAreFast(t *testing.T) {
	for _, n := range []int{8, 9, 300} {
		quick(t, fmt.Sprintf("%d stars", n), time.Second, func() {
			deep := strings.TrimSuffix(strings.Repeat("d/", max(24, n)), "/")
			got := said(ReadProject(mapFS(map[string]string{
				"package.json": `{"workspaces":["` + strings.Repeat("**/", n) + `zz"]}`, "package-lock.json": lodashLock,
				deep + "/package.json": `{"dependencies":{"a":"1.0.0"}}`,
			})))
			if !strings.Contains(got, "a@1.0.0") {
				t.Errorf("got %s", got)
			}
		})
	}
	for _, c := range []struct {
		glob, dir string
		want      bool
	}{
		{"packages/*", "packages/a", true}, {"packages/*", "packages/a/b", false}, {"packages/**", "packages/a/b", true}, {"packages/**", "packages", true},
		{"**/a", "a", true}, {"**/a", "x/y/a", true}, {"**/a/**/b", "a/x/a/y/z/b", true}, {"**/a/*/b", "a/x/a/y/z/b", false}, {"**", "x/y", true}, {"a", "b", false}, {"a/b", "a", false}, {"x*/**/c?", "xy/1/c2", true},
	} {
		if got := globMember([]string{c.glob}, c.dir); got != c.want {
			t.Errorf("%s with %s: %v", c.dir, c.glob, got)
		}
	}
}

// TestREQ_DET005_PomPropertiesAreBounded: properties that name each other many
// times do not use up the memory, and the version counts as not known.
func TestREQ_DET005_PomPropertiesAreBounded(t *testing.T) {
	pom := func(n int, group, version string) string {
		var b strings.Builder
		b.WriteString("<project><properties>")
		for i := range 5 {
			fmt.Fprintf(&b, "<p%d>%s</p%d>", i, strings.Repeat(fmt.Sprintf("${p%d}", i+1), n), i)
		}
		return b.String() + "<p5>1</p5><big>" + strings.Repeat("1", 4000) + "</big></properties><dependencies><dependency><groupId>" + group + "</groupId><artifactId>a</artifactId><version>" + version + "</version></dependency></dependencies></project>"
	}
	for _, n := range []int{30, 400} {
		quick(t, fmt.Sprint(n, " references"), time.Second, func() {
			if got := said(ReadProject(mapFS(map[string]string{"pom.xml": pom(n, "g", "${p0}")}))); got != "pom.xml ? g:a" {
				t.Errorf("got %.200q", got)
			}
		})
	}
	if got := said(ReadProject(mapFS(map[string]string{"pom.xml": pom(400, "g", "${p1}${big}${big}")}))); got != "pom.xml ? g:a" {
		t.Errorf("got %.200q", got)
	}
	// A name that is not known is not a package that was checked.
	if got := said(ReadProject(mapFS(map[string]string{"pom.xml": pom(400, "${p0}", "1.0")}))); got != "pom.xml ? ${p0}:a" {
		t.Errorf("group: %.200q", got)
	}
	if got := said(ReadProject(mapFS(map[string]string{"pom.xml": pom(1, "g", "2.${p1}")}))); got != "pom.xml ?\npom.xml:1 g:a@2.1" {
		t.Errorf("a normal chain: %.200q", got)
	}
}

// TestREQ_DET005_SharedFilesAreReadOnce: the central .NET file and a parent
// pom.xml are not read again for every project below them.
func TestREQ_DET005_SharedFilesAreReadOnce(t *testing.T) {
	const projects = 60
	var props, pom strings.Builder
	props.WriteString("<Project><ItemGroup>")
	pom.WriteString("<project><groupId>g</groupId><artifactId>all</artifactId><version>1</version><dependencyManagement><dependencies>")
	for i := range 1000 {
		fmt.Fprintf(&props, "<PackageVersion Include=\"P%d\" Version=\"1.0.%d\" />\n", i, i)
		fmt.Fprintf(&pom, "<dependency><groupId>g</groupId><artifactId>a%d</artifactId><version>1.0.%d</version></dependency>\n", i, i)
	}
	props.WriteString("</ItemGroup></Project>")
	pom.WriteString("</dependencies></dependencyManagement></project>")
	net, java := map[string]string{"Directory.Packages.props": props.String()}, map[string]string{"pom.xml": pom.String()}
	for i := range projects {
		net[fmt.Sprintf("p%d/p.csproj", i)] = `<Project><ItemGroup><PackageReference Include="P7" /><PackageReference Include="Own" Version="$(Nope)" /></ItemGroup></Project>`
		java[fmt.Sprintf("p%d/pom.xml", i)] = `<project><parent><groupId>g</groupId><artifactId>all</artifactId><version>1</version></parent><artifactId>x</artifactId><dependencies><dependency><groupId>g</groupId><artifactId>a7</artifactId></dependency></dependencies></project>`
	}
	for name, files := range map[string]map[string]string{"dotnet": net, "maven": java} {
		fsys, all := mapFS(files)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		p := ReadProject(fsys, all)
		runtime.ReadMemStats(&after)
		if per := (after.TotalAlloc - before.TotalAlloc) / projects; per > 300_000 {
			t.Errorf("%s: %d bytes for each project", name, per)
		}
		if want := map[string]int{"dotnet": 1000, "maven": projects}[name]; len(p.Packages) != want {
			t.Errorf("%s: %d packages, want %d", name, len(p.Packages), want)
		}
	}
}

// TestREQ_DET005_OtherLockFilesDoNotHide: a lock file only covers what it is
// about.
func TestREQ_DET005_OtherLockFilesDoNotHide(t *testing.T) {
	const log4j = "org.apache.logging.log4j:log4j-core:"
	const lock = log4j + "2.17.1=runtimeClasspath\n"
	const old = "dependencies {\n  implementation '" + log4j + "2.14.1'\n}\n"
	const js = `{"name":"x","dependencies":{"lodash":"4.17.15"}}`
	const netLock = `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3"}}}}`
	const central = `<Project><PackageVersion Include="Newtonsoft.Json" Version="12.0.1" /></Project>`
	const ref = `<Project><PackageReference Include="Newtonsoft.Json" /></Project>`
	const py = "[project]\nname = \"click\"\ndependencies = [\"requests==2.19.0\"]\n"
	const pyLock = "[[package]]\nname = \"click\"\nversion = \"8.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n"
	runProjects(t, []projectCase{
		{"gradle lock file above", map[string]string{"settings.gradle": "include 'sub'", "gradle.lockfile": lock, "sub/build.gradle": old},
			"gradle.lockfile:1 " + log4j[:len(log4j)-1] + "@2.17.1\nsub/build.gradle ?\nsub/build.gradle:2 " + log4j[:len(log4j)-1] + "@2.14.1"},
		{"gradle lock file below", map[string]string{"settings.gradle": "include 'sub'", "sub/gradle.lockfile": lock, "build.gradle": old},
			"build.gradle ?\nbuild.gradle:2 " + log4j[:len(log4j)-1] + "@2.14.1\nsub/gradle.lockfile:1 " + log4j[:len(log4j)-1] + "@2.17.1"},
		{"gradle same version", map[string]string{"settings.gradle": "include 'sub'", "gradle.lockfile": lock, "sub/build.gradle": strings.Replace(old, "2.14.1", "2.17.1", 1)},
			"gradle.lockfile:1 " + log4j[:len(log4j)-1] + "@2.17.1"},
		{"gradle no version, lock file above", map[string]string{"settings.gradle": "include 'sub'", "gradle.lockfile": lock, "sub/build.gradle": strings.Replace(old, ":2.14.1", "", 1)},
			"gradle.lockfile:1 " + log4j[:len(log4j)-1] + "@2.17.1\nsub/build.gradle ? " + log4j[:len(log4j)-1]},
		{"gradle no version, lock file below", map[string]string{"settings.gradle": "include 'sub'", "sub/gradle.lockfile": lock, "build.gradle": strings.Replace(old, ":2.14.1", "", 1)},
			"sub/gradle.lockfile:1 " + log4j[:len(log4j)-1] + "@2.17.1"},
		{"gradle catalogue with a part that has no lock file", map[string]string{"settings.gradle": "include 'a','b'", "gradle/libs.versions.toml": "[libraries]\nlog4j = \"" + log4j + "2.14.1\"\n", "a/gradle.lockfile": lock, "a/build.gradle": "dependencies { implementation libs.log4j }", "b/build.gradle": "dependencies { implementation libs.log4j }"},
			"a/gradle.lockfile:1 " + log4j[:len(log4j)-1] + "@2.17.1\ngradle/libs.versions.toml ?\ngradle/libs.versions.toml:2 " + log4j[:len(log4j)-1] + "@2.14.1"},
		{"gradle catalogue, lock file only at the top", map[string]string{"settings.gradle": "include 'b'", "gradle/libs.versions.toml": "[libraries]\nlog4j = \"" + log4j + "2.14.1\"\n", "gradle.lockfile": lock, "b/build.gradle": "dependencies { implementation libs.log4j }"},
			"gradle.lockfile:1 " + log4j[:len(log4j)-1] + "@2.17.1\ngradle/libs.versions.toml ?\ngradle/libs.versions.toml:2 " + log4j[:len(log4j)-1] + "@2.14.1"},
		{"gradle catalogue, only plugins used without a lock file", map[string]string{"gradle/libs.versions.toml": "[libraries]\nlog4j = \"" + log4j + "2.14.1\"\n", "a/gradle.lockfile": lock, "a/build.gradle": "dependencies { implementation libs.log4j }", "build.gradle": "plugins { alias(libs.plugins.kotlin) }"},
			"a/gradle.lockfile:1 " + log4j[:len(log4j)-1] + "@2.17.1"},
		{"dotnet central file with a project that has no lock file", map[string]string{"Directory.Packages.props": central, "a/a.csproj": ref, "a/packages.lock.json": netLock, "b/b.csproj": ref},
			"Directory.Packages.props ?\nDirectory.Packages.props:1 Newtonsoft.Json@12.0.1\na/packages.lock.json:1 Newtonsoft.Json@13.0.3"},
		{"npm, a common key", map[string]string{"package.json": `{}`, "package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","bin": {"a":"a.js"}}}}`, "bin/package.json": js},
			"bin/package.json ?\nbin/package.json:1 lodash@4.17.15\npackage-lock.json:1 a@1.0.0"},
		{"npm version 1, a package name", map[string]string{"package.json": `{}`, "package-lock.json": `{"lockfileVersion":1,"dependencies":{"express": {"version":"4.0.0"}}}`, "express/package.json": js},
			"express/package.json ?\nexpress/package.json:1 lodash@4.17.15\npackage-lock.json:1 express@4.0.0"},
		{"npm version 1, a folder", map[string]string{"package.json": `{}`, "package-lock.json": `{"lockfileVersion":1,"dependencies":{"x":{"version":"file:libs/x"},"lodash":{"version":"4.17.21"}}}`, "libs/x/package.json": js},
			"package-lock.json:1 lodash@4.17.21"},
		{"pnpm, a package name", map[string]string{"package.json": `{}`, "pnpm-lock.yaml": "lockfileVersion: 5.4\nspecifiers:\n  express: ^4.0.0\ndependencies:\n  express: 4.0.0\npackages:\n  /express/4.0.0:\n    dev: false\n", "express/package.json": js},
			"express/package.json ?\nexpress/package.json:1 lodash@4.17.15\npnpm-lock.yaml:7 express@4.0.0"},
		{"pnpm, a folder", map[string]string{"package.json": `{}`, "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  libs/x:\n    dependencies: {}\npackages:\n  lodash@4.17.21: {}\n", "libs/x/package.json": js}, "pnpm-lock.yaml:6 lodash@4.17.21"},
		{"bun, a folder", map[string]string{"package.json": `{}`, "bun.lock": "{\"workspaces\":{\"\":{},\"libs/x\":{\"name\":\"x\"},},\"packages\":{\"lodash\":[\"lodash@4.17.21\",\"\",{\"bin\": {\"x\":\"y\"}}],},}", "libs/x/package.json": js}, "bun.lock:0 lodash@4.17.21"},
		{"uv, a package name", map[string]string{"pyproject.toml": "[project]\nname = \"top\"\n", "uv.lock": pyLock, "click/pyproject.toml": py},
			"click/pyproject.toml ?\nclick/pyproject.toml:3 requests@2.19.0\nuv.lock:2 click@8.0.0"},
		{"uv, a folder", map[string]string{"pyproject.toml": "[project]\nname = \"top\"\n", "uv.lock": pyLock + "\n[[package]]\nname = \"x\"\nversion = \"1\"\nsource = { editable = \"libs/x\" }\n", "libs/x/pyproject.toml": py}, "uv.lock:2 click@8.0.0"},
	})
}

// TestREQ_DET005_RequirementsThatIncludeOthers: -r and -c lines are followed,
// and what cannot be followed is said.
func TestREQ_DET005_RequirementsThatIncludeOthers(t *testing.T) {
	runProjects(t, []projectCase{
		{"django layout", map[string]string{"requirements.txt": "-r requirements/base.txt\nflask==1.0", "requirements/base.txt": "django==3.2.0\n"}, "requirements.txt:2 flask@1.0\nrequirements/base.txt:1 django@3.2.0"},
		{"another name", map[string]string{"requirements.txt": "-r base.in # shared\n", "base.in": "django==3.2.0\nflask\n--requirement=deps/more.txt\n", "deps/more.txt": "-r ../base.in\n-rlast.txt\n", "deps/last.txt": "jinja2==2.10\n"},
			"base.in ? flask\nbase.in:1 django@3.2.0\nbase.in:2 flask@\ndeps/last.txt:1 jinja2@2.10"},
		{"other common names", map[string]string{"dev-requirements.txt": "django==3.2.0\n", "a/test_requirements.txt": "flask==1.0 \\\n    --hash=sha256:aa\n", "b/requirements.in": "jinja2==2.10\nx\n", "requirements/prod.txt": "a==1\n"},
			"a/test_requirements.txt:1 flask@1.0\nb/requirements.in ? x\nb/requirements.in:1 jinja2@2.10\nb/requirements.in:2 x@\ndev-requirements.txt:1 django@3.2.0\nrequirements/prod.txt:1 a@1"},
		{"compiled", map[string]string{"requirements.in": "Django\nflask==1.0\n", "requirements.txt": "django==3.2.0\nflask==1.0\n"}, "requirements.txt:1 django@3.2.0\nrequirements.txt:2 flask@1.0"},
		{"constraints", map[string]string{"requirements.txt": "-c limits.txt\ndjango\nflask\n", "limits.txt": "django==3.2.0\nother<2\n"},
			"limits.txt:1 django@3.2.0\nrequirements.txt ? flask\nrequirements.txt:2 django@\nrequirements.txt:3 flask@"},
		{"constraints of another project", map[string]string{"a/requirements.txt": "-c limits.txt\n", "a/limits.txt": "django==3.2.0\n", "b/requirements.txt": "django\n"},
			"a/limits.txt ?\nb/requirements.txt ? django\nb/requirements.txt:1 django@"},
		{"not a list of packages", map[string]string{"docs/system-requirements.txt": "System requirements: 8 GB RAM\nYou need Python 3 or later.\n\nWindows\nIt also runs on a Mac.\n"}, ""},
		{"from an address", map[string]string{"requirements.txt": "django @ https://x.org/django-3.2.0.tar.gz\n-e git+https://x.org/me/mine.git@v1#egg=mine\nhttps://me:hush@x.org/w/other-1.0.whl?t=hush\n-e .\nown @ file:///srv/own\n"},
			"requirements.txt ? django mine other-1.0.whl\nrequirements.txt:1 django@\nrequirements.txt:2 mine@\nrequirements.txt:3 other-1.0.whl@"},
	})
	p := asScan(map[string]string{"requirements.txt": "-r gone.txt\n-r ../up.txt\n-r /etc/x.txt\n-r https://me:hush@x.org/list.txt\n"})
	notes := strings.Join(p.Notes(), "\n")
	if len(p.Open) != 4 || !strings.Contains(notes, "requirements.txt includes gone.txt, which could not be read") || !strings.Contains(notes, "../up.txt, which is outside the project") || strings.Contains(notes, "hush") {
		t.Errorf("notes:\n%s", notes)
	}
	for _, o := range p.Open {
		if o.File != "requirements.txt" || o.Problem == "" {
			t.Errorf("%+v", o)
		}
	}
	// A list that was left out on purpose stays out.
	fsys, _ := mapFS(map[string]string{"requirements.txt": "-r tests/requirements.txt\na==1\n", "tests/requirements.txt": "b==1\n"})
	if got := said(ReadProject(fsys, []string{"requirements.txt"})); got != "requirements.txt:2 a@1" {
		t.Errorf("left out: %s", got)
	}
	// A finding in an included list is read again in that list.
	fsys, _ = mapFS(map[string]string{"base.in": "django==3.2.0\n"})
	if pkgs, _ := Discover(fsys, []string{"base.in"}); len(pkgs) != 1 || pkgs[0].Version != "3.2.0" {
		t.Errorf("Discover: %v", pkgs)
	}
	fsys, _ = mapFS(map[string]string{"requirements.txt": "-r base.in\n", "base.in": "django==3.2.0\n"})
	if d := DiscoverDeclared(fsys, []string{"requirements.txt"}); len(d) != 1 || d[0].Name != "django" || d[0].File != "base.in" {
		t.Errorf("DiscoverDeclared: %v", d)
	}
}

func utf16Text(s string, big bool) string {
	b := []byte{0xff, 0xfe}
	if big {
		b = []byte{0xfe, 0xff}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if big {
			b = append(b, byte(u>>8), byte(u))
		} else {
			b = append(b, byte(u), byte(u>>8))
		}
	}
	return string(b)
}

// TestREQ_DET005_OtherEncodings: a file that Windows wrote as UTF-16 is read,
// and a file that is not text is named.
func TestREQ_DET005_OtherEncodings(t *testing.T) {
	const req = "django==3.2.0\r\nflask==1.0\r\n"
	const want = "requirements.txt:1 django@3.2.0\nrequirements.txt:2 flask@1.0"
	const net = `<?xml version="1.0" encoding="utf-16"?><Project><PackageReference Include="Newtonsoft.Json" Version="6.0.1" /></Project>`
	const dep = `<dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency>`
	runProjects(t, []projectCase{
		{"little end first", map[string]string{"requirements.txt": utf16Text(req, false)}, want},
		{"big end first", map[string]string{"requirements.txt": utf16Text(req, true)}, want},
		{"dotnet", map[string]string{"a.csproj": utf16Text(net, false)}, "a.csproj ?\na.csproj:1 Newtonsoft.Json@6.0.1"},
		{"maven", map[string]string{"pom.xml": "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><project><name>caf\xe9</name><dependencies>" + dep + "</dependencies></project>"}, "pom.xml ?\npom.xml:1 g:a@1.0"},
	})
	for _, f := range []string{"requirements.txt", "package.json", "a.csproj"} {
		p := asScan(map[string]string{f: strings.TrimPrefix(utf16Text(req, false), "\xff\xfe")})
		if len(p.Packages) != 0 || len(p.Open) != 1 || !strings.Contains(p.Open[0].Problem, f) {
			t.Errorf("%s without a mark: %+v", f, p)
		}
	}
}

// TestREQ_DET005_PnpmVersion5Keys reads the keys of pnpm 6 and 7.
func TestREQ_DET005_PnpmVersion5Keys(t *testing.T) {
	for key, want := range map[string]string{
		"/string_decoder/1.1.1": "string_decoder 1.1.1", "/react-dom/17.0.2_react@17.0.2": "react-dom 17.0.2", "/@babel/core/7.0.0_abc@1.0.0": "@babel/core 7.0.0",
		"/x/1.0.0_@babel+core@7.0.0": "x 1.0.0", "/ok/1.0.0": "ok 1.0.0", "/@s_x/a_b/1.0.0-rc.1": "@s_x/a_b 1.0.0-rc.1",
		"/string_decoder@1.1.1": "string_decoder 1.1.1", "/@types/node@20.1.0(typescript@5.0.0)": "@types/node 20.1.0", "a@1.0.0(@b/c@2.0.0)(d@1.0.0)": "a 1.0.0", "@b/c@2.0.0": "@b/c 2.0.0",
		"x@file:libs/x": " ", "file:libs/x": " ", "https://codeload.x.org/a/b/tar.gz/abc": " ", "a@https://x.org/a.tgz": " ", "registry.x.org/a/1.0.0": "a 1.0.0", "registry.x.org/@s/a/1.0.0_b@2": "@s/a 1.0.0", "": " ", "/": " ", "@": " ", "/a": " ",
	} {
		if n, v := splitPNPMKey(key); n+" "+v != want {
			t.Errorf("%s: %q %q", key, n, v)
		}
	}
	runProjects(t, []projectCase{{"lock file", map[string]string{"pnpm-lock.yaml": "lockfileVersion: 5.4\npackages:\n  /string_decoder/1.1.1:\n    dev: false\n  /react-dom/17.0.2_react@17.0.2:\n    dev: false\n  github.com/me/lodash/0f1e2d:\n    name: lodash\n    version: 4.17.15\n"},
		"pnpm-lock.yaml:3 string_decoder@1.1.1\npnpm-lock.yaml:5 react-dom@17.0.2\npnpm-lock.yaml:7 lodash@4.17.15"}})
}

// TestREQ_DET005_MoreManifests: files that other tools read are read or named.
func TestREQ_DET005_MoreManifests(t *testing.T) {
	const ref = `<Project><ItemGroup>
<PackageReference Include="Newtonsoft.Json" Version="6.0.1" /></ItemGroup></Project>`
	const lock = `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3"}}}}`
	const setup = "from setuptools import setup\nsetup(name='x', install_requires=['django==3.2.0'])\n"
	const dynamic = "[project]\nname = \"x\"\ndynamic = [\"version\", \"dependencies\"]\n"
	runProjects(t, []projectCase{
		{"packages.config", map[string]string{"a.csproj": "<Project></Project>", "packages.config": "<?xml version=\"1.0\"?>\n<packages>\n  <package id=\"Newtonsoft.Json\" version=\"6.0.1\" targetFramework=\"net45\" />\n  <!-- <package id=\"Old\" version=\"1.0\" /> -->\n  <package id=\"X\" version=\"1.0\" developmentDependency=\"true\" />\n</packages>"},
			"packages.config:3 Newtonsoft.Json@6.0.1\npackages.config:5 X@1.0 dev"},
		{"Directory.Build.props", map[string]string{"Directory.Build.props": ref, "a/a.csproj": "<Project></Project>"}, "Directory.Build.props ?\nDirectory.Build.props:2 Newtonsoft.Json@6.0.1"},
		{"Directory.Build.props, all locked", map[string]string{"Directory.Build.props": ref, "a/a.csproj": "<Project></Project>", "a/packages.lock.json": lock}, "a/packages.lock.json:1 Newtonsoft.Json@13.0.3"},
		{"Directory.Build.props, one not locked", map[string]string{"Directory.Build.props": ref, "a/a.csproj": "<Project></Project>", "a/packages.lock.json": lock, "b/b.csproj": "<Project></Project>"},
			"Directory.Build.props ?\nDirectory.Build.props:2 Newtonsoft.Json@6.0.1\na/packages.lock.json:1 Newtonsoft.Json@13.0.3"},
		{"other targets", map[string]string{"eng/common.targets": ref, "x.props": "<Project><PropertyGroup><A>1</A></PropertyGroup></Project>"}, "eng/common.targets ?\neng/common.targets:2 Newtonsoft.Json@6.0.1"},
		{"gems.rb", map[string]string{"gems.rb": "gem 'rack', '2.2.2'\ngem 'pg'\n"}, "gems.rb ? pg\ngems.rb:1 rack@2.2.2"},
		{"gems.locked", map[string]string{"gems.rb": "gem 'rack', '2.2.2'\n", "gems.locked": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n"}, "gems.locked:4 rack@2.2.8"},
		{"setup.py", map[string]string{"setup.py": setup}, "setup.py ?"},
		{"setup.py with a lock file", map[string]string{"setup.py": setup, "uv.lock": "[[package]]\nname = \"django\"\nversion = \"4.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n"}, "uv.lock:2 django@4.0"},
		{"setup.py without packages", map[string]string{"setup.py": "from setuptools import setup\n# install_requires=['x']\nsetup(name='x', install_requires=[], extras_require = {})\n"}, ""},
		{"setup.cfg", map[string]string{"setup.cfg": "[metadata]\nname = x\n[options]\ninstall_requires =\n    django==3.2.0\n"}, "setup.cfg ?"},
		{"setup.cfg without packages", map[string]string{"setup.cfg": "[flake8]\nmax-line-length = 100\n"}, ""},
		{"dynamic with setup.py", map[string]string{"pyproject.toml": dynamic, "setup.py": setup}, "setup.py ?"},
		{"dynamic", map[string]string{"pyproject.toml": dynamic}, "pyproject.toml ?"},
		{"dynamic from a file", map[string]string{"pyproject.toml": dynamic + "[tool.setuptools.dynamic]\nversion = {file = \"VERSION\"}\ndependencies = {file = [\"deps/run.txt\"]}\n", "deps/run.txt": "django==3.2.0\n"}, "deps/run.txt:1 django@3.2.0"},
		{"dynamic version only", map[string]string{"pyproject.toml": "[project]\ndynamic = [\"version\"]\n"}, ""},
		{"maven profile", map[string]string{"pom.xml": "<project><profiles><profile><dependencies>\n<dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies></profile></profiles></project>"}, "pom.xml ?\npom.xml:2 g:a@1.0"},
	})
	for f, o := range map[string]Project{"setup.py": asScan(map[string]string{"setup.py": setup}), "pyproject.toml": asScan(map[string]string{"pyproject.toml": dynamic})} {
		if n := strings.Join(o.Notes(), ""); !strings.Contains(n, f) || !strings.Contains(n, "not checked") {
			t.Errorf("%s: %q", f, n)
		}
	}
}

// TestREQ_DET005_GradleNamesAndVariables: configurations with a name of their
// own, and packages in a variable.
func TestREQ_DET005_GradleNamesAndVariables(t *testing.T) {
	const c = "org.apache.logging.log4j:log4j-core"
	found := "build.gradle ?\nbuild.gradle:2 " + c + "@2.14.1"
	file := func(s string) map[string]string { return map[string]string{"build.gradle": s} }
	runProjects(t, []projectCase{
		{"shade", file("dependencies {\n  shade '" + c + ":2.14.1'\n}"), found},
		{"library in brackets", file("dependencies {\n  library(\"" + c + ":2.14.1\") { transitive = false }\n}"), found},
		{"quoted name", file("dependencies {\n  \"mine\"(\"" + c + ":2.14.1\")\n}"), found},
		{"map", file("dependencies {\n  mine group: 'org.apache.logging.log4j', name: 'log4j-core', version: '2.14.1'\n}"), found},
		{"one line", file("dependencies { implementation project(':a');\n  shadow '" + c + ":2.14.1' }"), found},
		{"add", file("dependencies {\n  add(\"mine\", \"" + c + ":2.14.1\")\n}"), found},
		{"variable", file("def lib = '" + c + ":2.14.1'\ndependencies { implementation lib }"), found},
		{"variable in brackets", file("def lib = '" + c + ":2.14.1'\ndependencies { implementation(lib) }"), found},
		{"variable with a name of its own", file("def lib = '" + c + ":2.14.1'\ndependencies { mine lib }"), found},
		{"list", file("def libs = ['" + c + ":2.14.1',\n 'commons-io:commons-io:2.6']\ndependencies { implementation(*libs) }"), "build.gradle ?\nbuild.gradle:3 commons-io:commons-io@2.6\nbuild.gradle:3 " + c + "@2.14.1"},
		{"several", file("def a = '" + c + ":2.14.1', b = 'commons-io:commons-io:2.6'\ndependencies { implementation a, b\n api own.x, own.y }"), "build.gradle ? own.x own.y\nbuild.gradle:2 commons-io:commons-io@2.6\nbuild.gradle:2 " + c + "@2.14.1"},
		{"list with something else", file("def all = ['" + c + ":2.14.1', other]\ndependencies { implementation(all) }"), "build.gradle ? all\nbuild.gradle:2 " + c + "@2.14.1"},
		{"variable from elsewhere", file("dependencies {\n  implementation lib\n  api(fromHere)\n}"), "build.gradle ? fromHere lib"},
		{"own configuration, variable from elsewhere", file("configurations { mine }\ndependencies {\n  mine lib\n}"), "build.gradle ? lib"},
		{"not packages", file("configurations { implementation { x } }\nplugins { id 'a' }\nrepositories { maven { url 'https://x.org' } }\ndependencies {\n  if (big) { println 'a' }\n  exclude group: 'g', module: 'm'\n  exclude group: 'g', name: 'm'\n  implementation files('a.jar')\n  implementation project(':a')\n  implementation gradleApi()\n  implementation('a:b:1') { because 'x'\n transitive = false }\n}\ntasks { shade 'x:y:1' }\n"), "build.gradle ?\nbuild.gradle:11 a:b@1"},
		{"value of another map", file("ext { log4j = [core: '2.17.1']; jackson = [core: findProperty('jv')] }\ndependencies { implementation \"com.x:core:${jackson.core}\"\n implementation \"com.x:log:${log4j.core}\" }"), "build.gradle ? com.x:core\nbuild.gradle:3 com.x:log@2.17.1"},
		{"value in a list of versions", file("ext.versions = [log4j: '2.14.1']\ndependencies { implementation \"" + c + ":${versions.log4j}\" }"), found},
	})
}

// TestREQ_DET005_GoReplace applies the replace lines like the go command.
func TestREQ_DET005_GoReplace(t *testing.T) {
	const head = "module example.com/x\n\ngo 1.22\n\n"
	runProjects(t, []projectCase{
		{"another version", map[string]string{"go.mod": head + "require golang.org/x/net v0.30.0\nreplace golang.org/x/net v0.1.0 => golang.org/x/net v0.2.0\n"}, "go.mod:5 golang.org/x/net@0.30.0"},
		{"this version", map[string]string{"go.mod": head + "require golang.org/x/net v0.30.0\nreplace (\n\tgolang.org/x/net => golang.org/x/net v0.1.0\n\tgolang.org/x/net v0.30.0 => golang.org/x/net v0.2.0 // why\n)\n"}, "go.mod:5 golang.org/x/net@0.2.0"},
		{"a fork", map[string]string{"go.mod": head + "require github.com/a/b v1.0.0\nreplace github.com/a/b => github.com/c/d v0.1.0\n"}, "go.mod:5 github.com/c/d@0.1.0"},
		{"a folder for another version", map[string]string{"go.mod": head + "require github.com/a/b v1.0.0\nreplace github.com/a/b v0.9.0 => ../b\n"}, "go.mod:5 github.com/a/b@1.0.0"},
		{"no space", map[string]string{"go.mod": head + "require(\n\tgithub.com/a/b v1.0.0\n)\nreplace(\n\tgithub.com/a/b => ../b\n)\nrequire github.com/c/d v1.0.0\n"}, "go.mod:11 github.com/c/d@1.0.0"},
		{"before go 1.17", map[string]string{"go.mod": "module x\ngo 1.16\nrequire github.com/a/b v1.5.0\n", "go.sum": "github.com/deep/dep v1.0.0 h1:x=\n"}, "go.mod ?\ngo.mod:3 github.com/a/b@1.5.0"},
	})
	if p := asScan(map[string]string{"go.mod": "garbage\n"}); len(p.Open) != 1 || p.Open[0].Problem == "" {
		t.Errorf("garbage: %+v", p)
	}
	// The code still imports the fork under the old name.
	pkgs, _ := parseGoMod(head+"require github.com/a/b v1.0.0\nreplace github.com/a/b => github.com/c/d v0.1.0\n", "go.mod")
	ix := BuildImportIndex([]string{"a.go"}, func(string) ([]byte, error) { return []byte("package a\n\nimport \"github.com/a/b/x\"\n"), nil })
	if r := ix.Reach(pkgs[0], nil); r.State != ReachImported {
		t.Errorf("fork: %+v", r)
	}
}

// TestREQ_DET005_BrokenOrUnusualFiles: a file that cannot be understood is
// named, and one that is only written differently is read.
func TestREQ_DET005_BrokenOrUnusualFiles(t *testing.T) {
	runProjects(t, []projectCase{
		{"single quotes", map[string]string{"poetry.lock": "[[package]]\nname = 'django'\nversion = '3.2.0'\n"}, "poetry.lock:2 django@3.2.0"},
		{"empty lock file", map[string]string{"poetry.lock": "package = []\n\n[metadata]\nlock-version = \"2.0\"\n"}, ""},
		{"npm alias in a version 1 lock file", map[string]string{"package-lock.json": `{"lockfileVersion":1,"dependencies":{"x":{"version":"npm:lodash@4.17.15"}}}`}, "package-lock.json:1 lodash@4.17.15"},
		{"npm addresses", map[string]string{"package.json": `{"dependencies":{"a":"github:u/a","b":"https://x.org/lodash-4.17.15.tgz","c":"u/c","d":"file:../d","e":"../e","f":"workspace:^","g":"link:g"}}`}, "package.json ? a b c"},
		{"python addresses", map[string]string{"pyproject.toml": "[project]\ndependencies = [\"a @ https://x.org/a.whl\", \"b @ file:///b\"]\n"}, "pyproject.toml ? a"},
	})
	for f, text := range map[string]string{"poetry.lock": "garbage\n", "Cargo.lock": "<<<<<<<\n", "a.csproj": "<Project><ItemGroup><PackageReference Include=\"X\" Ver"} {
		if p := asScan(map[string]string{f: text}); len(p.Packages) != 0 || len(p.Open) == 0 || !strings.Contains(p.Open[0].Problem, f) {
			t.Errorf("%s: %+v", f, p)
		}
	}
}

// TestREQ_DET005_LongFilesAreFast: files that are made to be slow are not.
func TestREQ_DET005_LongFilesAreFast(t *testing.T) {
	const n = 20000
	var words, versions strings.Builder
	for i := range n {
		fmt.Fprintf(&words, "  implementation w%d\n", i)
		fmt.Fprintf(&versions, "<package id=\"P%d\" version=\"1.0\" />\n", i)
	}
	for name, files := range map[string]map[string]string{
		"open lists":      {"build.gradle": strings.Repeat("a = [\n", n)},
		"open blocks":     {"build.gradle": strings.Repeat("dependencies {\n", n)},
		"variables":       {"build.gradle": "dependencies {\n" + words.String() + "}\n"},
		"packages.config": {"packages.config": "<packages>" + versions.String() + "</packages>"},
		"includes":        {"requirements.txt": strings.Repeat("-r requirements.txt\n-c gone.txt\n", n)},
	} {
		quick(t, name, 10*time.Second, func() { asScan(files) })
	}
}
