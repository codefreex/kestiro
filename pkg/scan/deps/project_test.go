// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
)

func mapFS(files map[string]string) (fstest.MapFS, []string) {
	fsys := fstest.MapFS{}
	for f, text := range files {
		fsys[f] = &fstest.MapFile{Data: []byte(text)}
	}
	return fsys, sortedKeys(files)
}

// said is a project in short: file name@version, and file ? names of what was
// not checked.
func said(p Project) string {
	var out []string
	for _, k := range p.Packages {
		dev := ""
		if k.Dev {
			dev = " dev"
		}
		out = append(out, fmt.Sprintf("%s:%d %s@%s%s", k.File, k.Line, k.Name, k.Version, dev))
	}
	for _, o := range p.Open {
		out = append(out, strings.TrimSpace(o.File+" ? "+strings.Join(o.Names, " ")))
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

// TestREQ_DET005_ManifestWithoutLockFile: the exact versions in a manifest
// are read, and every other package is counted as not checked.
func TestREQ_DET005_ManifestWithoutLockFile(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
		do    string // in the sentence about the first open file
	}{
		{"npm", map[string]string{"package.json": `{"packageManager":"npm@10",
"dependencies":{"lodash":"4.17.15",
"express":"^4.18.0",
"real":"npm:minimist@1.2.5",
"mine":"workspace:*","folder":"file:../x","any":"latest","cat":"catalog:"},
"devDependencies":{
"jest":"=29.7.0","part":"1.2"}}`},
			"package.json ? any cat express part\npackage.json:2 lodash@4.17.15\npackage.json:4 minimist@1.2.5\npackage.json:7 jest@29.7.0 dev", "npm install --package-lock-only and"},
		{"npm with a byte order mark", map[string]string{"package.json": "\ufeff{\"dependencies\":{\"lodash\":\"4.17.15\"}}"}, "package.json ?\npackage.json:1 lodash@4.17.15", "npm install"},
		{"pnpm", map[string]string{"web/package.json": `{"packageManager":"pnpm@9.1.0","dependencies":{"lodash":"^4"}}`}, "web/package.json ? lodash", "pnpm install --lockfile-only in web"},
		{"yarn", map[string]string{"package.json": `{"packageManager":"yarn@4.1.0","dependencies":{"lodash":"^4"}}`}, "package.json ? lodash", "yarn install"},
		{"bun with its binary lock file", map[string]string{"package.json": `{"dependencies":{"lodash":"^4"}}`, "bun.lockb": "\x00"}, "package.json ? lodash", "bun install --save-text-lockfile"},
		{"composer", map[string]string{"composer.json": `{"require":{"php":">=8.1","ext-json":"*",
"guzzlehttp/guzzle":"7.4.0",
"monolog/monolog":"^2.0","acme/main":"dev-main"},
"require-dev":{"phpunit/phpunit":"v9.5.0"}}`},
			"composer.json ? acme/main monolog/monolog\ncomposer.json:2 guzzlehttp/guzzle@7.4.0\ncomposer.json:4 phpunit/phpunit@9.5.0 dev", "composer update --no-install"},
		{"bundler", map[string]string{"Gemfile": "source 'https://rubygems.org'\ngem 'rails', '5.2.0'\ngem \"rack\", \"~> 2.2\"\ngem 'puma', '>= 3', '< 6'\ngem 'pg' # any\ngem 'own', path: 'engines/own'\ngroup :development, :test do\n  gem 'rspec', '= 3.10.0'\nend\ngem 'nokogiri', '1.10.0', require: false\ngem 'pry', '0.13.0', group: :development\n"},
			"Gemfile ? pg puma rack\nGemfile:10 nokogiri@1.10.0\nGemfile:11 pry@0.13.0 dev\nGemfile:2 rails@5.2.0\nGemfile:8 rspec@3.10.0 dev", "bundle lock"},
		{"python project", map[string]string{"pyproject.toml": "[project]\nname = \"x\"\ndependencies = [\n  \"requests==2.19.0\", # old\n  \"urllib3[socks]==1.24.1; python_version < '3.8'\",\n  \"flask>=2\",\n  \"jinja2 (==2.10)\",\n  \"django==4.*\",\n]\n[dependency-groups]\ndev = [\"pytest==7.0.0\"]\n"},
			"pyproject.toml ? django flask\npyproject.toml:11 pytest@7.0.0 dev\npyproject.toml:4 requests@2.19.0\npyproject.toml:5 urllib3@1.24.1\npyproject.toml:7 jinja2@2.10", "uv lock"},
		{"uv sources", map[string]string{"pyproject.toml": "[project]\ndependencies = [\"shared-lib==1.0.0\", \"torch==2.0.0\"]\n[tool.uv]\ndev-dependencies = [\"ruff\"]\n[tool.uv.sources]\nshared_lib = { workspace = true }\n"},
			"pyproject.toml ? ruff\npyproject.toml:2 torch@2.0.0", "uv lock"},
		{"poetry", map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\npython = \"^3.11\"\nrequests = \"2.19.0\"\nflask = \"^2.0\"\ndjango = { version = \"==3.2.0\", extras = [\"argon2\"] }\nmine = { path = \"../mine\" }\n\n[tool.poetry.group.dev.dependencies]\npytest = \"7.0.0\"\n\n[tool.poetry.dependencies.celery]\nversion = \"4.0.0\"\n"},
			"pyproject.toml ? flask\npyproject.toml:11 celery@4.0.0\npyproject.toml:3 requests@2.19.0\npyproject.toml:5 django@3.2.0\npyproject.toml:9 pytest@7.0.0 dev", "poetry lock"},
		{"pipenv", map[string]string{"Pipfile": "[[source]]\nurl = \"https://pypi.org/simple\"\n\n[packages]\nrequests = \"==2.19.0\"\nflask = \"*\"\n\n[dev-packages]\nblack = {version = \"==23.1.0\"}\n"},
			"Pipfile ? flask\nPipfile:5 requests@2.19.0\nPipfile:9 black@23.1.0 dev", "pipenv lock"},
		{"requirements", map[string]string{"requirements.txt": "Django==4.2.1\nrequests>=2.0\n"},
			"requirements.txt ? requests\nrequirements.txt:1 Django@4.2.1\nrequirements.txt:2 requests@", "with =="},
		{"cargo", map[string]string{"Cargo.toml": "[package]\nname = \"x\"\nversion = \"1.0.0\"\n\n[dependencies]\ntime = \"=0.1.40\"\nserde = \"1.0.188\"\nregex = { version = \"=1.5.4\", features = [\"std\"] }\nmine = { path = \"../mine\" }\nshared = { workspace = true }\n\n[dev-dependencies]\nrand = \"= 0.7.0\"\n\n[dependencies.hyper]\nversion = \"=0.14.0\"\n"},
			"Cargo.toml ? serde\nCargo.toml:13 rand@0.7.0 dev\nCargo.toml:15 hyper@0.14.0\nCargo.toml:6 time@0.1.40\nCargo.toml:8 regex@1.5.4", "cargo generate-lockfile"},
		{"gradle", map[string]string{"build.gradle": `buildscript { dependencies { classpath 'com.android.tools.build:gradle:4.1.0' } }
ext { jacksonVersion = '2.9.8' }
def text = "1.9"
dependencies {
    implementation 'org.apache.logging.log4j:log4j-core:2.14.1'
    implementation "com.fasterxml.jackson.core:jackson-databind:$jacksonVersion"
    api "org.apache.commons:commons-text:${text}"
    implementation group: 'commons-io', name: 'commons-io', version: '2.6'
    compile("commons-codec:commons-codec:" + codecVersion)
    // implementation 'not:used:1.0'
    /* implementation 'not:used:2.0' */
    implementation 'org.springframework.boot:spring-boot-starter-web'
    implementation 'com.google.guava:guava:28.+', 'org.yaml:snakeyaml:1.26'
    runtimeOnly "org.postgresql:postgresql:$missing"
    implementation project(':core')
    implementation files('libs/a.jar')
    testImplementation('junit:junit:4.12') { transitive = false }
    implementation 'org.json:json:20180130:jar@jar'
}
`, "gradle.properties": "codecVersion=1.12\n"},
			`build.gradle ? com.google.guava:guava org.postgresql:postgresql org.springframework.boot:spring-boot-starter-web
build.gradle:1 com.android.tools.build:gradle@4.1.0 dev
build.gradle:13 org.yaml:snakeyaml@1.26
build.gradle:17 junit:junit@4.12 dev
build.gradle:18 org.json:json@20180130
build.gradle:5 org.apache.logging.log4j:log4j-core@2.14.1
build.gradle:6 com.fasterxml.jackson.core:jackson-databind@2.9.8
build.gradle:7 org.apache.commons:commons-text@1.9
build.gradle:8 commons-io:commons-io@2.6
build.gradle:9 commons-codec:commons-codec@1.12`, "gradle dependencies --write-locks and"},
		{"gradle in kotlin", map[string]string{"app/build.gradle.kts": `val log4j = "2.14.1"
val both by extra("1")
extra["both"] = "2"
dependencies {
    implementation("org.apache.logging.log4j:log4j-core:$log4j")
    implementation(group = "commons-io", name = "commons-io", version = "2.6")
    implementation(platform("org.springframework.boot:spring-boot-dependencies:2.5.0"))
    "ksp"("com.x:processor:[1.0,2.0)")
    implementation("com.x:two:$both")
    implementation(Deps.okhttp)
    implementation(projects.core)
    implementation(kotlin("stdlib"))
    implementation("com.x:strict:1.5.0!!")
}
`},
			`app/build.gradle.kts ? Deps.okhttp com.x:processor com.x:two
app/build.gradle.kts:13 com.x:strict@1.5.0
app/build.gradle.kts:5 org.apache.logging.log4j:log4j-core@2.14.1
app/build.gradle.kts:6 commons-io:commons-io@2.6
app/build.gradle.kts:7 org.springframework.boot:spring-boot-dependencies@2.5.0`, "in app and"},
		{"gradle catalogue", map[string]string{"settings.gradle": "include 'app'", "app/build.gradle": "dependencies {\n  implementation libs.log4j.core\n  implementation(libs.bundles.web)\n}\n",
			"gradle/libs.versions.toml": `[versions]
log4j = "2.14.1" # old
jackson = { strictly = "2.9.8" }
open = "1.+"
[libraries]
log4j-core = { module = "org.apache.logging.log4j:log4j-core", version.ref = "log4j" }
jackson = { group = "com.fasterxml.jackson.core", name = "jackson-databind", version.ref = "jackson" }
io = "commons-io:commons-io:2.6"
text = { module = "org.apache.commons:commons-text", version = "1.9" }
any = { module = "com.x:any", version.ref = "open" }
none = { module = "com.x:none" }
[plugins]
kotlin = { id = "org.jetbrains.kotlin.jvm", version = "1.9.0" }
`},
			`gradle/libs.versions.toml ? com.x:any com.x:none
gradle/libs.versions.toml:6 org.apache.logging.log4j:log4j-core@2.14.1
gradle/libs.versions.toml:7 com.fasterxml.jackson.core:jackson-databind@2.9.8
gradle/libs.versions.toml:8 commons-io:commons-io@2.6
gradle/libs.versions.toml:9 org.apache.commons:commons-text@1.9`, "gradle dependencies --write-locks and"},
		{"dotnet", map[string]string{"api/api.csproj": `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><JwtVersion>5.6.0</JwtVersion></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
    <PackageReference Version="[4.3.0]" Include="System.Net.Http" />
    <PackageReference Include="Serilog"><Version>2.8.0</Version></PackageReference>
    <PackageReference Include="Jwt" Version="$(JwtVersion)" />
    <PackageReference Include="Star" Version="1.*" />
    <PackageReference Include="None" />
    <!-- <PackageReference Include="Old" Version="1.0.0" /> -->
  </ItemGroup>
</Project>`},
			"api/api.csproj ? None Star\napi/api.csproj:4 Newtonsoft.Json@12.0.1\napi/api.csproj:5 System.Net.Http@4.3.0\napi/api.csproj:6 Serilog@2.8.0\napi/api.csproj:7 Jwt@5.6.0", "dotnet restore --use-lock-file in api"},
		{"dotnet central versions", map[string]string{"Directory.Packages.props": "<Project>\n<ItemGroup>\n<PackageVersion Include=\"Newtonsoft.Json\" Version=\"12.0.1\" />\n</ItemGroup></Project>",
			"a/a.fsproj": `<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" /></ItemGroup></Project>`,
			"b/b.vbproj": `<Project><ItemGroup><PackageReference Include="newtonsoft.json" /><PackageReference Include="Other" /></ItemGroup></Project>`},
			"Directory.Packages.props ?\nDirectory.Packages.props:3 Newtonsoft.Json@12.0.1\nb/b.vbproj ? Other", "dotnet restore --use-lock-file and"},
		{"maven", map[string]string{"pom.xml": `<project><groupId>com.acme</groupId><artifactId>all</artifactId><version>1</version><properties><text.version>1.9</text.version></properties>
<dependencyManagement><dependencies><dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.6</version></dependency></dependencies></dependencyManagement></project>`,
			"api/pom.xml": `<project><parent><groupId>com.acme</groupId><artifactId>all</artifactId><version>1</version></parent><artifactId>api</artifactId><dependencies>
<dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId></dependency>
<dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>${text.version}</version></dependency>
<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
</dependencies></project>`},
			"api/pom.xml ? org.springframework.boot:spring-boot-starter-web\napi/pom.xml:2 commons-io:commons-io@2.6\napi/pom.xml:3 org.apache.commons:commons-text@1.9", "kestiro sbom check --sbom api/target/bom.json"},
		{"nothing named", map[string]string{"package.json": `{"name":"x"}`, "build.gradle": "plugins { id 'java' version '1.0' }\n", "Cargo.toml": "[package]\nname = \"x\"\n", "pyproject.toml": "[tool.black]\nline-length = 100\n"}, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := ReadProject(mapFS(c.files))
			if got := said(p); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
			if notes := strings.Join(p.Notes(), "\n"); !strings.Contains(notes, c.do) || (c.do == "") != (notes == "") {
				t.Errorf("no %q in %q", c.do, notes)
			}
			for _, k := range p.Packages {
				if !k.Direct {
					t.Errorf("%s is named by the project itself", k.Name)
				}
			}
		})
	}
}

const lodashLock = `{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.21"}}}`

// TestREQ_DET005_LockFileCoversManifest: with a lock file in the folder or in
// the workspace above it, nothing is read twice and nothing is said.
func TestREQ_DET005_LockFileCoversManifest(t *testing.T) {
	const js = `{"name":"a","dependencies":{"lodash":"4.17.15","express":"^4"}}`
	const crate = "[package]\nname = \"a\"\n[dependencies]\ntime = \"=0.1.40\"\nserde = \"1\"\n"
	const crateLock = "[[package]]\nname = \"time\"\nversion = \"0.1.45\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	const py = "[project]\nname = \"a\"\ndependencies = [\"requests==2.19.0\", \"flask\"]\n"
	const pyLock = "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n"
	const java = "dependencies {\n  implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n}\n"
	const javaLock = "org.apache.logging.log4j:log4j-core:2.17.1=compileClasspath,runtimeClasspath\nempty=\n"
	const php = `{"name":"acme/a","require":{"guzzlehttp/guzzle":"7.4.0","monolog/monolog":"^2"}}`
	const phpLock = `{"packages":[{"name":"guzzlehttp/guzzle","version":"7.8.0"},{"name":"acme/a","version":"dev-main","dist":{"type":"path","url":"packages/a"}}]}`
	const gem = "gem 'rack', '2.2.2'\ngem 'pg'\n"
	const gemLock = "PATH\n  remote: engines/a\n  specs:\n    a (0.1)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n"
	const net = `<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /><PackageReference Include="Any" /></ItemGroup></Project>`
	const netLock = `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3"}}}}`
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"npm", map[string]string{"package.json": js, "package-lock.json": lodashLock}, "package-lock.json:1 lodash@4.17.21"},
		{"npm workspace", map[string]string{"package.json": `{"workspaces":["packages/*"]}`, "package-lock.json": lodashLock, "packages/a/package.json": js}, "package-lock.json:1 lodash@4.17.21"},
		{"npm workspace, not a member", map[string]string{"package.json": `{"workspaces":["packages/*","!packages/a"]}`, "package-lock.json": lodashLock, "packages/a/package.json": js},
			"package-lock.json:1 lodash@4.17.21\npackages/a/package.json ? express\npackages/a/package.json:1 lodash@4.17.15"},
		{"yarn workspace", map[string]string{"package.json": `{"workspaces":{"packages":["apps/**"]}}`, "yarn.lock": "lodash@^4:\n  version \"4.17.21\"\n", "apps/x/a/package.json": js}, "yarn.lock:1 lodash@4.17.21"},
		{"pnpm workspace", map[string]string{"package.json": `{}`, "pnpm-workspace.yaml": "packages:\n  - 'packages/*'\n", "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: x}\n", "packages/a/package.json": js}, "pnpm-lock.yaml:3 lodash@4.17.21"},
		{"npm folder in the lock file", map[string]string{"package.json": `{"dependencies":{"a":"file:libs/a"}}`, "package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/a":{"resolved":"libs/a","link":true},"libs/a": {"version":"1.0.0"},"node_modules/lodash":{"version":"4.17.21"}}}`, "libs/a/package.json": js}, "package-lock.json:1 lodash@4.17.21"},
		{"cargo", map[string]string{"Cargo.toml": crate, "Cargo.lock": crateLock}, "Cargo.lock:2 time@0.1.45"},
		{"cargo workspace", map[string]string{"Cargo.toml": "[workspace]\nmembers = [\"crates/*\"]\n", "Cargo.lock": crateLock, "crates/a/Cargo.toml": crate}, "Cargo.lock:2 time@0.1.45"},
		{"cargo member by path", map[string]string{"Cargo.toml": "[workspace]\n[package]\nname = \"top\"\n", "Cargo.lock": crateLock + "\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n", "a/Cargo.toml": crate}, "Cargo.lock:2 time@0.1.45"},
		{"uv workspace", map[string]string{"pyproject.toml": "[tool.uv.workspace]\nmembers = [\"packages/*\"]\n", "uv.lock": pyLock, "packages/a/pyproject.toml": py}, "uv.lock:2 requests@2.31.0"},
		{"uv", map[string]string{"pyproject.toml": py, "uv.lock": pyLock}, "uv.lock:2 requests@2.31.0"},
		{"poetry", map[string]string{"pyproject.toml": py, "poetry.lock": pyLock}, "poetry.lock:2 requests@2.31.0"},
		{"pipenv", map[string]string{"Pipfile": "[packages]\nrequests = \"*\"\n", "Pipfile.lock": `{"default":{"requests":{"version":"==2.31.0"}}}`}, "Pipfile.lock:1 requests@2.31.0"},
		{"pinned requirements", map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\", \"flask\"]\n", "requirements.txt": "requests==2.31.0\nflask==3.0.0\nclick==8.0.0\n"}, "requirements.txt:1 requests@2.31.0\nrequirements.txt:2 flask@3.0.0\nrequirements.txt:3 click@8.0.0"},
		{"gradle", map[string]string{"build.gradle": java, "gradle.lockfile": javaLock}, "gradle.lockfile:1 org.apache.logging.log4j:log4j-core@2.17.1"},
		{"gradle parts", map[string]string{"settings.gradle.kts": "include(\":app\")", "gradle.lockfile": javaLock, "app/build.gradle.kts": "dependencies { implementation(\"org.apache.logging.log4j:log4j-core:2.14.1\") }"},
			"app/build.gradle.kts ?\napp/build.gradle.kts:1 org.apache.logging.log4j:log4j-core@2.14.1\ngradle.lockfile:1 org.apache.logging.log4j:log4j-core@2.17.1"}, // the lock file is about the top part only
		{"gradle catalogue", map[string]string{"gradle/libs.versions.toml": "[libraries]\nx = \"org.apache.logging.log4j:log4j-core:2.14.1\"\n", "app/gradle.lockfile": javaLock}, "app/gradle.lockfile:1 org.apache.logging.log4j:log4j-core@2.17.1"},
		{"composer", map[string]string{"composer.json": php, "composer.lock": phpLock}, "composer.lock:1 guzzlehttp/guzzle@7.8.0"},
		{"composer folder", map[string]string{"composer.json": `{"repositories":[{"type":"path","url":"packages/*"}]}`, "composer.lock": phpLock, "packages/a/composer.json": php}, "composer.lock:1 guzzlehttp/guzzle@7.8.0"},
		{"bundler", map[string]string{"Gemfile": gem, "Gemfile.lock": gemLock}, "Gemfile.lock:9 rack@2.2.8"},
		{"bundler folder", map[string]string{"Gemfile": "gem 'a', path: 'engines/a'\n", "Gemfile.lock": gemLock, "engines/a/Gemfile": gem}, "Gemfile.lock:9 rack@2.2.8"},
		{"dotnet", map[string]string{"a.csproj": net, "packages.lock.json": netLock}, "packages.lock.json:1 Newtonsoft.Json@13.0.3"},
		{"dotnet central versions", map[string]string{"Directory.Packages.props": `<Project><PackageVersion Include="Newtonsoft.Json" Version="12.0.1" /></Project>`, "a/a.csproj": `<Project><PackageReference Include="Newtonsoft.Json" /></Project>`, "a/packages.lock.json": netLock}, "a/packages.lock.json:1 Newtonsoft.Json@13.0.3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := said(ReadProject(mapFS(c.files))); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
	// Only the manifest changed: its lock file still covers it.
	fsys, _ := mapFS(map[string]string{"package.json": js, "package-lock.json": lodashLock})
	if got := said(ReadProject(fsys, []string{"package.json"})); got != "" {
		t.Errorf("changed manifest: %s", got)
	}
}

// TestREQ_DET005_UnusableFilesAreNamed: a file that cannot be used is said,
// and a broken or empty lock file does not hide the manifest.
func TestREQ_DET005_UnusableFilesAreNamed(t *testing.T) {
	const js = `{"dependencies":{"lodash":"4.17.15"}}`
	p := ReadProject(mapFS(map[string]string{
		"a/package.json": js, "a/package-lock.json": "{oops",
		"b/package.json": js, "b/yarn.lock": "",
		"c/package.json": `{"dependencies":["lodash"]}`, "d/composer.json": "<",
		"e/Cargo.toml": strings.Repeat("[dependencies.x]\n", maxManifest/16), "f/build.gradle": "dependencies { implementation 'a:b:", "g/pyproject.toml": "[project]\ndependencies = [\"x",
	}))
	want := map[string]bool{"a/package-lock.json": true, "a/package.json": false, "b/package.json": false, "c/package.json": true, "d/composer.json": true, "e/Cargo.toml": true}
	for _, o := range p.Open {
		problem, ok := want[o.File]
		if !ok || problem != (o.Problem != "") || problem && !strings.Contains(o.Problem, o.File) {
			t.Errorf("%+v", o)
		}
		delete(want, o.File)
	}
	if len(want) > 0 || len(p.Packages) != 2 {
		t.Errorf("missing %v, packages %v", want, p.Packages)
	}
}

// TestREQ_DET005_ManyOpenFilesAreSummed keeps the output of a large
// repository short without hiding a number.
func TestREQ_DET005_ManyOpenFilesAreSummed(t *testing.T) {
	files := map[string]string{}
	for i := range 30 {
		files[fmt.Sprintf("p%02d/package.json", i)] = `{"dependencies":{"a":"^1","b":"^1"}}`
	}
	p := ReadProject(mapFS(files))
	n := p.Notes()
	if len(p.Open) != 30 || p.Unchecked() != 60 || len(n) != maxOpenNotes+1 || !strings.Contains(n[maxOpenNotes], "20 more files") || !strings.Contains(n[maxOpenNotes], "40 of them") {
		t.Errorf("%d files, %q", len(p.Open), n)
	}
}

// TestREQ_DET005_PrivateManifests: a package that may come from a private
// place is marked, so that its name is not asked for in public.
func TestREQ_DET005_PrivateManifests(t *testing.T) {
	fsys, files := mapFS(map[string]string{
		"package.json": `{"dependencies":{"@acme/x":"1.0.0","left-pad":"1.0.0"}}`, ".npmrc": "@acme:registry=https://npm.acme.dev\n",
		"settings.gradle": "dependencyResolutionManagement { repositories { maven { url 'https://maven.acme.dev' } } }", "app/build.gradle": "dependencies { implementation 'com.acme:x:1.0.0' }",
		"gradle/libs.versions.toml": "[libraries]\ny = \"com.acme:y:1.0.0\"\n",
	})
	private := map[string]bool{}
	for _, k := range ReadProject(fsys, files).Packages {
		private[k.Name] = k.Private
	}
	want := map[string]bool{"@acme/x": true, "left-pad": false, "com.acme:x": true, "com.acme:y": true}
	if fmt.Sprint(private) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", private, want)
	}
	for _, d := range DiscoverDeclared(fsys, files) {
		if d.Private != want[d.Name] {
			t.Errorf("declared %+v", d)
		}
	}
}

// TestDiscoverReadsWhatItIsGiven: a finding in a manifest is read again in
// that file, also when a lock file was made since.
func TestDiscoverReadsWhatItIsGiven(t *testing.T) {
	fsys, _ := mapFS(map[string]string{"package.json": `{"dependencies":{"lodash":"4.17.15","x":"^1"}}`, "package-lock.json": lodashLock})
	pkgs, notes := Discover(fsys, []string{"package.json"})
	if len(notes) > 0 || len(pkgs) != 1 || pkgs[0].Version != "4.17.15" {
		t.Errorf("%v %v", pkgs, notes)
	}
	if _, notes = Discover(fs.FS(fstest.MapFS{"package.json": {Data: []byte("{")}}), []string{"package.json"}); len(notes) != 1 {
		t.Errorf("notes %v", notes)
	}
}
