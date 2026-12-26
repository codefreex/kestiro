// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package project

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Public registries. A project can never add to these lists; the user can,
// with kestiro verify registry add.
var (
	npmHosts      = []Host{{Name: "registry.npmjs.org"}}
	yarnHosts     = []Host{{Name: "registry.npmjs.org"}, {Name: "registry.yarnpkg.com"}}
	pypiHosts     = []Host{{Name: "pypi.org"}, {Name: "files.pythonhosted.org"}}
	mavenHosts    = []Host{{Name: "repo.maven.apache.org"}, {Name: "repo1.maven.org"}}
	nugetHosts    = []Host{{Name: "api.nuget.org"}}
	goHosts       = []Host{{Name: "proxy.golang.org"}, {Name: "sum.golang.org"}, {Name: "storage.googleapis.com", Paths: []string{"/proxy-golang-org-prod/"}}}
	cargoHosts    = []Host{{Name: "index.crates.io"}, {Name: "static.crates.io"}, {Name: "crates.io"}}
	rubyHosts     = []Host{{Name: "rubygems.org"}, {Name: "index.rubygems.org"}}
	composerHosts = []Host{{Name: "repo.packagist.org"}, {Name: "api.github.com", Paths: []string{"/repos/"}}, {Name: "codeload.github.com"}}
	gradleHosts   = []Host{{Name: "services.gradle.org"}, {Name: "downloads.gradle.org"}, {Name: "plugins.gradle.org"}, {Name: "plugins-artifacts.gradle.org"},
		{Name: "github.com", Paths: []string{"/gradle/gradle-distributions/"}}, {Name: "release-assets.githubusercontent.com"}, {Name: "objects.githubusercontent.com"}}
	// githubSource is added when a manifest really names a GitHub repository.
	githubSource = []Host{{Name: "github.com", Git: true}, {Name: "codeload.github.com"}, {Name: "objects.githubusercontent.com"},
		{Name: "release-assets.githubusercontent.com"}}
)

// publicMaven are well-known public Maven repositories. Each is allowed only
// when the build files mention it.
var publicMaven = []struct {
	mention string
	hosts   []Host
}{
	{"jcenter", []Host{{Name: "jcenter.bintray.com"}}},
	{"repo.spring.io", []Host{{Name: "repo.spring.io"}}},
	{"jitpack.io", []Host{{Name: "jitpack.io"}}},
	{"oss.sonatype.org", []Host{{Name: "oss.sonatype.org"}, {Name: "s01.oss.sonatype.org"}}},
	{"central.sonatype.com", []Host{{Name: "central.sonatype.com"}}},
	{"google()", []Host{{Name: "dl.google.com", Paths: []string{"/dl/android/maven2/", "/android/maven2/"}}, {Name: "maven.google.com"}}},
	{"maven.google.com", []Host{{Name: "dl.google.com", Paths: []string{"/dl/android/maven2/", "/android/maven2/"}}, {Name: "maven.google.com"}}},
	{"packages.confluent.io", []Host{{Name: "packages.confluent.io"}}},
	{"repository.apache.org", []Host{{Name: "repository.apache.org"}}},
	{"repository.jboss.org", []Host{{Name: "repository.jboss.org"}}},
}

func at(dir string, names ...string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = path.Join(dir, n)
	}
	return out
}

// under returns dir relative to base, for a cd inside a script.
func under(base, dir string) string {
	if base == dir {
		return ""
	}
	return strings.TrimPrefix(strings.TrimPrefix(dir, base), "/")
}

// pick returns the first version the range accepts, trying the default first.
func pick(constraint string, versions []string) string {
	for _, v := range versions {
		p := parts(v)
		if allows(constraint, p[0], max(p[1], 0)) {
			return v
		}
	}
	return versions[0]
}

// ---------------------------------------------------------------------------
// JavaScript and TypeScript

type packageJSON struct {
	Name                 string            `json:"name"`
	PackageManager       string            `json:"packageManager"`
	Scripts              map[string]string `json:"scripts"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Engines              map[string]any    `json:"engines"`
	Volta                map[string]any    `json:"volta"`
	Workspaces           json.RawMessage   `json:"workspaces"`
}

var jsLocks = []string{"pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "package-lock.json", "npm-shrinkwrap.json"}

// nodeVersions: the default first, then newest to oldest.
var nodeVersions = []string{"22", "24", "20", "18", "16", "14", "12"}

var ltsNames = map[string]string{"krypton": "24", "jod": "22", "iron": "20", "hydrogen": "18", "gallium": "16", "fermium": "14", "erbium": "12"}

func nodeVersion(r *reader, dir string, pj packageJSON) (string, string) {
	for _, f := range []string{".nvmrc", ".node-version"} {
		s, from := r.upText(dir, f)
		s = strings.ToLower(strings.TrimSpace(strings.SplitN(s, "\n", 2)[0]))
		if name, ok := strings.CutPrefix(s, "lts/"); ok {
			if v := ltsNames[name]; v != "" {
				return v, from
			}
			continue
		}
		if p := parts(s); p[0] >= 0 {
			return fmt.Sprint(p[0]), from
		}
	}
	if v, from := r.toolVersion(dir, "nodejs", "node"); v != "" && parts(v)[0] >= 0 {
		return fmt.Sprint(parts(v)[0]), from
	}
	if v, ok := pj.Volta["node"].(string); ok && parts(v)[0] >= 0 {
		return fmt.Sprint(parts(v)[0]), path.Join(dir, "package.json")
	}
	if c, ok := pj.Engines["node"].(string); ok && c != "" {
		return pick(c, nodeVersions), path.Join(dir, "package.json")
	}
	return "", ""
}

func planJS(r *reader, dir string) Plan {
	var pj packageJSON
	_ = json.Unmarshal([]byte(r.text(path.Join(dir, "package.json"))), &pj)
	root := dir
	if d, ok := r.up(dir, jsLocks); ok {
		root = d
	} else {
		for d := dir; ; d = parent(d) {
			var w packageJSON
			_ = json.Unmarshal([]byte(r.text(path.Join(d, "package.json"))), &w)
			if len(w.Workspaces) > 0 || r.exists(path.Join(d, "pnpm-workspace.yaml")) {
				root = d
				break
			}
			if d == "" {
				break
			}
		}
	}
	top := pj
	if root != dir {
		top = packageJSON{}
		_ = json.Unmarshal([]byte(r.text(path.Join(root, "package.json"))), &top)
	}
	p := Plan{Name: "javascript", Root: root, Dir: dir, Env: map[string]string{
		"npm_config_cache": cache + "/npm", "npm_config_nodedir": "/usr/local", "npm_config_update_notifier": "false", "npm_config_fund": "false", "npm_config_audit": "false",
		"COREPACK_ENABLE_STRICT": "0", "NEXT_TELEMETRY_DISABLED": "1", "DO_NOT_TRACK": "1", "PUPPETEER_SKIP_DOWNLOAD": "1", "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD": "1", "CYPRESS_INSTALL_BINARY": "0"},
		OfflineEnv: map[string]string{"npm_config_offline": "true"}}
	p.Version, p.VersionFrom = nodeVersion(r, dir, pj)
	if p.Version == "" && root != dir {
		p.Version, p.VersionFrom = nodeVersion(r, root, top)
	}
	image := p.Version
	if image == "" {
		image = nodeVersions[0]
	}
	p.Image = "node:" + image
	p.Files = append(at(root, append([]string{"package.json", ".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml", ".pnpmfile.cjs"}, jsLocks...)...), path.Join(dir, "package.json"))
	if p.VersionFrom != "" {
		p.Files = append(p.Files, p.VersionFrom)
	}
	needs := func(x packageJSON) bool {
		return len(x.Dependencies)+len(x.DevDependencies)+len(x.OptionalDependencies)+len(x.PeerDependencies) > 0
	}
	p.NeedsPackages = needs(pj) || needs(top) || len(top.Workspaces) > 0

	name, want, _ := strings.Cut(top.PackageManager, "@")
	want, _, _ = strings.Cut(want, "+")
	lock := ""
	for _, l := range jsLocks {
		if r.exists(path.Join(root, l)) {
			lock = l
			break
		}
	}
	p.Locked = lock != ""
	switch {
	case lock == "pnpm-lock.yaml" || lock == "" && (name == "pnpm" || r.exists(path.Join(root, "pnpm-workspace.yaml"))):
		p.Manager = "pnpm"
	case lock == "yarn.lock" || lock == "" && name == "yarn":
		p.Manager = "yarn"
	case strings.HasPrefix(lock, "bun.") || lock == "" && name == "bun":
		p.Manager = "bun"
	default:
		p.Manager = "npm"
	}
	if name != p.Manager || !exactVersion.MatchString(want) {
		want = ""
	}
	p.Path = []string{home + "/npm/bin"}
	p.Hosts = npmHosts
	tools := "npm install --global --no-audit --no-fund --prefix " + home + "/npm "
	switch p.Manager {
	case "pnpm":
		if want == "" {
			want = pnpmFor(r.text(path.Join(root, "pnpm-lock.yaml")), parts(image)[0])
		}
		p.Env = merge(p.Env, map[string]string{"npm_config_store_dir": cache + "/pnpm", "npm_config_manage_package_manager_versions": "false",
			"npm_config_verify_deps_before_run": "false", "pnpm_config_verify_deps_before_run": "false", "npm_config_package_import_method": "copy"})
		p.Fetch = tools + "pnpm@" + want + " && pnpm install " + frozen(p.Locked, "--frozen-lockfile", "--no-frozen-lockfile") + " --ignore-scripts"
		p.Build = "pnpm rebuild --recursive"
	case "yarn":
		p.Hosts = yarnHosts
		berry := strings.Contains(r.text(path.Join(root, "yarn.lock")), "__metadata:") || parts(want)[0] > 1 || r.exists(path.Join(root, ".yarnrc.yml"))
		if !berry {
			// The Node.js image has Yarn 1.
			p.Env = merge(p.Env, map[string]string{"YARN_CACHE_FOLDER": cache + "/yarn"})
			p.Fetch = "yarn install --non-interactive --no-progress --ignore-scripts" + frozen(p.Locked, " --frozen-lockfile", "")
			p.Build = "npm rebuild"
			break
		}
		if parts(want)[0] < 2 {
			want = yarnFor(r.text(path.Join(root, ".yarnrc.yml")), r.text(path.Join(root, "yarn.lock")))
		}
		if parts(want)[0] < 4 {
			// Yarn 2 and 3 lose connections through any proxy on Node.js 22.
			switch {
			case p.Version == "":
				p.Image = "node:20"
				p.Notes = append(p.Notes, "Yarn "+want+" does not download reliably on Node.js 22 or later, so Node.js 20 is used")
			case parts(p.Version)[0] >= 22:
				p.Notes = append(p.Notes, "Yarn "+want+" does not download reliably on Node.js "+p.Version+"; Yarn 4 does")
			}
		}
		p.Env = merge(p.Env, map[string]string{"YARN_ENABLE_TELEMETRY": "0", "YARN_GLOBAL_FOLDER": cache + "/yarn", "YARN_HTTP_PROXY": "", "YARN_HTTPS_PROXY": ""})
		p.OfflineEnv["YARN_ENABLE_NETWORK"] = "0"
		// A Yarn release kept in the repository is used when there is one.
		p.Fetch = tools + "@yarnpkg/cli-dist@" + want + " && " +
			"export YARN_HTTP_PROXY=$HTTP_PROXY YARN_HTTPS_PROXY=$HTTPS_PROXY && " +
			"yarn install --mode=skip-build" + frozen(p.Locked, " --immutable", " --no-immutable")
		p.Build = "yarn rebuild"
	case "bun":
		p.Image = "oven/bun:1"
		p.Version, p.VersionFrom = "", ""
		if want != "" {
			p.Image, p.Version, p.VersionFrom = "oven/bun:"+want, want, path.Join(root, "package.json")
		}
		p.Path = nil
		p.Env = merge(p.Env, map[string]string{"BUN_INSTALL_CACHE_DIR": cache + "/bun"})
		p.Fetch = "bun install --ignore-scripts" + frozen(p.Locked, " --frozen-lockfile", "")
	default:
		p.Fetch = frozen(p.Locked, "npm ci", "npm install") + " --ignore-scripts --no-audit --no-fund"
		p.Build = "npm rebuild"
	}
	if !p.NeedsPackages {
		if len(pj.Scripts) > 0 && strings.HasPrefix(p.Fetch, tools) {
			p.NeedsPackages = true // the package manager itself is not in the image
		} else {
			p.Fetch, p.Build = "", ""
		}
	}
	all := r.text(path.Join(root, "package.json")) + r.text(path.Join(dir, "package.json"))
	if strings.Contains(all, "github:") || strings.Contains(all, "git+https://github.com/") || strings.Contains(r.text(path.Join(root, lock)), "codeload.github.com/") {
		p.Hosts = join(p.Hosts, githubSource)
	}
	test := pj.Scripts["test"]
	if test != "" && !strings.Contains(test, "no test specified") {
		switch p.Manager {
		case "bun":
			p.Test = []string{"bun", "run", "test"}
		default:
			p.Test = []string{p.Manager, "test"}
		}
	} else if p.Manager == "bun" {
		p.Test = []string{"bun", "test"}
	}
	return p
}

var exactVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$`)

func frozen(locked bool, yes, no string) string {
	if locked {
		return yes
	}
	return no
}

// pnpmFor picks a pnpm that reads the lock file and runs on the Node.js
// version.
func pnpmFor(lock string, node int) string {
	v := "10"
	if m := regexp.MustCompile(`(?m)^lockfileVersion:\s*'?"?(\d+)`).FindStringSubmatch(lock); m != nil {
		switch m[1] {
		case "5":
			v = "7"
		case "6":
			v = "8"
		}
	}
	if v == "10" && node < 18 {
		v = "8"
	}
	return v
}

func join(a []Host, b ...[]Host) []Host {
	out := append([]Host(nil), a...)
	for _, l := range b {
	next:
		for _, h := range l {
			for i := range out {
				if out[i].Name != h.Name {
					continue
				}
				// Keep the wider permission of the two.
				if len(h.Paths) == 0 {
					out[i].Paths = nil
				} else if len(out[i].Paths) > 0 {
					out[i].Paths = append(append([]string(nil), out[i].Paths...), h.Paths...)
				}
				out[i].Git = out[i].Git || h.Git
				continue next
			}
			out = append(out, h)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Python

// pythonVersions: the default first. It is not the newest one, because
// projects with fixed package versions often lag a release or two.
var pythonVersions = []string{"3.12", "3.13", "3.11", "3.10", "3.9", "3.14", "3.8", "3.7", "2.7"}

var pythonClassifier = regexp.MustCompile(`Programming Language :: Python :: (3\.\d+)`)

var (
	requiresPython = regexp.MustCompile(`(?m)^\s*requires-python\s*=\s*["']([^"']+)["']`)
	poetryPython   = regexp.MustCompile(`(?m)^\s*python\s*=\s*["']([^"']+)["']`)
	pipfilePython  = regexp.MustCompile(`(?m)^\s*python_(?:full_)?version\s*=\s*["']([^"']+)["']`)
	setupPython    = regexp.MustCompile(`python_requires\s*=\s*["']?([^"'\n]+)`)
)

func pythonVersion(r *reader, dir string) (string, string) {
	if s, from := r.upText(dir, ".python-version"); s != "" {
		if v := majorMinor(strings.SplitN(strings.TrimSpace(s), "\n", 2)[0]); strings.Contains(v, ".") {
			return v, from
		}
	}
	if v, from := r.toolVersion(dir, "python"); strings.Contains(majorMinor(v), ".") {
		return majorMinor(v), from
	}
	if v := majorMinor(r.text(path.Join(dir, "runtime.txt"))); strings.Contains(v, ".") {
		return v, path.Join(dir, "runtime.txt")
	}
	py := path.Join(dir, "pyproject.toml")
	for _, x := range []struct {
		file string
		re   *regexp.Regexp
	}{{py, requiresPython}, {py, poetryPython}, {path.Join(dir, "Pipfile"), pipfilePython}, {path.Join(dir, "setup.cfg"), setupPython}, {path.Join(dir, "setup.py"), setupPython}} {
		if m := x.re.FindStringSubmatch(r.text(x.file)); m != nil {
			// The newest version the project says it was tested with, when it
			// is older than the default.
			best := ""
			for _, c := range pythonClassifier.FindAllStringSubmatch(r.text(x.file), -1) {
				p := parts(c[1])
				if has(pythonVersions, c[1]) && p[1] <= 13 && allows(m[1], p[0], p[1]) && (best == "" || p[1] > parts(best)[1]) {
					best = c[1]
				}
			}
			if best != "" {
				return best, x.file
			}
			return pick(m[1], pythonVersions), x.file
		}
	}
	return "", ""
}

func planPython(r *reader, dir string) Plan {
	root := dir
	if d, ok := r.up(dir, []string{"uv.lock", "poetry.lock", "Pipfile.lock"}); ok {
		root = d
	}
	venv := home + "/venv"
	p := Plan{Name: "python", Root: root, Dir: dir, Hosts: pypiHosts, NeedsPackages: true, Path: []string{venv + "/bin", home + "/tools/bin"},
		Env: map[string]string{"VIRTUAL_ENV": venv, "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_CACHE_DIR": cache + "/pip", "PIP_NO_INPUT": "1",
			"PYTHONDONTWRITEBYTECODE": "1", "SETUPTOOLS_SCM_PRETEND_VERSION": "0.0.0"},
		OfflineEnv: map[string]string{"PIP_NO_INDEX": "1"}}
	p.Version, p.VersionFrom = pythonVersion(r, dir)
	if p.Version == "" && root != dir {
		p.Version, p.VersionFrom = pythonVersion(r, root)
	}
	v := p.Version
	if v == "" {
		v = pythonVersions[0]
	}
	p.Image = "python:" + v
	pyproject := r.text(path.Join(root, "pyproject.toml"))
	p.Files = at(root, "pyproject.toml", "uv.lock", "poetry.lock", "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg", "requirements.txt", "constraints.txt")
	p.Files = append(p.Files, at(dir, "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt")...)
	if p.VersionFrom != "" {
		p.Files = append(p.Files, p.VersionFrom)
	}
	mk := "python -m venv " + venv + " && "
	tools := "python -m venv " + home + "/tools && " + home + "/tools/bin/pip install -q "
	runner := ` && (python -c "import pytest" 2>/dev/null || ` + venv + `/bin/python -m pip install -q pytest)`
	extra := testExtra(pyproject)
	hasProject := strings.Contains(pyproject, "[project]") || strings.Contains(pyproject, "[build-system]")
	switch {
	case r.exists(path.Join(root, "uv.lock")) || strings.Contains(pyproject, "[tool.uv") && !strings.Contains(pyproject, "[tool.poetry]"):
		p.Manager, p.Locked = "uv", r.exists(path.Join(root, "uv.lock"))
		p.Env = merge(p.Env, map[string]string{"UV_PROJECT_ENVIRONMENT": venv, "UV_PYTHON_DOWNLOADS": "never", "UV_CACHE_DIR": cache + "/uv", "UV_LINK_MODE": "copy", "UV_NO_PROGRESS": "1"})
		p.OfflineEnv["UV_OFFLINE"], p.OfflineEnv["UV_NO_SYNC"] = "1", "1"
		p.Fetch = mk + tools + "uv && cd " + quoteDir(under(root, dir)) + " && uv sync" + frozen(p.Locked, " --frozen", "")
		if extra != "" {
			p.Fetch += " --extra " + extra
		}
		if g := testGroup(pyproject); g != "" && g != "dev" {
			p.Fetch += " --group " + g
		}
		p.Fetch += ` && (python -c "import pytest" 2>/dev/null || uv pip install -q pytest)`
	case r.exists(path.Join(root, "poetry.lock")) || strings.Contains(pyproject, "[tool.poetry]"):
		p.Manager, p.Locked = "poetry", r.exists(path.Join(root, "poetry.lock"))
		p.Env = merge(p.Env, map[string]string{"POETRY_VIRTUALENVS_CREATE": "false", "POETRY_CACHE_DIR": cache + "/poetry", "POETRY_NO_INTERACTION": "1", "POETRY_CONFIG_DIR": home + "/poetry"})
		p.Fetch = mk + tools + "poetry && poetry install --no-ansi"
		if extra != "" {
			p.Fetch += " --extras " + extra
		}
		p.Fetch += runner
	case r.exists(path.Join(root, "Pipfile")):
		p.Manager, p.Locked = "pipenv", r.exists(path.Join(root, "Pipfile.lock"))
		p.Env = merge(p.Env, map[string]string{"PIPENV_VERBOSITY": "-1", "PIPENV_NOSPIN": "1", "PIPENV_CACHE_DIR": cache + "/pipenv", "WORKON_HOME": home + "/envs"})
		p.Fetch = mk + tools + "pipenv && " + frozen(p.Locked, "pipenv sync --dev", "pipenv install --dev") + runner
	default:
		p.Manager = "pip"
		var args []string
		for _, f := range []string{"requirements.txt", "requirements-dev.txt", "requirements-test.txt", "requirements_dev.txt", "requirements_test.txt", "dev-requirements.txt",
			"test-requirements.txt", "requirements/dev.txt", "requirements/test.txt", "requirements/tests.txt"} {
			if r.exists(path.Join(dir, f)) {
				args = append(args, "-r "+f)
				p.Files = append(p.Files, path.Join(dir, f))
			}
		}
		pyproject = r.text(path.Join(dir, "pyproject.toml"))
		hasProject = strings.Contains(pyproject, "[project]") || strings.Contains(pyproject, "[build-system]")
		if hasProject || r.exists(path.Join(dir, "setup.py")) {
			e := testExtra(pyproject + r.text(path.Join(dir, "setup.cfg")))
			if e != "" {
				e = "[" + e + "]"
			}
			args = append(args, "-e '."+e+"'")
		}
		if g := testGroup(pyproject); g != "" {
			args = append(args, "--group "+g)
		}
		p.Root = dir
		p.Fetch = mk + venv + "/bin/python -m pip install -q --upgrade pip"
		if len(args) > 0 {
			p.Fetch += " && " + venv + "/bin/python -m pip install -q " + strings.Join(args, " ")
		}
		p.Fetch += runner
	}
	if strings.Contains(pyproject+r.text(path.Join(dir, "requirements.txt"))+r.text(path.Join(root, "Pipfile")), "github.com/") {
		p.Hosts = join(p.Hosts, githubSource)
	}
	p.Test = []string{"python", "-m", "pytest"}
	return p
}

func quoteDir(d string) string {
	if d == "" {
		return "."
	}
	return "'" + strings.ReplaceAll(d, "'", `'"'"'`) + "'"
}

var (
	tomlTable = regexp.MustCompile(`(?m)^\s*\[([^\]\n]+)\]\s*$`)
	tomlKey   = regexp.MustCompile(`(?m)^\s*["']?([A-Za-z0-9_-]+)["']?\s*=`)
)

// table returns the text of one TOML table.
func table(s, name string) string {
	locs := tomlTable.FindAllStringSubmatchIndex(s, -1)
	for i, l := range locs {
		if strings.TrimSpace(s[l[2]:l[3]]) != name {
			continue
		}
		end := len(s)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		return s[l[1]:end]
	}
	return ""
}

var testNames = []string{"test", "tests", "testing", "dev", "develop"}

// testExtra finds the optional dependencies that hold the test tools.
func testExtra(s string) string {
	t := table(s, "project.optional-dependencies") + table(s, "tool.poetry.extras") + table(s, "options.extras_require")
	return firstKey(t)
}

func testGroup(s string) string { return firstKey(table(s, "dependency-groups")) }

func firstKey(t string) string {
	keys := map[string]bool{}
	for _, m := range tomlKey.FindAllStringSubmatch(t, -1) {
		keys[m[1]] = true
	}
	for _, n := range testNames {
		if keys[n] {
			return n
		}
	}
	return ""
}

var (
	yarnRelease = regexp.MustCompile(`(?m)^yarnPath:\s*["']?\S*yarn-(\d+\.\d+\.\d+)\.[a-z]+`)
	yarnLockVer = regexp.MustCompile(`(?m)^__metadata:\s*\n\s+version:\s*(\d+)`)
)

// yarnFor is the Yarn release of a project that names none in package.json:
// the one kept in the repository, else the one that wrote the lock file.
func yarnFor(rc, lock string) string {
	if m := yarnRelease.FindStringSubmatch(rc); m != nil {
		return m[1]
	}
	if m := yarnLockVer.FindStringSubmatch(lock); m != nil && atoi(m[1]) < 7 {
		return "3"
	}
	return "4"
}

// ---------------------------------------------------------------------------
// Java and Kotlin

var (
	pomJava     = regexp.MustCompile(`<(?:maven\.compiler\.release|maven\.compiler\.target|maven\.compiler\.source|java\.version|release|target|jdk\.version)>\s*(?:1\.)?(\d+)\s*<`)
	gradleJava  = regexp.MustCompile(`(?:JavaLanguageVersion\.of\(\s*|jvmToolchain\(\s*|VERSION_(?:1_)?|(?:source|target)Compatibility\s*=\s*['"]?(?:1\.)?)(\d+)`)
	gradleDist  = regexp.MustCompile(`gradle-(\d+)\.(\d+)`)
	sdkmanJava  = regexp.MustCompile(`(?m)^\s*java\s*=\s*(\d+)`)
	mavenImages = []int{8, 11, 17, 21, 25}
)

func planJVM(r *reader, dir string) Plan {
	p := Plan{Name: "java", Dir: dir, NeedsPackages: true, MemoryMB: 3072, Env: map[string]string{}, OfflineEnv: map[string]string{}}
	gradle := r.any(dir, []string{"build.gradle", "build.gradle.kts"}) != "" && !r.exists(path.Join(dir, "pom.xml"))
	names := []string{"pom.xml"}
	if gradle {
		names = []string{"settings.gradle", "settings.gradle.kts"}
	}
	root, ok := r.top(dir, names)
	if !ok {
		root = dir
	}
	if gradle {
		// The nearest settings file is the build; a folder above may hold another.
		if d, ok := r.up(dir, names); ok {
			root = d
		}
	}
	p.Root = root
	var build strings.Builder
	for d := dir; ; d = parent(d) {
		for _, f := range []string{"pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradle.properties", "gradle/libs.versions.toml"} {
			build.WriteString(r.text(path.Join(d, f)))
			p.Files = append(p.Files, path.Join(d, f))
		}
		if d == root || d == "" {
			break
		}
	}
	text := build.String()
	if strings.Contains(text, "kotlin") {
		p.Name = "kotlin"
	}

	want, from := 0, ""
	if s, f := r.upText(dir, ".java-version"); s != "" {
		v := parts(strings.TrimPrefix(strings.TrimSpace(s), "1."))
		want, from = max(v[0], 0), f
	}
	if m := sdkmanJava.FindStringSubmatch(r.text(path.Join(root, ".sdkmanrc"))); want == 0 && m != nil {
		want, from = atoi(m[1]), path.Join(root, ".sdkmanrc")
	}
	if v, f := r.toolVersion(dir, "java"); want == 0 && v != "" {
		want, from = max(parts(v)[0], 0), f
	}
	if want == 0 {
		re, file := pomJava, path.Join(root, "pom.xml")
		if gradle {
			re, file = gradleJava, r.any(dir, []string{"build.gradle", "build.gradle.kts"})
		}
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			if n := atoi(m[1]); n > want && n < 40 {
				want, from = n, file
			}
		}
	}
	jdk := 21
	if want > 0 {
		p.Version, p.VersionFrom = fmt.Sprint(want), from
		switch {
		case want < 8:
			jdk = 8
		case want <= 17:
			jdk = 17
		case want <= 21:
			jdk = 21
		default:
			jdk = 25
		}
	}
	if from != "" {
		p.Files = append(p.Files, from)
	}
	if !gradle {
		p.Manager = "maven"
		p.Image = fmt.Sprintf("maven:3-eclipse-temurin-%d", jdk)
		p.Hosts = mavenHosts
		mvn := "mvn"
		if r.exists(path.Join(root, "mvnw")) && r.exists(path.Join(root, ".mvn/wrapper/maven-wrapper.properties")) {
			mvn = "sh ./mvnw"
			p.Files = append(p.Files, path.Join(root, ".mvn/wrapper/maven-wrapper.properties"))
		}
		p.Files = append(p.Files, path.Join(root, ".mvn/extensions.xml"), path.Join(root, ".mvn/maven.config"))
		p.Env = map[string]string{"MAVEN_USER_HOME": home + "/.m2"}
		// Maven and its plugins load parts only when they are first used, the
		// test runner included. Starting every test class with a method name
		// that matches none makes it fetch what the real run needs without
		// running the project's tests.
		// Maven takes its proxy from a settings file, not from Java.
		p.Fetch = "mkdir -p " + home + "/.m2 && cat > " + home + "/.m2/settings.xml <<'KESTIRO'\n" + mavenSettings + "KESTIRO\n" +
			mvn + " -B -ntp -q -Daether.connector.http.useSystemProperties=true test '-Dtest=*#kestiroMatchesNoTest' -DfailIfNoTests=false -Dsurefire.failIfNoSpecifiedTests=false"
		p.OfflineEnv["MAVEN_ARGS"] = "-o"
		p.Test = append(strings.Fields(mvn), "-B", "-ntp", "-o", "test")
	} else {
		p.Manager = "gradle"
		p.Hosts = join(mavenHosts, gradleHosts)
		cmd := "gradle"
		if m := gradleDist.FindStringSubmatch(r.text(path.Join(root, "gradle/wrapper/gradle-wrapper.properties"))); m != nil && r.exists(path.Join(root, "gradlew")) {
			cmd = "./gradlew"
			p.Files = append(p.Files, path.Join(root, "gradle/wrapper/gradle-wrapper.properties"))
			if limit := gradleJDK(atoi(m[1]), atoi(m[2])); jdk > limit {
				jdk = limit
				p.Version = fmt.Sprint(limit)
				p.Notes = append(p.Notes, fmt.Sprintf("Gradle %s.%s runs on Java %d at most, so that version is used", m[1], m[2], limit))
			}
			p.Image = fmt.Sprintf("eclipse-temurin:%d-jdk", jdk)
		} else {
			p.Image = fmt.Sprintf("gradle:8-jdk%d", min(max(jdk, 17), 21))
		}
		p.Files = append(p.Files, path.Join(root, "gradle.lockfile"))
		p.Env = map[string]string{"GRADLE_USER_HOME": home + "/.gradle", "GRADLE_OPTS": "-Dorg.gradle.daemon=false -Dorg.gradle.vfs.watch=false"}
		p.OfflineEnv["KESTIRO_OFFLINE"] = "1"
		p.Fetch = "mkdir -p " + home + "/.gradle/init.d && cat > " + home + "/.gradle/init.d/kestiro.gradle <<'KESTIRO'\n" + gradleInit + "KESTIRO\n" +
			cmd + " --no-daemon --console=plain -q " + gradleTasks(root, dir)
		p.Test = []string{cmd, "--no-daemon", "--offline", "--console=plain", "test"}
		// Gradle's wrapper sits next to the settings file.
		p.Dir = root
		if sub := under(root, dir); sub != "" {
			p.Test = []string{cmd, "-p", sub, "--no-daemon", "--offline", "--console=plain", "test"}
		}
	}
	for _, m := range publicMaven {
		if strings.Contains(text, m.mention) {
			p.Hosts = join(p.Hosts, m.hosts)
		}
	}
	return p
}

// mavenSettings sends Maven's downloads through Kestiro's proxy (step B has no
// network at all, so there it changes nothing) and switches off checks on how
// the source looks. Those are not tests, and a licence or style check in the
// build would reject every test file that Kestiro adds.
const mavenSettings = `<settings><proxies>
<proxy><id>kestiro-http</id><active>true</active><protocol>http</protocol><host>127.0.0.1</host><port>3128</port></proxy>
<proxy><id>kestiro-https</id><active>true</active><protocol>https</protocol><host>127.0.0.1</host><port>3128</port></proxy>
</proxies>
<profiles><profile><id>kestiro</id><properties>
<rat.skip>true</rat.skip><license.skip>true</license.skip><checkstyle.skip>true</checkstyle.skip><spotless.check.skip>true</spotless.check.skip>
<pmd.skip>true</pmd.skip><cpd.skip>true</cpd.skip><spotbugs.skip>true</spotbugs.skip><fmt.skip>true</fmt.skip><impsort.skip>true</impsort.skip>
<formatter.skip>true</formatter.skip><sort.skip>true</sort.skip><maven.javadoc.skip>true</maven.javadoc.skip>
</properties></profile></profiles>
<activeProfiles><activeProfile>kestiro</activeProfile></activeProfiles>
</settings>
`

// gradleTasks compiles the tests and resolves what running them needs. A
// module is named by its folder, because a build can call it anything.
func gradleTasks(root, dir string) string {
	if sub := under(root, dir); sub != "" {
		return "-p " + quoteDir(sub) + " test --tests KestiroMatchesNoTest"
	}
	return "test --tests KestiroMatchesNoTest"
}

// gradleInit lets the fetch step run "no tests". Later runs do not look for
// the network and print why a test failed: Gradle on its own names only the
// exception, so a proof could never be seen.
const gradleInit = `if (System.getenv("KESTIRO_OFFLINE") == "1") {
  gradle.startParameter.offline = true
  gradle.taskGraph.whenReady { graph ->
    graph.allTasks.findAll { it instanceof Test }.each { t ->
      t.testLogging { events "failed"; exceptionFormat = "full"; showStandardStreams = true }
    }
  }
} else {
  allprojects { tasks.withType(Test).configureEach { filter.failOnNoMatchingTests = false
    if (it.hasProperty("failOnNoDiscoveredTests")) { failOnNoDiscoveredTests = false } } }
}
`

// gradleJDK is the newest Java a Gradle version runs on.
func gradleJDK(major, minor int) int {
	switch {
	case major >= 10 || major == 9 && minor >= 1:
		return 25
	case major == 9 || major == 8 && minor >= 5:
		return 21
	case major == 8 || major == 7 && minor >= 3:
		return 17
	case major >= 5:
		return 11
	}
	return 8
}

// ---------------------------------------------------------------------------
// .NET

var (
	targetFramework = regexp.MustCompile(`<TargetFrameworks?>([^<]+)</TargetFrameworks?>`)
	netVersion      = regexp.MustCompile(`net(\d+)\.\d`)
)

func planDotnet(r *reader, dir string) Plan {
	root := dir
	d, solution := r.up(dir, []string{"*.sln", "*.slnx"})
	if solution {
		root = d
	}
	p := Plan{Name: "dotnet", Manager: "dotnet", Root: root, Dir: dir, Hosts: nugetHosts, NeedsPackages: true, MemoryMB: 3072,
		Env: map[string]string{"DOTNET_CLI_HOME": home, "NUGET_PACKAGES": home + "/nuget", "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1", "DOTNET_CLI_UI_LANGUAGE": "en",
			"DOTNET_GENERATE_ASPNET_CERTIFICATE": "false", "DOTNET_ROLL_FORWARD": "Major", "NuGetAudit": "false", "NUGET_XMLDOC_MODE": "skip", "NUGET_CERT_REVOCATION_MODE": "offline", "MSBUILDDISABLENODEREUSE": "1",
			"DOTNET_CLI_USE_MSBUILD_SERVER": "0"}, OfflineEnv: map[string]string{}}
	sdk := "9.0"
	highest := 0
	var projects []string
	collect := func(d string) {
		for _, e := range r.list(d) {
			if strings.HasSuffix(e.Name(), "proj") && strings.Contains(e.Name(), ".") || e.Name() == "Directory.Build.props" || e.Name() == "Directory.Packages.props" ||
				e.Name() == "packages.lock.json" || strings.EqualFold(e.Name(), "nuget.config") {
				projects = append(projects, path.Join(d, e.Name()))
			}
		}
	}
	collectBelow := func(root string) {
		projects = nil
		collect(root)
		for _, e := range r.list(root) {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && !skipDirs[e.Name()] {
				collect(path.Join(root, e.Name()))
				for _, f := range r.list(path.Join(root, e.Name())) {
					if f.IsDir() && !skipDirs[f.Name()] {
						collect(path.Join(root, e.Name(), f.Name()))
					}
				}
			}
		}
	}
	if !solution {
		// Without a solution the tests are in a folder near by.
		up := dir
		for i := 0; i < 2 && up != "" && up != "."; i++ {
			if up = path.Dir(up); up == "." {
				up = ""
			}
			if collectBelow(up); dotnetTests(r, projects, dir) != "" {
				root, p.Root = up, up
				break
			}
		}
	}
	collectBelow(root)
	if dir != root {
		collect(dir)
	}
	for up := root; up != ""; { // settings that apply from the folders above
		up = parent(up)
		for _, n := range []string{"Directory.Build.props", "Directory.Packages.props", "nuget.config", "NuGet.Config", "NuGet.config"} {
			if f := path.Join(up, n); r.exists(f) {
				p.Files = append(p.Files, f)
			}
		}
	}
	for _, f := range projects {
		p.Files = append(p.Files, f)
		if strings.HasSuffix(f, "packages.lock.json") {
			p.Locked = true
		}
		for _, m := range targetFramework.FindAllStringSubmatch(r.text(f), -1) {
			for _, v := range netVersion.FindAllStringSubmatch(m[1], -1) {
				if n := atoi(v[1]); n > highest && n < 40 {
					highest, p.VersionFrom = n, f
				}
			}
		}
	}
	if highest >= 5 {
		p.Version = fmt.Sprintf("%d.0", highest)
		if highest >= 8 {
			sdk = p.Version
		}
	}
	if s, from := r.upText(dir, "global.json"); s != "" {
		var g struct {
			SDK struct {
				Version     string `json:"version"`
				RollForward string `json:"rollForward"`
			} `json:"sdk"`
		}
		if json.Unmarshal([]byte(stripComments(s)), &g) == nil && exactVersion.MatchString(g.SDK.Version) {
			p.Version, p.VersionFrom = g.SDK.Version, from
			sdk = majorMinor(g.SDK.Version)
			switch strings.ToLower(g.SDK.RollForward) {
			case "latestfeature", "latestminor", "latestmajor", "minor", "major", "feature":
			default:
				sdk = g.SDK.Version // only this feature band will do
			}
		}
		p.Files = append(p.Files, from)
	}
	p.Image = "mcr.microsoft.com/dotnet/sdk:" + sdk
	p.Test = []string{"dotnet", "test", "--no-restore"}
	target := ""
	var solutions, inRoot []string
	for _, e := range r.list(root) {
		switch ext := path.Ext(e.Name()); {
		case ext == ".sln" || ext == ".slnx":
			solutions = append(solutions, e.Name())
		case dotnetProject(e.Name()):
			inRoot = append(inRoot, e.Name())
		}
	}
	switch {
	case len(solutions) > 0:
		// A library has no tests of its own: they are elsewhere in the solution.
		p.Dir = root
		if len(solutions)+len(inRoot) > 1 { // dotnet wants to be told which one
			sln := solutions[0]
			for _, s := range solutions {
				for _, f := range projects {
					if path.Dir(f) == dir && dotnetProject(f) && strings.Contains(r.text(path.Join(root, s)), path.Base(f)) {
						sln = s
					}
				}
			}
			target = " " + quoteDir(sln)
			p.Test = append(p.Test, sln)
		}
	case len(inRoot) == 0 || dir == root:
		if t := dotnetTests(r, projects, dir); t != "" {
			p.Dir = t
		}
		if p.Dir != root {
			target = " " + quoteDir(under(root, p.Dir))
		}
	}
	p.Fetch = "dotnet restore" + target
	p.Build = "dotnet build --no-restore -v q" + target
	return p
}

func dotnetProject(name string) bool {
	switch path.Ext(name) {
	case ".csproj", ".fsproj", ".vbproj":
		return true
	}
	return false
}

// dotnetTests is the folder of the test project that uses the project in
// dir. "dotnet test" in a folder without tests does nothing and succeeds.
func dotnetTests(r *reader, projects []string, dir string) string {
	isTest := func(f string) bool {
		s := r.text(f)
		return strings.Contains(s, "Microsoft.NET.Test.Sdk") || strings.Contains(s, "<IsTestProject>true") || strings.Contains(s, "MSTest.Sdk")
	}
	var own []string
	for _, f := range projects {
		if path.Dir(f) == path.Clean(dir) && dotnetProject(f) {
			if isTest(f) {
				return ""
			}
			own = append(own, path.Base(f))
		}
	}
	for _, f := range projects {
		if !dotnetProject(f) || !isTest(f) {
			continue
		}
		for _, o := range own {
			if strings.Contains(strings.ReplaceAll(r.text(f), "\\", "/"), "/"+o+"\"") {
				return path.Dir(f)
			}
		}
	}
	return ""
}

func stripComments(s string) string {
	return regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(s, "")
}

// ---------------------------------------------------------------------------
// Go

var (
	goLine  = regexp.MustCompile(`(?m)^go\s+(\d+\.\d+)`)
	goReq   = regexp.MustCompile(`(?m)^\s*(?:require\s+)?[a-z0-9.-]+\.[a-z]+/\S*\s+v\d`)
	goTools = regexp.MustCompile(`(?m)^toolchain\s+go(\d+\.\d+)`)
)

func planGo(r *reader, dir string) Plan {
	root := dir
	if d, ok := r.up(dir, []string{"go.work"}); ok {
		root = d
	}
	p := Plan{Name: "go", Manager: "go", Root: root, Dir: dir, Hosts: goHosts, Image: "golang:1",
		Env:        map[string]string{"GOMODCACHE": home + "/go/pkg/mod", "GOCACHE": cache + "/go-build", "GOTELEMETRY": "off", "CGO_ENABLED": "1"},
		OfflineEnv: map[string]string{"GOPROXY": "off", "GOSUMDB": "off"}}
	mod := r.text(path.Join(dir, "go.mod"))
	from := path.Join(dir, "go.mod")
	if root != dir {
		if m := goLine.FindString(r.text(path.Join(root, "go.work"))); m != "" {
			from = path.Join(root, "go.work")
			mod = m + "\n" + mod
		}
	}
	// The go line is the oldest release the module accepts, and newer ones
	// build it the same way, so the current release is used. An exact version
	// in a version file wins.
	least := ""
	if m := goTools.FindStringSubmatch(mod); m != nil {
		least = m[1]
	} else if m := goLine.FindStringSubmatch(mod); m != nil {
		least = m[1]
	}
	if s, f := r.upText(dir, ".go-version"); majorMinor(s) != "" {
		p.Version, p.VersionFrom = majorMinor(s), f
	} else if v, f := r.toolVersion(dir, "golang", "go"); majorMinor(v) != "" {
		p.Version, p.VersionFrom = majorMinor(v), f
	}
	if p.Version != "" && (least == "" || !older(p.Version, least)) {
		p.Image = "golang:" + p.Version
	} else if least != "" {
		p.Version, p.VersionFrom = "", ""
		p.Notes = append(p.Notes, "needs Go "+least+" or later ("+from+")")
	}
	p.Files = append(at(dir, "go.mod", "go.sum"), at(root, "go.work", "go.work.sum")...)
	if root != dir {
		// Every module of the workspace is part of the build list.
		for _, m := range regexp.MustCompile(`(?m)^\s*(?:use\s+)?(\.{1,2}/\S+)\s*$`).FindAllStringSubmatch(r.text(path.Join(root, "go.work")), -1) {
			if d := path.Join(root, m[1]); !strings.HasPrefix(d, "..") {
				p.Files = append(p.Files, at(d, "go.mod", "go.sum")...)
			}
		}
	}
	p.NeedsPackages = strings.TrimSpace(r.text(path.Join(dir, "go.sum"))) != "" || goReq.MatchString(mod)
	p.Locked = r.exists(path.Join(dir, "go.sum"))
	sub := quoteDir(under(root, dir))
	if r.exists(path.Join(root, "vendor/modules.txt")) {
		p.NeedsPackages = false
	}
	if p.NeedsPackages {
		p.Fetch = "cd " + sub + " && go mod download && go list -deps -test ./... >/dev/null"
	}
	p.Build = "cd " + sub + " && go test -count=1 -run '^$' ./..."
	p.Test = []string{"go", "test", "./..."}
	return p
}

func older(a, b string) bool {
	x, y := parts(a), parts(b)
	return x[0] < y[0] || x[0] == y[0] && x[1] < y[1]
}

// ---------------------------------------------------------------------------
// PHP

// phpVersions: the default first. The newest PHP comes last, because pinned
// tools often do not accept it yet.
var phpVersions = []string{"8.4", "8.3", "8.2", "8.1", "8.0", "7.4", "7.3", "7.2", "8.5"}

func planPHP(r *reader, dir string) Plan {
	p := Plan{Name: "php", Manager: "composer", Root: dir, Dir: dir, Image: "composer:2", Hosts: composerHosts,
		Env:        map[string]string{"COMPOSER_HOME": home + "/composer", "COMPOSER_CACHE_DIR": cache + "/composer", "COMPOSER_NO_INTERACTION": "1", "COMPOSER_NO_AUDIT": "1"},
		OfflineEnv: map[string]string{"COMPOSER_DISABLE_NETWORK": "1"}, Files: at(dir, "composer.json", "composer.lock")}
	var cj struct {
		Require    map[string]string          `json:"require"`
		RequireDev map[string]string          `json:"require-dev"`
		Scripts    map[string]json.RawMessage `json:"scripts"`
		Config     struct {
			Platform map[string]string `json:"platform"`
		} `json:"config"`
	}
	raw := r.text(path.Join(dir, "composer.json"))
	_ = json.Unmarshal([]byte(raw), &cj)
	p.Locked = r.exists(path.Join(dir, "composer.lock"))
	p.NeedsPackages = len(cj.Require)+len(cj.RequireDev) > 0 && !(len(cj.Require) == 1 && cj.Require["php"] != "" && len(cj.RequireDev) == 0)
	if v, from := r.toolVersion(dir, "php"); v != "" {
		p.Version, p.VersionFrom = majorMinor(v), from
	} else if v := cj.Config.Platform["php"]; v != "" {
		p.Version, p.VersionFrom = majorMinor(v), path.Join(dir, "composer.json")
	} else {
		// The first PHP that the project and every locked package accept.
		must := append(composerLockPHP(r.text(path.Join(dir, "composer.lock"))), cj.Require["php"])
		for _, v := range phpVersions {
			n, ok := parts(v), true
			for _, c := range must {
				ok = ok && allows(c, n[0], n[1])
			}
			if ok {
				p.Version = v
				break
			}
		}
		if p.Version == "" {
			p.Version = pick(cj.Require["php"], phpVersions)
		}
		if p.Version != phpVersions[0] {
			p.VersionFrom = path.Join(dir, "composer.json")
		}
	}
	p.Image = "php:" + p.Version + "-cli"
	composer := "composer"
	if p.NeedsPackages {
		p.SystemPackages = []string{"git", "unzip"}
		p.Hosts = join(p.Hosts, []Host{{Name: "getcomposer.org", Paths: []string{"/download/"}}})
		p.Path = []string{home + "/bin"}
		composer = "mkdir -p " + home + "/bin && php -r 'exit(copy(\"https://getcomposer.org/download/latest-2.x/composer.phar\", \"" + home + "/bin/composer\", stream_context_create([\"http\" => [\"proxy\" => \"tcp://127.0.0.1:3128\", \"request_fulluri\" => true], \"ssl\" => [\"cafile\" => getenv(\"SSL_CERT_FILE\")]])) ? 0 : 1);' && chmod 755 " + home + "/bin/composer && composer"
	}
	if strings.Contains(raw, "github.com/") {
		p.Hosts = join(p.Hosts, githubSource)
	}
	if raw != "" && p.NeedsPackages {
		p.Fetch = composer + " install --no-scripts --no-progress --prefer-dist --ignore-platform-req='ext-*'"
	}
	switch {
	case cj.Scripts["test"] != nil:
		p.Test = []string{"composer", "test"}
	case cj.RequireDev["pestphp/pest"] != "":
		p.Test = []string{"vendor/bin/pest"}
	case cj.RequireDev["phpunit/phpunit"] != "":
		p.Test = []string{"vendor/bin/phpunit"}
	}
	return p
}

// composerLockPHP lists the PHP versions that locked packages ask for.
func composerLockPHP(lock string) []string {
	type pkg struct {
		Require map[string]string `json:"require"`
	}
	var l struct {
		Packages    []pkg `json:"packages"`
		PackagesDev []pkg `json:"packages-dev"`
	}
	if json.Unmarshal([]byte(lock), &l) != nil {
		return nil
	}
	var out []string
	for _, p := range append(l.Packages, l.PackagesDev...) {
		if c := p.Require["php"]; c != "" {
			out = append(out, c)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Ruby

var (
	rubyVersions = []string{"3.4", "3.3", "3.2", "3.1", "3.0", "2.7"}
	gemfileRuby  = regexp.MustCompile(`(?m)^\s*ruby\s+(?:["']|file:)\s*([^"'\n]+)["']`)
	gemRuby      = regexp.MustCompile(`required_ruby_version\s*=\s*(?:Gem::Requirement\.new\s*)?\(?\s*["']([^"']+)["']`)
)

func planRuby(r *reader, dir string) Plan {
	p := Plan{Name: "ruby", Manager: "bundler", Root: dir, Dir: dir, Hosts: rubyHosts,
		Env:        map[string]string{"BUNDLE_PATH": home + "/bundle", "BUNDLE_APP_CONFIG": home + "/bundle-config", "BUNDLE_SILENCE_ROOT_WARNING": "1", "BUNDLE_JOBS": "4"},
		OfflineEnv: map[string]string{}, Files: at(dir, "Gemfile", "Gemfile.lock")}
	gem := r.any(dir, []string{"*.gemspec"})
	if gem != "" {
		p.Files = append(p.Files, gem)
	}
	gemfile := r.text(path.Join(dir, "Gemfile"))
	if s, from := r.upText(dir, ".ruby-version"); strings.Contains(majorMinor(s), ".") {
		p.Version, p.VersionFrom = majorMinor(s), from
	} else if v, from := r.toolVersion(dir, "ruby"); strings.Contains(majorMinor(v), ".") {
		p.Version, p.VersionFrom = majorMinor(v), from
	} else if m := gemfileRuby.FindStringSubmatch(gemfile); m != nil && parts(m[1])[1] >= 0 {
		p.Version, p.VersionFrom = pick(m[1], append([]string{majorMinor(m[1])}, rubyVersions...)), path.Join(dir, "Gemfile")
	} else if m := gemRuby.FindStringSubmatch(r.text(gem)); m != nil {
		p.Version, p.VersionFrom = pick(m[1], rubyVersions), gem
	}
	v := p.Version
	if v == "" {
		v = rubyVersions[0]
	}
	p.Image = "ruby:" + v
	if p.VersionFrom != "" {
		p.Files = append(p.Files, p.VersionFrom)
	}
	p.Locked = r.exists(path.Join(dir, "Gemfile.lock"))
	p.NeedsPackages = gemfile != ""
	if p.NeedsPackages {
		p.Fetch = "bundle install"
	}
	if strings.Contains(gemfile, "github") {
		p.Hosts = join(p.Hosts, githubSource)
	}
	switch {
	case r.isDir(path.Join(dir, "spec")):
		p.Test = []string{"bundle", "exec", "rspec"}
	case r.exists(path.Join(dir, "Rakefile")):
		p.Test = []string{"bundle", "exec", "rake", "test"}
	}
	return p
}

// ---------------------------------------------------------------------------
// Rust

var (
	rustChannel = regexp.MustCompile(`channel\s*=\s*["']([^"']+)["']`)
	rustMin     = regexp.MustCompile(`(?m)^\s*rust-version\s*=\s*["'](\d+\.\d+)`)
)

func planRust(r *reader, dir string) Plan {
	root := dir
	if d, ok := r.up(dir, []string{"Cargo.lock"}); ok {
		root = d
	}
	for d := dir; ; d = parent(d) {
		if strings.Contains(r.text(path.Join(d, "Cargo.toml")), "[workspace]") {
			root = d
			break
		}
		if d == "" {
			break
		}
	}
	p := Plan{Name: "rust", Manager: "cargo", Root: root, Dir: dir, Image: "rust:1", Hosts: cargoHosts, MemoryMB: 3072, NeedsPackages: true,
		Env:        map[string]string{"CARGO_HOME": home + "/cargo", "CARGO_TERM_COLOR": "never", "CARGO_INCREMENTAL": "0"},
		OfflineEnv: map[string]string{"CARGO_NET_OFFLINE": "true"}}
	p.Files = append(at(root, "Cargo.toml", "Cargo.lock", ".cargo/config.toml"), path.Join(dir, "Cargo.toml"))
	channel := ""
	for _, f := range []string{"rust-toolchain.toml", "rust-toolchain"} {
		s, from := r.upText(dir, f)
		if s == "" {
			continue
		}
		channel = strings.TrimSpace(s)
		if m := rustChannel.FindStringSubmatch(s); m != nil {
			channel = m[1]
		}
		p.VersionFrom = from
		p.Files = append(p.Files, from)
		break
	}
	switch v := parts(channel); {
	case strings.HasPrefix(channel, "nightly") || strings.HasPrefix(channel, "beta"):
		p.Version = regexp.MustCompile(`^[a-z0-9.-]+`).FindString(channel)
	case v[0] == 1 && v[1] >= 0:
		p.Version = majorMinor(channel)
		p.Image = "rust:" + numberRe.FindString(channel)
	case channel == "":
		// rust-version is a minimum; the current stable release meets it.
		if m := rustMin.FindStringSubmatch(r.text(path.Join(dir, "Cargo.toml"))); m != nil {
			p.Notes = append(p.Notes, "needs Rust "+m[1]+" or later")
		}
	}
	if channel != "" {
		// The toolchain file can ask for a release or parts the image lacks.
		p.Hosts = join(p.Hosts, []Host{{Name: "static.rust-lang.org"}})
	}
	p.Locked = r.exists(path.Join(root, "Cargo.lock"))
	// Use the compiler in the image directly. A toolchain file that names the
	// same version another way would make rustup look for the network.
	p.Path = []string{home + "/rust-bin"}
	if p.Version != "" && p.Image == "rust:1" {
		p.Path = nil
		p.Env["RUSTUP_HOME"], p.Env["RUSTUP_TOOLCHAIN"] = home+"/rustup", p.Version
	} else {
		p.Fetch = `d=$(ls -d /usr/local/rustup/toolchains/*/ 2>/dev/null | head -n 1); if [ -n "$d" ]; then ln -sfn "${d}bin" ` + home + "/rust-bin; fi; "
	}
	p.Fetch += "cargo fetch" + frozen(p.Locked, " --locked", "")
	p.Build = "cd " + quoteDir(under(root, dir)) + " && cargo test --no-run -q"
	p.Test = []string{"cargo", "test"}
	if strings.Contains(r.text(path.Join(root, "Cargo.toml"))+r.text(path.Join(dir, "Cargo.toml")), "github.com/") &&
		strings.Contains(r.text(path.Join(root, "Cargo.toml"))+r.text(path.Join(dir, "Cargo.toml")), "git =") {
		p.Hosts = join(p.Hosts, githubSource)
	}
	return p
}

// ---------------------------------------------------------------------------
// C and C++

var makeTest = regexp.MustCompile(`(?m)^(test|check)\s*:`)

func planC(r *reader, dir string) Plan {
	cmake, isCMake := r.top(dir, []string{"CMakeLists.txt"})
	p := Plan{Name: "c", Dir: dir, Root: dir, Image: "buildpack-deps:bookworm", MemoryMB: 3072, SystemPackages: []string{"cmake", "ninja-build"},
		Env: map[string]string{"ASAN_OPTIONS": "detect_leaks=0", "CTEST_OUTPUT_ON_FAILURE": "1", "CMAKE_BUILD_PARALLEL_LEVEL": "2"}, OfflineEnv: map[string]string{}}
	if isCMake {
		p.Manager, p.Root, p.Dir = "cmake", cmake, cmake
		p.NeedsPackages = true
		p.Files = append(p.Files, path.Join(cmake, "CMakeLists.txt"))
		text := r.text(path.Join(cmake, "CMakeLists.txt")) + r.text(path.Join(dir, "CMakeLists.txt"))
		for _, sub := range []string{"cmake", "test", "tests"} {
			for _, e := range r.list(path.Join(cmake, sub)) {
				if e.Name() == "CMakeLists.txt" || strings.HasSuffix(e.Name(), ".cmake") {
					f := path.Join(cmake, sub, e.Name())
					p.Files = append(p.Files, f)
					text += r.text(f)
				}
			}
		}
		p.Hosts = githubSource
		if !strings.Contains(text, "FetchContent") && !strings.Contains(text, "ExternalProject") && !strings.Contains(text, "CPMAddPackage") {
			p.Hosts = nil
		}
		p.Fetch = "cmake -S . -B " + BuildDir + " -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON"
		p.Build = "cmake --build " + BuildDir
		p.Test = []string{"sh", "-c", "cmake --build " + BuildDir + " && ctest --test-dir " + BuildDir + " --output-on-failure"}
		return p
	}
	p.SystemPackages = nil
	for _, f := range []string{"GNUmakefile", "makefile", "Makefile"} {
		if s := r.text(path.Join(dir, f)); s != "" {
			p.Manager = "make"
			p.Files = append(p.Files, path.Join(dir, f))
			p.NeedsPackages = true
			p.Build = "make"
			if m := makeTest.FindStringSubmatch(s); m != nil {
				p.Test = []string{"make", m[1]}
			}
			break
		}
	}
	if r.exists(path.Join(dir, "configure")) {
		p.Manager, p.NeedsPackages = "make", true
		p.Files = append(p.Files, path.Join(dir, "configure"))
		p.Build = "sh ./configure && make"
		p.Test = []string{"make", "check"}
	}
	return p
}

// BuildDir is where CMake builds inside the container.
const BuildDir = "/kestiro/home/build"
