// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

var lockfiles = map[string]string{
	"web/package-lock.json": `{"name":"web","lockfileVersion":3,"packages":{"":{"dependencies":{"express":"^4.18.0"},"devDependencies":{"jest":"^29"}},
"node_modules/express":{"version":"4.18.2","license":"MIT"},
"node_modules/jest":{"version":"29.7.0","dev":true},
"node_modules/express/node_modules/qs":{"version":"6.11.0"},
"packages/local":{"version":"1.0.0"},
"node_modules/local":{"link":true,"resolved":"packages/local"}}}`,
	"v1/package-lock.json": `{"lockfileVersion":1,"dependencies":{"lodash":{"version":"4.17.15","dependencies":{"inner":{"version":"1.0.0"}}}}}`,
	"pn/pnpm-lock.yaml":    "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      axios:\n        specifier: ^1.6.0\n        version: 1.6.0\npackages:\n  axios@1.6.0:\n    resolution: {integrity: sha512-x}\n  '@babel/core@7.23.0':\n    resolution: {integrity: sha512-y}\nsnapshots:\n  axios@1.6.0: {}\n",
	"p6/pnpm-lock.yaml":    "lockfileVersion: '6.0'\npackages:\n  /left-pad@1.3.0:\n    resolution: {integrity: sha512-z}\n    dev: true\n  /@types/node@20.1.0(typescript@5.0.0):\n    resolution: {integrity: sha512-w}\n",
	"y1/yarn.lock":         "# yarn lockfile v1\n\n\"@babel/code-frame@^7.0.0\", \"@babel/code-frame@^7.22.13\":\n  version \"7.22.13\"\n  resolved \"https://registry.yarnpkg.com/x\"\n\nminimist@^1.2.0:\n  version \"1.2.5\"\n",
	"y2/yarn.lock":         "__metadata:\n  version: 6\n\n\"chalk@npm:^4.1.0\":\n  version: 4.1.2\n  resolution: \"chalk@npm:4.1.2\"\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n",
	"y3/yarn.lock":         "\"string-width-cjs@npm:string-width@^4.2.0\", \"string-width@^4.1.0\":\n  version \"4.2.3\"\n\n\"@s/alias@npm:@real/name@1.0.0\":\n  version \"1.0.0\"\n",
	"y4/yarn.lock":         "__metadata:\n  version: 8\n\n\"yoga@npm:1.10.0\":\n  version: 1.10.0\n\n\"yoga@patch:yoga@1.10.0#./.yarn/patches/yoga.patch::locator=x\":\n  version: 1.10.0\n",
	"p13/pnpm-lock.yaml":   "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    packageManagerDependencies:\n      pnpm:\n        version: 12.30.1\npackages:\n  '@pnpm/exe@12.30.1':\n    resolution: {integrity: sha512-x}\n---\n{\n\t\"lockfileVersion\": \"13.0\",\n\t\"projects\": {\n\t\t\".\": {\"dependencies\": {\"vue\": {\"specifier\": \"^3\", \"version\": \"3.5.1\",},},},\n\t},\n\t\"packages\": {\n\t\t\"vue@3.5.1\": {\"integrity\": \"a,}b\", \"dependencies\": {\"@vue/shared\": \"3.5.1\",},},\n\t\t\"@vue/shared@3.5.1\": {\"integrity\": \"x\",},\n\t},\n}\n",
	"bu/bun.lock":          "{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\n    \"\": {\n      \"name\": \"app\",\n      \"dependencies\": { \"hono\": \"^4.0.0\", },\n      \"devDependencies\": { \"@types/bun\": \"latest\", },\n    },\n  },\n  \"packages\": {\n    \"hono\": [\"hono@4.0.1\", \"\", { \"dependencies\": { \"ms\": \"2.1.3\" } }, \"sha512-x\"],\n    \"ms\": [\"ms@2.1.3\", \"\", {}, \"sha512-y\"],\n    \"@types/bun\": [\"@types/bun@1.1.0\", \"\", {}, \"sha512-z\"],\n    \"lib\": [\"lib@workspace:packages/lib\"],\n  },\n}\n",
	"pd/pdm.lock":          "[metadata]\ngroups = [\"default\"]\n\n[[package]]\nname = \"starlette\"\nversion = \"0.40.0\"\nrequires_python = \">=3.8\"\nsummary = \"x\"\n",
	"go/go.mod":            "module example.com/app\n\ngo 1.22.1\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgolang.org/x/net v0.17.0 // indirect\n\texample.com/local v0.0.0\n)\n\nrequire github.com/spf13/cobra v1.8.0\n\nreplace example.com/local => ../local\n",
	"gs/go.sum":            "github.com/pkg/errors v0.9.1 h1:abc=\ngithub.com/pkg/errors v0.9.1/go.mod h1:def=\n",
	"py/requirements.txt":  "# deps\nDjango==4.2.1\nrequests[socks]>=2.0\n-r other.txt\nflask==2.0.0 ; python_version > '3.8'\n",
	"po/poetry.lock":       "[[package]]\nname = \"pyyaml\"\nversion = \"5.3.1\"\ncategory = \"main\"\n\n[package.dependencies]\nname = \"not-a-package\"\n\n[[package]]\nname = \"pytest\"\nversion = \"7.0.0\"\ncategory = \"dev\"\n",
	"uv/uv.lock":           "version = 1\n[[package]]\nname = \"httpx\"\nversion = \"0.27.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"myapp\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n",
	"pf/Pipfile.lock":      `{"_meta":{"hash":{"sha256":"ab"},"pipfile-spec":6,"requires":{"python_version":"3.12"},"sources":[{"name":"pypi","url":"https://pypi.org/simple","verify_ssl":true}]},"default":{"jinja2":{"hashes":["sha256:ab"],"index":"pypi","version":"==2.10"}},"develop":{"black":{"extras":["d"],"version":"==23.1.0"}}}`,
	"co/composer.lock":     `{"packages":[{"name":"guzzlehttp/guzzle","version":"7.4.0","license":["MIT"]},{"name":"acme/dev","version":"dev-main"}],"packages-dev":[{"name":"phpunit/phpunit","version":"v9.5.0"}]}`,
	"gem/Gemfile.lock":     "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n    nokogiri (1.13.0-x86_64-linux)\n      racc (~> 1.4)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n",
	"rs/Cargo.lock":        "version = 3\n\n[[package]]\nname = \"myapp\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.188\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
	"jv/pom.xml": `<project><properties><jackson.version>2.13.0</jackson.version></properties><dependencies>
<dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>${jackson.version}</version></dependency>
<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency>
<dependency><groupId>x</groupId><artifactId>y</artifactId><version>${missing}</version></dependency></dependencies></project>`,
	"gr/gradle.lockfile":    "# lock\norg.apache.logging.log4j:log4j-core:2.14.1=compileClasspath,runtimeClasspath\nempty=\n",
	"nu/packages.lock.json": `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"},"Other":{"type":"Transitive","resolved":"1.0.0"},"Proj":{"type":"Project"}}}}`,
}

// TestREQ_DET005_LockfileParsers parses every supported lockfile format.
func TestREQ_DET005_LockfileParsers(t *testing.T) {
	fsys := fstest.MapFS{}
	var files []string
	for p, c := range lockfiles {
		fsys[p] = &fstest.MapFile{Data: []byte(c)}
		files = append(files, p)
	}
	pkgs, notes := Discover(fsys, files)
	if len(notes) != 0 {
		t.Fatalf("notes: %v", notes)
	}
	got := map[string]Package{}
	for _, p := range pkgs {
		got[string(p.Ecosystem)+":"+p.Name+"@"+p.Version] = p
	}
	want := []struct {
		key    string
		direct bool
		dev    bool
	}{
		{"npm:express@4.18.2", true, false}, {"npm:jest@29.7.0", true, true}, {"npm:qs@6.11.0", false, false},
		{"npm:lodash@4.17.15", true, false}, {"npm:inner@1.0.0", false, false},
		{"npm:axios@1.6.0", true, false}, {"npm:@babel/core@7.23.0", false, false},
		{"npm:left-pad@1.3.0", false, true}, {"npm:@types/node@20.1.0", false, false},
		{"npm:@babel/code-frame@7.22.13", false, false}, {"npm:minimist@1.2.5", false, false}, {"npm:chalk@4.1.2", false, false},
		{"Go:github.com/gin-gonic/gin@1.9.0", true, false}, {"Go:golang.org/x/net@0.17.0", false, false},
		{"Go:github.com/spf13/cobra@1.8.0", true, false}, {"Go:stdlib@1.22.1", false, false}, {"Go:github.com/pkg/errors@0.9.1", false, false},
		{"PyPI:Django@4.2.1", true, false}, {"PyPI:requests@", true, false}, {"PyPI:flask@2.0.0", true, false},
		{"PyPI:pyyaml@5.3.1", false, false}, {"PyPI:pytest@7.0.0", false, true}, {"PyPI:httpx@0.27.0", false, false},
		{"PyPI:jinja2@2.10", false, false}, {"PyPI:black@23.1.0", false, true},
		{"Packagist:guzzlehttp/guzzle@7.4.0", false, false}, {"Packagist:phpunit/phpunit@9.5.0", false, true},
		{"RubyGems:rack@2.2.3", true, false}, {"RubyGems:nokogiri@1.13.0", false, false},
		{"crates.io:serde@1.0.188", false, false},
		{"Maven:com.fasterxml.jackson.core:jackson-databind@2.13.0", true, false}, {"Maven:junit:junit@4.12", true, true},
		{"Maven:org.apache.logging.log4j:log4j-core@2.14.1", false, false},
		{"NuGet:Newtonsoft.Json@12.0.1", true, false}, {"NuGet:Other@1.0.0", false, false},
		{"npm:string-width@4.2.3", false, false}, {"npm:@real/name@1.0.0", false, false}, {"npm:yoga@1.10.0", false, false},
		{"npm:@pnpm/exe@12.30.1", false, true}, {"npm:vue@3.5.1", true, false}, {"npm:@vue/shared@3.5.1", false, false},
		{"npm:hono@4.0.1", true, false}, {"npm:ms@2.1.3", false, false}, {"npm:@types/bun@1.1.0", true, true}, {"PyPI:starlette@0.40.0", false, false},
	}
	for _, w := range want {
		p, ok := got[w.key]
		if !ok {
			t.Errorf("missing %s", w.key)
			continue
		}
		if p.Direct != w.direct || p.Dev != w.dev {
			t.Errorf("%s: direct=%v dev=%v, want %v %v", w.key, p.Direct, p.Dev, w.direct, w.dev)
		}
		if p.File == "" || (p.Line == 0 && !strings.HasSuffix(p.File, ".json")) {
			t.Errorf("%s: no location (%s:%d)", w.key, p.File, p.Line)
		}
	}
	for _, bad := range []string{"npm:local@1.0.0", "PyPI:myapp@0.1.0", "crates.io:myapp@0.1.0", "Go:example.com/local@0.0.0", "PyPI:not-a-package@", "Packagist:acme/dev@dev-main", "NuGet:Proj@",
		"npm:string-width-cjs@npm:string-width@4.2.3", "npm:yoga@patch:yoga@1.10.0", "npm:lib@workspace:packages/lib"} {
		if _, ok := got[bad]; ok {
			t.Errorf("should not list %s", bad)
		}
	}
	if got["npm:express@4.18.2"].License != "MIT" || got["Packagist:guzzlehttp/guzzle@7.4.0"].License != "MIT" {
		t.Error("licences from lockfiles were not kept")
	}
}

func TestPURL(t *testing.T) {
	cases := map[string]Package{
		"pkg:npm/%40babel/core@7.0.0":                     {Ecosystem: NPM, Name: "@babel/core", Version: "7.0.0"},
		"pkg:pypi/django-rest@1.0":                        {Ecosystem: PyPI, Name: "Django_Rest", Version: "1.0"},
		"pkg:golang/github.com/gin-gonic/gin@1.9.0":       {Ecosystem: Go, Name: "github.com/gin-gonic/gin", Version: "1.9.0"},
		"pkg:maven/org.apache.logging.log4j/log4j-core@2": {Ecosystem: Maven, Name: "org.apache.logging.log4j:log4j-core", Version: "2"},
	}
	for want, p := range cases {
		if got := p.PURL(); got != want {
			t.Errorf("PURL(%v) = %s, want %s", p, got, want)
		}
		back, ok := ParsePURL(want)
		if !ok || back.Ecosystem != p.Ecosystem || back.Version != p.Version {
			t.Errorf("ParsePURL(%s) = %+v", want, back)
		}
	}
}

// fakeOSV serves /v1/querybatch and /v1/vulns/{id}.
func fakeOSV(t *testing.T, calls *int32) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct{ Name, Ecosystem string } `json:"package"`
					Version string                           `json:"version"`
				} `json:"queries"`
			}
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &req)
			var results []map[string]any
			for _, q := range req.Queries {
				switch q.Package.Name + "@" + q.Version {
				case "lodash@4.17.15":
					results = append(results, map[string]any{"vulns": []map[string]string{{"id": "GHSA-p6mc-m468-83gw"}}})
				case "evil-pkg@1.0.0":
					results = append(results, map[string]any{"vulns": []map[string]string{{"id": "MAL-2026-1"}}})
				default:
					results = append(results, map[string]any{})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"results": results})
		case r.URL.Path == "/v1/vulns/GHSA-p6mc-m468-83gw":
			io.WriteString(w, `{"id":"GHSA-p6mc-m468-83gw","summary":"Prototype Pollution in lodash","aliases":["CVE-2020-8203"],
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H"}],
"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.19"}]}]}],
"database_specific":{"severity":"HIGH","cwe_ids":["CWE-1321"]},"references":[{"type":"ADVISORY","url":"https://nvd.nist.gov/vuln/detail/CVE-2020-8203"}]}`)
		case r.URL.Path == "/v1/vulns/MAL-2026-1":
			io.WriteString(w, `{"id":"MAL-2026-1","summary":"Malicious code in evil-pkg (npm)","affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"}}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestREQ_DET005_OSVQueryAndOfflineCache queries OSV in one batch, reads
// advisory details, caches both, and answers from the cache offline.
func TestREQ_DET005_OSVQueryAndOfflineCache(t *testing.T) {
	var calls int32
	srv := fakeOSV(t, &calls)
	cache := t.TempDir()
	pkgs := []Package{
		{Ecosystem: NPM, Name: "lodash", Version: "4.17.15"},
		{Ecosystem: NPM, Name: "evil-pkg", Version: "1.0.0"},
		{Ecosystem: NPM, Name: "express", Version: "4.18.2"},
		{Ecosystem: PyPI, Name: "requests"}, // no version: not checked
	}
	o := &OSV{BaseURL: srv.URL, CacheDir: cache}
	adv, st, err := o.Lookup(context.Background(), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	if st.Checked != 3 || st.Unchecked != 0 {
		t.Fatalf("stats = %+v", st)
	}
	l := adv[pkgs[0].Key()]
	if len(l) != 1 || l[0].BestID() != "GHSA-p6mc-m468-83gw" || l[0].Severity != core.SevHigh || l[0].Fixed[0] != "4.17.19" || l[0].Score != 7.4 || l[0].CWEs[0] != "CWE-1321" {
		t.Fatalf("lodash advisory = %+v", l)
	}
	m := adv[pkgs[1].Key()]
	if len(m) != 1 || !m[0].Malicious || m[0].Severity != core.SevCritical {
		t.Fatalf("malicious = %+v", m)
	}
	first := atomic.LoadInt32(&calls)
	if first != 3 { // one batch query + two advisory details
		t.Fatalf("network calls = %d", first)
	}
	// Second run within a day: all from cache.
	if _, st, _ = o.Lookup(context.Background(), pkgs); st.FromCache != 3 || atomic.LoadInt32(&calls) != first {
		t.Fatalf("cache not used: %+v calls=%d", st, calls)
	}
	// Offline with a stale cache still answers; unknown packages are unchecked.
	off := &OSV{BaseURL: "http://127.0.0.1:1", CacheDir: cache, Offline: true, Now: func() time.Time { return time.Now().Add(30 * 24 * time.Hour) }}
	adv, st, _ = off.Lookup(context.Background(), append(pkgs, Package{Ecosystem: NPM, Name: "new-thing", Version: "1.0.0"}))
	if len(adv[pkgs[0].Key()]) != 1 || st.Unchecked != 1 || len(st.Notes) == 0 {
		t.Fatalf("offline: %v %+v", adv, st)
	}
	// Network failure: reported, not fatal.
	bad := &OSV{BaseURL: "http://127.0.0.1:1", CacheDir: t.TempDir(), HTTP: &http.Client{Timeout: time.Second}}
	_, st, err = bad.Lookup(context.Background(), pkgs[:1])
	if err != nil || st.Unchecked != 1 || len(st.Notes) == 0 {
		t.Fatalf("network failure: %v %+v", err, st)
	}
}

func TestCVSS3Score(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H": 7.4,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	}
	for v, want := range cases {
		got, ok := CVSS3Score(v)
		if !ok || got != want {
			t.Errorf("%s = %v (%v), want %v", v, got, ok, want)
		}
	}
	if _, ok := CVSS3Score("CVSS:4.0/AV:N"); ok {
		t.Error("v4 vector accepted")
	}
}

// TestREQ_DET007_LookAlikeNames flags typosquats and separator tricks but
// not the real packages or established near names.
func TestREQ_DET007_LookAlikeNames(t *testing.T) {
	cases := []struct {
		eco  Ecosystem
		name string
		want string
	}{
		{NPM, "crossenv", "cross-env"}, {NPM, "expresss", "express"}, {NPM, "loadash", "lodash"},
		{PyPI, "reqeusts", "requests"}, {PyPI, "python_dateutil", ""}, {PyPI, "urllib", "urllib3"},
		{NPM, "express", ""}, {NPM, "react-dnd", ""}, {NPM, "@acme/lodash", ""}, {NPM, "zod", ""},
	}
	for _, c := range cases {
		got, ok := LookAlike(c.eco, c.name)
		if (c.want != "") != ok || got != c.want {
			t.Errorf("LookAlike(%s) = %q %v, want %q", c.name, got, ok, c.want)
		}
	}
	if !UnusualInstallScript(Package{Ecosystem: NPM, Name: "left-padder", InstallScript: true}) || UnusualInstallScript(Package{Ecosystem: NPM, Name: "esbuild", InstallScript: true}) {
		t.Error("install script check")
	}
}

// TestREQ_DET005_ReachabilityHint marks imported packages, packages that
// only come in through other dependencies, and called vulnerable functions.
func TestREQ_DET005_ReachabilityHint(t *testing.T) {
	files := map[string]string{
		"src/a.ts":    "import express from 'express';\nconst _ = require(\"lodash\");\n",
		"app/x.py":    "import yaml\nfrom requests.adapters import HTTPAdapter\n",
		"cmd/main.go": "package main\n\nimport (\n\t\"fmt\"\n\t\"golang.org/x/net/html\"\n)\n\nfunc main() { html.Parse(nil); fmt.Println() }\n",
	}
	read := func(p string) ([]byte, error) { return []byte(files[p]), nil }
	var list []string
	for p := range files {
		list = append(list, p)
	}
	ix := BuildImportIndex(list, read)
	cases := []struct {
		p       Package
		symbols []string
		want    Reachability
	}{
		{Package{Ecosystem: NPM, Name: "lodash"}, nil, ReachImported},
		{Package{Ecosystem: NPM, Name: "qs"}, nil, ReachNotImported},
		{Package{Ecosystem: PyPI, Name: "PyYAML"}, nil, ReachImported},
		{Package{Ecosystem: PyPI, Name: "requests"}, nil, ReachImported},
		{Package{Ecosystem: Go, Name: "golang.org/x/net"}, []string{"Parse"}, ReachCalled},
		{Package{Ecosystem: Go, Name: "golang.org/x/text"}, nil, ReachNotImported},
		{Package{Ecosystem: RubyGems, Name: "rack"}, nil, ReachUnknown},
	}
	for _, c := range cases {
		if got := ix.Reach(c.p, c.symbols); got.State != c.want {
			t.Errorf("%s: %v, want %v", c.p.Name, got.State, c.want)
		}
	}
}
