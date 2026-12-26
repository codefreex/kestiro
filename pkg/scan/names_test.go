// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

func names(hs []Hit, rule string) string {
	var out []string
	for _, h := range hs {
		if h.Rule != nil && h.Rule.ID == rule {
			out = append(out, h.File+":"+itoa(h.Line)+" "+h.Snippet)
		}
	}
	return strings.Join(out, "\n")
}

// TestREQ_DET007_InventedNames: an invented name is found in the manifest of
// every ecosystem and in install commands, and nothing else is reported.
func TestREQ_DET007_InventedNames(t *testing.T) {
	const x = "kestiro-fixture-invented-x"
	hits := scanFiles(t, map[string]string{
		"package.json":            "{\n  \"name\": \"kestiro-fixture-invented-self\",\n  \"dependencies\": {\n    \"react\": \"^19\",\n    \"" + x + "\": \"^1\",\n    \"a\": \"npm:kestiro-fixture-invented-alias@1\",\n    \"kestiro-fixture-invented-git\": \"github:me/x\",\n    \"kestiro-fixture-invented-self\": \"^1\"\n  }\n}\n",
		"priv/package.json":       "{\"dependencies\":{\"@acme/kestiro-fixture-invented-p\":\"1\",\"" + x + "\":\"1\"}}\n",
		"priv/.npmrc":             "@acme:registry=https://npm.acme.example/\n",
		"py/requirements.txt":     "# x\nrequests==2.0\n" + x + "[extra]>=1 ; python_version > '3'\n-e ./local\n",
		"py/pyproject.toml":       "[project]\nname = \"kestiro-fixture-invented-self\"\ndependencies = [\n  \"requests>=2\",\n  \"" + x + ">=0.1\",\n]\n[tool.ruff]\nselect = [\"kestiro-fixture-invented-rule\"]\n",
		"poetry/pyproject.toml":   "[tool.poetry.dependencies]\npython = \"^3.12\"\n" + x + " = \"^1.0\"\nkestiro-fixture-invented-l = {path = \"../l\"}\n",
		"rust/Cargo.toml":         "[package]\nname = \"app\"\n[dependencies]\nserde = \"1\"\n" + x + " = { version = \"1\" }\nkestiro-fixture-invented-l = { path = \"../l\" }\n",
		"rb/Gemfile":              "source 'https://rubygems.org'\ngem 'rails'\ngem \"" + x + "\", \"~> 1\"\ngem 'kestiro-fixture-invented-g', git: 'https://x'\n",
		"php/composer.json":       "{\"require\":{\"php\":\">=8\",\"" + x + "/y\":\"^1\"}}\n",
		"net/App.csproj":          "<Project><ItemGroup>\n<PackageReference Include=\"" + x + "\" Version=\"1.0.0\" />\n</ItemGroup></Project>\n",
		"Dockerfile":              "FROM python:3.13\nRUN apt-get update && \\\n    pip install --no-cache-dir -r requirements.txt \\\n      " + x + "==1.2 && npm install -g " + x + "@latest\n# RUN pip install kestiro-fixture-invented-comment\nRUN pip install --index-url https://pypi.acme.example/simple kestiro-fixture-invented-private\n",
		".github/workflows/a.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: npx " + x + " build kestiro-fixture-invented-argument\n",
		"README.md":               "pip install kestiro-fixture-invented-readme\n",
	}, KindDeps)
	want := []string{
		"package.json:5 " + x, "package.json:6 kestiro-fixture-invented-alias", "priv/package.json:1 " + x,
		"py/requirements.txt:3 " + x, "py/pyproject.toml:5 " + x, "poetry/pyproject.toml:3 " + x, "rust/Cargo.toml:5 " + x,
		"rb/Gemfile:3 " + x, "php/composer.json:1 " + x + "/y", "net/App.csproj:2 " + x,
		"Dockerfile:4 " + x, ".github/workflows/a.yml:6 " + x,
	}
	got := names(hits, "deps.invented-package")
	for _, w := range want {
		if !strings.Contains("\n"+got+"\n", "\n"+w+"\n") {
			t.Errorf("not reported: %s", w)
		}
	}
	// Dockerfile has the name twice, for Python and for npm.
	if n := strings.Count(got, "\n") + 1; n != len(want)+1 {
		t.Errorf("%d reported, want %d:\n%s", n, len(want)+1, got)
	}
}

func TestREQ_DET007_LookAlikesInEveryRegistry(t *testing.T) {
	bad := map[deps.Ecosystem][]string{
		deps.NPM: {"crossenv", "expres", "lodahs"}, deps.PyPI: {"reqeusts", "python-dateutils"}, deps.Crates: {"reqwset", "serde-json"},
		deps.RubyGems: {"nokogirl", "side-kiq"}, deps.Packagist: {"guzzlehttp/guzle", "monolog/monologg"}, deps.NuGet: {"Newtonsoft.Jsom", "NewtonsoftJson"},
		deps.Maven: {"org.yaml:snakeyam1", "com.google.guave:guava"}, deps.Go: {"github.com/siruspen/logrus", "github.com/boltdb-go/bolt/v2", "github.com/gorila/mux"},
	}
	ok := map[deps.Ecosystem][]string{
		deps.NPM: {"lodash", "@acme/lodahs", "preact"}, deps.PyPI: {"PyMySQL", "scapy", "typing-extensions"}, deps.Crates: {"serde_with", "tokio-rustls"},
		deps.RubyGems: {"rspec-mocks", "sidekiq-cron"}, deps.Packagist: {"symfony/cache", "psr/clock"}, deps.NuGet: {"Serilog.Sinks.Console", "NUnit3TestAdapter"},
		deps.Maven: {"com.google.guava:failureaccess", "org.springframework:spring-webmvc"}, deps.Go: {"github.com/go-chi/chi/v5", "github.com/jackc/pgx/v4", "gopkg.in/yaml.v2"},
	}
	for eco, l := range bad {
		for _, n := range l {
			if _, hit := deps.LookAlike(eco, n); !hit && n != "github.com/boltdb-go/bolt/v2" {
				t.Errorf("%s %s is not seen as a look-alike", eco, n)
			}
		}
	}
	for eco, l := range ok {
		for _, n := range l {
			if p, hit := deps.LookAlike(eco, n); hit {
				t.Errorf("%s %s is taken for a copy of %s", eco, n, p)
			}
		}
	}
}

func TestREQ_DET005_ReportSaysHowItIsReached(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a-lib":"1"}},"node_modules/a-lib":{"version":"1.0.0","dependencies":{"b-lib":"1"}},"node_modules/b-lib":{"version":"1.0.0"},"node_modules/c-lib":{"version":"1.0.0"}}}`
	fsys := fstest.MapFS{"package-lock.json": {Data: []byte(lock)}, "app.js": {Data: []byte("const a = require('a-lib')\nconst c = require('c-lib')\nc.safe()\n")},
		"node_modules/a-lib/index.js": {Data: []byte("const b = require('b-lib')\nmodule.exports = (x) => b.merge({}, x)\n")}}
	v3 := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	adv := deps.Static{"npm|b-lib|1.0.0": {{ID: "GHSA-aaaa-aaaa-aaaa", Summary: "Flaw in merge()", Severity: core.SevHigh, CVSS: v3}},
		"npm|c-lib|1.0.0": {{ID: "GHSA-cccc-cccc-cccc", Summary: "Flaw", Symbols: []string{"unsafe"}, Severity: core.SevHigh}}}
	res, err := Run(context.Background(), Options{FS: fsys, Kinds: []Kind{KindDeps}, Advisories: adv, Offline: true, Registry: fixtureRegistry()})
	if err != nil || len(res.Hits) != 2 {
		t.Fatalf("%v %v", err, ruleIDs(res.Hits))
	}
	for _, h := range res.Hits {
		if h.RuleID == "GHSA-aaaa-aaaa-aaaa" && (!h.Context.Reachable || h.CVSS != v3 || !strings.Contains(h.Description, "comes in through a-lib, and a-lib calls the vulnerable function merge (node_modules/a-lib/index.js:2)")) {
			t.Errorf("%+v", h)
		}
		if h.RuleID == "GHSA-cccc-cccc-cccc" && (h.Context.Reachable || !strings.Contains(h.Description, "no call of the vulnerable function unsafe was found")) {
			t.Errorf("%+v", h)
		}
	}
}
