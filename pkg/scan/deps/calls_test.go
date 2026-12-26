// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

func indexOf(files map[string]string) *ImportIndex {
	var names []string
	for n := range files {
		names = append(names, n)
	}
	return BuildImportIndex(names, func(f string) ([]byte, error) {
		if b, ok := files[f]; ok {
			return []byte(b), nil
		}
		return nil, fs.ErrNotExist
	})
}

// TestREQ_DET005_FunctionReachability: in every language a call of the
// vulnerable function is found through the names the import gives, and code
// that uses the package without that function is told apart.
func TestREQ_DET005_FunctionReachability(t *testing.T) {
	cases := []struct {
		name string
		p    Package
		fns  []string
		file string
		hit  map[string]string // code -> line of the call
		miss []string          // imports the package, does not call it
		none []string          // does not import it
	}{
		{"javascript", Package{Ecosystem: NPM, Name: "lodash"}, []string{"template"}, "src/a.js", map[string]string{
			"const _ = require('lodash')\n\nexports.r = (s) => _.template(s)\n":                         "3",
			"import { template as t } from 'lodash'\nexport const r = (s) => t(s)\n":                    "2",
			"const { map, template } = require('lodash');\nlet x = template(y)\n":                       "2",
			"import * as lo from \"lodash\"\nconsole.log(lo.template(z))\n":                             "2",
			"const template = require('lodash/template')\n// template(\ntemplate(a)\n":                  "3",
			"const r = require('lodash').template(a)\n":                                                 "1",
			"const l = require(\"lodash\"), fs = require('fs')\nsources.map(l.template)\n":              "2",
			"import React from 'react'\nimport _, { map } from 'lodash'\nfoo(1, _\n  .template(a))\n":   "3",
			"var lodash_1 = __importDefault(require(\"lodash\"));\nlodash_1.default.template(input);\n": "2",
		}, []string{
			"const _ = require('lodash')\n_.map(a, b) // _.template(x)\n",
			"import { map } from 'lodash'\nconst template = (x) => x\ntemplate(1)\nmap(1)\n",
			"import { template } from './mine'\nimport _ from 'lodash'\ntemplate(1); _.map('_.template(')\n",
		}, []string{"const _ = require('underscore')\n_.template(x)\n", "// require('lodash')\n"}},
		{"javascript default export", Package{Ecosystem: NPM, Name: "serialize-javascript"}, []string{"serialize"}, "a.ts", map[string]string{
			"import serialize from 'serialize-javascript'\nres.send(serialize(state))\n": "2",
		}, nil, nil},
		{"javascript object", Package{Ecosystem: NPM, Name: "adm-zip"}, []string{"extractAllTo"}, "a.js", map[string]string{
			"const AdmZip = require('adm-zip')\nconst zip = new AdmZip(f)\nzip.extractAllTo(dir)\n": "3",
		}, []string{"const AdmZip = require('adm-zip')\nnew AdmZip(f).getEntries()\n"}, nil},
		{"python", Package{Ecosystem: PyPI, Name: "PyYAML"}, []string{"yaml.load", "full_load"}, "app/a.py", map[string]string{
			"import yaml\n\ndef r(x):\n    return yaml.load(x)\n":              "4",
			"import os, yaml as y\ny.load(x, Loader=y.Loader)\n":               "2",
			"from yaml import load as l\nl(x)\n":                               "2",
			"from yaml import (\n    dump,\n    full_load,\n)\nfull_load(x)\n": "5",
		}, []string{
			"import yaml\nyaml.safe_load(x)\n\"\"\"yaml.load(x)\"\"\"\n",
			"import yaml\nimport json\njson.load(f)\nyaml.dump(x)\n",
		}, []string{"import json\njson.load(f)\n"}},
		{"python object", Package{Ecosystem: PyPI, Name: "paramiko"}, []string{"SFTPClient.listdir_attr"}, "a.py", map[string]string{
			"import paramiko\nc = paramiko.SFTPClient(t)\nc.listdir_attr('.')\n": "3",
		}, []string{"import paramiko\nc = paramiko.SSHClient()\nc.connect('h')\n"}, nil},
		{"java", Package{Ecosystem: Maven, Name: "org.yaml:snakeyaml"}, []string{"Yaml.load"}, "src/A.java", map[string]string{
			"import org.yaml.snakeyaml.Yaml;\nclass A { Object r(String s) {\n  Yaml yaml = new Yaml();\n  return yaml.load(s); } }\n": "4",
			"import org.yaml.snakeyaml.*;\nclass A { Object r(Yaml y, String s) {\n return y.load(s); } }\n":                           "3",
		}, []string{"import org.yaml.snakeyaml.Yaml;\nclass A { String r(Object s) { Yaml y = new Yaml(); Properties p = null; p.load(s);\n return y.dump(s); } }\n"},
			[]string{"import com.acme.Yaml;\nclass A { Object r(Yaml y) { return y.load(1); } }\n"}},
		{"java shared group", Package{Ecosystem: Maven, Name: "org.apache.commons:commons-text"}, []string{"StringSubstitutor.replace"}, "A.java", map[string]string{
			"import org.apache.commons.text.StringSubstitutor;\nclass A { String r(String s) {\n var sub = StringSubstitutor.createInterpolator();\n return sub.replace(s); } }\n": "4",
		}, nil, []string{"import org.apache.commons.lang3.StringUtils;\nclass A { String r(String s) { return StringUtils.replace(s, \"a\", \"b\"); } }\n"}},
		{"kotlin static", Package{Ecosystem: Maven, Name: "commons-io:commons-io"}, []string{"FileNameUtils.normalize", "FilenameUtils.normalize"}, "A.kt", map[string]string{
			"import org.apache.commons.io.FilenameUtils\nfun r(s: String) =\n  FilenameUtils.normalize(s)\n": "3",
		}, []string{"import org.apache.commons.io.IOUtils\nfun r(s: String) = IOUtils.toString(s)\n"}, nil},
		{"csharp", Package{Ecosystem: NuGet, Name: "Newtonsoft.Json"}, []string{"JsonConvert.DeserializeObject"}, "A.cs", map[string]string{
			"using Newtonsoft.Json;\nclass A { object R(string s) {\n return JsonConvert.DeserializeObject<Item>(s); } }\n": "3",
		}, []string{"using Newtonsoft.Json;\nclass A { string R(object s) { return JsonConvert.SerializeObject(s); /* JsonConvert.DeserializeObject(s) */ } }\n"},
			[]string{"using System.Text.Json;\nclass A { object R(string s) { return JsonConvert.DeserializeObject(s); } }\n"}},
		{"php", Package{Ecosystem: Packagist, Name: "twig/twig", Namespaces: []string{`Twig\`}}, []string{"Environment::createTemplate"}, "a.php", map[string]string{
			"<?php\nuse Twig\\Environment;\n$env = new Environment($l);\n$env->createTemplate($_GET['t']);\n":                                   "4",
			"<?php\nuse Twig\\{Environment as E, Loader\\ArrayLoader};\nfunction r(E $e, $s) {\n  return $e->createTemplate($s)->render(); }\n": "4",
		}, []string{"<?php\nuse Twig\\Environment;\n$env = new Environment($l);\necho $env->render('a.twig');\n"},
			[]string{"<?php\n$x = new \\Acme\\Twig\\Environment();\n", "<?php\nuse Acme\\Environment;\n$env = new Environment(); $env->createTemplate('x');\n"}},
		{"php same vendor", Package{Ecosystem: Packagist, Name: "symfony/http-foundation", Namespaces: []string{`Symfony\Component\HttpFoundation\`}}, []string{"Request::createFromGlobals"}, "a.php", map[string]string{
			"<?php\nuse Symfony\\Component\\HttpFoundation\\Request;\n$r = Request::createFromGlobals();\n": "3",
		}, nil, []string{"<?php\nuse Symfony\\Component\\Yaml\\Yaml;\nYaml::parse($x);\n"}},
		{"php full name", Package{Ecosystem: Packagist, Name: "phpmailer/phpmailer"}, []string{"PHPMailer::mailSend"}, "a.php", map[string]string{
			"<?php\n$m = new \\PHPMailer\\PHPMailer\\PHPMailer();\n$m->mailSend('a', 'b');\n":        "3",
			"<?php\nfunction s(PHPMailer\\PHPMailer\\PHPMailer $m) {\n  $m->mailSend('a', 'b'); }\n": "3",
		}, []string{"<?php\n$m = new PHPMailer\\PHPMailer\\PHPMailer();\n$m->setFrom('a');\n"}, nil},
		{"java full name", Package{Ecosystem: Maven, Name: "org.apache.commons:commons-text"}, []string{"StringSubstitutor.replace"}, "A.java", map[string]string{
			"class A { String r(String s) {\n var sub = org.apache.commons.text.StringSubstitutor.createInterpolator();\n return sub.replace(s); } }\n": "3",
		}, nil, []string{"class A { String r(String s) { return org.apache.commons.lang3.StringUtils.replace(s, \"a\", \"b\"); } }\n"}},
		{"csharp full name", Package{Ecosystem: NuGet, Name: "Newtonsoft.Json"}, []string{"JsonConvert.DeserializeObject"}, "A.cs", map[string]string{
			"class A { object R(string s) {\n return Newtonsoft.Json.JsonConvert.DeserializeObject<Item>(s); } }\n":   "2",
			"class A { object R(string s) {\n return global::Newtonsoft.Json.JsonConvert.DeserializeObject(s); } }\n": "2",
		}, []string{"class A { string R(object s) { return Newtonsoft.Json.JsonConvert.SerializeObject(s); } }\n"},
			[]string{"class A { string R(object s) { return System.Text.Json.JsonSerializer.Serialize(s); } }\n"}},
		{"ruby", Package{Ecosystem: RubyGems, Name: "nokogiri"}, []string{"Nokogiri::XML::Schema.new", "Nokogiri::HTML4"}, "a.rb", map[string]string{
			"require 'nokogiri'\n\ndoc = Nokogiri::HTML4(params[:h])\n":            "3",
			"class A\n  def r(x) = Nokogiri::XML::Schema.new(File.read(x))\nend\n": "2",
		}, []string{"doc = Nokogiri::XML(x) # Nokogiri::HTML4(x)\n"}, []string{"puts 'Nokogiri::HTML4('\n"}},
		{"rust", Package{Ecosystem: Crates, Name: "smallvec"}, []string{"smallvec::SmallVec::insert_many"}, "src/a.rs", map[string]string{
			"use smallvec::SmallVec;\nfn f(i: I) {\n    let mut v: SmallVec<[u8; 4]> = SmallVec::new();\n    v.insert_many(0, i);\n}\n": "4",
			"fn f<'a>(v: &'a mut smallvec::SmallVec<[u8; 4]>, i: I) {\n    v.insert_many(0, i);\n}\n":                                   "2",
		}, []string{"use smallvec::SmallVec;\nfn f() { let mut v: SmallVec<[u8; 4]> = SmallVec::new(); v.push(1); }\n"}, []string{"fn f() { v.insert_many(0, i) }\n"}},
		{"rust path", Package{Ecosystem: Crates, Name: "time"}, []string{"time::now", "time::at"}, "src/a.rs", map[string]string{
			"fn f() -> T {\n    time::now()\n}\n": "2",
		}, []string{"use time::Duration;\nfn f() { Duration::seconds(1); }\n"}, []string{"use std::time::Instant;\nfn f() { std::time::Instant::now(); }\n"}},
		{"go", Package{Ecosystem: Go, Name: "golang.org/x/text"}, []string{"Parse"}, "a.go", map[string]string{
			"package a\n\nimport \"golang.org/x/text/language\"\n\nfunc f(s string) { language.Parse(s) }\n": "5",
		}, []string{"package a\n\nimport \"golang.org/x/text/language\"\n\nfunc f() { _ = language.English }\n"}, []string{"package a\n\nimport \"net/url\"\n\nfunc f(s string) { url.Parse(s) }\n"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for text, line := range c.hit {
				r := indexOf(map[string]string{c.file: text}).Reach(c.p, c.fns)
				if r.State != ReachCalled || r.Where != c.file+":"+line {
					t.Errorf("not found at line %s: %+v\n%s", line, r, text)
				}
			}
			for _, text := range c.miss {
				if r := indexOf(map[string]string{c.file: text}).Reach(c.p, c.fns); r.State != ReachNotCalled {
					t.Errorf("want imported but not called, got %+v\n%s", r, text)
				}
			}
			for _, text := range c.none {
				if r := indexOf(map[string]string{c.file: text}).Reach(c.p, c.fns); r.State != ReachNotImported {
					t.Errorf("want not imported, got %+v\n%s", r, text)
				}
			}
		})
	}
}

// TestREQ_DET005_FunctionsFromText uses the wording of published advisories.
func TestREQ_DET005_FunctionsFromText(t *testing.T) {
	cases := []struct {
		summary, details string
		strong, some     []string
	}{
		{"Command Injection in lodash", "`lodash` versions prior to 4.17.21 are vulnerable to Command Injection via the template function.", nil, nil},
		{"Django vulnerable to SQL injection via _connector keyword argument", "The methods `QuerySet.filter()`, `QuerySet.exclude()`, and `QuerySet.get()`, and the class `Q()`, are subject to SQL injection.", nil, []string{"QuerySet.filter", "QuerySet.exclude"}},
		{"adm-zip: Duplicate ZIP entry names: getEntry() and extractAllTo() resolve differently", "", []string{"getEntry", "extractAllTo"}, nil},
		{"Cipher.update_into can corrupt memory", "Previously, `Cipher.update_into` would accept Python objects which implement the buffer protocol.\n```python\n>>> outbuf = bytes(32)\n>>> modes.ECB()\n```", nil, []string{"Cipher.update_into"}},
		{"Flask is a lightweight framework", "This is an ordinary function. The default method is used. Call toString() or JSON.parse(x).", nil, nil},
	}
	for _, c := range cases {
		strong, all := NamedFunctions(c.summary, c.details)
		if !reflect.DeepEqual(strong, c.strong) {
			t.Errorf("%s: strong %q, want %q", c.summary, strong, c.strong)
		}
		for _, w := range c.some {
			if !reflect.DeepEqual(appendUnique(all, w), all) {
				t.Errorf("%s: %q not in %q", c.summary, w, all)
			}
		}
		for _, a := range all {
			if strings.Contains(a, "ECB") || strings.EqualFold(a, "ordinary") || strings.EqualFold(a, "tostring") {
				t.Errorf("%s: %q is not a function of the package", c.summary, a)
			}
		}
	}
	// A name from the body only raises: without a call the answer stays "imported".
	ix := indexOf(map[string]string{"a.py": "from django.db.models import QuerySet\nQuerySet().count()\n"})
	r := ix.ReachAdvisory(Package{Ecosystem: PyPI, Name: "django"}, Advisory{Summary: cases[1].summary, Details: cases[1].details})
	if r.State != ReachImported {
		t.Errorf("reach = %+v", r)
	}
}

// TestREQ_DET005_ReachedThroughAnotherPackage: the lockfile gives the way,
// the installed package's code gives the call.
func TestREQ_DET005_ReachedThroughAnotherPackage(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{"":{"dependencies":{"express":"4"}},
"node_modules/express":{"version":"4.17.0","dependencies":{"body-parser":"1","cookie":"0.4"}},
"node_modules/body-parser":{"version":"1.19.0","dependencies":{"qs":"6.7.0"}},
"node_modules/cookie":{"version":"0.4.0"},
"node_modules/qs":{"version":"6.7.0"}}}`
	fsys := fstest.MapFS{
		"package-lock.json": {Data: []byte(lock)},
		"node_modules/body-parser/lib/types/urlencoded.js":    {Data: []byte("var qs = require('qs')\n\nfunction p (body) { return qs.parse(body) }\n")},
		"node_modules/body-parser/test/x.js":                  {Data: []byte("require('qs').stringify(1)\n")},
		"node_modules/body-parser/node_modules/other/main.js": {Data: []byte("require('qs').stringify(1)\n")},
	}
	pkgs, notes := Discover(fsys, []string{"package-lock.json"})
	if len(notes) != 0 || len(pkgs) != 4 {
		t.Fatalf("%v %v", pkgs, notes)
	}
	ix := indexOf(map[string]string{"app.js": "const express = require('express')\n"})
	g, in := NewGraph(pkgs), &Installed{FS: fsys}
	var qs Package
	for _, p := range pkgs {
		if p.Name == "qs" {
			qs = p
		}
	}
	a := Advisory{Symbols: []string{"qs.parse"}}
	r := Through(ix.ReachAdvisory(qs, a), qs, a, ix, g, in)
	if r.State != ReachThrough || r.Where != "node_modules/body-parser/lib/types/urlencoded.js:3" || !reflect.DeepEqual(r.Chain, []string{"express", "body-parser", "qs"}) {
		t.Fatalf("reach = %+v", r)
	}
	a.Symbols = []string{"stringify"}
	if r = Through(ix.ReachAdvisory(qs, a), qs, a, ix, g, in); r.State != ReachNotImported || len(r.Chain) != 3 {
		t.Errorf("reach = %+v", r)
	}
	if r = Through(ix.ReachAdvisory(qs, a), qs, a, indexOf(map[string]string{"b.js": "require('left-pad')"}), g, in); len(r.Chain) != 0 {
		t.Errorf("a chain from code that uses none of it: %+v", r)
	}
}

func TestREQ_DET005_LockfileEdges(t *testing.T) {
	cases := []struct {
		file, text, pkg string
		want            []string
	}{
		{"yarn.lock", "\"a@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"x\"\n  dependencies:\n    b \"^2.0.0\"\n    \"@s/c\" \"^1\"\n\nb@^2.0.0:\n  version \"2.0.0\"\n", "a", []string{"b", "@s/c"}},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: x}\nsnapshots:\n  a@1.0.0:\n    dependencies:\n      b: 2.0.0\n", "a", []string{"b"}},
		{"poetry.lock", "[[package]]\nname = \"a\"\nversion = \"1.0\"\nfiles = [\n    {file = \"x\"},\n]\n\n[package.dependencies]\nb = \">=2\"\nc-d = {version = \"1\"}\n\n[package.extras]\ne = [\"f\"]\n", "a", []string{"b", "c-d"}},
		{"uv.lock", "[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\ndependencies = [\n    { name = \"b\" },\n    { name = \"c\", marker = \"x\" },\n]\n", "a", []string{"b", "c"}},
		{"Cargo.lock", "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\n \"b\",\n \"c 2.0.0\",\n]\n", "a", []string{"b", "c"}},
		{"composer.lock", `{"packages":[{"name":"v/a","version":"v1.0.0","require":{"php":">=8","v/b":"^2"},"autoload":{"psr-4":{"V\\A\\":"src"}}}]}`, "v/a", []string{"php", "v/b"}},
		{"Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    a (1.0.0)\n      b (>= 2)\n      c\n    b (2.0.0)\n\nDEPENDENCIES\n  a\n", "a", []string{"b", "c"}},
		{"packages.lock.json", `{"version":1,"dependencies":{"net8.0":{"A":{"type":"Direct","resolved":"1.0.0","dependencies":{"B":"2.0.0"}}}}}`, "A", []string{"B"}},
	}
	for _, c := range cases {
		pkgs, notes := Discover(fstest.MapFS{c.file: {Data: []byte(c.text)}}, []string{c.file})
		ok := false
		for _, p := range pkgs {
			if p.Name == c.pkg {
				ok = reflect.DeepEqual(p.Requires, c.want) && !p.Private
			}
		}
		if !ok {
			t.Errorf("%s: %+v %v", c.file, pkgs, notes)
		}
	}
	for file, text := range map[string]string{
		"package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/@acme/x":{"version":"1.0.0","resolved":"https://npm.acme.example/x.tgz"}}}`,
		"uv.lock":           "[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.acme.example/simple\" }\n",
		"Gemfile.lock":      "GEM\n  remote: https://gems.acme.example/\n  specs:\n    a (1.0.0)\n",
	} {
		pkgs, _ := Discover(fstest.MapFS{file: {Data: []byte(text)}}, []string{file})
		if len(pkgs) != 1 || !pkgs[0].Private {
			t.Errorf("%s: %+v is not marked as private", file, pkgs)
		}
	}
}
