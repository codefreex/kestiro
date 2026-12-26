// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
)

// withPackages are parsers that need a package from a public registry, each
// with one planted crash behind what that package reads.
var withPackages = map[string]seeded{
	"python": {EnginePython, map[string]string{
		"requirements.txt": "tomli==2.0.1\n",
		"conf.py":          "import tomli\n\n\ndef parse_conf(text: str):\n    d = tomli.loads(text)\n    if \"a\" in d:\n        return d[\"a\"].strip()\n    return None\n",
	}, "parse_conf", "fuzz/fuzz_parse_conf.py", "conf.py", 7, ""},
	"javascript": {EngineNode, map[string]string{
		"package.json": "{\"name\": \"conf\", \"version\": \"1.0.0\", \"type\": \"module\", \"dependencies\": {\"ini\": \"4.1.1\"}}\n",
		"src/conf.js":  "import { parse } from \"ini\";\n\nexport function parseConf(text) {\n  const d = parse(text);\n  return d.a === true ? d.b.length : 0;\n}\n",
	}, "parseConf", "fuzz/parseConf.fuzz.mjs", "src/conf.js", 5, "null-dereference"},
	"php": {EnginePHP, map[string]string{
		"composer.json": "{\"name\": \"example/conf\", \"require\": {\"erusev/parsedown\": \"1.7.4\"}, \"autoload\": {\"psr-4\": {\"Example\\\\\": \"src/\"}}}\n",
		"src/Page.php":  "<?php\n\nnamespace Example;\n\nfinal class Page\n{\n    public static function parse(string $text): int\n    {\n        $html = (new \\Parsedown())->text($text);\n        return str_contains($html, '<h1>') ? intdiv(1, substr_count($html, '<p>')) : 0;\n    }\n}\n",
	}, "Page::parse", "fuzz/parse.fuzz.php", "src/Page.php", 10, "division-by-zero"},
	"ruby": {EngineRuby, map[string]string{
		"Gemfile":     "source \"https://rubygems.org\"\ngem \"inifile\", \"3.0.0\"\n",
		"lib/conf.rb": "require \"inifile\"\n\nmodule Conf\n  def self.parse(text)\n    d = IniFile.new(content: text) rescue return\n    d.each_section { |s| return d[s][\"a\"].strip if s == \"x\" }\n    nil\n  end\nend\n",
	}, "Conf.parse", "fuzz/fuzz_parse.rb", "lib/conf.rb", 6, "null-dereference"},
	"rust": {EngineRust, map[string]string{
		"Cargo.toml": "[package]\nname = \"conf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nhex = \"0.4.3\"\n",
		"src/lib.rs": "pub fn parse_hex(text: &str) -> usize {\n    match hex::decode(text) {\n        Ok(b) if b.len() > 1 => b[b[0] as usize] as usize,\n        _ => 0,\n    }\n}\n",
	}, "parse_hex", "fuzz/fuzz_targets/parse_hex.rs", "src/lib.rs", 3, "index-out-of-range"},
	"csharp": {EngineCSharp, map[string]string{
		"Conf.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.3\" /></ItemGroup></Project>\n",
		"Conf.cs":     "using Newtonsoft.Json.Linq;\n\nnamespace Example;\n\npublic static class Conf\n{\n    public static int ParseList(string text)\n    {\n        JToken t;\n        try { t = JToken.Parse(text); } catch (Newtonsoft.Json.JsonReaderException) { return 0; }\n        return t is JArray a ? a[0].ToString().Length : 0;\n    }\n}\n",
	}, "Example.Conf.ParseList", "fuzz/FuzzParseList.cs", "Conf.cs", 11, "index-out-of-range"},
	"go": {EngineGo, map[string]string{
		"go.mod":       "module example.org/conf\n\ngo 1.24\n\nrequire github.com/pkg/errors v0.9.1\n",
		"go.sum":       "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\ngithub.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n",
		"conf.go":      "package conf\n\nimport \"github.com/pkg/errors\"\n\nfunc Parse(b []byte) (byte, error) {\n\tif len(b) < 2 || b[0] != 'K' {\n\t\treturn 0, errors.New(\"no marker\")\n\t}\n\treturn b[b[1]], nil\n}\n",
		"conf_test.go": "package conf\n\nimport \"testing\"\n\nfunc FuzzParse(f *testing.F) {\n\tf.Add([]byte(\"K\\x00\"))\n\tf.Fuzz(func(t *testing.T, b []byte) { Parse(b) })\n}\n",
	}, "", "conf_test.go:FuzzParse", "conf.go", 9, "index-out-of-range"},
}

// TestREQ_DET017_FuzzesWithPackages installs what a project depends on and
// then fuzzes with no network.
func TestREQ_DET017_FuzzesWithPackages(t *testing.T) {
	if os.Getenv("KESTIRO_TEST_DOCKER") != "1" || os.Getenv("KESTIRO_TEST_NETWORK") != "1" {
		t.Skip("set KESTIRO_TEST_DOCKER=1 and KESTIRO_TEST_NETWORK=1 to install packages and fuzz in real isolation")
	}
	d := sandbox.NewDocker(sandbox.DockerConfig{Prefix: os.Getenv("KESTIRO_TEST_DOCKER_PREFIX")})
	if err := d.Available(context.Background()); err != nil {
		t.Skip("Docker is not available: ", err)
	}
	for name, c := range withPackages {
		t.Run(name, func(t *testing.T) {
			root := writeProject(t, c.files)
			var target Target
			var err error
			if c.function == "" {
				target, err = FindTarget(root, c.saveAs)
			} else {
				target = starter(t, root, c)
			}
			if err != nil {
				t.Fatal(err)
			}
			sb := &verify.Sandbox{Home: t.TempDir(), Log: func(s string) { t.Log(s) }}
			r := &Runner{Sandboxes: []sandbox.Runner{d}, Log: func(s string) { t.Log(s) },
				Packages: func(ctx context.Context, r sandbox.Runner, root, file string) (*sandbox.Prepared, map[string]string, []string, error) {
					return sb.PackagesFor(ctx, r, root, file, false)
				}}
			res, err := r.Fuzz(context.Background(), Spec{Root: root, Target: target, Duration: 60 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: %d runs, coverage %d, notes %v", res.Image, res.Execs, res.Edges, res.Notes)
			if len(res.Crashes) != 1 || !res.Crashes[0].Reproduced() || c.kind != "" && res.Crashes[0].Kind != c.kind {
				for _, x := range res.Crashes {
					t.Logf("%s %s %+v\n%s", x.Kind, x.Title, x.Replays, x.Output)
				}
				t.Fatalf("%d crashes", len(res.Crashes))
			}
			if f := res.Crashes[0].Report.TopFrame(); f == nil || !strings.HasSuffix(f.File, c.file) || f.Line != c.line {
				t.Errorf("found at %+v, want %s:%d\n%s", f, c.file, c.line, res.Crashes[0].Output)
			}
		})
	}
}
