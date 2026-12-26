// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/binary/crash"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// seeded is a small parser with one planted crash behind a marker, a version
// check and a length, plus what a correct report of it says.
type seeded struct {
	engine   Engine
	files    map[string]string
	function string // the function the starter must be for
	saveAs   string
	file     string // where the crash is
	line     int
	kind     string
}

var seededParsers = map[string]seeded{
	"rust": {EngineRust, map[string]string{
		"Cargo.toml":    "[package]\nname = \"kv-record\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"src/lib.rs":    "pub mod record;\n",
		"src/record.rs": "pub struct Record {\n    pub kind: u8,\n}\n\nimpl Record {\n    pub fn parse(data: &[u8]) -> Option<Record> {\n        if data.len() < 6 || !data.starts_with(b\"KVR1\") {\n            return None;\n        }\n        let at = data[4] as usize;\n        if data[5] != 7 {\n            return None;\n        }\n        Some(Record { kind: data[at] })\n    }\n}\n",
	}, "Record::parse", "fuzz/fuzz_targets/parse.rs", "src/record.rs", 14, "index-out-of-range"},
	"rust memory": {EngineRust, map[string]string{
		"Cargo.toml":       "[package]\nname = \"rawkv\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"src/lib.rs":       "mod inner;\n",
		"src/inner/mod.rs": "pub fn decode_block(data: &[u8]) -> u32 {\n    if data.len() < 5 || &data[..3] != b\"BLK\" {\n        return 0;\n    }\n    let n = data[3] as usize;\n    let copy = data.to_vec().into_boxed_slice();\n    let mut sum = 0u32;\n    for i in 0..n {\n        sum = sum.wrapping_add(unsafe { *copy.as_ptr().add(i) } as u32);\n    }\n    sum\n}\n",
	}, "decode_block", "fuzz/fuzz_targets/decode_block.rs", "src/inner/mod.rs", 9, "heap-buffer-overflow"},
	"csharp": {EngineCSharp, map[string]string{
		"src/Kv/Kv.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework><Nullable>enable</Nullable></PropertyGroup></Project>\n",
		"src/Kv/Record.cs": "namespace Example.Kv;\n\npublic static class Record\n{\n    internal static int ParseHeader(string text)\n    {\n        if (!text.StartsWith(\"KVR1\")) throw new System.FormatException(\"no marker\");\n        var parts = text.Substring(4).Split(':');\n        if (parts[0] != \"v2\") return 0;\n        return parts[1].Length;\n    }\n}\n",
	}, "Example.Kv.Record.ParseHeader", "fuzz/FuzzParseHeader.cs", "src/Kv/Record.cs", 10, "index-out-of-range"},
	"csharp endless": {EngineCSharp, map[string]string{
		"Nest.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n",
		"Nest.cs":     "namespace Example;\n\npublic class Nest\n{\n    public static int Parse(byte[] data) => Depth(data, 0);\n\n    private static int Depth(byte[] data, int at)\n    {\n        if (at + 1 < data.Length && data[at] == '[' && data[at + 1] == '@') { return Depth(data, at) + 1; }\n        return at;\n    }\n}\n",
	}, "Example.Nest.Parse", "fuzz/FuzzParse.cs", "", 0, "stack-overflow"},
	"php": {EnginePHP, map[string]string{
		"composer.json":  "{\"name\": \"example/kv\", \"autoload\": {\"psr-4\": {\"Example\\\\\": \"src/\"}}}\n",
		"src/Header.php": "<?php\n\nnamespace Example;\n\nfinal class Header\n{\n    public function parse(string $text): int\n    {\n        if (!str_starts_with($text, 'KVR1')) {\n            throw new \\InvalidArgumentException('no marker');\n        }\n        $parts = explode(':', substr($text, 4));\n        if ($parts[0] !== 'v2') {\n            return 0;\n        }\n        return Size::of($parts[1] ?? null);\n    }\n}\n",
		"src/Size.php":   "<?php\n\nnamespace Example;\n\nfinal class Size\n{\n    public static function of(?string $n): int\n    {\n        return intdiv(100, (int) $n);\n    }\n}\n",
	}, "Header::parse", "fuzz/parse.fuzz.php", "src/Size.php", 9, "division-by-zero"},
	"ruby": {EngineRuby, map[string]string{
		"lib/kv/record.rb": "module Kv\n  class Broken < StandardError; end\n\n  class Record\n    def self.parse(text)\n      raise Broken, \"no marker\" unless text.start_with?(\"KVR1\")\n\n      name, value = text[4..].split(\"=\", 2)\n      return nil unless name == \"size\"\n\n      value.strip\n    end\n  end\nend\n",
	}, "Kv::Record.parse", "fuzz/fuzz_parse.rb", "lib/kv/record.rb", 11, "null-dereference"},
	"python": {EnginePython, map[string]string{
		"src/kv/__init__.py": "",
		"src/kv/record.py":   "class RecordError(Exception):\n    pass\n\n\ndef parse_record(data: bytes, strict=False):\n    if data[:4] != b\"KVR1\":\n        raise RecordError(\"no marker\")\n    kind = data[4:6]\n    if kind == b\"\\x07\\x01\":\n        return data[6 + data[6]]\n    return None\n",
	}, "parse_record", "fuzz/fuzz_parse_record.py", "src/kv/record.py", 10, "index-out-of-range"},
	"javascript": {EngineNode, map[string]string{
		"package.json":  "{\"name\": \"kv\", \"version\": \"1.0.0\"}\n",
		"lib/record.js": "function parseRecord(text) {\n  if (!text.startsWith(\"KVR1\")) throw new Error(\"no marker\");\n  const m = /^size=(\\d+)/.exec(text.slice(4));\n  if (text.length < 8) return null;\n  return m[1].length;\n}\n\nmodule.exports = { parseRecord };\n",
	}, "parseRecord", "fuzz/parseRecord.fuzz.cjs", "lib/record.js", 5, "null-dereference"},
	"typescript hang": {EngineNode, map[string]string{
		"package.json":   "{\"name\": \"kv\", \"version\": \"1.0.0\", \"type\": \"module\"}\n",
		"src/numbers.ts": "export function parseNumbers(text: string): number {\n  let at = 0;\n  let sum = 0;\n  while (at < text.length) {\n    if (text[at] === \"%\" && text[at + 1] === \"!\") continue;\n    sum += text.charCodeAt(at++);\n  }\n  return sum;\n}\n",
	}, "parseNumbers", "fuzz/parseNumbers.fuzz.mts", "", 0, "timeout"},
}

func writeProject(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for f, c := range files {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// starter saves the suggested harness and returns it as a target.
func starter(t *testing.T, root string, c seeded) Target {
	t.Helper()
	sug, err := Suggest(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(sug) != 1 || sug[0].Function != c.function || sug[0].SaveAs != c.saveAs || sug[0].Engine != c.engine {
		t.Fatalf("suggestions: %+v", sug)
	}
	p := filepath.Join(root, filepath.FromSlash(sug[0].SaveAs))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(sug[0].Harness), 0o644); err != nil {
		t.Fatal(err)
	}
	target, err := FindTarget(root, sug[0].SaveAs)
	if err != nil {
		t.Fatal(err)
	}
	if target.Engine != c.engine {
		t.Fatalf("target %+v", target)
	}
	if again, err := Suggest(root); err != nil || len(again) != 0 {
		t.Errorf("still suggested after it was saved: %v %+v", err, again)
	}
	return target
}

func TestREQ_DET017_StartersForEveryLanguage(t *testing.T) {
	for name, c := range seededParsers {
		t.Run(name, func(t *testing.T) {
			root := writeProject(t, c.files)
			target := starter(t, root, c)
			spec := Spec{Root: root, Target: target, Duration: 10 * time.Second}
			if err := Validate(&spec); err != nil || spec.Engine != c.engine {
				t.Fatalf("%v %s", err, spec.Engine)
			}
			cmds, err := plan(root, target, spec.Engine, spec.Duration, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if cmds.Image == "" || !strings.Contains(cmds.Fuzz, " 10") || len(cmds.Build) > 100<<10 {
				t.Errorf("commands: %s %q, build script %d bytes", cmds.Image, cmds.Fuzz, len(cmds.Build))
			}
			if c.engine == EngineCSharp && !strings.HasSuffix(cmds.Image, "sdk:8.0") {
				t.Errorf("%s does not fit a project for .NET 8", cmds.Image)
			}
			spec.Engine = EngineLibFuzzer
			if err := Validate(&spec); err == nil {
				t.Error("a C engine was accepted")
			}
		})
	}
}

// TestREQ_DET017_StartersReproduceSeededCrashes fuzzes every planted crash
// with nothing but the generated harness, in real isolation without network,
// and checks that all three replays crash in the same place.
func TestREQ_DET017_StartersReproduceSeededCrashes(t *testing.T) {
	if os.Getenv("KESTIRO_TEST_DOCKER") != "1" {
		t.Skip("set KESTIRO_TEST_DOCKER=1 to fuzz in a real Docker sandbox")
	}
	d := sandbox.NewDocker(sandbox.DockerConfig{Prefix: os.Getenv("KESTIRO_TEST_DOCKER_PREFIX")})
	if err := d.Available(context.Background()); err != nil {
		t.Skip("Docker is not available: ", err)
	}
	for name, c := range seededParsers {
		t.Run(name, func(t *testing.T) {
			root := writeProject(t, c.files)
			target := starter(t, root, c)
			e := newEnv(t, root)
			r := &Runner{Sandboxes: []sandbox.Runner{d}, Log: func(s string) { t.Log(s) }}
			res, err := r.Fuzz(context.Background(), Spec{Root: root, Target: target, Duration: 60 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: %d runs, coverage %d, notes %v", res.Image, res.Execs, res.Edges, res.Notes)
			if len(res.Crashes) != 1 {
				t.Fatalf("crashes: %d", len(res.Crashes))
			}
			got := res.Crashes[0]
			t.Logf("%s, input %q\n%s", got.Title, got.Input[:min(len(got.Input), 60)], got.Output)
			if !got.Reproduced() || got.Kind != c.kind {
				t.Fatalf("crash %s, replays %+v", got.Kind, got.Replays)
			}
			e.prove(t, root, res)
			if got.Label != core.LabelVerified {
				t.Errorf("label %s", got.Label)
			}
			f, err := e.st.Get(context.Background(), e.proj.ID, got.FindingUID)
			if err != nil {
				t.Fatal(err)
			}
			if c.file != "" && (f.Location.File != c.file || f.Location.StartLine != c.line) {
				t.Errorf("found at %s:%d, want %s:%d", f.Location.File, f.Location.StartLine, c.file, c.line)
			}
		})
	}
}

func TestREQ_DET017_CrashReports(t *testing.T) {
	for _, c := range []struct{ log, kind, cwe, top, summary string }{
		{"noise\nKESTIRO-CRASH NullReferenceException: Object reference not set\n  at Example.Kv.Record.Parse src/Record.cs:9\n  at FuzzParse.FuzzOneInput fuzz/FuzzParse.cs:16\nKESTIRO-CRASH-END\nstat::number_of_executed_units: 12\n",
			"null-dereference", "CWE-476", "Example.Kv.Record.Parse", "NullReferenceException: Object reference not set"},
		{"KESTIRO-CRASH NoMethodError: undefined method 'strip' for nil\n  at Kv::Record.parse lib/kv/record.rb:11\nKESTIRO-CRASH-END\n", "null-dereference", "CWE-476", "Kv::Record.parse", ""},
		{"KESTIRO-CRASH IniFile::Error: Could not parse line: x: y\n  at Kv.parse lib/kv.rb:5\nKESTIRO-CRASH-END\n", "unhandled-error", "CWE-248", "Kv.parse", "IniFile::Error: Could not parse line: x: y"},
		{"KESTIRO-CRASH TypeError: Cannot read properties of undefined (reading 'x')\n  at parse lib/a.js:3\nKESTIRO-CRASH-END\n", "null-dereference", "CWE-476", "parse", ""},
		{"KESTIRO-CRASH panic: attempt to add with overflow\n  at kv::sum::h0123456789abcdef src/lib.rs:4\nKESTIRO-CRASH-END\n", "integer-overflow", "CWE-190", "kv::sum", ""},
		{"KESTIRO-CRASH RecursionError: maximum recursion depth exceeded\n  at walk a.py:3\nKESTIRO-CRASH-END\n", "stack-overflow", "CWE-674", "walk", ""},
		{"KESTIRO-CRASH KeyError: 'size'\n  at read a.py:3\nKESTIRO-CRASH-END\n", "unhandled-error", "CWE-248", "read", ""},
		{"KESTIRO-CRASH Timeout: one input ran for more than 15 seconds\nKESTIRO-CRASH-END\n", "timeout", "CWE-835", "", ""},
		{"KESTIRO-CRASH FatalError: Allowed memory size of 536870912 bytes exhausted\n  at a.php a.php:3\nKESTIRO-CRASH-END\nKESTIRO-CRASH Signal: the program was stopped by signal 11\n", "out-of-memory", "CWE-400", "a.php", ""},
		{"Stack overflow.\nRepeat 26164 times:\n--------------------------------\n   at Example.Nest.Depth(Byte[], Int32)\n--------------------------------\n   at Example.Nest.Parse(Byte[])\n   at KestiroDriver.Main(System.String[])\nKESTIRO-CRASH Signal: the program was stopped by signal 6\nKESTIRO-CRASH-END\n", "stack-overflow", "CWE-674", "Example.Nest.Depth", "Stack overflow"},
		{strings.Repeat("   at Example.Nest.Depth(Byte[], Int32)\n", 90) + "   at Example.Nest.Parse(Byte[])\nKESTIRO-CRASH Signal: the program was stopped by signal 6\nKESTIRO-CRASH-END\n", "stack-overflow", "CWE-674", "Example.Nest.Depth", "Stack overflow"},
	} {
		r, ok := crash.Parse(c.log)
		if !ok || r.Kind != c.kind || r.CWE != c.cwe || c.summary != "" && r.Summary != c.summary {
			t.Errorf("%q: %v %+v", c.log[:40], ok, r)
			continue
		}
		top := ""
		if f := r.TopFrame(); f != nil {
			top = f.Function
		}
		if top != c.top {
			t.Errorf("%q: top frame %q, want %q", c.log[:40], top, c.top)
		}
	}
}

func TestREQ_DET017_DictionaryTakesConstants(t *testing.T) {
	root := writeProject(t, map[string]string{
		"a/parser.py":        "MAGIC = b\"KV\\x01\"\ndef parse(data):\n    return data == 0xCAFE\n",
		"b/other.py":         "X = 'unrelated words that are not used by the target at all, too long to keep'\n",
		"fuzz/fuzz_parse.py": "from a.parser import parse\ndef TestOneInput(data):\n    parse(data)\n",
	})
	target, err := FindTarget(root, "fuzz/fuzz_parse.py")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(dictionary(root, target)); got != "4b5601\ncafe\nfeca\n" {
		t.Errorf("dictionary %q", got)
	}
}
