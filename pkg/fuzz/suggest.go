// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// The names of functions that read raw input, as each language writes them.
const (
	snakeReader = `(?:parse|decode|read|load|loads|unpack|deserialize|unserialize|from_bytes|from_slice|from_string|tokenize|lex)(?:_\w+)?`
	camelReader = `(?:parse|decode|read|load|unpack|deserialize|unserialize|fromBytes|fromString|tokenize)(?:[A-Z]\w*)?`
	upperReader = `(?:Parse|Decode|Read|Load|Unpack|Deserialize|FromBytes|FromString|Tokenize)(?:[A-Z]\w*)?`
)

// notInput are parameters that name a place, not the input itself.
var notInput = regexp.MustCompile(`(?i)path|file|filename|^url$|^uri$|^dir|folder|^name$|^key$|^id$|host|address`)

const whyRaw = "It reads raw input, which is where malformed data causes crashes and hangs."

func lineOf(data []byte, off int) int { return strings.Count(string(data[:off]), "\n") + 1 }

// upTo is a relative path from dir to rel, both inside the project.
func upTo(dir, rel string) string {
	r, err := filepath.Rel(filepath.FromSlash(path.Clean(dir)), filepath.FromSlash(rel))
	if err != nil {
		return rel
	}
	return filepath.ToSlash(r)
}

func exists(root, rel string) bool {
	_, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
	return err == nil
}

// raised lists the errors a source file raises on purpose: a parser may
// answer bad input with them, so a starting harness lets them pass.
func raised(re *regexp.Regexp, data []byte, always ...string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if i := strings.LastIndexAny(n, ".:\\"); i >= 0 {
			n = n[i+1:]
		}
		if n != "" && !seen[n] && len(out) < 12 {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, n := range always {
		add(n)
	}
	for _, m := range re.FindAllSubmatch(data, -1) {
		add(string(m[1]))
	}
	return out
}

func quoted(names []string, sep string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = `"` + n + `"`
	}
	return strings.Join(out, sep)
}

// --- Rust ---

var (
	rsFn   = regexp.MustCompile(`(?m)^([ \t]*)pub (?:const )?fn (` + snakeReader + `|from_str)\s*(?:<[^>(]*>)?\(\s*(\w+)\s*:\s*(&\s*(?:'\w+\s+)?(?:\[u8\]|str)|String|Vec<u8>)\s*,?\s*\)`)
	rsImpl = regexp.MustCompile(`(?m)^impl(?:<[^>]*>)?\s+(\w+)(?:<[^>]*>)?\s*(?:where[^{]*)?\{`)
)

func suggestRust(root, rel string, data []byte, add func(int, Suggestion)) {
	at, _, lib := rustCrate(root, path.Dir(rel))
	if at == "" {
		return
	}
	inner, ok := strings.CutPrefix(upTo(at, rel), "src/")
	if !ok || strings.HasPrefix(inner, "bin/") {
		return
	}
	hasLib := exists(root, path.Join(at, "src/lib.rs"))
	mod := strings.TrimSuffix(strings.TrimSuffix(inner, ".rs"), "/mod")
	parts := strings.Split(mod, "/")
	if mod == "lib" || mod == "main" {
		parts = nil
	}
	for _, m := range rsFn.FindAllSubmatchIndex(data, -1) {
		fn, param, typ := string(data[m[4]:m[5]]), string(data[m[6]:m[7]]), string(data[m[8]:m[9]])
		if notInput.MatchString(param) {
			continue
		}
		call := fn
		if m[3] > m[2] { // inside an impl block
			owner := ""
			for _, im := range rsImpl.FindAllSubmatchIndex(data[:m[0]], -1) {
				owner = string(data[im[2]:im[3]])
			}
			if owner == "" {
				continue
			}
			call = owner + "::" + fn
		}
		saveAs := path.Join(at, "fuzz/fuzz_targets", strings.ToLower(fn)+".rs")
		use, full := "", ""
		if hasLib {
			full = rustPath(root, at, lib, parts, strings.SplitN(call, "::", 2)[0])
		}
		if full != "" {
			full += "::" + call
		} else { // not reachable from outside the crate: build the file into the target
			use = "\n#[path = \"" + upTo(path.Dir(saveAs), rel) + "\"]\nmod source;\n"
			full = "source::" + call
		}
		var body string
		switch {
		case typ == "String":
			body = "    if let Ok(text) = std::str::from_utf8(data) {\n        std::hint::black_box(" + full + "(text.to_string()));\n    }\n"
		case strings.HasSuffix(typ, "str"):
			body = "    if let Ok(text) = std::str::from_utf8(data) {\n        std::hint::black_box(" + full + "(text));\n    }\n"
		case typ == "Vec<u8>":
			body = "    std::hint::black_box(" + full + "(data.to_vec()));\n"
		default:
			body = "    std::hint::black_box(" + full + "(data));\n"
		}
		add(lineOf(data, m[4]), Suggestion{Engine: EngineRust, Function: call, Why: whyRaw, SaveAs: saveAs,
			Harness: "#![no_main]\n\nuse libfuzzer_sys::fuzz_target;\n" + use + "\n// Feeds random input to " + call + ". Also works with cargo fuzz, after cargo fuzz init.\nfuzz_target!(|data: &[u8]| {\n" + body + "});\n"})
	}
}

// rustPath is the public path to a module of a crate, or "" when it is
// private and nothing makes name public.
func rustPath(root, at, lib string, parts []string, name string) string {
	full, file := lib, path.Join(at, "src/lib.rs")
	for i, p := range parts {
		b := string(readFile(root, file))
		if !regexp.MustCompile(`(?m)^\s*pub mod ` + regexp.QuoteMeta(p) + `\b`).MatchString(b) {
			again := regexp.MustCompile(`(?m)^\s*pub use [\w:]*\b` + regexp.QuoteMeta(parts[len(parts)-1]) + `::(?:\*|[^;]*\b` + regexp.QuoteMeta(name) + `\b)`)
			if again.MatchString(b) {
				return full
			}
			return ""
		}
		full += "::" + p
		next := path.Join(at, "src", strings.Join(parts[:i+1], "/"))
		file = next + ".rs"
		if !exists(root, file) {
			file = next + "/mod.rs"
		}
	}
	return full
}

// --- C# ---

var (
	csType  = regexp.MustCompile(`(?m)^[ \t]*(?:(?:public|internal|static|sealed|partial|abstract|readonly|ref|file)\s+)*(class|struct|record(?:\s+struct)?)\s+(\w+)(<)?`)
	csSpace = regexp.MustCompile(`(?m)^\s*namespace\s+([\w.]+)`)
	csFn    = regexp.MustCompile(`(?m)^[ \t]*(?:public|internal)\s+static\s+(?:async\s+)?[\w<>\[\],.?() ]+?\s+(` + upperReader + `)\s*\(\s*(?:this\s+)?(byte\[\]|string|ReadOnlySpan<byte>|ReadOnlySpan<char>|ReadOnlyMemory<byte>|Stream|TextReader)\??\s+(\w+)\s*(?:,[^)]*=[^)]*)?\)`)
	csThrow = regexp.MustCompile(`throw new ([\w.]+)\s*\(`)
	csBugs  = map[string]bool{"NullReferenceException": true, "IndexOutOfRangeException": true, "InvalidCastException": true, "Exception": true}
	csArgs  = map[string]string{"byte[]": "data", "ReadOnlySpan<byte>": "data", "ReadOnlyMemory<byte>": "data", "string": "Encoding.UTF8.GetString(data)",
		"ReadOnlySpan<char>": "Encoding.UTF8.GetString(data)", "Stream": "new MemoryStream(data)", "TextReader": "new StringReader(Encoding.UTF8.GetString(data))"}
)

func suggestCSharp(root, rel string, data []byte, add func(int, Suggestion)) {
	if strings.Contains(strings.ToLower(rel), "test") {
		return
	}
	at, _ := moduleRoot(root, path.Dir(rel), csharpProject)
	for _, m := range csFn.FindAllSubmatchIndex(data, -1) {
		fn, typ, param := string(data[m[2]:m[3]]), string(data[m[4]:m[5]]), string(data[m[6]:m[7]])
		if notInput.MatchString(param) {
			continue
		}
		owner := ""
		for _, c := range csType.FindAllSubmatchIndex(data[:m[0]], -1) {
			owner = string(data[c[4]:c[5]])
			if c[6] >= 0 { // a generic type needs a choice only a person can make
				owner = ""
			}
		}
		if owner == "" {
			continue
		}
		if n := csSpace.FindSubmatch(data[:m[0]]); n != nil {
			owner = string(n[1]) + "." + owner
		}
		var pass []string
		for _, n := range raised(csThrow, data, "FormatException", "ArgumentException", "OverflowException", "InvalidDataException", "DecoderFallbackException") {
			if !csBugs[n] {
				pass = append(pass, n)
			}
		}
		note := ""
		if at == "." {
			note = "// Leave it out of the released build: <Compile Remove=\"fuzz/**\" /> in the project file.\n"
		}
		add(lineOf(data, m[2]), Suggestion{Engine: EngineCSharp, Function: owner + "." + fn, Why: whyRaw, SaveAs: "fuzz/Fuzz" + fn + ".cs",
			Harness: fmt.Sprintf(`using System;
using System.IO;
using System.Linq;
using System.Text;

// Feeds random input to %s.%s.
%spublic static class Fuzz%s
{
    // The normal answers to bad input. Anything else is reported.
    private static readonly string[] Expected = { %s };

    public static void FuzzOneInput(byte[] data)
    {
        try { %s.%s(%s); }
        catch (Exception e) when (Expected.Contains(e.GetType().Name)) { }
    }
}
`, owner, fn, note, fn, quoted(pass, ", "), owner, fn, csArgs[typ])})
	}
}

// --- PHP ---

var (
	phpFn    = regexp.MustCompile(`(?mi)^([ \t]*)((?:(?:final|public|static)\s+)*)function\s+&?(` + snakeReader + `|` + camelReader + `)\s*\(\s*(\??string\s+)?\$(\w+)\s*(?:=[^,)]*)?(?:,[^)]*=[^)]*)?\)`)
	phpNS    = regexp.MustCompile(`(?m)^\s*namespace\s+([\w\\]+)\s*[;{]`)
	phpClass = regexp.MustCompile(`(?m)^\s*(?:(?:final|readonly)\s+)*(abstract\s+)?class\s+(\w+)`)
	phpCtor  = regexp.MustCompile(`(?i)function\s+__construct\s*\(([^)]*)\)`)
)

func suggestPHP(root, rel string, data []byte, add func(int, Suggestion)) {
	low := strings.ToLower(rel)
	if strings.Contains(low, "test") || strings.HasSuffix(low, ".blade.php") {
		return
	}
	ns := ""
	if n := phpNS.FindSubmatch(data); n != nil {
		ns = `\` + string(n[1])
	}
	for _, m := range phpFn.FindAllSubmatchIndex(data, -1) {
		fn, param := string(data[m[6]:m[7]]), string(data[m[10]:m[11]])
		if notInput.MatchString(param) {
			continue
		}
		name, call := fn, ns+`\`+fn
		if m[3] > m[2] { // a method
			cl := phpClass.FindAllSubmatchIndex(data[:m[0]], -1)
			if len(cl) == 0 || cl[len(cl)-1][2] >= 0 {
				continue
			}
			last := cl[len(cl)-1]
			owner := string(data[last[4]:last[5]])
			name = owner + "::" + fn
			if strings.Contains(strings.ToLower(string(data[m[4]:m[5]])), "static") {
				call = ns + `\` + owner + "::" + fn
			} else if phpNeedsArguments(data[last[0]:]) {
				continue
			} else {
				call = "(new " + ns + `\` + owner + "())->" + fn
			}
		}
		auto := ""
		if exists(root, "composer.json") {
			auto = "if (is_file(__DIR__ . '/../vendor/autoload.php')) {\n    require_once __DIR__ . '/../vendor/autoload.php';\n}\n"
		}
		add(lineOf(data, m[6]), Suggestion{Engine: EnginePHP, Function: name, Why: whyRaw, SaveAs: "fuzz/" + strings.ToLower(fn) + ".fuzz.php",
			Harness: "<?php\n\n" + auto + "require_once __DIR__ . '/../" + rel + "';\n\n// Feeds random input to " + name + ". Also works with PHP-Fuzzer.\n/** @var object $config */\n$config->setTarget(function (string $input): void {\n    try {\n        " +
				call + "($input);\n    } catch (\\Exception $e) {\n        // A normal answer to bad input. PHP errors (\\Error) are reported.\n    }\n});\n"})
	}
}

// phpNeedsArguments reports whether a class cannot be made without knowing
// what to pass to its constructor.
func phpNeedsArguments(class []byte) bool {
	c := phpCtor.FindSubmatch(class)
	if c == nil {
		return false
	}
	for _, p := range strings.Split(string(c[1]), ",") {
		if strings.TrimSpace(p) != "" && !strings.Contains(p, "=") {
			return true
		}
	}
	return false
}

// --- Ruby ---

var (
	rbFn    = regexp.MustCompile(`(?m)^([ \t]*)def (self\.)?(` + snakeReader + `[!?]?)\s*\(\s*(\w+)\s*(?:,\s*\w+\s*(?:=|:\s*[^,)\s])[^)]*)?\)`)
	rbBlock = regexp.MustCompile(`(?m)^([ \t]*)(module|class)\s+([\w:]+)`)
	rbRaise = regexp.MustCompile(`\braise\s*\(?\s*([A-Z][\w:]*)`)
	rbCtor  = regexp.MustCompile(`(?m)^[ \t]*def initialize\s*\(\s*\w+\s*[,)]`)
)

func suggestRuby(_, rel string, data []byte, add func(int, Suggestion)) {
	if in := "/" + rel; strings.Contains(in, "/spec/") || strings.Contains(in, "/test/") {
		return
	}
	for _, m := range rbFn.FindAllSubmatchIndex(data, -1) {
		fn, param := string(data[m[6]:m[7]]), string(data[m[8]:m[9]])
		if notInput.MatchString(param) {
			continue
		}
		depth, before := m[3]-m[2], string(data[:m[0]])
		var names []string
		var depths []int
		kind := ""
		for _, b := range rbBlock.FindAllStringSubmatchIndex(before, -1) {
			d := b[3] - b[2]
			for len(depths) > 0 && depths[len(depths)-1] >= d {
				names, depths = names[:len(names)-1], depths[:len(depths)-1]
			}
			if d < depth {
				names, depths, kind = append(names, before[b[6]:b[7]]), append(depths, d), before[b[4]:b[5]]
			}
		}
		owner := strings.Join(names, "::")
		name, call := fn, fn
		switch {
		case owner == "":
		case m[4] >= 0 || strings.Contains(before, "module_function") || strings.Contains(before, "class << self"):
			call = owner + "." + fn
			name = call
		case kind == "class" && !rbCtor.Match(data):
			call, name = owner+".new."+fn, owner+"#"+fn
		default:
			continue
		}
		add(lineOf(data, m[6]), Suggestion{Engine: EngineRuby, Function: name, Why: whyRaw, SaveAs: "fuzz/fuzz_" + strings.TrimRight(fn, "!?") + ".rb",
			Harness: fmt.Sprintf(`# frozen_string_literal: true

require_relative "../%s"

# The normal answers to bad input. Anything else is reported.
EXPECTED = %%w[%s].freeze

# Feeds random input to %s.
def fuzz_one_input(data)
  %s(data.force_encoding("UTF-8").scrub("?"))
rescue StandardError => e
  raise unless e.class.ancestors.any? { |c| EXPECTED.include?(c.name.to_s.split("::").last) }
end
`, strings.TrimSuffix(rel, ".rb"), strings.Join(raised(rbRaise, data, "ArgumentError", "EncodingError"), " "), name, call)})
	}
}

// --- Python ---

var (
	pyFn    = regexp.MustCompile(`(?m)^([ \t]*)def (` + snakeReader + `)\(\s*(?:(self|cls),\s*)?(\w+)\s*(?::\s*([^,)=]+?))?\s*(?:=[^,)]*)?((?:,[^)]*)?)\)\s*(?:->[^:]+)?:`)
	pyClass = regexp.MustCompile(`(?m)^class (\w+)`)
	pyRaise = regexp.MustCompile(`\braise\s+([A-Za-z_][\w.]*)`)
	pyText  = regexp.MustCompile(`(?i)text|string|line|str|^s$|markup|html|source|expr|query`)
)

func suggestPython(_, rel string, data []byte, add func(int, Suggestion)) {
	base := path.Base(rel)
	if strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py") || base == "setup.py" || strings.Contains("/"+rel, "/tests/") {
		return
	}
	mod := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(rel, "src/"), ".py"), "/__init__")
	for _, p := range strings.Split(mod, "/") {
		if identRe.FindString(p) != p {
			return
		}
	}
	mod = strings.ReplaceAll(mod, "/", ".")
	for _, m := range pyFn.FindAllSubmatchIndex(data, -1) {
		fn, param, more := string(data[m[4]:m[5]]), string(data[m[8]:m[9]]), string(data[m[12]:m[13]])
		if notInput.MatchString(param) || pyNeedsMore(more) {
			continue
		}
		hint := ""
		if m[10] >= 0 {
			hint = string(data[m[10]:m[11]])
		}
		name := fn
		if m[3] > m[2] { // a method: only those that need no object
			before := string(data[max(0, m[0]-80):m[0]])
			cl := pyClass.FindAllSubmatch(data[:m[0]], -1)
			if len(cl) == 0 || !strings.Contains(before, "@staticmethod\n") && !strings.Contains(before, "@classmethod\n") {
				continue
			}
			name = string(cl[len(cl)-1][1]) + "." + fn
		}
		arg := "data"
		switch {
		case strings.Contains(hint, "bytes") || strings.Contains(hint, "Buffer"):
		case strings.Contains(hint, "str") || hint == "" && pyText.MatchString(param):
			arg = `data.decode("utf-8", "replace")`
		case hint != "" && !strings.Contains(hint, "Any"):
			continue
		}
		add(lineOf(data, m[4]), Suggestion{Engine: EnginePython, Function: name, Why: whyRaw, SaveAs: "fuzz/fuzz_" + fn + ".py",
			Harness: fmt.Sprintf(`import sys

import atheris

with atheris.instrument_imports():
    from %s import %s

# The normal answers to bad input. Anything else is reported.
EXPECTED = {%s}


def TestOneInput(data):
    """Feeds random input to %s."""
    try:
        %s(%s)
    except Exception as e:
        if not any(c.__name__ in EXPECTED for c in type(e).__mro__):
            raise


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
`, mod, strings.SplitN(name, ".", 2)[0], quoted(raised(pyRaise, data, "ValueError"), ", "), name, name, arg)})
	}
}

// pyNeedsMore reports whether the parameters after the first one include one
// that must be given.
func pyNeedsMore(more string) bool {
	for _, p := range strings.Split(strings.TrimPrefix(more, ","), ",") {
		p = strings.TrimSpace(p)
		if p == "" || strings.Contains(p, "=") || strings.HasPrefix(p, "*") || p == "/" || strings.HasSuffix(p, "]") {
			continue
		}
		return true
	}
	return false
}

// --- JavaScript and TypeScript ---

var (
	jsFn    = regexp.MustCompile(`(?m)^(export\s+(?:default\s+)?)?(?:async\s+)?function\s+(` + camelReader + `)\s*\(\s*(\w+)\s*(?::\s*([^,)=]+?))?\s*(?:=[^,)]*)?((?:,[^)]*)?)\)`)
	jsBytes = regexp.MustCompile(`(?i)buf|bytes|data|chunk|view|array`)
)

const jsBugs = `e instanceof TypeError || e instanceof RangeError || e instanceof ReferenceError`

func suggestJS(_, rel string, data []byte, add func(int, Suggestion)) {
	low := strings.ToLower(rel)
	if strings.Contains(low, "test") || strings.Contains(low, "spec.") || strings.HasSuffix(low, ".d.ts") || strings.HasSuffix(low, ".min.js") {
		return
	}
	src, ext := string(data), path.Ext(rel)
	for _, m := range jsFn.FindAllSubmatchIndex(data, -1) {
		fn, param := string(data[m[4]:m[5]]), string(data[m[6]:m[7]])
		if notInput.MatchString(param) || jsNeedsMore(string(data[m[10]:m[11]]), ext) {
			continue
		}
		q := regexp.QuoteMeta(fn)
		named, whole := true, false
		esm := m[2] >= 0
		switch {
		case esm:
			named = !strings.Contains(string(data[m[2]:m[3]]), "default")
		case regexp.MustCompile(`export\s*\{[^}]*\b` + q + `\b`).MatchString(src):
			esm = true
		case regexp.MustCompile(`module\.exports\s*=\s*` + q + `\b`).MatchString(src):
			whole = true
		case !regexp.MustCompile(`exports\.` + q + `\s*=|module\.exports\s*=\s*\{[^}]*\b` + q + `\b`).MatchString(src):
			continue // not exported
		}
		typ := ""
		if m[8] >= 0 {
			typ = string(data[m[8]:m[9]])
		}
		arg := "data.toString()"
		switch {
		case strings.Contains(typ, "Buffer") || strings.Contains(typ, "Uint8Array") || typ == "" && jsBytes.MatchString(param):
			arg = "data"
		case typ != "" && !strings.Contains(typ, "string") && !strings.Contains(typ, "any") && !strings.Contains(typ, "unknown"):
			continue
		}
		from, out := upTo("fuzz", rel), ".mjs"
		imp, head, end := "import { "+fn+" } from \""+from+"\";\n", "export function fuzz(data) {\n", "}\n"
		if !named {
			imp = "import " + fn + " from \"" + from + "\";\n"
		}
		switch {
		case ext == ".ts" || ext == ".mts":
			out, head = ".mts", "export function fuzz(data: Buffer) {\n"
		case !esm:
			out, head, end = ".cjs", "exports.fuzz = function (data) {\n", "};\n"
			imp = "const { " + fn + " } = require(\"" + from + "\");\n"
			if whole {
				imp = "const " + fn + " = require(\"" + from + "\");\n"
			}
		}
		add(lineOf(data, m[4]), Suggestion{Engine: EngineNode, Function: fn, Why: whyRaw, SaveAs: "fuzz/" + fn + ".fuzz" + out,
			Harness: imp + "\n// Feeds random input to " + fn + ". Also works with Jazzer.js.\n" + head + "  try {\n    " + fn + "(" + arg +
				");\n  } catch (e) {\n    // Other errors are a normal answer to bad input.\n    if (" + jsBugs + ") throw e;\n  }\n" + end})
	}
}

// jsNeedsMore reports whether a parameter after the first must be given.
// Without types nobody can tell, so only TypeScript says yes.
func jsNeedsMore(more, ext string) bool {
	if ext != ".ts" && ext != ".mts" {
		return false
	}
	for _, p := range strings.Split(strings.TrimPrefix(more, ","), ",") {
		if p = strings.TrimSpace(p); p != "" && !strings.Contains(p, "=") && !strings.Contains(p, "?:") && !strings.HasPrefix(p, "...") {
			return true
		}
	}
	return false
}
