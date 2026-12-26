// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// C and C++ targets (DET-017): starters that compile without help, and the
// build of a folder that holds both languages.

var headerExts = map[string]bool{".h": true, ".hh": true, ".hpp": true, ".hxx": true}

const parserWords = `(?:[Pp]arse|[Dd]ecode|[Rr]ead|[Ll]oad|[Uu]npack|[Dd]eserialize)`

var (
	cppFunc   = regexp.MustCompile(`^((?:[A-Za-z_][\w:<>,]*[\s&*]+)+)((?:[A-Za-z_]\w*::)*)(` + parserWords + `\w*|\w+_` + strings.ToLower(parserWords) + `\w*)\s*\(([^()]*)\)\s*(?:noexcept)?$`)
	cppBytes  = regexp.MustCompile(`^(const\s+)?((?:std::)?(?:uint8_t|byte)|unsigned char|char|void)\s*(?:const\s*)?\*\s*\w+\s*,\s*(?:const\s+)?((?:std::)?size_t|int|unsigned|unsigned int|(?:std::)?uint32_t)\s+\w+$`)
	cppText   = regexp.MustCompile(`^(?:const\s+)?std::(string|string_view)\s*(?:const\s*)?&?\s*\w+$`)
	cppVector = regexp.MustCompile(`^(?:const\s+)?std::vector<\s*((?:std::)?(?:uint8_t|byte)|unsigned char|char)\s*>\s*&?\s*\w+$`)
	cppSpan   = regexp.MustCompile(`^(?:const\s+)?std::span<\s*(const\s+)?((?:std::)?(?:uint8_t|byte)|unsigned char|char)\s*>\s*&?\s*\w+$`)
	cppSpace  = regexp.MustCompile(`^(?:inline\s+)?namespace\b\s*([\w:]*)$`)
	cppNeeds  = map[string]string{"string": "string", "string_view": "string_view"}
	cxxStd    = regexp.MustCompile(`(?i)CMAKE_CXX_STANDARD\s+(\d\d)\b|-std=(?:c|gnu)\+\+(\d\w)`)
)

// cppHead is what stands before an opening brace, with the namespaces around
// it. Inside a class or function it is not reported.
type cppHead struct {
	text  string
	space string
	c     bool // inside extern "C"
	line  int
}

func cppHeads(src string) []cppHead {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	var out []cppHead
	type scope struct {
		name string
		open bool // a namespace or extern "C": what is inside can be called
		c    bool
	}
	var stack []scope
	var buf strings.Builder
	line, start := 1, 0
	reset := func() { buf.Reset(); start = 0 }
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\n':
			line++
			buf.WriteByte(' ')
		case strings.HasPrefix(src[i:], "//"):
			for i+1 < len(src) && src[i+1] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return out
			}
			line += strings.Count(src[i:i+2+end], "\n")
			i += end + 3
		case c == '#' && strings.TrimSpace(src[strings.LastIndexByte(src[:i], '\n')+1:i]) == "":
			for i+1 < len(src) && (src[i+1] != '\n' || src[i] == '\\') {
				if i++; src[i] == '\n' {
					line++
				}
			}
		case strings.HasPrefix(src[i:], `R"`):
			open := strings.IndexByte(src[i:], '(')
			if open < 0 || open > 20 {
				continue
			}
			end := strings.Index(src[i:], ")"+src[i+2:i+open]+`"`)
			if end < 0 {
				return out
			}
			line += strings.Count(src[i:i+end], "\n")
			i += end + open - 1
		case c == '"' || c == '\'' && (i == 0 || !isWordByte(src[i-1])):
			from := i
			for i++; i < len(src) && src[i] != c && src[i] != '\n'; i++ {
				if src[i] == '\\' {
					i++
				}
			}
			if i < len(src) && src[i] == '\n' {
				line++
			}
			buf.WriteString(src[from:min(i+1, len(src))])
		case c == ';':
			reset()
		case c == '{':
			head := strings.Join(strings.Fields(buf.String()), " ")
			callable, inC := true, false
			var names []string
			for _, s := range stack {
				callable, inC = callable && s.open, inC || s.c
				if s.name != "" {
					names = append(names, s.name)
				}
			}
			next := scope{}
			if m := cppSpace.FindStringSubmatch(head); m != nil {
				next = scope{name: m[1], open: m[1] != ""}
			} else if strings.HasPrefix(head, `extern "C"`) && !strings.Contains(head, "(") {
				next.open, next.c = true, true
			} else if callable && head != "" {
				out = append(out, cppHead{text: head, space: strings.Join(names, "::"), c: inC, line: start})
			}
			stack = append(stack, next)
			reset()
		case c == '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			reset()
		default:
			if start == 0 && c > ' ' {
				start = line
			}
			buf.WriteByte(c)
		}
	}
	return out
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// cppSuggestions are the starters for the parser functions of a C++ file.
func cppSuggestions(root, rel string, data []byte) []Suggestion {
	var out []Suggestion
	for _, h := range cppHeads(string(data)) {
		m := cppFunc.FindStringSubmatch(h.text)
		if m == nil || strings.HasPrefix(m[1], "static ") || strings.Contains(m[1], "operator") || strings.HasPrefix(m[1], "return ") {
			continue
		}
		fn, args := m[3], strings.TrimSpace(m[4])
		needs := map[string]bool{"cstddef": true, "cstdint": true, "exception": true}
		setup, call := "", ""
		switch {
		case cppBytes.MatchString(args):
			a := cppBytes.FindStringSubmatch(args)
			if a[1] != "" {
				call = "(const " + a[2] + " *)data, size"
			} else { // the function may write to it
				needs["vector"] = true
				setup, call = "\t\tstd::vector<uint8_t> copy(data, data + size);\n", "("+a[2]+" *)copy.data(), size"
			}
		case cppText.MatchString(args):
			k := cppText.FindStringSubmatch(args)[1]
			needs[cppNeeds[k]] = true
			setup, call = "\t\tstd::"+k+" text((const char *)data, size);\n", "text"
		case cppVector.MatchString(args):
			el := cppVector.FindStringSubmatch(args)[1]
			needs["vector"] = true
			setup, call = "\t\tstd::vector<"+el+"> bytes((const "+el+" *)data, (const "+el+" *)data + size);\n", "bytes"
		case cppSpan.MatchString(args):
			a := cppSpan.FindStringSubmatch(args)
			needs["span"], needs["vector"] = true, true
			setup = "\t\tstd::vector<" + a[2] + "> bytes((const " + a[2] + " *)data, (const " + a[2] + " *)data + size);\n"
			call = "std::span<" + a[1] + a[2] + ">(bytes)"
		default:
			continue
		}
		name := fn
		// "kv::parse(...)" written outside of the namespace: kv may be a class
		// with a method that needs an object, unless it is a namespace.
		if q := strings.TrimSuffix(m[2], "::"); q != "" {
			if !isNamespace(root, rel, q) {
				continue
			}
			name = q + "::" + fn
		}
		if h.space != "" {
			name = h.space + "::" + name
		}
		inc := headerFor(root, rel, fn)
		var b strings.Builder
		for _, n := range []string{"cstddef", "cstdint", "exception", "span", "string", "string_view", "vector"} {
			if needs[n] {
				b.WriteString("#include <" + n + ">\n")
			}
		}
		if inc != "" {
			b.WriteString("#include \"" + inc + "\"\n")
		} else {
			space := strings.TrimSuffix(strings.TrimSuffix(name, fn), "::")
			decl := strings.TrimPrefix(m[1], "inline ") + fn + "(" + args + ");"
			if space != "" && !h.c {
				decl = "namespace " + space + " { " + decl + " }"
			}
			if h.c {
				decl = `extern "C" ` + decl
			}
			fmt.Fprintf(&b, "\n// Declared in %s. Adjust it if the function needs more set-up.\n%s\n", rel, decl)
		}
		fmt.Fprintf(&b, `
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	try {
%s		(void)%s(%s);
	} catch (const std::exception &) {
		// An error that the function reports itself is not a crash.
	}
	return 0;
}
`, setup, name, call)
		out = append(out, Suggestion{Engine: EngineLibFuzzer, Path: rel, Line: h.line, Function: fn, Harness: b.String(),
			Why:    "It reads raw input, which is where malformed data causes memory errors.",
			SaveAs: filepath.ToSlash(filepath.Join(dirOf(rel), "fuzz_"+fn+".cc"))})
	}
	return out
}

// headerFor finds the header that declares a function, as the harness beside
// the source file includes it, or "".
func headerFor(root, rel, fn string) string {
	call := regexp.MustCompile(`\b` + regexp.QuoteMeta(fn) + `\s*\(`)
	base := strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel))
	best, score := "", 0
	_ = walk(root, func(h string, data []byte) {
		if !headerExts[strings.ToLower(filepath.Ext(h))] || !call.Match(data) {
			return
		}
		s := 100 - strings.Count(h, "/")
		if dirOf(h) == dirOf(rel) {
			s += 200
		}
		if strings.TrimSuffix(filepath.Base(h), filepath.Ext(h)) == base {
			s += 400
		}
		if s > score {
			best, score = h, s
		}
	})
	if best == "" {
		return ""
	}
	p, err := filepath.Rel(filepath.FromSlash(dirOf(rel)), filepath.FromSlash(best))
	if err != nil {
		return ""
	}
	return filepath.ToSlash(p)
}

func isNamespace(root, rel, name string) bool {
	re := regexp.MustCompile(`\bnamespace\s+` + regexp.QuoteMeta(name) + `\s*\{`)
	found := false
	_ = walk(root, func(h string, data []byte) {
		if ext := strings.ToLower(filepath.Ext(h)); !found && (headerExts[ext] || cExts[ext]) {
			found = re.Match(data)
		}
	})
	return found
}

// nativeBuild is the command that compiles a harness with the sources in its
// folder: each file as the language it is written in.
func nativeBuild(root string, t Target, e Engine) string {
	srcs, cpp := nativeSources(root, t)
	cc, cxx, san := "clang", "clang++", "-fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined"
	if e == EngineAFL {
		cc, cxx, san = "afl-clang-fast", "afl-clang-fast++", "-fsanitize=fuzzer,address"
	}
	inc := "-I" + shQuote(t.Dir)
	for _, d := range []string{".", "include", "src"} {
		if st, err := os.Stat(filepath.Join(root, d)); d != t.Dir && err == nil && st.IsDir() {
			inc += " -I" + d
		}
	}
	opts := "-g -O1 " + san + " " + inc
	bin := workState + "/bin/target"
	var c, other []string
	for _, s := range srcs {
		if strings.EqualFold(filepath.Ext(s), ".c") {
			c = append(c, shQuote(s))
		} else {
			other = append(other, shQuote(s))
		}
	}
	if !cpp {
		return fmt.Sprintf("%s %s -o %s %s", cc, opts, bin, strings.Join(c, " "))
	}
	std := ""
	if v := cxxStandard(root, t); v != "" {
		std = " -std=gnu++" + v
	}
	var steps []string
	for i, s := range c {
		o := fmt.Sprintf("%s/bin/c%d.o", workState, i)
		steps, other = append(steps, fmt.Sprintf("%s %s -c -o %s %s", cc, opts, o, s)), append(other, o)
	}
	return strings.Join(append(steps, fmt.Sprintf("%s %s%s -o %s %s", cxx, opts, std, bin, strings.Join(other, " "))), " && ")
}

// cxxStandard is the C++ version that the project asks for.
func cxxStandard(root string, t Target) string {
	best := ""
	for _, f := range []string{"CMakeLists.txt", "Makefile", "meson.build", "compile_flags.txt", t.Dir + "/CMakeLists.txt", t.Dir + "/Makefile"} {
		if m := cxxStd.FindSubmatch(readFile(root, f)); m != nil {
			best = string(m[1]) + string(m[2])
			break
		}
	}
	if best < "20" && strings.Contains(string(readFile(root, t.Path)), "std::span") {
		best = "20"
	}
	return best
}

// nativeDict is the dictionary in the format that libFuzzer and AFL++ share.
func nativeDict(root string, t Target) []byte {
	var out strings.Builder
	n := 0
	for _, l := range strings.Fields(string(dictionary(root, t))) {
		w, err := hex.DecodeString(l)
		if err != nil || len(w) < 2 || len(w) > 32 || n >= 200 {
			continue
		}
		n++
		fmt.Fprintf(&out, "w%d=\"", n)
		for _, c := range w {
			fmt.Fprintf(&out, `\x%02X`, c)
		}
		out.WriteString("\"\n")
	}
	return []byte(out.String())
}
