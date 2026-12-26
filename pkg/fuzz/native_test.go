// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// nativeParsers are C and C++ parsers with one planted memory error each.
var nativeParsers = map[string]seeded{
	"c": {EngineLibFuzzer, map[string]string{
		"include/kv/record.h": "#pragma once\n#include <stddef.h>\n#include <stdint.h>\nint record_parse(const uint8_t *buf, size_t len);\n",
		"src/record.c":        "#include \"kv/record.h\"\n#include <stdlib.h>\n#include <string.h>\n\nint record_parse(const uint8_t *buf, size_t len) {\n\tif (len < 6 || memcmp(buf, \"KVR1\", 4) != 0)\n\t\treturn -1;\n\tchar *name = calloc(8, 1);\n\tname[buf[4]] = (char)buf[5];\n\tint first = name[0];\n\tfree(name);\n\treturn first;\n}\n",
		"src/main.c":          "int main(void) {\n\treturn 0;\n}\n",
	}, "record_parse", "src/fuzz_record_parse.c", "src/record.c", 9, "heap-buffer-overflow"},
	"c++": {EngineLibFuzzer, map[string]string{
		"CMakeLists.txt": "set(CMAKE_CXX_STANDARD 17)\n",
		"record.hpp":     "#pragma once\n#include <string>\n\nnamespace acme::kv {\nstruct Record {\n\tstd::string name;\n};\nRecord ParseRecord(const std::string &in);\n}\n",
		"record.cpp": "#include \"record.hpp\"\n#include <cstring>\n#include <stdexcept>\n\nnamespace acme::kv {\n\nstatic int parse_digit(const char *s, int n) { return n ? s[0] - '0' : 0; }\n\nRecord ParseRecord(\n\tconst std::string &in)\n{\n" +
			"\tif (in.size() < 5 || in.compare(0, 4, \"KVR1\") != 0)\n\t\tthrow std::runtime_error(\"no marker {\");\n\tchar *name = new char[8]();\n\tstd::memcpy(name, in.data() + 5, in.size() - 5);\n\tRecord r{std::string(name, 8) + char('0' + parse_digit(name, 1))};\n\tdelete[] name;\n\treturn r;\n}\n\n} // namespace acme::kv\n",
	}, "ParseRecord", "fuzz_ParseRecord.cc", "record.cpp", 15, "heap-buffer-overflow"},
	"c beside c++": {EngineLibFuzzer, map[string]string{
		"frame.h": "#ifdef __cplusplus\nextern \"C\" {\n#endif\nint decode_frame(unsigned char *p, unsigned int n);\nint checksum(const unsigned char *p, unsigned int n);\n#ifdef __cplusplus\n}\n#endif\n",
		"frame.c": "#include \"frame.h\"\n\nint decode_frame(unsigned char *p, unsigned int n) {\n\tint class[4] = {0};\n\tif (n < 3 || p[0] != 'F' || p[1] != ':')\n\t\treturn -1;\n\tclass[p[2]] = checksum(p, n);\n\treturn class[n & 3];\n}\n",
		"sum.cc":  "#include \"frame.h\"\n#include <numeric>\n\nint checksum(const unsigned char *p, unsigned int n) { return std::accumulate(p, p + n, 0); }\n",
	}, "decode_frame", "fuzz_decode_frame.c", "frame.c", 7, "stack-buffer-overflow or index-out-of-range"}, // the second is what libFuzzer's build says,
}

func TestREQ_DET017_NativeStarters(t *testing.T) {
	want := map[string][]string{
		"c":            {"clang -g", "-Iinclude", "'src/fuzz_record_parse.c' 'src/record.c'"},
		"c++":          {"clang++ -g", "-std=gnu++17", "'fuzz_ParseRecord.cc' 'record.cpp'"},
		"c beside c++": {"clang -g", "-c -o .kestiro-fuzz/bin/c0.o 'fuzz_decode_frame.c'", "-c -o .kestiro-fuzz/bin/c1.o 'frame.c'", "clang++ -g", "'sum.cc' .kestiro-fuzz/bin/c0.o .kestiro-fuzz/bin/c1.o"},
	}
	for name, c := range nativeParsers {
		t.Run(name, func(t *testing.T) {
			root := writeProject(t, c.files)
			target := starter(t, root, c)
			for _, e := range []Engine{EngineLibFuzzer, EngineAFL} {
				cmds, err := plan(root, target, e, 10*time.Second, "", "")
				if err != nil {
					t.Fatal(err)
				}
				for _, w := range want[name] {
					if e == EngineAFL {
						w = strings.NewReplacer("clang++ ", "afl-clang-fast++ ", "clang ", "afl-clang-fast ").Replace(w)
					}
					if !strings.Contains(cmds.Build, w) {
						t.Errorf("%s: the build misses %q: %s", e, w, cmds.Build)
					}
				}
			}
		})
	}
}

// TestREQ_DET017_CppFunctions: only functions that a harness can call get a
// starter, each with the right way to hand the input over.
func TestREQ_DET017_CppFunctions(t *testing.T) {
	root := writeProject(t, map[string]string{"a.cpp": `#include <span>
#define OPEN namespace x {
namespace {
int parse_hidden(const char *p, int n) { return 0; }
}
struct Reader {
	int parse(const std::string &s) { return 0; }
};
int Reader::load(const std::string &s) { return 1; }
int net::readFrame(const uint8_t *p, std::size_t n) { return 0; }
namespace net {
bool decodeText(std::string_view text) noexcept
{
	if (parse_hidden(text.data(), 1)) { return false; }
	return text == R"x(}}} { )x" || text == "{{{";
}
	int unpack(std::vector<uint8_t> v) {
		return 1'000;
	}
}
int load_all(char *p, int n) { return 0; }
int deserialize(std::span<const std::byte> s) { return 0; }
int parse_two(const std::string &a, const std::string &b) { return 0; }
extern "C" {
int readRaw(const void *p, size_t n) { return 0; }
}
`})
	sug, err := Suggest(root)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"readFrame":   "net::readFrame((const uint8_t *)data, size)",
		"decodeText":  "std::string_view text((const char *)data, size);\n\t\t(void)net::decodeText(text)",
		"unpack":      "(void)net::unpack(bytes)",
		"load_all":    "(void)load_all((char *)copy.data(), size)",
		"deserialize": "(void)deserialize(std::span<const std::byte>(bytes))",
		"readRaw":     "extern \"C\" int readRaw(const void *p, size_t n);\n\nextern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n\ttry {\n\t\t(void)readRaw((const void *)data, size)",
	}
	for _, s := range sug {
		if w := want[s.Function]; w == "" || !strings.Contains(s.Harness, w) {
			t.Errorf("%s (line %d):\n%s", s.Function, s.Line, s.Harness)
		}
		delete(want, s.Function)
	}
	if len(want) > 0 {
		t.Errorf("no starter for %v", want)
	}
}

// TestREQ_DET017_NativeStartersReproduceSeededCrashes builds and fuzzes the
// planted errors with both engines in real isolation.
func TestREQ_DET017_NativeStartersReproduceSeededCrashes(t *testing.T) {
	if os.Getenv("KESTIRO_TEST_DOCKER") != "1" {
		t.Skip("set KESTIRO_TEST_DOCKER=1 to fuzz in a real Docker sandbox")
	}
	d := sandbox.NewDocker(sandbox.DockerConfig{Prefix: os.Getenv("KESTIRO_TEST_DOCKER_PREFIX")})
	if err := d.Available(context.Background()); err != nil {
		t.Skip("Docker is not available: ", err)
	}
	for name, c := range nativeParsers {
		for _, engine := range []Engine{EngineLibFuzzer, EngineAFL} {
			t.Run(name+" "+string(engine), func(t *testing.T) {
				root := writeProject(t, c.files)
				target := starter(t, root, c)
				e := newEnv(t, root)
				r := &Runner{Sandboxes: []sandbox.Runner{d}, Log: func(s string) { t.Log(s) }}
				res, err := r.Fuzz(context.Background(), Spec{Root: root, Target: target, Engine: engine, Duration: 30 * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("%s: %d runs, coverage %d, notes %v", res.Image, res.Execs, res.Edges, res.Notes)
				if len(res.Crashes) != 1 || res.Execs == 0 {
					t.Fatalf("crashes: %d", len(res.Crashes))
				}
				got := res.Crashes[0]
				t.Logf("%s, input %q\n%s", got.Title, got.Input[:min(len(got.Input), 60)], got.Output)
				if !got.Reproduced() || !strings.Contains(c.kind, got.Kind) {
					t.Fatalf("crash %s, replays %+v", got.Kind, got.Replays)
				}
				e.prove(t, root, res)
				f, err := e.st.Get(context.Background(), e.proj.ID, got.FindingUID)
				if err != nil {
					t.Fatal(err)
				}
				if got.Label != core.LabelVerified || f.Location.File != c.file || f.Location.StartLine != c.line {
					t.Errorf("label %s, found at %s:%d, want %s:%d", got.Label, f.Location.File, f.Location.StartLine, c.file, c.line)
				}
			})
		}
	}
}
