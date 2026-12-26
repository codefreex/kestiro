// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package crash

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCrash_ParsesEachDetector(t *testing.T) {
	cases := []struct {
		file, kind, detector, access, top, cwe, sev string
	}{
		{"asan-heap-write.txt", "heap-buffer-overflow", "address_sanitizer", "write", "parse_record", "CWE-122", "high"},
		{"asan-uaf.txt", "heap-use-after-free", "address_sanitizer", "read", "lookup", "CWE-416", "high"},
		{"asan-null.txt", "null-dereference", "address_sanitizer", "read", "get_name", "CWE-476", "medium"},
		{"ubsan-overflow.txt", "integer-overflow", "undefined_sanitizer", "", "?", "CWE-190", "medium"},
		{"go-index.txt", "index-out-of-range", "go", "", "example.com/kv.ParseHeader", "CWE-129", "medium"},
		{"go-nil.txt", "nil-dereference", "go", "", "example.com/kv.(*Reader).Next", "CWE-476", "medium"},
		{"kasan-slab.txt", "slab-out-of-bounds", "kernel", "write", "ext4_fill_record", "CWE-122", "high"},
		{"libfuzzer-timeout.txt", "timeout", "libfuzzer", "", "", "CWE-835", "low"},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			r, ok := Parse(read(t, c.file))
			if !ok {
				t.Fatal("no crash recognised")
			}
			top := ""
			if f := r.TopFrame(); f != nil {
				top = f.Function
			}
			got := []string{r.Kind, r.Detector, r.Access, top, r.CWE, string(r.Severity)}
			want := []string{c.kind, c.detector, c.access, c.top, c.cwe, c.sev}
			for i := range got {
				if got[i] != want[i] {
					t.Errorf("got %v, want %v", got, want)
					break
				}
			}
			if len(r.Signature) != 16 || r.Title == "" || r.Summary == "" {
				t.Errorf("incomplete report: %+v", r)
			}
		})
	}
}

func TestCrash_SignatureGroupsTheSameBug(t *testing.T) {
	a, _ := Parse(read(t, "asan-heap-write.txt"))
	// The same bug from another input: different addresses and sizes.
	b, _ := Parse(read(t, "asan-heap-write-2.txt"))
	if a.Signature != b.Signature {
		t.Fatalf("same bug, different signatures: %s vs %s", a.Signature, b.Signature)
	}
	c, _ := Parse(read(t, "asan-uaf.txt"))
	if a.Signature == c.Signature {
		t.Fatal("different bugs share a signature")
	}
	if f := a.TopFrame(); f == nil || f.File != "/work/src/record.c" || f.Line != 41 {
		t.Fatalf("top frame: %+v", f)
	}
}

func TestCrash_NothingToParse(t *testing.T) {
	for _, s := range []string{"", "PASS\nok  example.com/kv 0.01s\n", "INFO: Running with entropic power schedule"} {
		if _, ok := Parse(s); ok {
			t.Errorf("%q parsed as a crash", s)
		}
	}
}

func TestCrash_SignalOnly(t *testing.T) {
	r, ok := Parse("timeout: the monitored command dumped core\nSegmentation fault (core dumped)\n")
	if !ok || r.Kind != "segv" || r.Detector != "signal" {
		t.Fatalf("%+v", r)
	}
}

func TestCrash_KernelFramesKeepSourceLines(t *testing.T) {
	r, _ := Parse(read(t, "kasan-slab.txt"))
	f := r.TopFrame()
	if f.File != "fs/ext4/record.c" || f.Line != 211 {
		t.Fatalf("top frame: %+v", f)
	}
	if len(r.Frames) < 2 || r.Frames[1].Function != "ext4_read_records" {
		t.Fatalf("frames: %+v", r.Frames)
	}
}

// TestREQ_DET017_CppFrames: the names of C++ functions hold spaces.
func TestREQ_DET017_CppFrames(t *testing.T) {
	log := `==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018 at pc 0x55 bp 0x7f sp 0x7f
WRITE of size 9 at 0x602000000018 thread T0
    #0 0x5ad8a7be1fd2 in __asan_memcpy (/work/.kestiro-fuzz/bin/target+0x101fd2) (BuildId: 5f1c)
    #1 0x5ad8a7c24c88 in acme::kv::ParseRecord(std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>> const&) /work/record.cpp:15:2
    #2 0x5ad8a7c24c89 in (anonymous namespace)::Reader::next(int) const /work/reader.cpp:7
    #3 0x5ad8a7c24c8a in kv::Less::operator()(int, int) const /work/less.cpp:3:1
    #4 0x5ad8a7c24c8b in LLVMFuzzerTestOneInput /work/fuzz_ParseRecord.cc:10:9
    #5 0x5ad8a7b8a4a0 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/work/target+0x4f3e0)
    #6 0x7f1c in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29e3f) (BuildId: c289)

0x602000000018 is located 0 bytes after 8-byte region
`
	r, ok := Parse(log)
	if !ok {
		t.Fatal("no crash was read")
	}
	want := []string{"__asan_memcpy  0", "acme::kv::ParseRecord /work/record.cpp 15", "(anonymous namespace)::Reader::next /work/reader.cpp 7",
		"kv::Less::operator() /work/less.cpp 3", "LLVMFuzzerTestOneInput /work/fuzz_ParseRecord.cc 10", "fuzzer::Fuzzer::ExecuteCallback  0", "__libc_start_main  0"}
	for i, f := range r.Frames {
		if got := fmt.Sprintf("%s %s %d", f.Function, f.File, f.Line); i >= len(want) || got != want[i] {
			t.Errorf("frame %d: %q", i, got)
		}
	}
	if len(r.Frames) != len(want) || !strings.Contains(r.Title, "in acme::kv::ParseRecord") {
		t.Errorf("%d frames, title %q", len(r.Frames), r.Title)
	}
}
