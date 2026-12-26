// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package triage

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func val(p *bool) string {
	if p == nil {
		return "n/a"
	}
	if *p {
		return "yes"
	}
	return "no"
}

func names(ds []DangerousCall) string {
	var s []string
	for _, d := range ds {
		s = append(s, d.Name)
	}
	return strings.Join(s, ",")
}

func TestREQ_WP3_BinaryTriageReportsMitigations(t *testing.T) {
	cases := []struct {
		file, format, arch                          string
		pie, nx, canary, fortify, cfg, aslr, signed string
		relro                                       string
		dangerous                                   string
	}{
		{"elf-hardened.bin", "elf", "x86_64", "yes", "yes", "yes", "yes", "n/a", "n/a", "n/a", "full", ""},
		{"elf-weak.bin", "elf", "x86_64", "no", "no", "no", "no", "n/a", "n/a", "n/a", "none", "gets,printf,strcpy,system"},
		{"pe-hardened.bin", "pe", "x86_64", "yes", "yes", "yes", "n/a", "yes", "yes", "yes", "", ""},
		{"pe-weak.bin", "pe", "x86_64", "no", "no", "no", "n/a", "no", "no", "no", "", "sprintf,strcpy,WinExec"},
		{"macho-hardened.bin", "macho", "arm64", "yes", "yes", "yes", "yes", "n/a", "n/a", "yes", "", ""},
		{"macho-weak.bin", "macho", "arm64", "no", "no", "no", "no", "n/a", "n/a", "no", "", "popen,strcat,tmpnam"},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			r, err := File(fixture(t, c.file))
			if err != nil {
				t.Fatal(err)
			}
			m := r.Mitigations
			got := []string{r.Format, r.Arch, val(m.PIE), val(m.NX), val(m.StackCanary), val(m.Fortify), val(m.CFG), val(m.ASLR), val(m.CodeSigned), m.RELRO, sortedNames(r.Dangerous)}
			want := []string{c.format, c.arch, c.pie, c.nx, c.canary, c.fortify, c.cfg, c.aslr, c.signed, c.relro, c.dangerous}
			if strings.Join(got, "|") != strings.Join(want, "|") {
				t.Errorf("got  %v\nwant %v", got, want)
			}
			if len(r.SHA256) != 64 || r.Size == 0 {
				t.Errorf("missing hash or size: %+v", r)
			}
		})
	}
}

func sortedNames(ds []DangerousCall) string {
	var s []string
	for _, d := range ds {
		s = append(s, d.Name)
	}
	// Sort case-insensitively for a stable comparison.
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if strings.ToLower(s[j]) < strings.ToLower(s[i]) {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
	return strings.Join(s, ",")
}

func TestTriage_DangerousOrderAndWords(t *testing.T) {
	r, err := File(fixture(t, "elf-weak.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Dangerous[0].Name != "gets" || r.Dangerous[0].CWE != "CWE-242" {
		t.Fatalf("gets must come first as the most serious: %s", names(r.Dangerous))
	}
	if !r.Stripped {
		t.Error("the weak ELF has no symbol table and should be reported as stripped")
	}
	w := strings.Join(r.Weaknesses(), " ")
	for _, want := range []string{"NX", "fixed address", "stack protector", "RELRO"} {
		if !strings.Contains(w, want) {
			t.Errorf("weaknesses miss %q: %s", want, w)
		}
	}
	if strings.Contains(strings.ToLower(w), "canary") {
		t.Error("customer text says stack protector, not canary")
	}
}

func TestTriage_NotABinary(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(p, []byte("just text"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := File(p); err != ErrNotBinary {
		t.Fatalf("text file: %v", err)
	}
	if _, err := File(dir); err == nil {
		t.Fatal("a folder was accepted")
	}
	// A damaged header is an error, not a panic.
	b, _ := os.ReadFile(fixture(t, "elf-weak.bin"))
	if _, err := Bytes(b[:40]); err == nil {
		t.Fatal("a cut ELF header was accepted")
	}
}

// TestTriage_RealCompiledProgram triages a program the Go toolchain on this
// machine builds, for each of the three formats. Skipped without Go.
func TestTriage_RealCompiledProgram(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go is not installed")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte("package main\nfunc main() { println(1) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []struct{ goos, format string }{{"linux", "elf"}, {"windows", "pe"}, {"darwin", "macho"}} {
		out := filepath.Join(dir, "prog-"+target.goos)
		cmd := exec.Command(gobin, "build", "-o", out, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOOS="+target.goos, "GOARCH=amd64", "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build for %s: %v\n%s", target.goos, err, b)
		}
		r, err := File(out)
		if err != nil {
			t.Fatalf("%s: %v", target.goos, err)
		}
		if r.Format != target.format || r.Arch != "x86_64" || r.Bits != 64 {
			t.Errorf("%s: %+v", target.goos, r)
		}
	}
	_ = runtime.GOOS
}
