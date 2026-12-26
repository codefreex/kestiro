// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package build compiles the small Linux programs that are part of Kestiro
// reproducibly. Only the generators and their tests use it.
package build

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Archs are the container architectures Kestiro supports.
var Archs = []string{"amd64", "arm64"}

// Program is one program that Kestiro carries inside itself.
type Program struct {
	Name string
	// Package is its main package, and Dirs every folder it is built from,
	// as seen from the folder with go.mod.
	Package string
	Dirs    []string
}

// Net connects a container that has no network to Kestiro.
var Net = Program{Name: "kestiro-net", Package: "./pkg/sandbox/tunnel/kestiro-net", Dirs: []string{"pkg/sandbox/tunnel", "pkg/sandbox/tunnel/kestiro-net"}}

// Guest is the first program of a virtual machine.
var Guest = Program{Name: "kestiro-guest", Package: "./pkg/sandbox/guest/kestiro-guest",
	Dirs: []string{"pkg/sandbox/guest", "pkg/sandbox/guest/group", "pkg/sandbox/guest/job", "pkg/sandbox/guest/kestiro-guest"}}

// Sources, Binary and All do the same for kestiro-net as the methods of Net.
func Sources(module string) (string, error)        { return Net.Sources(module) }
func Binary(module, arch string) ([]byte, error)   { return Net.Binary(module, arch) }
func All(module string) (map[string][]byte, error) { return Net.All(module) }

// Sources returns one hash over the program's source files. module is the
// folder with go.mod. Line endings do not matter.
func (p Program) Sources(module string) (string, error) {
	var files []string
	for _, dir := range p.Dirs {
		m, err := filepath.Glob(filepath.Join(module, filepath.FromSlash(dir), "*.go"))
		if err != nil {
			return "", err
		}
		for _, f := range m {
			if !strings.HasSuffix(f, "_test.go") {
				files = append(files, f)
			}
		}
	}
	sort.Slice(files, func(i, j int) bool { return filepath.ToSlash(files[i]) < filepath.ToSlash(files[j]) })
	h := sha256.New()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("read helper source: %w", err)
		}
		fmt.Fprintf(h, "%s\n", filepath.Base(f))
		h.Write(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Binary compiles the program for one architecture.
func (p Program) Binary(module, arch string) ([]byte, error) {
	dir, err := os.MkdirTemp("", p.Name+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, p.Name)
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -buildid=", "-o", out, p.Package) //nolint:gosec // our own package
	cmd.Dir = module
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOAMD64=v1", "GOARM64=v8.0")
	if b, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("build helper for %s: %w: %s", arch, err, b)
	}
	return os.ReadFile(out)
}

// All returns every generated file by name.
func (p Program) All(module string) (map[string][]byte, error) {
	src, err := p.Sources(module)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	sums := map[string]string{}
	for _, arch := range Archs {
		b, err := p.Binary(module, arch)
		if err != nil {
			return nil, err
		}
		s := sha256.Sum256(b)
		sums[arch] = hex.EncodeToString(s[:])
		var z bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
		if _, err := zw.Write(b); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		files[p.Name+"-"+arch+".gz"] = z.Bytes()
	}
	m, err := json.MarshalIndent(map[string]any{"go": runtime.Version(), "sources_sha256": src, "builds_sha256": sums}, "", "  ")
	if err != nil {
		return nil, err
	}
	files["manifest.json"] = append(m, '\n')
	return files, nil
}
