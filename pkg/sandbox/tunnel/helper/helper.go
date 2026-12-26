// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package helper holds the Linux builds of kestiro-net, the small program
// Kestiro places inside a container that has no network (see package tunnel).
// They are embedded so that Windows and macOS computers, which cannot run a
// Linux build of Kestiro itself, need nothing extra.
//
// The builds are reproducible from pkg/sandbox/tunnel. Run
//
//	go generate ./pkg/sandbox/tunnel/helper
//
// after any change there; a test fails while they are out of date.
package helper

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
)

//go:generate go run ./gen

//go:embed kestiro-net-amd64.gz kestiro-net-arm64.gz manifest.json
var files embed.FS

// Manifest says what the embedded builds were made from.
type Manifest struct {
	Go      string            `json:"go"`
	Sources string            `json:"sources_sha256"`
	Builds  map[string]string `json:"builds_sha256"`
}

// Set is one program in its builds for every architecture, with the manifest
// that belongs to them.
type Set struct {
	Files fs.FS
	Name  string // of the program
	What  string // it is, for messages
}

var net = Set{Files: files, Name: "kestiro-net", What: "container helper"}

// Load reads the manifest.
func Load() (Manifest, error) { return net.Load() }

// Binary returns the helper for a container architecture as Docker names it
// ("amd64", "arm64", also "x86_64" and "aarch64").
func Binary(arch string) ([]byte, error) { return net.Binary(arch) }

// Load reads the manifest.
func (s Set) Load() (Manifest, error) {
	var m Manifest
	b, err := fs.ReadFile(s.Files, "manifest.json")
	if err != nil {
		return m, fmt.Errorf("read %s manifest: %w", s.What, err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("read %s manifest: %w", s.What, err)
	}
	return m, nil
}

// Binary returns the program for one architecture.
func (s Set) Binary(arch string) ([]byte, error) {
	switch arch {
	case "x86_64":
		arch = "amd64"
	case "aarch64":
		arch = "arm64"
	}
	m, err := s.Load()
	if err != nil {
		return nil, err
	}
	want, ok := m.Builds[arch]
	if !ok {
		return nil, fmt.Errorf("Kestiro has no %s for %q computers (only amd64 and arm64)", s.What, arch)
	}
	z, err := fs.ReadFile(s.Files, s.Name+"-"+arch+".gz")
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", s.What, err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(z))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", s.What, err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", s.What, err)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("the %s built into Kestiro is damaged; install Kestiro again", s.What)
	}
	return b, nil
}
