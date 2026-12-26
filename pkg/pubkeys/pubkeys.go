// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package pubkeys holds Kestiro's published Ed25519 public keys. The private
// halves are kept offline by Codefreex and never enter this repository
// (ADR 0003 R10).
//
//   - release.pub signs checksums.txt of every CLI release. Release builds
//     also get it through -ldflags (pkg/update.PublicKey) and the installers
//     carry it. This file is the reference copy those must match; a test in
//     scripts/release compares them.
//   - benchmark.pub signs the benchmark results Kestiro publishes
//     (docs/benchmarks, BEN-007). Check a result with
//     `kestiro bench verify <folder> --key <this file>`.
package pubkeys

import (
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

//go:embed release.pub
var releaseB64 string

//go:embed benchmark.pub
var benchmarkB64 string

// Fingerprints of the keys above: "SHA256:" and the hex SHA-256 of the raw
// 32-byte public key. The hex part is also the evidence key id.
const (
	ReleaseFingerprint   = "SHA256:e564f16c992da0464ab56e8128a40aeecf62d944d22c45261775f2bcc3bf238b"
	BenchmarkFingerprint = "SHA256:c9e74eb57cc8da62528b59df2eadea1c08c96dc46ee35ebd74c62718c4235a61"
)

// ReleaseBase64 is the release key in base64.
func ReleaseBase64() string { return strings.TrimSpace(releaseB64) }

// BenchmarkBase64 is the benchmark publisher key in base64.
func BenchmarkBase64() string { return strings.TrimSpace(benchmarkB64) }

// Release returns the release-signing public key.
func Release() (ed25519.PublicKey, error) { return parse(ReleaseBase64()) }

// Benchmark returns the benchmark publisher public key.
func Benchmark() (ed25519.PublicKey, error) { return parse(BenchmarkBase64()) }

// Fingerprint formats a public key's fingerprint.
func Fingerprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return "SHA256:" + hex.EncodeToString(h[:])
}

func parse(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}
