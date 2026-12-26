// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pubkeys

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/update"
)

// The fixtures in testdata were signed once, offline, with the private keys.
// These tests prove the committed public keys are the halves of those keys.

func TestReleaseKeyVerifiesChecksumsSignedWithPrivateKey(t *testing.T) {
	pub, err := Release()
	if err != nil {
		t.Fatal(err)
	}
	if got := Fingerprint(pub); got != ReleaseFingerprint {
		t.Fatalf("fingerprint %s, want %s", got, ReleaseFingerprint)
	}
	// The form the CLI and installers parse.
	k, err := update.ParsePublicKey(ReleaseBase64())
	if err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile(filepath.Join("testdata", "release-checksums.txt"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(filepath.Join("testdata", "release-checksums.txt.sig"))
	if err != nil {
		t.Fatal(err)
	}
	if err := update.VerifySignature(sums, sig, []ed25519.PublicKey{k}); err != nil {
		t.Fatalf("release signature does not verify: %v", err)
	}
	// A changed byte must fail.
	bad := append([]byte{}, sums...)
	bad[0] ^= 1
	if err := update.VerifySignature(bad, sig, []ed25519.PublicKey{k}); err == nil {
		t.Fatal("altered checksums verified")
	}
}

func TestBenchmarkKeyVerifiesBundleSignedWithPrivateKey(t *testing.T) {
	pub, err := Benchmark()
	if err != nil {
		t.Fatal(err)
	}
	if got := Fingerprint(pub); got != BenchmarkFingerprint {
		t.Fatalf("fingerprint %s, want %s", got, BenchmarkFingerprint)
	}
	if id := "SHA256:" + evidence.KeyID(pub); id != BenchmarkFingerprint {
		t.Fatalf("evidence key id %s does not match fingerprint", id)
	}
	dir := filepath.Join("testdata", "benchmark-keycheck")
	rep := evidence.Verify(dir, []ed25519.PublicKey{pub})
	if rep.Result != evidence.Valid {
		t.Fatalf("benchmark key check bundle: %s %v", rep.Result, rep.Reasons)
	}
	if rep.Statement == nil || rep.Statement.Predicate.Kind != "benchmark-result" {
		t.Fatal("bundle is not a benchmark-result statement")
	}
	// The release key must not be accepted for benchmark results.
	rel, _ := Release()
	if r := evidence.Verify(dir, []ed25519.PublicKey{rel}); r.Result == evidence.Valid {
		t.Fatal("release key verified a benchmark bundle")
	}
}

func TestKeysAreDistinct(t *testing.T) {
	if ReleaseBase64() == BenchmarkBase64() {
		t.Fatal("release and benchmark keys must differ")
	}
}
