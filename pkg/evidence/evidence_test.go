// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package evidence

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

func setup(t *testing.T) (string, *Signer) {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "proof.http"), []byte("GET /admin HTTP/1.1\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "finding.json"), []byte(`{"id":"EP-1"}`), 0o600)
	s, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Bundle(dir, Predicate{ToolVersion: "test", Kind: "finding-proof"}, s); err != nil {
		t.Fatal(err)
	}
	return dir, s
}

func TestREQ_ENT016_BundleVerifies(t *testing.T) {
	dir, s := setup(t)
	if r := Verify(dir, []ed25519.PublicKey{s.Pub}); r.Result != Valid {
		t.Fatalf("want valid, got %v %v", r.Result, r.Reasons)
	}
}

func TestTamperedFileIsInvalid(t *testing.T) {
	dir, s := setup(t)
	os.WriteFile(filepath.Join(dir, "proof.http"), []byte("GET /other\n"), 0o600)
	if r := Verify(dir, []ed25519.PublicKey{s.Pub}); r.Result != Invalid {
		t.Fatalf("want invalid, got %v", r.Result)
	}
}

func TestAddedFileIsInvalid(t *testing.T) {
	dir, s := setup(t)
	os.WriteFile(filepath.Join(dir, "extra.txt"), []byte("x"), 0o600)
	if r := Verify(dir, []ed25519.PublicKey{s.Pub}); r.Result != Invalid {
		t.Fatalf("want invalid, got %v", r.Result)
	}
}

func TestWrongKeyIsInvalid(t *testing.T) {
	dir, _ := setup(t)
	other, _ := NewSigner()
	if r := Verify(dir, []ed25519.PublicKey{other.Pub}); r.Result != Invalid {
		t.Fatalf("want invalid, got %v", r.Result)
	}
}

func TestNoKeyIsInconclusive(t *testing.T) {
	dir, _ := setup(t)
	if r := Verify(dir, nil); r.Result != Inconclusive {
		t.Fatalf("want inconclusive, got %v", r.Result)
	}
}

func TestKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a.KeyID() != b.KeyID() {
		t.Fatal("key changed between loads")
	}
}
