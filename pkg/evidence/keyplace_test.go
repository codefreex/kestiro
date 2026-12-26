// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type memChain struct {
	m      map[string]string
	forget bool // says yes and keeps nothing
	locked error
}

func (c *memChain) Get(n string) (string, error) {
	if v, ok := c.m[n]; ok {
		return v, nil
	}
	return "", errors.New("no key stored")
}
func (c *memChain) Set(n, s string) error {
	if !c.forget {
		c.m[n] = s
	}
	return nil
}
func (c *memChain) Delete(n string) error { delete(c.m, n); return nil }

func useChain(t *testing.T, forNew bool) *memChain {
	t.Helper()
	c := &memChain{m: map[string]string{}}
	UseKeychain(func() (Keychain, error) {
		if c.locked != nil {
			return nil, c.locked
		}
		return c, nil
	}, func() bool { return forNew })
	t.Cleanup(func() { UseKeychain(nil, nil) })
	return c
}

func signs(t *testing.T, s *Signer) {
	t.Helper()
	if !ed25519.Verify(s.Pub, []byte("x"), ed25519.Sign(s.Priv, []byte("x"))) {
		t.Fatal("the key does not sign for its public half")
	}
}

func place(t *testing.T, dir, want string) {
	t.Helper()
	if got, err := KeyPlace(dir); err != nil || got != want {
		t.Fatalf("place %q %v, want %q", got, err, want)
	}
}

// TestREQ_GAP081_EvidenceKeyMovesToTheKeychainAndBack (SEC-001).
func TestREQ_GAP081_EvidenceKeyMovesToTheKeychainAndBack(t *testing.T) {
	c := useChain(t, false)
	dir := filepath.Join(t.TempDir(), "keys")
	place(t, dir, "")
	first, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	place(t, dir, KeyInFile)
	secret := base64.StdEncoding.EncodeToString(first.Priv)

	// A keychain that keeps nothing must not cost the key.
	c.forget = true
	if moved, err := MoveKey(dir, KeyInKeychain); err == nil || moved {
		t.Fatalf("%v %v", moved, err)
	}
	place(t, dir, KeyInFile)
	c.forget, c.locked = false, errors.New("locked")
	if moved, err := MoveKey(dir, KeyInKeychain); !errors.Is(err, ErrNoKeychain) || moved {
		t.Fatalf("%v %v", moved, err)
	}
	place(t, dir, KeyInFile)
	c.locked = nil

	if moved, err := MoveKey(dir, KeyInKeychain); err != nil || !moved {
		t.Fatalf("%v %v", moved, err)
	}
	place(t, dir, KeyInKeychain)
	if moved, err := MoveKey(dir, KeyInKeychain); err != nil || moved {
		t.Fatalf("moved twice: %v %v", moved, err)
	}
	// Nothing in the folder holds the private key any more.
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if strings.Contains(string(b), secret) || strings.Contains(string(b), secret[:40]) {
			t.Errorf("%s still holds the private key", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrCreateSigner(dir)
	if err != nil || again.KeyID() != first.KeyID() {
		t.Fatalf("%v", err)
	}
	signs(t, again)

	// Checking proof and publishing keys never need the keychain.
	c.locked = errors.New("locked")
	if pub, err := LocalPublicKey(dir); err != nil || !pub.Equal(first.Pub) {
		t.Fatal(err)
	}
	if l, err := OwnKeyList(dir, "me", time.Now()); err != nil || len(l.Keys) != 1 || l.Keys[0].KeyID != first.KeyID() {
		t.Fatalf("%v %+v", err, l)
	}
	// Signing does, and never makes a new key behind the person's back.
	if _, err := LoadOrCreateSigner(dir); err == nil || !strings.Contains(err.Error(), "kestiro evidence keys rotate") {
		t.Fatalf("%v", err)
	}
	c.locked = nil

	if moved, err := MoveKey(dir, KeyInFile); err != nil || !moved {
		t.Fatalf("%v %v", moved, err)
	}
	place(t, dir, KeyInFile)
	if len(c.m) != 0 {
		t.Errorf("the keychain still holds %d keys", len(c.m))
	}
	if s, err := LoadOrCreateSigner(dir); err != nil || s.KeyID() != first.KeyID() {
		t.Fatal(err)
	}
	if _, err := MoveKey(dir, "somewhere"); err == nil {
		t.Error("an unknown place was accepted")
	}
}

// TestREQ_GAP081_RotateKeepsThePlace: the new key goes where the old one was,
// the old private half is gone, and a lost keychain does not lock anyone out.
func TestREQ_GAP081_RotateKeepsThePlace(t *testing.T) {
	c := useChain(t, true) // new keys go to the keychain
	dir := filepath.Join(t.TempDir(), "keys")
	first, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	place(t, dir, KeyInKeychain)
	old, fresh, err := Rotate(dir, false, "", time.Now())
	if err != nil || old.KeyID() != first.KeyID() || fresh.KeyID() == first.KeyID() {
		t.Fatalf("%v", err)
	}
	place(t, dir, KeyInKeychain)
	if len(c.m) != 1 || c.m[entryName(fresh.Pub)] == "" {
		t.Errorf("the keychain holds %d keys", len(c.m))
	}
	if l, err := OwnKeyList(dir, "", time.Now()); err != nil || len(l.Keys) != 2 || l.Keys[1].Status != KeyRetired {
		t.Errorf("%v %+v", err, l)
	}
	// The computer was set up again and its keychain is empty.
	c.m = map[string]string{}
	if _, err := LoadOrCreateSigner(dir); err == nil {
		t.Fatal("a key that is gone was loaded")
	}
	if _, _, err := Rotate(dir, true, "lost", time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	signs(t, s)
	// No keychain at all: the file is the fallback.
	c.locked = errors.New("no keychain on this computer")
	if _, _, err := Rotate(dir, false, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	place(t, dir, KeyInFile)
	other := filepath.Join(t.TempDir(), "keys")
	if s, err := LoadOrCreateSigner(other); err != nil {
		t.Fatal(err)
	} else {
		signs(t, s)
	}
	place(t, other, KeyInFile)
}

func TestREQ_GAP081_DamagedKeyIsNeverReplaced(t *testing.T) {
	c := useChain(t, false)
	dir := t.TempDir()
	a, _ := NewSigner()
	b, _ := NewSigner()
	enc := base64.StdEncoding.EncodeToString
	mixed := append(append([]byte{}, a.Priv[:32]...), b.Pub...)
	for name, text := range map[string]string{
		"empty": "", "text": "hello", "half": enc(a.Priv[:32]), "two halves": enc(mixed),
		"short line": keychainMark + " " + entryName(a.Pub), "other name": keychainMark + " evidence/0000000000000000 " + enc(a.Pub),
		"no key": keychainMark + " " + entryName(a.Pub) + " xx",
	} {
		p := filepath.Join(dir, privateKeyFile)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreateSigner(dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if got, _ := os.ReadFile(p); string(got) != text {
			t.Errorf("%s: the file was changed", name)
		}
	}
	// Somebody put another key under the name.
	if err := os.WriteFile(filepath.Join(dir, privateKeyFile), []byte(keychainMark+" "+entryName(a.Pub)+" "+enc(a.Pub)), 0o600); err != nil {
		t.Fatal(err)
	}
	c.m[entryName(a.Pub)] = enc(b.Priv)
	if _, err := LoadOrCreateSigner(dir); err == nil {
		t.Error("another key from the keychain was accepted")
	}
}
