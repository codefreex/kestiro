// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package evidence

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func signedBundle(t *testing.T, s *Signer) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "result.txt"), []byte("reproduced"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, err := Bundle(dir, Predicate{Tool: "kestiro", Kind: "test"}, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, EnvelopeFile)); err != nil {
		b, _ := json.Marshal(env)
		_ = os.WriteFile(filepath.Join(dir, EnvelopeFile), b, 0o600)
	}
	return dir
}

func TestREQ_SEC001_ABundleSignedWithARevokedKeyIsNotValid(t *testing.T) {
	keys := t.TempDir()
	UseRevocations(func() []string { return []string{keys} })
	t.Cleanup(func() { UseRevocations(nil) })
	s, err := LoadOrCreateSigner(keys)
	if err != nil {
		t.Fatal(err)
	}
	dir := signedBundle(t, s)
	trusted := []ed25519.PublicKey{s.Pub}
	if r := Verify(dir, trusted); r.Result != Valid {
		t.Fatalf("before revoking: %+v", r)
	}
	old, fresh, err := Rotate(keys, true, "laptop was stolen", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for name, tr := range map[string][]ed25519.PublicKey{"still trusted": trusted, "no longer trusted": {fresh.Pub}, "no keys": nil} {
		r := Verify(dir, tr)
		if r.Result != Invalid || !strings.Contains(strings.Join(r.Reasons, " "), "key revoked: laptop was stolen") {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(keys, privateKeyFile)); strings.Contains(string(b), string(old.Priv)) || old.KeyID() == fresh.KeyID() {
		t.Error("the old key still signs")
	}
	if r := Verify(signedBundle(t, fresh), []ed25519.PublicKey{fresh.Pub}); r.Result != Valid {
		t.Errorf("new key: %+v", r)
	}
	// A damaged list never turns a revoked key back on.
	_ = os.WriteFile(filepath.Join(keys, revokedFile), []byte("{"), 0o600)
	if r := Verify(dir, trusted); r.Result == Valid {
		t.Error("a damaged list made a revoked key valid again")
	}
}

func TestRotateKeepsOldProofValid(t *testing.T) {
	keys := t.TempDir()
	s, _ := LoadOrCreateSigner(keys)
	dir := signedBundle(t, s)
	if _, _, err := Rotate(keys, false, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(filepath.Join(keys, "trusted"))
	if len(ents) != 1 {
		t.Fatalf("trusted keys: %v", ents)
	}
	b, _ := os.ReadFile(filepath.Join(keys, "trusted", ents[0].Name()))
	k, err := ParsePublicKey(string(b))
	if err != nil {
		t.Fatal(err)
	}
	if r := Verify(dir, []ed25519.PublicKey{k}); r.Result != Valid {
		t.Fatalf("%+v", r)
	}
}

func TestKeyListIsChecked(t *testing.T) {
	a, _ := NewSigner()
	b, _ := NewSigner()
	good := KeyList{Format: KeyListFormat, Owner: "Test", Keys: []PublishedKey{Publish(a.Pub, "evidence", KeyActive), Publish(b.Pub, "evidence", KeyRevoked)}}
	raw, _ := json.Marshal(good)
	l, err := ParseKeyList(raw)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := Trust(dir, l); err != nil {
		t.Fatal(err)
	}
	if r, _ := Revocations(dir); len(r) != 1 || r[0].KeyID != b.KeyID() {
		t.Fatalf("revocations: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "trusted", a.KeyID()[:16]+".pub")); err != nil {
		t.Error("the active key is not trusted")
	}
	bad := good
	bad.Keys = append([]PublishedKey(nil), good.Keys...)
	bad.Keys[0].KeyID = b.KeyID()
	raw, _ = json.Marshal(bad)
	if _, err := ParseKeyList(raw); err == nil {
		t.Error("a list with a wrong key id was accepted")
	}
}

// TestREQ_SEC001_APublishedListCarriesRevocations: someone who trusted a key
// learns from the owner's next list that it was revoked.
func TestREQ_SEC001_APublishedListCarriesRevocations(t *testing.T) {
	mine, theirs, now := t.TempDir(), t.TempDir(), time.Now()
	UseRevocations(func() []string { return []string{theirs} })
	t.Cleanup(func() { UseRevocations(nil) })
	send := func() {
		t.Helper()
		l, err := OwnKeyList(mine, "Me", now)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(l)
		if l, err = ParseKeyList(raw); err != nil {
			t.Fatalf("our own list is refused: %v\n%s", err, raw)
		}
		if err := Trust(theirs, l); err != nil {
			t.Fatal(err)
		}
	}
	first, err := LoadOrCreateSigner(mine)
	if err != nil {
		t.Fatal(err)
	}
	proof := signedBundle(t, first)
	send()
	trusted := []ed25519.PublicKey{first.Pub}
	if r := Verify(proof, trusted); r.Result != Valid {
		t.Fatalf("before: %+v", r)
	}

	// A plain change keeps the old key on the list, as retired.
	if _, _, err := Rotate(mine, false, "", now); err != nil {
		t.Fatal(err)
	}
	l, err := OwnKeyList(mine, "Me", now)
	if err != nil || len(l.Keys) != 2 || l.Keys[0].Status != KeyActive || l.Keys[1].Status != KeyRetired || l.Keys[1].KeyID != first.KeyID() {
		t.Fatalf("after a change: %+v %v", l, err)
	}
	send()
	if r := Verify(proof, trusted); r.Result != Valid {
		t.Fatalf("a retired key: %+v", r)
	}

	// Revoking the retired key, and replacing a copied one, are both published.
	if err := RevokeKey(mine, first.KeyID(), "found on a shared disk", now); err != nil {
		t.Fatal(err)
	}
	second, _, err := Rotate(mine, true, "laptop was stolen", now)
	if err != nil {
		t.Fatal(err)
	}
	proof2 := signedBundle(t, second)
	send()
	for name, dir := range map[string]string{"found on a shared disk": proof, "laptop was stolen": proof2} {
		if r := Verify(dir, []ed25519.PublicKey{first.Pub, second.Pub}); r.Result != Invalid || !strings.Contains(strings.Join(r.Reasons, " "), "key revoked: "+name) {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestREQ_SEC001_TheSigningKeyIsReplacedNotOnlyRevoked(t *testing.T) {
	dir := t.TempDir()
	s, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := RevokeKey(dir, s.KeyID(), "", time.Now()); err != ErrSigningKey {
		t.Fatalf("got %v", err)
	}
	if r, _ := Revocations(dir); len(r) != 0 {
		t.Fatalf("revoked anyway: %+v", r)
	}
}

// TestREQ_SEC001_AListCannotRevokeYourOwnKey: public keys are public, so
// anybody can put yours on a list.
func TestREQ_SEC001_AListCannotRevokeYourOwnKey(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, now, err := Rotate(dir, false, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewSigner()
	for name, own := range map[string]*Signer{"signing": now, "retired": first} {
		l := &KeyList{Format: KeyListFormat, Keys: []PublishedKey{Publish(other.Pub, "evidence", KeyActive), Publish(own.Pub, "evidence", KeyRevoked)}}
		if err := Trust(dir, l); err == nil {
			t.Errorf("%s: a list revoked our own key", name)
		}
	}
	if r, _ := Revocations(dir); len(r) != 0 {
		t.Errorf("revocations: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "trusted", other.KeyID()[:16]+".pub")); err == nil {
		t.Error("half of a refused list was used")
	}
	l := &KeyList{Format: KeyListFormat, Updated: time.Now(), Keys: []PublishedKey{Publish(other.Pub, "evidence", KeyRevoked)}}
	l.Keys[0].Reason = "lost\x1b[2J\n" + strings.Repeat("x", 500)
	if err := Trust(dir, l); err != nil {
		t.Fatal(err)
	}
	if r, _ := Revocations(dir); len(r) != 1 || strings.ContainsAny(r[0].Reason, "\x1b\n") || len(r[0].Reason) > 200 {
		t.Errorf("the reason was not cleaned: %+v", r)
	}
}
