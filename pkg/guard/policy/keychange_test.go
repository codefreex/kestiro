// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

// TestREQ_GAP081_MachinesFollowOnlySignedKeyChanges (SEC-001).
func TestREQ_GAP081_MachinesFollowOnlySignedKeyChanges(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	key := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return pub, priv
	}
	a, aPriv := key()
	b, bPriv := key()
	c, cPriv := key()
	evil, evilPriv := key()
	sign := func(old ed25519.PrivateKey, next ed25519.PublicKey, days int) []byte {
		s, err := SignKeyChange(old, next, now, now.AddDate(0, 0, days))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	follow := func(from ed25519.PublicKey, at time.Time, s ...[]byte) ed25519.PublicKey {
		t.Helper()
		got, err := FollowKeyChanges(from, s, at)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	ab, bc := sign(aPriv, b, 30), sign(bPriv, c, 7)
	edited := func(s []byte, f func(*KeyChange)) []byte {
		var k KeyChange
		if err := json.Unmarshal(s, &k); err != nil {
			t.Fatal(err)
		}
		f(&k)
		out, _ := json.Marshal(k)
		return out
	}
	for name, tc := range map[string]struct {
		from ed25519.PublicKey
		at   time.Time
		s    [][]byte
		want ed25519.PublicKey
	}{
		"nothing changed":               {a, now, nil, a},
		"one change":                    {a, now, [][]byte{ab}, b},
		"two changes, any order":        {a, now, [][]byte{bc, ab}, c},
		"already at the second":         {b, now, [][]byte{ab, bc}, c},
		"on the last day":               {a, now.AddDate(0, 0, 30), [][]byte{ab}, b},
		"after the overlap":             {a, now.AddDate(0, 0, 31), [][]byte{ab}, a},
		"the second one ended":          {a, now.AddDate(0, 0, 8), [][]byte{ab, bc}, b},
		"signed by somebody else":       {a, now, [][]byte{sign(evilPriv, evil2(t), 30)}, a},
		"another key, same old key id":  {a, now, [][]byte{edited(ab, func(k *KeyChange) { k.NewPublicKey, k.NewKeyID = b64(evil), keyID(evil) })}, a},
		"a longer overlap":              {a, now.AddDate(0, 0, 40), [][]byte{edited(ab, func(k *KeyChange) { k.AcceptUntil = k.AcceptUntil.AddDate(1, 0, 0) })}, a},
		"signed by another, claims old": {a, now, [][]byte{edited(sign(evilPriv, evil2(t), 30), func(k *KeyChange) { k.OldKeyID = keyID(a) })}, a},
		"damaged":                       {a, now, [][]byte{[]byte("{"), nil, []byte("null"), edited(ab, func(k *KeyChange) { k.Sig = "x" })}, a},
		"another kind of statement":     {a, now, [][]byte{edited(ab, func(k *KeyChange) { k.Format = "kestiro-policy-key-change-v2" })}, a},
		"in a circle":                   {a, now, [][]byte{ab, bc, sign(cPriv, a, 30)}, c},
	} {
		if got := follow(tc.from, tc.at, tc.s...); !bytes.Equal(got, tc.want) {
			t.Errorf("%s: trusts %s, want %s", name, shortKey(keyID(got)), shortKey(keyID(tc.want)))
		}
	}
	if _, err := SignKeyChange(aPriv, a, now, now.Add(time.Hour)); err == nil {
		t.Error("a change to the same key was signed")
	}
	if _, err := SignKeyChange(aPriv, b, now, now); err == nil {
		t.Error("a change nobody can accept was signed")
	}
	if _, err := FollowKeyChanges(nil, nil, now); err == nil {
		t.Error("no trusted key")
	}
	if _, err := ParsePublicKey(b64(a), keyID(b)); err == nil {
		t.Error("a key with the id of another one was accepted")
	}
	if k, err := ParsePublicKey(b64(a), keyID(a)); err != nil || !bytes.Equal(k, a) {
		t.Error(err)
	}
}

func b64(k ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(k) }

func evil2(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}
