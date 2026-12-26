// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// KeyChangeFormat names the statement an organization's old policy key signs
// when a new one takes its place.
const KeyChangeFormat = "kestiro-policy-key-change-v1"

// KeyChange says: "trust this new key from now on". Only the holder of the
// key a machine already trusts can make it, so a machine can follow a new
// policy key without trusting the connection, and without being linked again.
type KeyChange struct {
	Format       string    `json:"format"`
	OldKeyID     string    `json:"old_key_id"`
	NewKeyID     string    `json:"new_key_id"`
	NewPublicKey string    `json:"new_public_key"`
	SignedAt     time.Time `json:"signed_at"`
	// AcceptUntil ends the overlap: a machine that has not followed the change
	// by then has to be linked again.
	AcceptUntil time.Time `json:"accept_until"`
	Sig         string    `json:"sig"`
}

func (c KeyChange) message() []byte {
	return []byte(strings.Join([]string{c.Format, c.OldKeyID, c.NewKeyID, c.NewPublicKey, c.SignedAt.UTC().Format(time.RFC3339), c.AcceptUntil.UTC().Format(time.RFC3339)}, "\n"))
}

// SignKeyChange makes the statement with the old private key.
func SignKeyChange(old ed25519.PrivateKey, next ed25519.PublicKey, now, until time.Time) ([]byte, error) {
	if len(old) != ed25519.PrivateKeySize || len(next) != ed25519.PublicKeySize {
		return nil, errors.New("both keys must be Ed25519 keys")
	}
	pub := old.Public().(ed25519.PublicKey)
	if bytes.Equal(pub, next) {
		return nil, errors.New("the new key is the old key")
	}
	if !until.After(now) {
		return nil, errors.New("the change must be accepted for some time")
	}
	c := KeyChange{
		Format: KeyChangeFormat, OldKeyID: keyID(pub), NewKeyID: keyID(next), NewPublicKey: base64.StdEncoding.EncodeToString(next),
		SignedAt: now.UTC().Truncate(time.Second), AcceptUntil: until.UTC().Truncate(time.Second),
	}
	c.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(old, c.message()))
	return json.Marshal(c)
}

// FollowKeyChanges starts from the key a machine trusts and follows every
// statement that is signed by it, one after the other. It returns the key to
// trust now, which is the pinned one when nothing changed. A statement that
// is not signed by the trusted key, was changed or is too old is ignored.
func FollowKeyChanges(pinned ed25519.PublicKey, statements [][]byte, now time.Time) (ed25519.PublicKey, error) {
	if len(pinned) != ed25519.PublicKeySize {
		return nil, errors.New("the trusted key is not an Ed25519 key")
	}
	seen := map[string]bool{keyID(pinned): true}
	for range statements { // each round follows one change, so this ends
		next := nextKey(pinned, statements, now)
		if next == nil || seen[keyID(next)] {
			break
		}
		seen[keyID(next)], pinned = true, next
	}
	return pinned, nil
}

func nextKey(trusted ed25519.PublicKey, statements [][]byte, now time.Time) ed25519.PublicKey {
	for _, raw := range statements {
		var c KeyChange
		if json.Unmarshal(raw, &c) != nil || c.Format != KeyChangeFormat || c.OldKeyID != keyID(trusted) || now.After(c.AcceptUntil) {
			continue
		}
		sig, err1 := base64.StdEncoding.DecodeString(c.Sig)
		pub, err2 := base64.StdEncoding.DecodeString(c.NewPublicKey)
		if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize || keyID(pub) != c.NewKeyID {
			continue
		}
		if ed25519.Verify(trusted, c.message(), sig) {
			return pub
		}
	}
	return nil
}

// ParsePublicKey reads a base64 Ed25519 public key and checks it against the
// key id it was announced with.
func ParsePublicKey(b64, id string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not an Ed25519 public key")
	}
	if id != "" && keyID(b) != id {
		return nil, fmt.Errorf("the key does not match its id %s", shortKey(id))
	}
	return b, nil
}
