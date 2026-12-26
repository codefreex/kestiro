// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// SignatureFormat identifies the signature file layout.
const SignatureFormat = "kestiro-guard-policy-signature/v1"

// signedPrefix binds a signature to its purpose, so a policy signature can
// never be replayed as an evidence signature or the other way round.
const signedPrefix = "kestiro-guard-policy-v1\n"

// TrustedKeys are the public keys whose signatures make a policy enforce.
type TrustedKeys []ed25519.PublicKey

// Signature is the content of a policy's .sig file.
type Signature struct {
	Format   string    `json:"format"`
	Alg      string    `json:"alg"`
	KeyID    string    `json:"key_id"`
	SHA256   string    `json:"sha256"`
	SignedAt time.Time `json:"signed_at"`
	Sig      string    `json:"sig"`
}

// SignatureStatus is the outcome of checking a policy signature.
type SignatureStatus struct {
	Valid  bool   `json:"valid"`
	KeyID  string `json:"key_id,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Text is a one-line, customer-facing description.
func (s SignatureStatus) Text() string {
	if s.Valid {
		return "Signed (key " + shortKey(s.KeyID) + ")"
	}
	if s.Reason == "" {
		return "Not signed"
	}
	return "Not signed: " + s.Reason
}

func shortKey(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func keyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

// Sign signs the exact policy bytes with priv and returns the .sig content.
func Sign(raw []byte, priv ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("signing key is not an Ed25519 private key")
	}
	if _, err := Parse(raw); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	pub := priv.Public().(ed25519.PublicKey)
	s := Signature{
		Format:   SignatureFormat,
		Alg:      "ed25519",
		KeyID:    keyID(pub),
		SHA256:   digest,
		SignedAt: now.UTC().Truncate(time.Second),
		Sig:      base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(signedPrefix+digest))),
	}
	return json.MarshalIndent(s, "", "  ")
}

// Verify checks sig against the exact policy bytes and the trusted keys.
// A nil or empty sig is "not signed", never an error.
func Verify(raw, sig []byte, trusted TrustedKeys) SignatureStatus {
	if len(sig) == 0 {
		return SignatureStatus{Reason: "no signature file"}
	}
	var s Signature
	if err := json.Unmarshal(sig, &s); err != nil {
		return SignatureStatus{Reason: "the signature file is damaged"}
	}
	if s.Format != SignatureFormat || s.Alg != "ed25519" {
		return SignatureStatus{Reason: "the signature file has an unknown format"}
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if s.SHA256 != digest {
		return SignatureStatus{KeyID: s.KeyID, Reason: "the policy was edited after it was signed"}
	}
	raw64, err := base64.StdEncoding.DecodeString(s.Sig)
	if err != nil || len(raw64) != ed25519.SignatureSize {
		return SignatureStatus{KeyID: s.KeyID, Reason: "the signature file is damaged"}
	}
	for _, k := range trusted {
		if len(k) != ed25519.PublicKeySize || keyID(k) != s.KeyID {
			continue
		}
		if ed25519.Verify(k, []byte(signedPrefix+digest), raw64) {
			return SignatureStatus{Valid: true, KeyID: s.KeyID}
		}
		return SignatureStatus{KeyID: s.KeyID, Reason: "the signature does not match"}
	}
	return SignatureStatus{KeyID: s.KeyID, Reason: "signed by a key this machine does not trust"}
}
