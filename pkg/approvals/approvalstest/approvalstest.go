// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package approvalstest gives tests a person with a device, so they can
// approve gates the way a real person does.
package approvalstest

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"slices"
	"testing"

	"github.com/codefreex/kestiro/pkg/approvals"
)

// Confirm adds a device for person and signs the approval of r with it.
func Confirm(t testing.TB, svc *approvals.Service, r approvals.Record, person string) *approvals.Presence {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := svc.AddDevice(context.Background(), person, pub, "test device")
	if err != nil {
		t.Fatal(err)
	}
	return &approvals.Presence{KeyID: id, Signature: ed25519.Sign(priv, approvals.PresenceMessage(r, true))}
}

// Approve answers the request id as person, with a device.
func Approve(t testing.TB, svc *approvals.Service, id, person string) approvals.Record {
	t.Helper()
	r, err := svc.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	r, err = svc.Decide(context.Background(), id, approvals.Decision{Approve: true, By: person, Presence: Confirm(t, svc, r, person)})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Browser is a browser with one passkey, made to the letter of the WebAuthn
// specification (ES256, no attestation).
type Browser struct {
	Origin string
	// Host is the site the browser says it is on. Default localhost.
	Host string
	// Unverified leaves out the check of the person.
	Unverified bool

	id   []byte
	key  *ecdsa.PrivateKey
	uses uint32
}

// NewBrowser makes a browser that shows origin.
func NewBrowser(t testing.TB, origin string) *Browser {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &Browser{Origin: origin, Host: approvals.PasskeyHost, id: id, key: k}
}

// ID is the credential id, base64url.
func (b *Browser) ID() string { return base64.RawURLEncoding.EncodeToString(b.id) }

func (b *Browser) client(kind string, challenge []byte) []byte {
	out, _ := json.Marshal(map[string]any{"type": kind, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": b.Origin, "crossOrigin": false})
	return out
}

func (b *Browser) auth(flags byte) []byte {
	h := sha256.Sum256([]byte(b.Host))
	b.uses++
	if !b.Unverified {
		flags |= 0x04
	}
	return binary.BigEndian.AppendUint32(append(h[:], flags|0x01), b.uses)
}

func cborBytes(b []byte) []byte {
	return slices.Concat([]byte{0x59}, binary.BigEndian.AppendUint16(nil, uint16(len(b))), b)
}

// Create answers navigator.credentials.create.
func (b *Browser) Create(challenge []byte) (attestation, client []byte) {
	raw, _ := b.key.PublicKey.Bytes()
	cose := slices.Concat([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, raw[1:33], []byte{0x22, 0x58, 0x20}, raw[33:65])
	auth := slices.Concat(b.auth(0x40), make([]byte, 16), binary.BigEndian.AppendUint16(nil, uint16(len(b.id))), b.id, cose)
	att := slices.Concat([]byte{0xa3}, []byte{0x63}, []byte("fmt"), []byte{0x64}, []byte("none"), []byte{0x67}, []byte("attStmt"), []byte{0xa0}, []byte{0x68}, []byte("authData"), cborBytes(auth))
	return att, b.client("webauthn.create", challenge)
}

// Get answers navigator.credentials.get.
func (b *Browser) Get(challenge []byte) *approvals.Presence {
	client, auth := b.client("webauthn.get", challenge), b.auth(0)
	ch := sha256.Sum256(client)
	sum := sha256.Sum256(slices.Concat(auth, ch[:]))
	sig, _ := ecdsa.SignASN1(rand.Reader, b.key, sum[:])
	return &approvals.Presence{KeyID: b.ID(), Signature: sig, ClientData: client, AuthenticatorData: auth}
}
