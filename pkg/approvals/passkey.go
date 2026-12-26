// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
)

// Passkeys (WebAuthn) as the device confirmation of a gate (GAP-077). The
// browser asks the person for a fingerprint, a face, a PIN or a security
// key; a program that only has the console's address cannot answer.

// PasskeyHost is the name passkeys are bound to. Browsers refuse passkeys
// on an IP address, so the console confirms on localhost.
const PasskeyHost = "localhost"

// Passkey is a public key a browser made for this computer's console.
type Passkey struct {
	ID  string // credential id, base64url
	Key crypto.PublicKey
}

// PasskeyChallenge is what the browser signs to answer a request: the hash
// of PresenceMessage, so the answer is good for this request, this exact
// action and this decision only.
func PasskeyChallenge(r Record, approve bool) []byte {
	h := sha256.Sum256(PresenceMessage(r, approve))
	return h[:]
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

const (
	flagPresent  = 0x01
	flagVerified = 0x04
	flagAttested = 0x40
)

func checkClientData(raw []byte, kind string, challenge []byte, origins []string) error {
	var c clientData
	if err := json.Unmarshal(raw, &c); err != nil {
		return errors.New("the browser's answer could not be read")
	}
	got, err := base64.RawURLEncoding.DecodeString(c.Challenge)
	switch {
	case c.Type != kind:
		return errors.New("the browser answered something else")
	case err != nil || len(challenge) == 0 || !bytes.Equal(got, challenge):
		return errors.New("the confirmation is for a different request")
	case c.CrossOrigin || !slices.Contains(origins, c.Origin):
		return errors.New("the confirmation was given on another page")
	}
	return nil
}

func checkAuthData(a []byte) error {
	want := sha256.Sum256([]byte(PasskeyHost))
	switch {
	case len(a) < 37 || !bytes.Equal(a[:32], want[:]):
		return errors.New("the confirmation is for another site")
	case a[32]&flagPresent == 0 || a[32]&flagVerified == 0:
		return errors.New("the device did not check that it is you")
	}
	return nil
}

// ParsePasskey reads the answer of navigator.credentials.create. challenge
// must be the one that was given out; it is good once.
func ParsePasskey(attestation, client, challenge []byte, origins []string) (*Passkey, error) {
	if err := checkClientData(client, "webauthn.create", challenge, origins); err != nil {
		return nil, err
	}
	v, _, err := readCBOR(attestation, 0)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[any]any)
	auth, _ := m["authData"].([]byte)
	if err := checkAuthData(auth); err != nil {
		return nil, err
	}
	if auth[32]&flagAttested == 0 || len(auth) < 55 {
		return nil, errors.New("the browser sent no key")
	}
	n := int(binary.BigEndian.Uint16(auth[53:55]))
	if n == 0 || n > 1023 || len(auth) < 55+n {
		return nil, errors.New("the browser sent no key")
	}
	id := auth[55 : 55+n]
	key, _, err := readCBOR(auth[55+n:], 0)
	if err != nil {
		return nil, err
	}
	cose, _ := key.(map[any]any)
	pub, err := coseKey(cose)
	if err != nil {
		return nil, err
	}
	return &Passkey{ID: base64.RawURLEncoding.EncodeToString(id), Key: pub}, nil
}

// coseKey reads an ES256, EdDSA or RS256 key (RFC 9053).
func coseKey(m map[any]any) (crypto.PublicKey, error) {
	num := func(k int64) int64 { n, _ := m[k].(int64); return n }
	raw := func(k int64) []byte { b, _ := m[k].([]byte); return b }
	switch {
	case num(1) == 2 && num(3) == -7 && num(-1) == 1 && len(raw(-2)) == 32 && len(raw(-3)) == 32:
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, raw(-2), raw(-3)))
	case num(1) == 1 && num(3) == -8 && num(-1) == 6 && len(raw(-2)) == ed25519.PublicKeySize:
		return ed25519.PublicKey(raw(-2)), nil
	case num(1) == 3 && num(3) == -257 && len(raw(-1)) >= 256 && len(raw(-1)) <= 1024 && len(raw(-2)) > 0 && len(raw(-2)) <= 4:
		e := new(big.Int).SetBytes(raw(-2))
		if e.Int64() < 3 || e.Bit(0) == 0 {
			break
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(raw(-1)), E: int(e.Int64())}, nil
	}
	return nil, errors.New("this device uses a kind of key Kestiro does not support")
}

// verifyPasskey checks an answer of navigator.credentials.get.
func verifyPasskey(pub crypto.PublicKey, msg []byte, p Presence, origins []string) error {
	h := sha256.Sum256(msg)
	if err := checkClientData(p.ClientData, "webauthn.get", h[:], origins); err != nil {
		return err
	}
	if err := checkAuthData(p.AuthenticatorData); err != nil {
		return err
	}
	ch := sha256.Sum256(p.ClientData)
	signed := slices.Concat(p.AuthenticatorData, ch[:])
	sum := sha256.Sum256(signed)
	ok := false
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(k, sum[:], p.Signature)
	case ed25519.PublicKey:
		ok = ed25519.Verify(k, signed, p.Signature)
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], p.Signature) == nil
	}
	if !ok {
		return errors.New("the device signature does not match this request")
	}
	return nil
}

const passkeyPrefix = "passkey:"

func encodePasskey(k crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return "", fmt.Errorf("save the passkey: %w", err)
	}
	return passkeyPrefix + base64.StdEncoding.EncodeToString(der), nil
}

func decodePasskey(s string) (crypto.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(s[len(passkeyPrefix):])
	if err != nil {
		return nil, errors.New("the registered device key is damaged")
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("the registered device key is damaged")
	}
	return k, nil
}

var errCBOR = errors.New("the browser's answer could not be read")

// readCBOR reads the part of CBOR (RFC 8949) WebAuthn uses: whole numbers,
// bytes, text, lists and maps of known length, true, false and null.
func readCBOR(b []byte, depth int) (any, []byte, error) {
	if len(b) == 0 || depth > 8 {
		return nil, nil, errCBOR
	}
	major, info := b[0]>>5, b[0]&31
	b = b[1:]
	n := uint64(info)
	if info >= 24 {
		size := 0
		if info <= 27 {
			size = 1 << (info - 24)
		}
		if size == 0 || len(b) < size {
			return nil, nil, errCBOR
		}
		n = 0
		for _, x := range b[:size] {
			n = n<<8 | uint64(x)
		}
		b = b[size:]
	}
	switch major {
	case 0, 1:
		if n > 1<<62 {
			return nil, nil, errCBOR
		}
		if major == 1 {
			return -1 - int64(n), b, nil
		}
		return int64(n), b, nil
	case 2, 3:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		if major == 3 {
			return string(b[:n]), b[n:], nil
		}
		return b[:n:n], b[n:], nil
	case 4, 5:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		var list []any
		m := map[any]any{}
		for range n {
			k, rest, err := readCBOR(b, depth+1)
			if err != nil {
				return nil, nil, err
			}
			if b = rest; major == 4 {
				list = append(list, k)
				continue
			}
			v, rest, err := readCBOR(b, depth+1)
			if err != nil {
				return nil, nil, err
			}
			b = rest
			switch k.(type) {
			case int64, string:
				m[k] = v
			default:
				return nil, nil, errCBOR
			}
		}
		if major == 4 {
			return list, b, nil
		}
		return m, b, nil
	case 7:
		switch info {
		case 20, 21:
			return info == 21, b, nil
		case 22:
			return nil, b, nil
		}
	}
	return nil, nil, errCBOR
}
