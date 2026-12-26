// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package approvals

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Presence is a step-up proof: a signature by a device registered to the
// approver over PresenceMessage. The agent's own process cannot produce it
// because the device key never lives on the agent's side (GAP-077).
type Presence struct {
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
	// ClientData and AuthenticatorData come with the signature of a
	// passkey (see passkey.go).
	ClientData        []byte `json:"client_data,omitempty"`
	AuthenticatorData []byte `json:"authenticator_data,omitempty"`
}

// PresenceVerifier checks a presence proof for an approver and returns the
// key id that signed.
type PresenceVerifier interface {
	Verify(ctx context.Context, approver string, msg []byte, p Presence) (keyID string, err error)
}

// PresenceMessage is the exact message a device signs to approve or deny a
// request. It binds the request id, the action digest, the decision and the
// expiry, so a signature cannot be reused for another request or action.
func PresenceMessage(r Record, approve bool) []byte {
	d := "deny"
	if approve {
		d = "approve"
	}
	return []byte("kestiro-approval-v1\n" + r.ID + "\n" + r.Digest + "\n" + d + "\n" + r.ExpiresAt.UTC().Format(tsFormat))
}

// DeviceKeyID is the hex SHA-256 of an Ed25519 public key.
func DeviceKeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

// AddDevice registers an approver's device public key.
func (s *Service) AddDevice(ctx context.Context, approver string, pub ed25519.PublicKey, label string) (string, error) {
	approver = strings.TrimSpace(approver)
	if approver == "" {
		return "", ErrNoApprover
	}
	if len(pub) != ed25519.PublicKeySize {
		return "", errors.New("device key is not an Ed25519 public key")
	}
	id := DeviceKeyID(pub)
	_, err := s.db.ExecContext(ctx, `INSERT INTO approval_devices(approver,key_id,pubkey,label,added_at) VALUES(?,?,?,?,?)
		ON CONFLICT(approver,key_id) DO UPDATE SET label=excluded.label`, strings.ToLower(approver), id,
		base64.StdEncoding.EncodeToString(pub), label, s.now().UTC().Format(tsFormat))
	if err != nil {
		return "", fmt.Errorf("register device: %w", err)
	}
	_ = s.event(ctx, s.db, "device:"+id[:12], approver, "device_added", label)
	return id, nil
}

// RemoveDevice unregisters a device.
func (s *Service) RemoveDevice(ctx context.Context, approver, keyID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM approval_devices WHERE approver=? AND key_id=?`, strings.ToLower(approver), keyID)
	if err != nil {
		return fmt.Errorf("remove device: %w", err)
	}
	_ = s.event(ctx, s.db, "device:"+shortID(keyID), approver, "device_removed", "")
	return nil
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// DeviceVerifier verifies presence proofs against the registered devices of
// an approver. Decide uses it for gates when no other verifier is set.
type DeviceVerifier struct {
	S *Service
	// Origins are the addresses of the console, where passkeys count. A
	// passkey answer given on any other page is refused.
	Origins func() []string
}

// Verify implements PresenceVerifier.
func (v DeviceVerifier) Verify(ctx context.Context, approver string, msg []byte, p Presence) (string, error) {
	var b64, added string
	err := v.S.db.QueryRowContext(ctx, `SELECT pubkey,added_at FROM approval_devices WHERE approver=? AND key_id=?`,
		strings.ToLower(strings.TrimSpace(approver)), p.KeyID).Scan(&b64, &added)
	if err != nil {
		return "", errors.New("the device is not registered to this approver")
	}
	if from, err := time.Parse(tsFormat, added); err != nil || from.After(v.S.now()) {
		return "", fmt.Errorf("the device was added after a reset and works from %s", from.Local().Format("2 January 15:04"))
	}
	if strings.HasPrefix(b64, passkeyPrefix) {
		pub, err := decodePasskey(b64)
		if err != nil {
			return "", err
		}
		var origins []string
		if v.Origins != nil {
			origins = v.Origins()
		}
		if err := verifyPasskey(pub, msg, p, origins); err != nil {
			return "", err
		}
		return p.KeyID, nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return "", errors.New("the registered device key is damaged")
	}
	if !ed25519.Verify(ed25519.PublicKey(raw), msg, p.Signature) {
		return "", errors.New("the device signature does not match this request")
	}
	return p.KeyID, nil
}
