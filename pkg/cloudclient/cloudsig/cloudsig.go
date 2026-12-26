// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

// Package cloudsig defines the statements Kestiro Cloud signs for connected
// machines, and how a machine checks them:
//
//   - a decision: a person answered one held action on one machine;
//   - a policy set: exactly these central policy versions are in force.
//
// Both are signed with the organization's Ed25519 policy key, which a
// machine has trusted since it was linked. A machine never acts on the
// unsigned parts of an answer from the network, so somebody who can change
// traffic, or an old answer sent again, cannot approve an action or bring
// back an older policy.
//
// When a phone answered, the decision also carries the phone's own ECDSA
// P-256 signature, so the machine can check that the person's phone (and
// not only Kestiro Cloud) said yes to exactly this action.
package cloudsig

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"
)

// Statement types. The type is part of what is signed, so a signature for
// one kind of statement can never be used as another.
const (
	TypeDecision  = "kestiro-cloud-decision/v1"
	TypePolicySet = "kestiro-cloud-policy-set/v1"
	// phonePrefix starts the message a paired phone signs.
	phonePrefix = "kestiro-approval-v1"
	// MaxEnvelope is the largest statement a machine reads.
	MaxEnvelope = 1 << 20
)

// Errors a machine tells apart.
var (
	ErrSignature = errors.New("the signature does not match your organization's key")
	ErrFormat    = errors.New("the signed statement is not in a form this version understands")
)

// Envelope is a signed statement as it travels: the exact signed bytes and
// the signature over them.
type Envelope struct {
	Type    string `json:"type"`
	KeyID   string `json:"key_id"`
	Payload string `json:"payload"` // base64 of the signed JSON
	Sig     string `json:"signature"`
}

// Decision is one person's answer to one held action.
type Decision struct {
	OrgID      string    `json:"org_id"`
	MachineID  string    `json:"machine_id"`
	ApprovalID string    `json:"approval_id"`
	RequestID  string    `json:"request_id"` // the machine's own request
	Digest     string    `json:"digest"`     // the exact action
	Answer     string    `json:"answer"`     // approve or deny
	DecidedAt  time.Time `json:"decided_at"`
	PersonID   string    `json:"person_id"`
	Person     string    `json:"person"`          // the name they chose, for people to read
	Email      string    `json:"email,omitempty"` // what they sign in with
	Role       string    `json:"role"`
	Roles      []string  `json:"roles,omitempty"` // what a rule may name, as it was when they answered
	Via        string    `json:"via"`
	StepUp     string    `json:"step_up,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Phone      *Phone    `json:"phone,omitempty"`
}

// RoleNames turns a Cloud role into the roles a rule may name. An Owner may
// do everything an Admin may.
func RoleNames(role string) []string {
	switch role {
	case "":
		return nil
	case "owner":
		return []string{"owner", "admin"}
	}
	return []string{role}
}

// Named reports whether a rule's approver list names a person: by role
// ("role:admin") or by the email they sign in with. Their display name
// never counts, because people choose it themselves.
func Named(approvers, roles []string, email string) bool {
	for _, a := range approvers {
		role, ok := strings.CutPrefix(strings.TrimSpace(a), "role:")
		if !ok {
			if email != "" && strings.EqualFold(strings.TrimSpace(a), email) {
				return true
			}
			continue
		}
		for _, have := range roles {
			if strings.EqualFold(have, strings.TrimSpace(role)) {
				return true
			}
		}
	}
	return false
}

// Phone is the paired phone's own signature on a decision.
type Phone struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"` // SPKI, base64
	Nonce     string `json:"nonce"`
	SignedAt  string `json:"signed_at"`
	Signature string `json:"signature"`
}

// PolicyRef is one policy version in a set.
type PolicyRef struct {
	Scope   string `json:"scope"`
	Target  string `json:"target"`
	Version int    `json:"version"`
	SHA256  string `json:"sha256"`
}

// PolicySet names every central policy in force. Serial grows with every
// change, so a machine refuses a set older than the one it has.
type PolicySet struct {
	OrgID    string      `json:"org_id"`
	Serial   int64       `json:"serial"`
	IssuedAt time.Time   `json:"issued_at"`
	Policies []PolicyRef `json:"policies"`
}

func keyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

func message(typ string, payload []byte) []byte {
	return append([]byte(typ+"\n"), payload...)
}

func seal(typ string, v any, priv ed25519.PrivateKey) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("sign statement: the signing key is damaged")
	}
	payload, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("sign statement: %w", err)
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	b, err := json.Marshal(Envelope{Type: typ, KeyID: keyID(pub), Payload: base64.StdEncoding.EncodeToString(payload),
		Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, message(typ, payload)))})
	if err != nil {
		return "", fmt.Errorf("sign statement: %w", err)
	}
	return string(b), nil
}

func open(typ, raw string, pub ed25519.PublicKey, v any) error {
	if len(raw) > MaxEnvelope {
		return ErrFormat
	}
	var e Envelope
	if err := json.Unmarshal([]byte(raw), &e); err != nil || e.Type != typ {
		return ErrFormat
	}
	payload, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return ErrFormat
	}
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil {
		return ErrFormat
	}
	if len(pub) != ed25519.PublicKeySize || e.KeyID != keyID(pub) || !ed25519.Verify(pub, message(typ, payload), sig) {
		return ErrSignature
	}
	if err := json.Unmarshal(payload, v); err != nil {
		return ErrFormat
	}
	return nil
}

// SignDecision signs d.
func SignDecision(d Decision, priv ed25519.PrivateKey) (string, error) {
	return seal(TypeDecision, d, priv)
}

// OpenDecision checks the organization's signature on raw and, when a phone
// answered, the phone's own signature too.
func OpenDecision(raw string, pub ed25519.PublicKey) (*Decision, error) {
	var d Decision
	if err := open(TypeDecision, raw, pub, &d); err != nil {
		return nil, err
	}
	if d.Answer != "approve" && d.Answer != "deny" {
		return nil, ErrFormat
	}
	if d.Phone != nil {
		if err := d.checkPhone(); err != nil {
			return nil, err
		}
	}
	return &d, nil
}

func (d *Decision) checkPhone() error {
	spki, err := base64.StdEncoding.DecodeString(d.Phone.PublicKey)
	if err != nil {
		return ErrFormat
	}
	msg := PhoneMessage(d.OrgID, d.ApprovalID, d.Answer, d.Digest, d.Phone.Nonce, d.Phone.SignedAt)
	if !VerifyPhone(spki, msg, d.Phone.Signature) {
		return errors.New("the phone's signature does not match this answer")
	}
	return nil
}

// SignPolicySet signs p, with its policies in a fixed order.
func SignPolicySet(p PolicySet, priv ed25519.PrivateKey) (string, error) {
	p.Policies = append([]PolicyRef{}, p.Policies...)
	sort.Slice(p.Policies, func(i, j int) bool {
		a, b := p.Policies[i], p.Policies[j]
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		return a.Target < b.Target
	})
	return seal(TypePolicySet, p, priv)
}

// OpenPolicySet checks the organization's signature on raw.
func OpenPolicySet(raw string, pub ed25519.PublicKey) (*PolicySet, error) {
	var p PolicySet
	if err := open(TypePolicySet, raw, pub, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// PhoneMessage is what a paired phone signs to answer an approval. The
// digest ties the answer to the exact action, the nonce makes it usable
// once.
func PhoneMessage(orgID, approvalID, answer, digest, nonce, signedAt string) []byte {
	return []byte(strings.Join([]string{phonePrefix, orgID, approvalID, answer, digest, nonce, signedAt}, "\n"))
}

// PhoneKeyID names a phone's key: the first 32 hex characters of the
// SHA-256 of its public key.
func PhoneKeyID(spkiBase64 string) (string, error) {
	spki, err := base64.StdEncoding.DecodeString(spkiBase64)
	if err != nil {
		return "", ErrFormat
	}
	h := sha256.Sum256(spki)
	return hex.EncodeToString(h[:16]), nil
}

// VerifyPhone checks an ECDSA P-256 signature with SHA-256, as raw r||s (made
// by WebCrypto) or ASN.1.
func VerifyPhone(spki, msg []byte, sigB64 string) bool {
	pk, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return false
	}
	pub, ok := pk.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(sigB64, "="))
	if err != nil {
		if sig, err = base64.StdEncoding.DecodeString(sigB64); err != nil {
			return false
		}
	}
	sum := sha256.Sum256(msg)
	if len(sig) == 64 {
		return ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return ecdsa.VerifyASN1(pub, sum[:], sig)
}
