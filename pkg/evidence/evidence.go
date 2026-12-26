// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package evidence builds and verifies signed evidence bundles (evidence/v1,
// 06 section 6): a flat folder of files plus evidence.dsse.json, a DSSE
// envelope around an in-toto Statement v1, signed with Ed25519. ENT-016.
package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	EnvelopeFile   = "evidence.dsse.json"
	PayloadType    = "application/vnd.in-toto+json"
	StatementType  = "https://in-toto.io/Statement/v1"
	PredicateType  = "https://kestiro.io/evidence/v1"
	privateKeyFile = "evidence_ed25519.key"
	publicKeyFile  = "evidence_ed25519.pub"
)

// Verification results map to exit codes 0, 1, 2.
type Result int

const (
	Valid        Result = 0
	Invalid      Result = 1
	Inconclusive Result = 2
)

func (r Result) String() string {
	return [...]string{"valid", "invalid", "inconclusive"}[r]
}

// Subject is one file in the bundle.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Predicate describes what produced the bundle.
type Predicate struct {
	Tool        string         `json:"tool"`
	ToolVersion string         `json:"toolVersion"`
	Models      []string       `json:"models,omitempty"`
	ScanIDs     []string       `json:"scanIds,omitempty"`
	Repository  string         `json:"repository,omitempty"`
	Commit      string         `json:"commit,omitempty"`
	Dirty       bool           `json:"dirty"`
	Counts      map[string]int `json:"counts,omitempty"`
	Kind        string         `json:"kind,omitempty"` // e.g. "finding-proof", "recovery", "guard-session"
	SignedAt    time.Time      `json:"signedAt"`
	GeneratedAt time.Time      `json:"generatedAt"`
}

// Statement is an in-toto Statement v1.
type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

// Signature in a DSSE envelope.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Envelope is a DSSE envelope.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signer holds an Ed25519 key.
type Signer struct {
	Priv ed25519.PrivateKey
	Pub  ed25519.PublicKey
}

// KeyID is the hex SHA-256 of the public key.
func (s *Signer) KeyID() string { return KeyID(s.Pub) }

// KeyID of a public key.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

// NewSigner generates a fresh key (tests and first run).
func NewSigner() (*Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Signer{Priv: priv, Pub: pub}, nil
}

// LoadOrCreateSigner returns the key this computer signs proof with, and makes
// one the first time. Where the private half is kept: see keyplace.go.
func LoadOrCreateSigner(dir string) (*Signer, error) {
	k, err := readKeyFile(dir)
	if err != nil {
		return nil, err
	}
	if k != nil {
		return k.open()
	}
	s, err := NewSigner()
	if err != nil {
		return nil, err
	}
	place := KeyInFile
	keychainMu.RLock()
	prefer := newInChain
	keychainMu.RUnlock()
	if prefer != nil && prefer() {
		place = KeyInKeychain
	}
	if _, err := saveSigner(dir, s, place); err != nil {
		return nil, err
	}
	return s, nil
}

// PAE is the DSSE pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

// Bundle signs every regular file in dir (except the envelope) and writes
// evidence.dsse.json. The folder must be flat.
func Bundle(dir string, p Predicate, s *Signer) (*Envelope, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read bundle folder: %w", err)
	}
	var subs []Subject
	for _, e := range entries {
		if e.IsDir() {
			return nil, fmt.Errorf("bundle folder must be flat; found sub-folder %q", e.Name())
		}
		if e.Name() == EnvelopeFile {
			continue
		}
		d, err := fileDigest(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		subs = append(subs, Subject{Name: e.Name(), Digest: map[string]string{"sha256": d}})
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].Name < subs[j].Name })
	now := time.Now().UTC()
	if p.GeneratedAt.IsZero() {
		p.GeneratedAt = now
	}
	p.SignedAt = now
	if p.Tool == "" {
		p.Tool = "kestiro"
	}
	st := Statement{Type: StatementType, Subject: subs, PredicateType: PredicateType, Predicate: p}
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(s.Priv, PAE(PayloadType, payload))
	env := &Envelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{{KeyID: s.KeyID(), Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
	b, _ := json.MarshalIndent(env, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, EnvelopeFile), b, 0o600); err != nil {
		return nil, err
	}
	return env, nil
}

// Report explains a verification.
type Report struct {
	Result    Result     `json:"result"`
	Reasons   []string   `json:"reasons,omitempty"`
	KeyID     string     `json:"key_id,omitempty"`
	Statement *Statement `json:"statement,omitempty"`
}

// Verify checks the envelope signature against trusted keys and every
// subject digest. With no trusted keys the result is at best Inconclusive.
func Verify(dir string, trusted []ed25519.PublicKey) Report {
	raw, err := os.ReadFile(filepath.Join(dir, EnvelopeFile))
	if err != nil {
		return Report{Result: Inconclusive, Reasons: []string{"no " + EnvelopeFile + " in folder"}}
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Report{Result: Invalid, Reasons: []string{"envelope is not valid JSON"}}
	}
	if env.PayloadType != PayloadType {
		return Report{Result: Invalid, Reasons: []string{"unexpected payload type " + env.PayloadType}}
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return Report{Result: Invalid, Reasons: []string{"payload is not base64"}}
	}
	var st Statement
	if err := json.Unmarshal(payload, &st); err != nil {
		return Report{Result: Invalid, Reasons: []string{"statement is not valid JSON"}}
	}
	rep := Report{Statement: &st}
	if st.Type != StatementType || st.PredicateType != PredicateType {
		rep.Result = Invalid
		rep.Reasons = append(rep.Reasons, "not a Kestiro evidence statement")
		return rep
	}
	pae := PAE(env.PayloadType, payload)
	sigOK := false
	for _, sg := range env.Signatures {
		sb, err := base64.StdEncoding.DecodeString(sg.Sig)
		if err != nil {
			continue
		}
		for _, k := range trusted {
			if ed25519.Verify(k, pae, sb) {
				sigOK = true
				rep.KeyID = KeyID(k)
			}
		}
	}
	// A revoked key makes the bundle invalid, whoever trusts it.
	for _, sg := range env.Signatures {
		for _, id := range []string{sg.KeyID, rep.KeyID} {
			if r, revoked := revokedReason(id); id != "" && revoked {
				rep.Result = Invalid
				rep.KeyID = id
				why := "key revoked"
				if r.Reason != "" {
					why += ": " + r.Reason
				}
				rep.Reasons = append(rep.Reasons, why)
				return rep
			}
		}
	}
	// Subjects: every listed file must match, and no unlisted files may exist.
	listed := map[string]bool{}
	for _, s := range st.Subject {
		listed[s.Name] = true
		if strings.ContainsAny(s.Name, `/\`) || s.Name == ".." {
			rep.Result = Invalid
			rep.Reasons = append(rep.Reasons, "subject name escapes the folder: "+s.Name)
			return rep
		}
		d, err := fileDigest(filepath.Join(dir, s.Name))
		if err != nil {
			rep.Result = Invalid
			rep.Reasons = append(rep.Reasons, "missing file "+s.Name)
			continue
		}
		if d != s.Digest["sha256"] {
			rep.Result = Invalid
			rep.Reasons = append(rep.Reasons, "file changed after signing: "+s.Name)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != EnvelopeFile && !listed[e.Name()] {
			rep.Result = Invalid
			rep.Reasons = append(rep.Reasons, "file added after signing: "+e.Name())
		}
	}
	if rep.Result == Invalid {
		return rep
	}
	switch {
	case len(trusted) == 0:
		rep.Result = Inconclusive
		rep.Reasons = append(rep.Reasons, "files match, but no trusted key was given to check the signature")
	case !sigOK:
		rep.Result = Invalid
		rep.Reasons = append(rep.Reasons, "signature does not match any trusted key")
	default:
		rep.Result = Valid
	}
	return rep
}

// ParsePublicKey reads a base64 Ed25519 public key.
func ParsePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

func fileDigest(path string) (string, error) {
	// Bundles can be hundreds of megabytes; never hold one in memory.
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
