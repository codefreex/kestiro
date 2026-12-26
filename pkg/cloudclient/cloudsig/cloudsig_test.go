// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cloudsig

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func orgKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func phoneSign(t *testing.T, d *Decision) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	p := &Phone{ID: "phone-1", Name: "Pat's phone", PublicKey: base64.StdEncoding.EncodeToString(spki), Nonce: strings.Repeat("n", 24), SignedAt: "2026-12-24T10:00:00Z"}
	sum := sha256.Sum256(PhoneMessage(d.OrgID, d.ApprovalID, d.Answer, d.Digest, p.Nonce, p.SignedAt))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	p.Signature = base64.RawURLEncoding.EncodeToString(raw)
	d.Phone = p
}

func decision() Decision {
	return Decision{OrgID: "org", MachineID: "machine", ApprovalID: "cloud-1", RequestID: "local-1", Digest: "abc", Answer: "approve",
		DecidedAt: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC), PersonID: "u1", Person: "Pat", Role: "owner", Via: "phone"}
}

func TestDecisionIsBoundToEverythingItSays(t *testing.T) {
	pub, priv := orgKey(t)
	d := decision()
	phoneSign(t, &d)
	raw, err := SignDecision(d, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenDecision(raw, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got.RequestID != "local-1" || got.Phone == nil || got.Phone.ID != "phone-1" {
		t.Fatalf("%+v", got)
	}

	other, _ := orgKey(t)
	if _, err := OpenDecision(raw, other); !errors.Is(err, ErrSignature) {
		t.Fatalf("another organization's key was accepted: %v", err)
	}
	var e Envelope
	if err := json.Unmarshal([]byte(raw), &e); err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.StdEncoding.DecodeString(e.Payload)
	e.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), `"digest":"abc"`, `"digest":"xyz"`, 1)))
	b, _ := json.Marshal(e)
	if _, err := OpenDecision(string(b), pub); !errors.Is(err, ErrSignature) {
		t.Fatalf("a changed action was accepted: %v", err)
	}
	// A phone signature for another action does not pass even when the
	// organization's key signed the statement.
	d.Digest = "xyz"
	raw, _ = SignDecision(d, priv)
	if _, err := OpenDecision(raw, pub); err == nil {
		t.Fatal("the phone never signed this action")
	}
}

func TestStatementsAreNotInterchangeable(t *testing.T) {
	pub, priv := orgKey(t)
	set, err := SignPolicySet(PolicySet{OrgID: "org", Serial: 4, Policies: []PolicyRef{{Scope: "team", Target: "b"}, {Scope: "global"}, {Scope: "team", Target: "a"}}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDecision(set, pub); !errors.Is(err, ErrFormat) {
		t.Fatalf("a policy set was read as a decision: %v", err)
	}
	got, err := OpenPolicySet(set, pub)
	if err != nil || got.Serial != 4 || got.Policies[0].Scope != "global" || got.Policies[1].Target != "a" {
		t.Fatalf("%+v %v", got, err)
	}
	var e Envelope
	_ = json.Unmarshal([]byte(set), &e)
	e.Type = TypeDecision
	b, _ := json.Marshal(e)
	if _, err := OpenDecision(string(b), pub); !errors.Is(err, ErrSignature) {
		t.Fatalf("the type is not signed: %v", err)
	}
}

func FuzzOpenDecision(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw, _ := SignDecision(decision(), priv)
	f.Add(raw)
	f.Add("{}")
	f.Fuzz(func(t *testing.T, s string) {
		if d, err := OpenDecision(s, pub); err == nil && (d.RequestID != "local-1" || d.Digest != "abc") {
			t.Fatalf("accepted %q", s)
		}
	})
}

// TestREQ_GAP002_ANameNeverCountsAsAnApprover: a rule names people by role
// or by the email they sign in with, not by the name they chose.
func TestREQ_GAP002_ANameNeverCountsAsAnApprover(t *testing.T) {
	list := []string{"role:Approver", " ana@example.com ", "Bo Lopes"}
	for _, c := range []struct {
		roles []string
		email string
		want  bool
	}{
		{RoleNames("approver"), "", true},
		{RoleNames("security"), "", false},
		{RoleNames("security"), "Ana@Example.com", true},
		{RoleNames("viewer"), "bo@example.com", false},
		{nil, "", false},
	} {
		if got := Named(list, c.roles, c.email); got != c.want {
			t.Errorf("%v %q: %v", c.roles, c.email, got)
		}
	}
	if !Named([]string{"role:admin"}, RoleNames("owner"), "") || Named([]string{"role:owner"}, RoleNames("admin"), "") {
		t.Error("an Owner may do what an Admin may, not the other way round")
	}
	if Named([]string{"role:", ""}, RoleNames(""), "") {
		t.Error("an empty entry matched")
	}
}
