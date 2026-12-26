// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

// Settings of a layer that only monitors are left out when only enforcing
// layers are asked for.
func TestSetEnforcingOnlySettings(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	centralSrc := []byte("version: 1\nmode: enforce\ndetect: { injection_threshold: 0.8, bulk_pii_threshold: 30 }\ntools:\n  a.get: { kind: read }\n")
	sig, err := Sign(centralSrc, priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	central, err := Load(centralSrc, sig, TrustedKeys{pub}, "central")
	if err != nil || central.Mode != Enforce {
		t.Fatalf("central: %v %v", err, central.Signature)
	}
	local, err := Load([]byte("version: 1\nmode: enforce\ndetect: { injection_threshold: 0.3, bulk_pii_threshold: 2 }\ntools:\n  a.get: { kind: write }\n  b.get_x: { kind: read, money: { amount: amount, default_currency: usd } }\n"), nil, nil, "local")
	if err != nil || local.Mode != Monitor {
		t.Fatalf("local: %v %s", err, local.Mode)
	}
	s := NewSet(central, local)
	for _, tc := range []struct {
		name      string
		got, want any
	}{
		{"injection all", s.InjectionThresholdFor(false), 0.3},
		{"injection enforcing", s.InjectionThresholdFor(true), 0.8},
		{"bulk all", s.BulkPIIThresholdFor(false), 2},
		{"bulk enforcing", s.BulkPIIThresholdFor(true), 30},
		{"kind all", s.KindOfFor("a.get", false), KindWrite},
		{"kind enforcing", s.KindOfFor("a.get", true), KindRead},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, tc.got, tc.want)
		}
	}
	if _, enf, ok := s.ToolSpecLayer("b.get_x"); !ok || enf {
		t.Errorf("b.get_x comes from the monitor-only layer: ok=%v enforcing=%v", ok, enf)
	}
	if _, enf, ok := s.ToolSpecLayer("a.get"); !ok || !enf {
		t.Errorf("a.get comes from the enforcing layer: ok=%v enforcing=%v", ok, enf)
	}
	// With no enforcing layer the name decides the kind.
	if k := NewSet(local).KindOfFor("x.list_items", true); k != KindRead {
		t.Errorf("no enforcing layer: kind %s", k)
	}
}
