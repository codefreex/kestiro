// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

// The registry code writes and restores values in a scratch folder of the
// current user. Nothing of the machine is changed.
func TestREQ_FIX018_RegistryGoesBackExactly(t *testing.T) {
	const scratch = `Software\KestiroHardenTest`
	base, _, err := registry.CreateKey(registry.CURRENT_USER, scratch, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	old := registryRoot
	registryRoot = base
	t.Cleanup(func() {
		registryRoot = old
		for p := winLsa; p != ""; p = p[:max(strings.LastIndex(p, `\`), 0)] {
			_ = registry.DeleteKey(base, p)
		}
		base.Close()
		_ = registry.DeleteKey(registry.CURRENT_USER, scratch)
	})
	sys, ctx := OSSystem{}, context.Background()
	name := winSchannel + `TLS 1.0\Server|Enabled`
	kind := settingKinds["registry"]
	before, err := kind.read(ctx, sys, name)
	if err != nil || before != "not set:8" {
		t.Fatalf("before %q %v", before, err)
	}
	s := Setting{ID: "registry:" + name, Before: before, After: "0"}
	for _, v := range []string{"0", before} {
		if err := s.write(ctx, sys, v); err != nil {
			t.Fatal(err)
		}
		if got, err := s.read(ctx, sys); err != nil || got != v {
			t.Fatalf("got %q %v, want %q", got, err, v)
		}
	}
	k, _, err := registry.CreateKey(base, winLsa, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.SetStringValue("RunAsPPL", "yes"); err != nil {
		t.Fatal(err)
	}
	k.Close()
	if _, err := kind.read(ctx, sys, winLsa+"|RunAsPPL"); err == nil {
		t.Fatal("a value that is not a number must not be overwritten")
	}
}
