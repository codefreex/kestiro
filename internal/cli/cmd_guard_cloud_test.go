// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"testing"

	"github.com/codefreex/kestiro/pkg/cloudclient"
)

// TestGuardGatewayFindsCloudLink: gateways started by the CLI follow Cloud
// stops only on a linked machine, with the stored machine credential, and
// never with --offline. The keychain is not opened for an unlinked machine.
func TestGuardGatewayFindsCloudLink(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	saved := cloudSecrets
	t.Cleanup(func() { cloudSecrets = saved })
	opened := 0
	mem := &cloudclient.MemoryStore{}
	cloudSecrets = func(context.Context, *App) (cloudclient.SecretStore, error) { opened++; return mem, nil }
	app := &App{}
	ctx := context.Background()

	if link, err := grdCloudLink(ctx, app); link != nil || err != nil || opened != 0 {
		t.Fatalf("unlinked machine: %+v %v (keychain opened %d times)", link, err, opened)
	}
	p := &cloudclient.Profile{Server: "http://127.0.0.1:9", MachineID: "cmp_42"}
	if err := p.Save(home); err != nil {
		t.Fatal(err)
	}
	if _, err := grdCloudLink(ctx, app); err == nil {
		t.Fatal("a linked machine without its credential must say so")
	}
	if err := mem.Set(cloudclient.SecretMachine, "kcc_secret"); err != nil {
		t.Fatal(err)
	}
	link, err := grdCloudLink(ctx, app)
	if err != nil || link == nil || link.MachineID != "cmp_42" || link.Client.MachineToken != "kcc_secret" || link.Client.BaseURL != "http://127.0.0.1:9" {
		t.Fatalf("linked machine: %+v %v", link, err)
	}
	app.Offline = true
	if link, _ := grdCloudLink(ctx, app); link != nil {
		t.Fatal("--offline must not contact Kestiro Cloud")
	}
}
