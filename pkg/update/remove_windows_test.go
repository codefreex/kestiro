// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package update

import (
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestRemoveFromUserPathKeepsVariables(t *testing.T) {
	sub := fmt.Sprintf(`Software\KestiroTest%d`, os.Getpid())
	k, _, err := registry.CreateKey(registry.CURRENT_USER, sub, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	defer registry.DeleteKey(registry.CURRENT_USER, sub)
	defer k.Close()
	old := userEnvKey
	userEnvKey = sub
	defer func() { userEnvKey = old }()
	if err := k.SetExpandStringValue("Path", `%USERPROFILE%\go\bin;C:\Kestiro\bin;C:\other`); err != nil {
		t.Fatal(err)
	}
	changed, err := RemoveFromUserPath(`c:\kestiro\BIN\`)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	got, typ, err := k.GetStringValue("Path")
	if err != nil || got != `%USERPROFILE%\go\bin;C:\other` || typ != registry.EXPAND_SZ {
		t.Fatalf("Path = %q (type %d) %v", got, typ, err)
	}
	if changed, err := RemoveFromUserPath(`C:\nothing`); err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
}
