// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnitFilesNameTheWorker(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		name, body := UnitFile(goos, "/opt/kestiro", "/home/ana/.kestiro")
		if name == "" || !strings.Contains(body, "service") || !strings.Contains(body, "/opt/kestiro") {
			t.Fatalf("%s: %s %q", goos, name, body)
		}
		if !strings.Contains(body, "KESTIRO_HOME") && goos != "windows" {
			// linux and darwin set the home folder in the unit.
			if goos != "windows" && !strings.Contains(body, "/home/ana/.kestiro") {
				t.Fatalf("%s unit missing home: %s", goos, body)
			}
		}
	}
}

func TestStatusWithoutInstall(t *testing.T) {
	home := t.TempDir()
	st := Current(home)
	if st.Installed || st.Running {
		t.Fatalf("%+v", st)
	}
	if err := WriteRunning(home); err != nil {
		t.Fatal(err)
	}
	st = Current(home)
	if !st.Running || st.PID != os.Getpid() {
		t.Fatalf("running: %+v", st)
	}
	ClearRunning(home)
	if _, err := os.Stat(filepath.Join(home, "service", "running.json")); !os.IsNotExist(err) {
		t.Fatal("record left behind")
	}
}
