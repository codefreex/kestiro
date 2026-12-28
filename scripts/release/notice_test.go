// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// shippedModules lists the third-party modules compiled into the kestiro
// binary for every release OS.
func shippedModules(t *testing.T, mod string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		cmd := exec.Command("go", "list", "-deps", "-f", `{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}`, "./cmd/kestiro")
		cmd.Dir = mod
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOOS="+goos, "CGO_ENABLED=0")
		b, err := cmd.Output()
		if err != nil {
			var stderr string
			if ee, ok := err.(*exec.ExitError); ok {
				stderr = string(ee.Stderr)
			}
			t.Fatalf("go list (GOOS=%s): %v\n%s", goos, err, stderr)
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			if f := strings.Fields(sc.Text()); len(f) == 2 {
				out[f[0]] = f[1]
			}
		}
	}
	return out
}

// Regression: NOTICE listed the modules of an older build and missed six
// that are now compiled in. Every shipped module must be named, at the
// version that ships (pseudo-versions are written as their date).
func TestNOTICEListsEveryShippedModule(t *testing.T) {
	mod := moduleDir(t)
	notice, err := os.ReadFile(filepath.Join(mod, "NOTICE"))
	if err != nil {
		t.Fatal(err)
	}
	pseudo := regexp.MustCompile(`^v\d+\.\d+\.\d+-(?:0\.)?(\d{4})(\d{2})(\d{2})\d{6}-[0-9a-f]{12}$`)
	var missing []string
	for path, version := range shippedModules(t, mod) {
		want := version
		if m := pseudo.FindStringSubmatch(version); m != nil {
			want = "(" + m[1] + "-" + m[2] + "-" + m[3] + ")"
		}
		line := regexp.MustCompile(`(?m)^\s+` + regexp.QuoteMeta(path) + `\s+` + regexp.QuoteMeta(want) + `\s`)
		if !line.Match(notice) {
			missing = append(missing, path+" "+version)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("NOTICE does not list these shipped modules at the shipped version:\n  %s", strings.Join(missing, "\n  "))
	}
}
