// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package update

import (
	"strings"
	"testing"
)

func TestInstalledByNamesThePackageManager(t *testing.T) {
	for _, tc := range []struct {
		exe, goos string
		files     []string
		want      string
	}{
		{"/opt/homebrew/Cellar/kestiro/0.2.0/bin/kestiro", "darwin", nil, "Homebrew"},
		{"/home/linuxbrew/.linuxbrew/Cellar/kestiro/0.2.0/bin/kestiro", "linux", nil, "Homebrew"},
		{`C:\Users\a\scoop\apps\kestiro\0.2.0\kestiro.exe`, "windows", nil, "Scoop"},
		{"/usr/lib/node_modules/kestiro/node_modules/@kestiro/cli-linux-x64/bin/kestiro", "linux", nil, "npm"},
		{`C:\Users\a\AppData\Local\Microsoft\WinGet\Packages\Codefreex.Kestiro_x\kestiro.exe`, "windows", nil, "winget"},
		{"/usr/bin/kestiro", "linux", []string{"/var/lib/dpkg/info/kestiro.list"}, "apt"},
		{"/usr/bin/kestiro", "linux", []string{"/var/lib/pacman/local/kestiro-*"}, "pacman"},
		{"/usr/bin/kestiro", "linux", []string{"/lib/apk/db/installed"}, "apk"},
		{"/usr/bin/kestiro", "linux", []string{"/var/lib/rpm"}, "dnf"},
		{"/usr/bin/kestiro", "linux", []string{"/licenses/NOTICE"}, "the container image"},
		{"/usr/bin/kestiro", "linux", nil, ""},
		{"/home/a/.local/bin/kestiro", "linux", []string{"/var/lib/dpkg/info/kestiro.list"}, ""},
	} {
		exe := tc.exe
		if tc.goos == "windows" {
			exe = strings.ReplaceAll(exe, `\`, "/")
		}
		has := func(p string) bool {
			for _, f := range tc.files {
				if f == p {
					return true
				}
			}
			return false
		}
		o := installedBy(exe, ownerProbe{goos: tc.goos, exists: has, glob: has})
		got := ""
		if o != nil {
			got = o.Name
			if o.UpdateWith == "" || o.RemoveWith == "" {
				t.Errorf("%s: %s has no commands", tc.exe, o.Name)
			}
		}
		if got != tc.want {
			t.Errorf("installedBy(%s) = %q, want %q", tc.exe, got, tc.want)
		}
	}
}
