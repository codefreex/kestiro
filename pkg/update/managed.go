// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package update

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Owner is the package manager that installed the running program. When there
// is one, Kestiro does not replace or delete the program itself: the package
// manager would lose track of it.
type Owner struct {
	// Name is what people call it, e.g. "Homebrew".
	Name string `json:"name"`
	// UpdateWith and RemoveWith are the commands to run instead.
	UpdateWith string `json:"update_with"`
	RemoveWith string `json:"remove_with"`
}

// ownerProbe lets tests describe another machine.
type ownerProbe struct {
	goos   string
	exists func(path string) bool
	glob   func(pattern string) bool
}

func hostProbe() ownerProbe {
	return ownerProbe{
		goos:   runtime.GOOS,
		exists: func(p string) bool { _, err := os.Stat(p); return err == nil },
		glob:   func(p string) bool { m, _ := filepath.Glob(p); return len(m) > 0 },
	}
}

// InstalledBy reports the package manager that owns exe, or nil when Kestiro
// was installed with the install script or by hand.
func InstalledBy(exe string) *Owner { return installedBy(exe, hostProbe()) }

func installedBy(exe string, h ownerProbe) *Owner {
	p := strings.ToLower(filepath.ToSlash(exe))
	switch {
	case strings.Contains(p, "/cellar/") || strings.Contains(p, "/homebrew/") || strings.Contains(p, "/linuxbrew/"):
		return &Owner{"Homebrew", "brew upgrade kestiro", "brew uninstall kestiro"}
	case strings.Contains(p, "/scoop/apps/"):
		return &Owner{"Scoop", "scoop update kestiro", "scoop uninstall kestiro"}
	case strings.Contains(p, "/node_modules/"):
		return &Owner{"npm", "npm update -g kestiro", "npm uninstall -g kestiro"}
	case strings.Contains(p, "/microsoft/winget/packages/"):
		return &Owner{"winget", "winget upgrade Codefreex.Kestiro", "winget uninstall Codefreex.Kestiro"}
	}
	// deb, rpm, apk, pacman and the container image all use /usr/bin.
	if h.goos != "linux" || p != "/usr/bin/kestiro" {
		return nil
	}
	switch {
	case h.exists("/var/lib/dpkg/info/kestiro.list"):
		return &Owner{"apt", "download the new .deb file from https://github.com/codefreex/kestiro/releases and run: sudo apt install ./<file>", "sudo apt remove kestiro"}
	case h.glob("/var/lib/pacman/local/kestiro-*"):
		return &Owner{"pacman", "update the kestiro-bin package from the AUR", "sudo pacman -R kestiro-bin"}
	case h.exists("/lib/apk/db/installed") || h.exists("/usr/lib/apk/db/installed"):
		return &Owner{"apk", "download the new .apk file from https://github.com/codefreex/kestiro/releases and run: apk add --allow-untrusted ./<file>", "apk del kestiro"}
	case h.exists("/var/lib/rpm") || h.exists("/usr/lib/sysimage/rpm"):
		return &Owner{"dnf", "download the new .rpm file from https://github.com/codefreex/kestiro/releases and run: sudo dnf install ./<file>", "sudo dnf remove kestiro"}
	case h.exists("/.dockerenv") || h.exists("/run/.containerenv") || h.exists("/licenses/NOTICE"):
		return &Owner{"the container image", "docker pull ghcr.io/codefreex/kestiro", "docker rmi ghcr.io/codefreex/kestiro"}
	}
	return nil
}

// managedInstall returns advice when a package manager owns the binary.
func managedInstall(exe string) string {
	o := InstalledBy(exe)
	if o == nil {
		return ""
	}
	return "Kestiro was installed with " + o.Name + ". Update it with: " + o.UpdateWith
}
