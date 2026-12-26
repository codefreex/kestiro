// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"bytes"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

const (
	idPendingUpdates   = "linux.pending_security_updates"
	idRestartNeeded    = "linux.restart_needed"
	idReleaseSupported = "linux.release_supported"
)

var (
	aptInstLine = regexp.MustCompile(`(?m)^Inst (\S+) (?:\[[^\]]*\] )?\(\S+ ([^)]*)\)`)
	dnfAdvisory = regexp.MustCompile(`(?m)^\S+\s+(?:\w+/)?[Ss]ec\S*\s+(\S+)\s*$`)
)

// pendingUpdatesCheck asks the package manager what it would install, from
// the lists it already has. Nothing is downloaded or installed.
func pendingUpdatesCheck(h *linuxFacts) []Check {
	c := Check{ID: idPendingUpdates, Title: "Security updates are installed", Severity: core.SevHigh, Expected: "No security update is waiting"}
	var pkgs []string
	switch distroFamily(h.sys) {
	case "debian":
		c.Fix = "Run: sudo apt update && sudo apt upgrade"
		if _, err := h.sys.LookPath("apt-get"); err != nil {
			c.Status, c.Detail = StatusUnknown, "apt-get was not found."
			return []Check{c}
		}
		out, err := h.sys.Run(h.ctx, "apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade")
		if err != nil {
			c.Status, c.Detail = StatusUnknown, "apt could not say which updates are waiting: "+firstLine(err.Error())
			return []Check{c}
		}
		for _, m := range aptInstLine.FindAllStringSubmatch(out, -1) {
			if strings.Contains(strings.ToLower(m[2]), "security") {
				pkgs = appendOnce(pkgs, m[1])
			}
		}
	case "rhel":
		c.Fix = "Run: sudo dnf upgrade --security"
		if _, err := h.sys.LookPath("dnf"); err != nil {
			c.Status, c.Detail = StatusUnknown, "dnf was not found."
			return []Check{c}
		}
		out, err := h.sys.Run(h.ctx, "dnf", "-q", "-C", "updateinfo", "list", "--security", "--available")
		if err != nil {
			c.Status, c.Detail = StatusUnknown, "dnf has no list of updates yet. Run: sudo dnf makecache"
			return []Check{c}
		}
		for _, m := range dnfAdvisory.FindAllStringSubmatch(out, -1) {
			pkgs = appendOnce(pkgs, m[1])
		}
	default:
		c.Status, c.Detail = StatusUnknown, "Waiting updates of this Linux distribution are not checked yet."
		return []Check{c}
	}
	if len(pkgs) == 0 {
		c.Status, c.Current = StatusPass, "None waiting in the package lists on this machine"
		return []Check{c}
	}
	c.Status, c.Items = StatusFail, pkgs
	c.Current = fmt.Sprintf("%d waiting: %s", len(pkgs), listOf(pkgs, 8))
	c.Detail = "These updates fix flaws that are public. Attackers use them soon after they are published."
	return []Check{c}
}

// restartCheck: an updated kernel only protects after a restart.
func restartCheck(h *linuxFacts) []Check {
	c := Check{ID: idRestartNeeded, Title: "Updates that need a restart are active", Severity: core.SevMedium, Expected: "The newest installed kernel is running",
		Fix: "Restart the machine at a quiet moment: sudo systemctl reboot"}
	running := strings.TrimSpace(h.read("/proc/sys/kernel/osrelease"))
	if exists(h.sys, "/var/run/reboot-required") || exists(h.sys, "/run/reboot-required") {
		c.Status, c.Current = StatusFail, "The system asks for a restart"
		if p := strings.Fields(h.read("/var/run/reboot-required.pkgs")); len(p) > 0 {
			c.Current += " (" + listOf(p, 5) + ")"
		}
		c.Detail = "An installed update is not in use yet, so the flaw it fixes is still open."
		return []Check{c}
	}
	newest := ""
	for _, k := range globAll(h.sys, "/boot/vmlinuz-*") {
		v := strings.TrimPrefix(path.Base(k), "vmlinuz-")
		if strings.Contains(v, "rescue") || kernelFlavour(v) != kernelFlavour(running) {
			continue
		}
		if newest == "" || versionLess(newest, v) {
			newest = v
		}
	}
	switch {
	case running == "" || newest == "":
		c.Status, c.Detail = StatusNotApplicable, "This machine does not manage its own kernel."
	case versionLess(running, newest):
		c.Status, c.Current = StatusFail, "Running "+running+", installed "+newest
		c.Detail = "The newer kernel is installed but not in use yet, so the flaws it fixes are still open."
	default:
		c.Status, c.Current = StatusPass, "Running "+running
	}
	return []Check{c}
}

// kernelFlavour is the last word of a kernel version ("generic", "amd64").
// Only kernels of the same kind are compared.
func kernelFlavour(v string) string {
	w := v[strings.LastIndexAny(v, "-.")+1:]
	return strings.TrimLeft(w, "0123456789")
}

// versionLess compares numbers inside two version texts.
func versionLess(a, b string) bool {
	na, nb := numbers(a), numbers(b)
	for i := 0; i < len(na) && i < len(nb); i++ {
		if na[i] != nb[i] {
			return na[i] < nb[i]
		}
	}
	return len(na) < len(nb)
}

func numbers(s string) []int {
	var out []int
	in := false
	for _, r := range s {
		if r < '0' || r > '9' {
			in = false
			continue
		}
		if !in {
			out, in = append(out, 0), true
		}
		if n := len(out) - 1; out[n] < 1e9 {
			out[n] = out[n]*10 + int(r-'0')
		}
	}
	return out
}

func releaseCheck(h *linuxFacts) []Check {
	c := Check{ID: idReleaseSupported, Title: "This Linux version still gets security updates", Severity: core.SevCritical, Expected: "A version with free security updates",
		Fix: "Move to a newer version of the distribution. Until then, use its paid extended support if it has one."}
	sets, _ := deps.SystemPackages(releaseFS{h.sys})
	name := osRelease(h.sys)["pretty_name"]
	c.Current = name
	for _, s := range sets {
		if s.Distro.Ended.IsZero() {
			continue
		}
		if c.Current == "" {
			c.Current = s.Distro.Name
		}
		if day := s.Distro.Ended.Format("2 January 2006"); time.Now().After(s.Distro.Ended) {
			c.Status = StatusFail
			c.Detail = "Free security updates ended on " + day + ". New flaws are not fixed any more."
		} else {
			c.Status = StatusPass
			c.Current += ", security updates until " + day
		}
		return []Check{c}
	}
	c.Status, c.Detail = StatusUnknown, "Kestiro does not know until when this version gets security updates."
	return []Check{c}
}

// releaseFS shows only the name and version of this system, next to one
// package entry, so that finding out how long it is supported does not read
// every installed package.
type releaseFS struct{ sys System }

func (r releaseFS) Open(name string) (fs.File, error) {
	var b []byte
	err := fs.ErrNotExist
	switch name {
	case "var/lib/dpkg/status":
		b, err = []byte("Package: base-files\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n\n"), nil
	case "etc/os-release", "usr/lib/os-release", "etc/debian_version":
		b, err = r.sys.ReadFile("/" + name)
	}
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return &memFile{name: path.Base(name), size: int64(len(b)), Reader: bytes.NewReader(b)}, nil
}

type memFile struct {
	name string
	size int64
	*bytes.Reader
}

func (f *memFile) Stat() (fs.FileInfo, error) { return f, nil }
func (f *memFile) Close() error               { return nil }
func (f *memFile) Name() string               { return f.name }
func (f *memFile) Size() int64                { return f.size }
func (f *memFile) Mode() fs.FileMode          { return 0o444 }
func (f *memFile) ModTime() time.Time         { return time.Time{} }
func (f *memFile) IsDir() bool                { return false }
func (f *memFile) Sys() any                   { return nil }
