// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/verify"
)

// planUpgrade plans the upgrade for the finding: to the smallest version that
// also closes the other open findings of the same package in the same file.
func (e *engine) planUpgrade(ctx context.Context) *Upgrade {
	df := verify.Dependency(e.base.Dir, e.f)
	to := df.Fixed
	var also []*findings.Finding
	if to != "" && df.Found {
		list, err := e.o.Store.List(ctx, findings.Filter{ProjectID: e.o.ProjectID, Statuses: []core.FindingStatus{core.StatusOpen}})
		if err != nil {
			e.note("The other findings of %s could not be read (%s).", df.Package.Name, shortErr(err))
		}
		for i := range list {
			f := &list[i]
			if f.UID == e.f.UID || scan.Kind(f.Kind) != scan.KindDeps || f.Location.File != e.f.Location.File {
				continue
			}
			o := verify.Dependency(e.base.Dir, f)
			if o.Package.Name != df.Package.Name || o.Fixed == "" || len(vulnerable(e.base.Dir, f, o)) == 0 {
				continue
			}
			also = append(also, f)
			if verify.CompareVersions(o.Fixed, to) > 0 {
				to = o.Fixed
			}
		}
		to = e.safeVersion(ctx, df.Package, to)
	}
	u := planUpgrade(e.base.Dir, e.f, to)
	if u == nil {
		return nil
	}
	for _, f := range also {
		u.AlsoFixes = append(u.AlsoFixes, f.ID)
	}
	slices.Sort(u.AlsoFixes)
	reg := e.o.Registry
	if e.o.Offline || reg == nil {
		u.Notes = &ReleaseNotes{Note: "The release notes were not read, because Kestiro was not allowed to look them up."}
		if u.needsHashes != "" {
			e.note("%s keeps a checksum for every package. The new ones could not be looked up offline, so this upgrade was not planned.", u.needsHashes)
			return nil
		}
		return u
	}
	if u.needsHashes != "" {
		sums, err := reg.Checksums(ctx, u.Name, u.To)
		if err == nil {
			for i := range u.Edits {
				if next, ok := withHashes(u.Edits[i].Replace, u.Name, sums); ok && u.Edits[i].Path == u.needsHashes {
					u.Edits[i].Replace = next
				}
			}
		} else {
			e.note("The checksums of %s %s could not be looked up (%s), so this upgrade was not planned.", u.Name, u.To, shortErr(err))
			return nil
		}
	}
	done := e.step(StepNotes, 0, fmt.Sprintf("Reading the release notes of %s from %s to %s", u.Name, u.From, u.To))
	u.Notes = reg.Notes(ctx, u.Ecosystem, u.Name, u.From, u.To)
	switch n := len(u.Notes.Breaking); {
	case len(u.Notes.Releases) == 0:
		done(StepSkipped, u.Notes.Note, nil)
	case n > 0:
		u.Breaking = true
		done(StepDone, fmt.Sprintf("Its authors name %s", plural(n, "breaking change")), nil)
	default:
		done(StepDone, "They name no breaking change", nil)
	}
	return u
}

func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

// safeVersion moves on when the version with the fix has a known flaw itself.
func (e *engine) safeVersion(ctx context.Context, p deps.Package, to string) string {
	if e.o.Advisories == nil || e.o.Offline {
		return to
	}
	start := to
	for i := 0; i < 5; i++ {
		p.Version = strings.TrimPrefix(to, "v")
		found, _, err := e.o.Advisories.Lookup(ctx, []deps.Package{p})
		if err != nil {
			e.note("Kestiro could not check whether %s %s has known flaws of its own (%s).", p.Name, p.Version, shortErr(err))
			return to
		}
		next := to
		for _, a := range found[p.Key()] {
			if fixed := a.FixFor(p.Version); fixed != "" && verify.CompareVersions(fixed, next) > 0 {
				next = fixed
			}
		}
		if next == to {
			break
		}
		to = next
	}
	if to != start {
		e.note("%s %s has another known flaw, so the upgrade goes to %s.", p.Name, start, to)
	}
	return to
}

// lockUpgrade regenerates the lock file of an upgrade. It returns why the
// candidate cannot be used, or "".
func (e *engine) lockUpgrade(ctx context.Context, dir string, c *Candidate, up *Upgrade) string {
	if up.Refresh == "" {
		return ""
	}
	if !e.lang.NeedsNet || !e.network {
		if len(up.Edits) == 0 {
			return "the lock file has to be regenerated, and network access is off"
		}
		if e.lang.NeedsNet {
			e.note("Lock files were not regenerated for the upgrade because network access is off.")
		}
		return ""
	}
	before, _ := deps.Discover(os.DirFS(dir), []string{e.f.Location.File})
	why := e.refreshLock(ctx, dir, up)
	if why != "" {
		if len(up.Edits) == 0 {
			return "the lock file could not be regenerated (" + why + ")"
		}
		e.note("The lock files for %s could not be regenerated (%s); the upgrade candidate only changes the manifest.", up.Name, why)
		return ""
	}
	after, _ := deps.Discover(os.DirFS(dir), []string{e.f.Location.File})
	up.Moved = moved(before, after, up.Name)
	got := ""
	for _, p := range after {
		if p.Name == up.Name && verify.CompareVersions(p.Version, up.To) >= 0 && (got == "" || verify.CompareVersions(p.Version, got) < 0) {
			got = p.Version
		}
	}
	if got != "" && strings.TrimPrefix(got, "v") != up.To {
		// Another package asks for a newer one.
		up.To = strings.TrimPrefix(got, "v")
		if up.Notes != nil && e.o.Registry != nil && !e.o.Offline {
			up.Notes = e.o.Registry.Notes(ctx, up.Ecosystem, up.Name, up.From, up.To)
			up.Breaking = up.Breaking || len(up.Notes.Breaking) > 0
		}
		up.Breaking = up.Breaking || Breaking(up.From, up.To)
	}
	c.Summary, c.Breaking = up.Summary(), up.Breaking
	return ""
}

// refreshLock runs the package manager in isolation and copies the files it
// wrote back. It returns why that did not work, or "".
func (e *engine) refreshLock(ctx context.Context, dir string, up *Upgrade) string {
	for i, f := range sortedKeys(up.Pins) {
		full, err := verify.SafeJoin(dir, pinFile(i))
		if err != nil {
			return shortErr(err)
		}
		if err := os.WriteFile(full, []byte(up.Pins[f]), 0o600); err != nil {
			return shortErr(err)
		}
		defer os.Remove(full)
	}
	sep := "-----KESTIRO-FILE-" + verify.NewNonce() + "-----"
	r, err := e.isolated(ctx, verify.RunSpec{Dir: dir, Cmd: RefreshCommand(up, sep), Network: true, Online: true, OutputLimit: 32 << 20})
	switch {
	case err != nil:
		return shortErr(err)
	case r.Truncated:
		return "the lock file is too large"
	case !passed(r):
		return lastLine(r)
	}
	wrote := 0
	for name, content := range ParseRefreshOutput(r.Stdout, sep, up.Files) {
		if len(content) == 0 {
			continue
		}
		full, err := verify.SafeJoin(dir, name)
		if err != nil {
			return shortErr(err)
		}
		if err := os.WriteFile(full, content, 0o644); err != nil { //nolint:gosec // a file of the project
			return shortErr(err)
		}
		wrote++
	}
	if wrote == 0 {
		return "the package manager wrote no file"
	}
	return ""
}

// lastLine is the line that says best why a command failed.
func lastLine(r sandbox.Result) string {
	if r.TimedOut {
		return "it took too long"
	}
	lines := strings.Split(strings.TrimSpace(verify.Output(sandbox.Result{Stderr: r.Stderr}, 4000)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		low := strings.ToLower(l)
		if strings.Contains(low, "error") || strings.Contains(low, "could not") || strings.Contains(low, "cannot") {
			return shortText(l)
		}
	}
	return shortText(strings.TrimSpace(lines[len(lines)-1]))
}

func shortText(s string) string {
	if r := []rune(s); len(r) > 240 {
		return string(r[:240]) + "..."
	}
	return s
}
