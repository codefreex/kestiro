// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// Package is what a project has of a finding's package now.
type Package struct {
	DependencyFacts
	// Flawed are the versions that still have the flaw, the oldest first, and
	// Clean the other ones.
	Flawed, Clean []string
	// File is where they are: the finding's own file, or another one when that
	// one is gone.
	File string
	// Unknown says why nobody can tell, "" when the files could be read.
	Unknown string
}

// PackageNow reads the finding's package again. A lock file that cannot be
// read says nothing, and one that is gone may have made room for another one,
// so neither counts as "the package is no longer used".
func PackageNow(ctx context.Context, root string, f *findings.Finding) (Package, error) {
	p := Package{DependencyFacts: Dependency(root, f), File: f.Location.File}
	if p.Package.Name == "" {
		p.Unknown = "the finding does not say which package it is about"
		return p, nil
	}
	full, err := SafeJoin(root, f.Location.File)
	if err != nil {
		p.Unknown = f.Location.File + " is behind a link, so it was not read"
		return p, nil
	}
	var notes []string
	take := func(pkgs []deps.Package) {
		for _, k := range pkgs {
			if !deps.SameName(k.Ecosystem, k.Name, p.Package.Name) {
				continue
			}
			if k.Version == "" { // nobody can tell which one is installed
				notes = append(notes, k.File+" names "+k.Name+" without an exact version")
				continue
			}
			if !p.Found {
				p.Found, p.Package, p.Declared, p.File = true, k, k.Version, k.File
			}
			to := &p.Clean
			if p.HasFlaw(k.Version) {
				to = &p.Flawed
			}
			if !slices.Contains(*to, k.Version) {
				*to = append(*to, k.Version)
			}
		}
	}
	project := func() (deps.Project, error) {
		all, err := scan.ListFiles(ctx, os.DirFS(root))
		var files []string
		for _, x := range all {
			if deps.IsPackageFile(x.Rel) {
				files = append(files, x.Rel)
			}
		}
		return deps.ReadProjectContext(ctx, os.DirFS(root), files), err
	}
	problems := func(open []deps.Open) {
		for _, o := range open {
			if o.Problem != "" || slices.ContainsFunc(o.Names, func(n string) bool { return deps.SameName(p.Package.Ecosystem, n, p.Package.Name) }) {
				notes = append(notes, o.String())
			}
		}
	}
	if _, err := os.Stat(full); err != nil {
		proj, err := project()
		if err != nil {
			return p, err
		}
		take(proj.Packages)
		problems(proj.Open)
	} else {
		pkgs, open, bad := deps.DiscoverAll(os.DirFS(root), []string{f.Location.File})
		notes = bad
		take(append(pkgs, open...))
		if !p.Found && len(notes) == 0 {
			// The package left this file. It may only have moved into one that
			// this file names, or that a build tool reads with it.
			proj, err := project()
			if err != nil {
				return p, err
			}
			for _, k := range proj.Packages {
				if deps.SameName(k.Ecosystem, k.Name, p.Package.Name) && p.HasFlaw(k.Version) {
					notes = append(notes, fmt.Sprintf("%s no longer names %s, but %s still has version %s", f.Location.File, k.Name, k.File, k.Version))
					break
				}
			}
			problems(proj.Open)
		}
	}
	slices.SortFunc(p.Flawed, CompareVersions)
	slices.SortFunc(p.Clean, CompareVersions)
	switch {
	case len(p.Flawed) > 0:
	case len(notes) > 0:
		p.Unknown = strings.TrimSuffix(notes[0], ".")
	case p.Found && p.Fixed != "" && CompareVersions(p.Clean[len(p.Clean)-1], p.Fixed) < 0:
		p.Unknown = fmt.Sprintf("%s is now at %s, and the advisory names a fix for another major version only (%s)", p.Package.Name, strings.Join(p.Clean, ", "), p.Fixed)
	}
	return p, nil
}

// HasFlaw reports whether a version is the one that was reported, or an older
// one than the fix in the same major version: others have fixes of their own.
func (df DependencyFacts) HasFlaw(v string) bool {
	if df.Fixed != "" && CompareVersions(v, df.Fixed) >= 0 {
		return false
	}
	return v == df.Reported || df.Reported == "" || df.Fixed != "" && major(v) == major(df.Reported)
}

func major(v string) int {
	n, _ := strconv.Atoi(strings.SplitN(strings.TrimLeft(strings.TrimSpace(v), "v^~=<> "), ".", 2)[0])
	return n
}
