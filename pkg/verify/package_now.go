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
	files := []string{f.Location.File}
	if full, err := SafeJoin(root, f.Location.File); err != nil {
		p.Unknown = f.Location.File + " is behind a link, so it was not read"
		return p, nil
	} else if _, err := os.Stat(full); err != nil {
		all, err := scan.ListFiles(ctx, os.DirFS(root))
		if err != nil {
			return p, err
		}
		files = nil
		for _, x := range all {
			if deps.IsManifest(x.Rel) {
				files = append(files, x.Rel)
			}
		}
	}
	pkgs, notes := deps.Discover(os.DirFS(root), files)
	for _, k := range pkgs {
		if k.Name != p.Package.Name {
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
