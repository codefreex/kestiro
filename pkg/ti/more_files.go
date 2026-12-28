// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"os"
	"path"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// readByScan reports whether a file has no reader here but one in the scan,
// for example pom.xml, bun.lock, pdm.lock and build.gradle. go.mod says all of
// go.sum.
func readByScan(rel string) bool { return path.Base(rel) != "go.sum" && deps.IsPackageFile(rel) }

// componentsOfScan reads such files the way a scan does, so that the advisory
// watch covers every package system that a scan covers.
func componentsOfScan(root string, files []string) ([]Component, []string) {
	if len(files) == 0 {
		return nil, nil
	}
	proj := deps.ReadProject(os.DirFS(root), files)
	var out []Component
	for _, p := range proj.Packages {
		if p.Ecosystem == deps.Go && p.Name == "stdlib" {
			continue // a scan looks at the version of Go itself
		}
		out = append(out, Component{Ecosystem: string(p.Ecosystem), Name: p.Name, Version: p.Version, File: p.File, Line: p.Line, Direct: p.Direct, Dev: p.Dev})
	}
	// Packages that others bring in and no lock file lists, and what a list of
	// requirements leaves open, are for a scan to mention, not for every round
	// of the watch.
	proj.Open = slices.DeleteFunc(proj.Open, func(o deps.Open) bool {
		return o.Packages == 0 && o.Problem == "" || isList(o.File) && !strings.HasPrefix(o.Problem, "Could not")
	})
	return out, proj.Notes()
}

// isList reports whether a file is a list of requirements: one by its name, or
// one that another list includes.
func isList(rel string) bool { return deps.IsRequirements(rel) || !deps.IsPackageFile(rel) }
