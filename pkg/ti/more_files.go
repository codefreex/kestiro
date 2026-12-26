// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"os"

	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// readByScan reports whether a file has no reader here but one in the scan,
// for example pom.xml, bun.lock and pdm.lock. go.mod says all of go.sum.
func readByScan(name string) bool { return name != "go.sum" && deps.IsManifest(name) }

// componentsOfScan reads such files the way a scan does, so that the advisory
// watch covers every package system that a scan covers.
func componentsOfScan(root string, files []string) ([]Component, []string) {
	if len(files) == 0 {
		return nil, nil
	}
	pkgs, notes := deps.Discover(os.DirFS(root), files)
	var out []Component
	for _, p := range pkgs {
		out = append(out, Component{Ecosystem: string(p.Ecosystem), Name: p.Name, Version: p.Version, File: p.File, Line: p.Line, Direct: p.Direct, Dev: p.Dev})
	}
	return out, notes
}
