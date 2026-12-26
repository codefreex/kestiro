// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package console embeds the built web console (dist/) in the kestiro
// binary. dist/ is build output and not in Git, so a fallback page
// (dist-fallback/) that explains how to build the console is embedded too:
// the pattern "dist*" always matches dist-fallback, and also matches dist
// when the console has been built. Nothing is built at run time.
package console

import (
	"embed"
	"io/fs"
)

//go:embed all:dist*
var files embed.FS

// FS returns the console to serve: the built console when it is present,
// otherwise the fallback page.
func FS() fs.FS {
	if sub, err := fs.Sub(files, "dist"); err == nil {
		if _, err := fs.Stat(sub, "index.html"); err == nil {
			return sub
		}
	}
	sub, _ := fs.Sub(files, "dist-fallback")
	return sub
}

// Built reports whether the real console is embedded.
func Built() bool {
	_, err := fs.Stat(files, "dist/index.html")
	return err == nil
}
