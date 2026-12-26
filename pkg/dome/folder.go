// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dome

import (
	"os"
	"path/filepath"
)

// Folder is where coverage files (controls.yaml, playbooks/) live inside
// the Kestiro home: ~/.kestiro/coverage. `kestiro coverage map --init`
// writes there.
const Folder = "coverage"

// LegacyFolders are the names older versions used, newest first. Their files
// are still read until a file of the same name exists in Folder.
var LegacyFolders = []string{"protection", "dome"}

// FolderPath returns where to read name (a file or folder inside the
// coverage folder) under home: the new folder when it has it, otherwise the
// first old folder that does, otherwise the new folder. The CLI and the local
// API both resolve coverage files with it.
func FolderPath(home, name string) string {
	p := filepath.Join(home, Folder, name)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	for _, old := range LegacyFolders {
		lp := filepath.Join(home, old, name)
		if _, err := os.Stat(lp); err == nil {
			return lp
		}
	}
	return p
}
