// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package schemas holds the published JSON Schemas of every command's --json
// output (CLI-003). The .json files are written by scripts/genschemas from
// the types each command prints; do not edit them by hand.
package schemas

import (
	"embed"
	"sort"
	"strings"
)

//go:embed *.json
var files embed.FS

// FileName is the schema file of a command such as "findings list".
func FileName(command string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		command = "kestiro"
	}
	return strings.ReplaceAll(command, " ", ".") + ".json"
}

// For returns the schema of a command (without the leading "kestiro").
func For(command string) ([]byte, bool) {
	b, err := files.ReadFile(FileName(command))
	return b, err == nil
}

// Commands lists every command with a schema.
func Commands() []string {
	ents, _ := files.ReadDir(".")
	var out []string
	for _, e := range ents {
		n := strings.ReplaceAll(strings.TrimSuffix(e.Name(), ".json"), ".", " ")
		if n != "kestiro" {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}
