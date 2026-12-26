// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package agent holds the Linux builds of kestiro-guest, the first program of
// every virtual machine Kestiro starts (see package guest), so that nobody has
// to build it or put it into a disk image.
//
// The builds are reproducible from pkg/sandbox/guest. Run
//
//	go generate ./pkg/sandbox/guest/agent
//
// after any change there; a test fails while they are out of date.
package agent

import (
	"embed"

	"github.com/codefreex/kestiro/pkg/sandbox/tunnel/helper"
)

//go:generate go run ./gen

//go:embed kestiro-guest-amd64.gz kestiro-guest-arm64.gz manifest.json
var files embed.FS

var set = helper.Set{Files: files, Name: "kestiro-guest", What: "virtual machine agent"}

// Load says what the builds were made from.
func Load() (helper.Manifest, error) { return set.Load() }

// Binary returns the agent for "amd64" or "arm64".
func Binary(arch string) ([]byte, error) { return set.Binary(arch) }
