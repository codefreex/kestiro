// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Command gen rebuilds the embedded kestiro-guest programs. Run it through
// `go generate ./pkg/sandbox/guest/agent`.
package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/codefreex/kestiro/pkg/sandbox/tunnel/helper/build"
)

func main() {
	files, err := build.Guest.All(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		log.Fatal(err)
	}
	for name, data := range files {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			log.Fatal(err)
		}
	}
}
