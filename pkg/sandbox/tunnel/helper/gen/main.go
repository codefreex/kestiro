// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Command gen rebuilds the embedded kestiro-net programs. Run it through
// `go generate ./pkg/sandbox/tunnel/helper`.
package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/codefreex/kestiro/pkg/sandbox/tunnel/helper/build"
)

func main() {
	out := "."
	files, err := build.All(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		log.Fatal(err)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(out, name), data, 0o600); err != nil {
			log.Fatal(err)
		}
	}
}
