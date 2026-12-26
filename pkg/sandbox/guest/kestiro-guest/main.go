// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Command kestiro-guest is the first program of a Kestiro virtual machine.
// Kestiro carries it inside itself (see package guest/agent) and hands it to
// every machine it starts, so no disk image has to contain it.
package main

import (
	"os"

	"github.com/codefreex/kestiro/pkg/sandbox/guest"
)

func main() {
	os.Exit(guest.Main(os.Args[1:]))
}
