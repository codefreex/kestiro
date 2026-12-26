// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Command kestiro-net runs inside a container that has no network. It passes
// connections made to a local port to the Kestiro process outside, which
// decides where they may go. It is built for Linux and embedded in Kestiro;
// see pkg/sandbox/tunnel/helper.
package main

import (
	"os"

	"github.com/codefreex/kestiro/pkg/sandbox/tunnel"
)

func main() { os.Exit(tunnel.GuestMain(os.Args[1:])) }
