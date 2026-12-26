// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !linux

package guest

import (
	"fmt"
	"os"
)

func runInit() int {
	fmt.Fprintln(os.Stderr, "kestiro-guest init only runs as the first process of a Kestiro Linux virtual machine")
	return 2
}
