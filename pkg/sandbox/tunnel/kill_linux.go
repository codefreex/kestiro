// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package tunnel

import "syscall"

// killOthers ends every other process in the container, so nothing started in
// one step (a build daemon, for example) is still alive in the next.
func killOthers() { _ = syscall.Kill(-1, syscall.SIGKILL) }
