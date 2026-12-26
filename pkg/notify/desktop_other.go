// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build !windows

package notify

import "os/exec"

func hideWindow(*exec.Cmd) {}
