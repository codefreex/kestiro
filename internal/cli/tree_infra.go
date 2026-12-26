// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"os/exec"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
)

// addInfraCommands adds the commands for servers, clusters and releases.
func addInfraCommands(app *App, root *cobra.Command) {
	c := newPerfCmd(app)
	c.GroupID = "find"
	r := newRolloutCmd(app)
	r.GroupID = "guard"
	a := newAdmissionCmd(app)
	a.GroupID = "guard"
	root.AddCommand(c, r, a)
}

// infraNotStopped refuses to change a machine, a cluster or a website while
// Stop agents is on.
func infraNotStopped(ctx context.Context, app *App) error {
	kill, err := grdKill(ctx, app)
	if err != nil {
		return err
	}
	if e, stopped := kill.Stopped("", ""); stopped {
		return core.Refused("everything is stopped (Stop agents). Start again with: kestiro guard resume %s", grdScopeArg(e))
	}
	return nil
}

// infraShell runs a command line the way the person would in a terminal.
func infraShell(ctx context.Context, line string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", line+"\nexit $LASTEXITCODE")
	}
	return exec.CommandContext(ctx, "/bin/sh", "-c", line)
}

// infraTail is the last part of a program's output, on one line.
func infraTail(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return "..." + string(r[len(r)-n:])
	}
	return s
}
