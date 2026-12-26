// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Command kestiro is the Kestiro CLI.
package main

import (
	"context"
	"os"
	"os/signal"
	"time"

	"github.com/codefreex/kestiro/internal/cli"
	"github.com/codefreex/kestiro/pkg/core"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	app := &cli.App{Out: os.Stdout, Err: os.Stderr}
	root := cli.Root(app)
	started := time.Now()
	cmd, err := cli.Execute(ctx, root, os.Args[1:])
	stop()
	app.Close()
	cli.RecordUsage(app, cmd, core.CodeOf(err), time.Since(started))
	cli.PrintFailure(app, cmd, os.Args[1:], err)
	os.Exit(core.CodeOf(err))
}
