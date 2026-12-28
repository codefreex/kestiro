// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/worker"
)

func newWorkerCmd(app *App) *cobra.Command {
	var (
		cloudURL, stateDir, enrollFile, name string
		grace                                time.Duration
		once                                 bool
	)
	cmd := &cobra.Command{
		Use:    "worker",
		Short:  "Run hosted jobs on a Kestiro server",
		Hidden: true, // installed and started by Kestiro staff from the staff console
		Long: `Runs on a server that Kestiro staff added. It connects to Kestiro Cloud
with a one-time enroll token, sends heartbeats, takes hosted jobs and runs each
one in fresh isolation (a new folder, a new container or virtual machine, no
network, no credentials from this server). The repository token a customer
gives for a job is used only to clone, outside the isolation.

For a message in a thread it reads the clone, asks the AI model through
Kestiro Cloud and sends back an answer and, if the person allowed it, a
drafted change. The scan runs in fresh isolation like any other job.

It stops taking jobs on SIGTERM or Ctrl-C, lets running jobs finish for the
grace period, then stops them and hands them back to the queue.`,
		Example: `  kestiro worker --cloud-url https://api.kestiro.io --state-dir /var/lib/kestiro-worker \
    --enroll-token-file /etc/kestiro-worker/enroll-token`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cloudURL == "" {
				cloudURL = os.Getenv("KESTIRO_CLOUD_URL")
			}
			if cloudURL == "" {
				return core.Usage("--cloud-url is required (or set KESTIRO_CLOUD_URL)")
			}
			if stateDir == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return core.Usage("--state-dir is required")
				}
				stateDir = filepath.Join(home, ".kestiro", "worker")
			}
			level := slog.LevelInfo
			if app.Verbose > 0 {
				level = slog.LevelDebug
			}
			var h slog.Handler = slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})
			if app.JSON {
				h = slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})
			}
			w, err := worker.New(worker.Config{CloudURL: cloudURL, StateDir: stateDir, EnrollTokenFile: enrollFile, Name: name,
				Version: core.Version, ShutdownGrace: grace, Log: slog.New(h)})
			if err != nil {
				return core.Usage("%v", err)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if once {
				ran, err := w.RunOnce(ctx)
				if err != nil {
					return err
				}
				if !ran {
					app.Infof("No job was waiting.\n")
				}
				return nil
			}
			return w.Run(ctx)
		},
	}
	f := cmd.Flags()
	f.StringVar(&cloudURL, "cloud-url", "", "Kestiro Cloud address (default $KESTIRO_CLOUD_URL)")
	f.StringVar(&stateDir, "state-dir", "", "folder for the worker token and job folders (default ~/.kestiro/worker)")
	f.StringVar(&enrollFile, "enroll-token-file", "", "file with the one-time enroll token from the install")
	f.StringVar(&name, "name", "", "name shown to Kestiro staff (default: host name)")
	f.DurationVar(&grace, "shutdown-grace", 90*time.Second, "how long running jobs may finish after a stop")
	f.BoolVar(&once, "once", false, "take at most one job, run it and exit")
	return cmd
}
