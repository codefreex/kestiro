// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
)

func newCloudSyncCmd(app *App) *cobra.Command {
	var watch bool
	var every time.Duration
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Apply stops and policies from Kestiro Cloud to this machine now",
		Long: `Reads the stops that are active in Kestiro Cloud for this machine and applies them to the local Guard,
so running gateways and hooks refuse new actions. When a stop is lifted in Cloud, the matching stop here
is lifted too. Stops someone made on this machine are never lifted by Cloud. Your organization's signed
policies are read and checked as well; older, changed or unsigned ones are refused.

A linked machine does this by itself (see kestiro cloud follow). With --watch this command keeps checking
stops (every 2 seconds by default) until you press Ctrl+C. Needs a linked machine (kestiro cloud link).`,
		Example: `  kestiro cloud sync
  kestiro cloud sync --watch`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if app.Offline {
				return core.Refused("--offline is set, so Kestiro Cloud was not contacted")
			}
			if every < 500*time.Millisecond {
				return core.Usage("--every must be at least 500ms")
			}
			ce, err := openCloud(ctx, app)
			if err != nil {
				return err
			}
			if ce.profile.MachineID == "" {
				return core.Usage("this machine is not linked to Kestiro Cloud. Run: kestiro cloud link")
			}
			cred, err := ce.secrets.Get(cloudclient.SecretMachine)
			if err != nil {
				return core.Usage("the machine credential is missing from this computer. Run: kestiro cloud link --force")
			}
			c, err := cloudclient.New(cloudclient.ServerFor("", ce.profile, nil))
			if err != nil {
				return err
			}
			c.MachineToken = cred
			ks, err := grdKill(ctx, app)
			if err != nil {
				return err
			}
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			once := func() (*gateway.CloudSyncResult, error) {
				// The same reconciliation a linked gateway runs itself.
				res, err := gateway.SyncCloudStops(ctx, db, ks, gateway.CloudLink{Client: c, MachineID: ce.profile.MachineID, Version: core.Version})
				if cloudclient.IsCode(err, "component_revoked") {
					return nil, core.Usage("this machine was disconnected from the organization. Run: kestiro cloud link --force")
				}
				if err != nil {
					return nil, cloudErr(err)
				}
				return res, nil
			}
			report := func(w io.Writer, r *gateway.CloudSyncResult) {
				for _, e := range r.Stopped {
					fmt.Fprintf(w, "Stopped %s (from Kestiro Cloud: %s).\n", killswitch.Label(e.Scope, e.Target), e.Reason)
				}
				for _, e := range r.Resumed {
					fmt.Fprintf(w, "Resumed %s (lifted in Kestiro Cloud).\n", killswitch.Label(e.Scope, e.Target))
				}
			}
			if !watch {
				r, err := once()
				if err != nil {
					return err
				}
				if cw, err := cloudWorker(ctx, app, "terminal"); err != nil {
					return err
				} else if _, err := cw.SyncPolicies(ctx); err != nil && cloudclient.StatusOf(err) != 404 {
					app.Infof("%s", capitalise(err.Error()))
				}
				return app.Print(r, func(w io.Writer) {
					report(w, r)
					if len(r.Stopped) == 0 && len(r.Resumed) == 0 {
						fmt.Fprintf(w, "Up to date: %d stop%s active in Kestiro Cloud, nothing to change here.\n", r.Active, plural(r.Active, "", "s"))
					}
				})
			}
			app.Infof("Watching Kestiro Cloud for stops every %s. Press Ctrl+C to end.", every)
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				r, err := once()
				switch {
				case err != nil && core.CodeOf(err) == core.ExitUsage:
					return err
				case err != nil:
					app.Infof("Could not reach Kestiro Cloud: %v (trying again)", err)
				case app.JSON:
					if len(r.Stopped)+len(r.Resumed) > 0 {
						_ = app.Print(r, nil)
					}
				default:
					report(app.Out, r)
				}
				select {
				case <-ctx.Done():
					return nil
				case <-t.C:
				}
			}
		},
	}
	cmd.Flags().BoolVar(&watch, "watch", false, "keep checking until Ctrl+C")
	cmd.Flags().DurationVar(&every, "every", 2*time.Second, "how often --watch checks")
	return cmd
}
