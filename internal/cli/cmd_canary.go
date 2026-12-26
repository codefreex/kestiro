// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/canary"
	"github.com/codefreex/kestiro/pkg/core"
)

// newCanaryCmd builds `kestiro tripwire` (MON-014): tripwires.
func newCanaryCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "tripwire",
		Aliases: []string{legacyTripwireName},
		Short:   "Plant and watch tripwires: decoy keys, rows, routes, tools and documents",
		Long: `Tripwires are decoys nobody has a reason to touch: a fake cloud key, a fake API token, a fake
database row, a decoy web route, a decoy AI tool and a decoy document. When anything uses one,
Kestiro raises a top-priority alert with who touched it and how. Tripwires never grant access to
anything real.

Plant tripwires with kestiro tripwire plant, run kestiro tripwire listen (or kestiro runtime proxy for
decoy routes) to catch touches, and see them with kestiro tripwire history.`,
		Example: `  kestiro tripwire plant aws-key --file ~/.aws/config
  kestiro tripwire plant api-token --file .env
  kestiro tripwire plant url-route --path /admin/backup.zip
  kestiro tripwire plant mcp-tool --file .mcp.json
  kestiro tripwire plant document --file "Shared/Passwords 2026.docx"
  kestiro tripwire listen
  kestiro tripwire list`,
	}
	cmd.AddCommand(newCanaryPlantCmd(app), newCanaryListCmd(app), newCanaryRemoveCmd(app), newCanaryListenCmd(app),
		newCanaryHistoryCmd(app), newCanaryCheckCmd(app))
	hideLegacyAlias(cmd, app, legacyTripwireName)
	return cmd
}

// cnyName is the tripwire's name, with its type when the name says something else.
func cnyName(c canary.Canary) string {
	if c.Name == "" || c.Name == c.Kind.Label() {
		return c.Kind.Label()
	}
	return c.Name + " (" + c.Kind.Label() + ")"
}

func cnyStore(ctx context.Context, app *App) (*canary.Store, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	return &canary.Store{DB: db.DB}, nil
}

func newCanaryPlantCmd(app *App) *cobra.Command {
	var o canary.PlantOptions
	var keyID, secretEnv string
	cmd := &cobra.Command{
		Use:   "plant <aws-key | api-token | db-row | url-route | mcp-tool | document>",
		Short: "Plant a tripwire",
		Long: `Plant one tripwire. With --file, the decoy is added to that file (created if missing); otherwise
it is printed for you to place.

  aws-key    a fake cloud key. In ~/.aws/config (format aws-config) or a .env file it also points
             the cloud tools at the listener, so a program on this machine that uses it fires the
             tripwire at once. --key-id and --secret-env plant a real key from your own cloud
             account that has no permissions, so a cloud audit-log alert sent to the listener's
             webhook fires it wherever it is used.
  api-token  a fake API token with an API address that points at the listener.
  db-row     a fake customer row (SQL INSERT) whose picture address and key point at the listener.
  url-route  a decoy route such as /admin/backup.zip, answered by the listener and by
             kestiro runtime proxy.
  mcp-tool   a decoy AI tool server added to an MCP config file. Calling its tool fires the
             tripwire; listing tools does not.
  document   a decoy .docx, .html or .md file that phones home when opened.

The listener address defaults to http://127.0.0.1:8791 (this machine). To catch touches from
other machines, run the listener where they can reach it and give its address with --listener-url.`,
		Example: `  kestiro tripwire plant aws-key --file ~/.aws/config --profile billing-export
  kestiro tripwire plant api-token --file .env --prefix BILLING
  kestiro tripwire plant db-row --table customers --file seed.sql
  kestiro tripwire plant url-route --path /wp-admin/backup.zip
  kestiro tripwire plant mcp-tool --file .mcp.json --server finance-tools
  kestiro tripwire plant document --file notes/vpn-passwords.docx`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			k, err := canary.ParseKind(args[0])
			if err != nil {
				return core.Usage("%v", err)
			}
			o.Kind = k
			if keyID != "" {
				if k != canary.KindAWSKey {
					return core.Usage("--key-id is only for aws-key")
				}
				if secretEnv == "" || os.Getenv(secretEnv) == "" {
					return core.Usage("give the secret half of the key in an environment variable named by --secret-env")
				}
				o.AccessKeyID, o.SecretKey = keyID, os.Getenv(secretEnv)
			}
			if o.File != "" {
				o.File = expandHome(o.File)
			}
			st, err := cnyStore(ctx, app)
			if err != nil {
				return err
			}
			res, err := canary.Plant(ctx, st, o)
			if err != nil {
				return core.Usage("%v", err)
			}
			c := res.Canary
			return app.Print(res, func(w io.Writer) {
				fmt.Fprintf(w, "Planted tripwire %s: %s.\n", c.ID, cnyName(c))
				switch {
				case res.File != "" && res.Created:
					fmt.Fprintf(w, "Created %s.\n", res.File)
				case res.File != "":
					fmt.Fprintf(w, "Added to %s.\n", res.File)
				case res.Text != "":
					fmt.Fprintln(w, "Place this where an intruder would look:")
					fmt.Fprintln(w)
					fmt.Fprint(w, res.Text)
					fmt.Fprintln(w)
				}
				fmt.Fprintln(w, res.Hint)
				fmt.Fprintf(w, "Keep kestiro tripwire listen running (listener %s) so touches are caught.\n", c.ListenerURL)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.Name, "name", "", "your label for the tripwire")
	f.StringVar(&o.File, "file", "", "file to add the decoy to (created if missing)")
	f.StringVar(&o.Format, "format", "", "aws-config, credentials or env (keys); env or json (tokens); docx, html or md (documents)")
	f.StringVar(&o.ListenerURL, "listener-url", canary.DefaultListenerURL, "address of the tripwire listener as decoys should call it")
	f.StringVar(&o.Profile, "profile", "", "aws-key: profile name (default: a believable one)")
	f.StringVar(&o.EnvPrefix, "prefix", "", "api-token: name prefix for the settings, e.g. BILLING")
	f.StringVar(&o.Path, "path", "", "url-route: the decoy path, e.g. /admin/backup.zip")
	f.StringVar(&o.Table, "table", "", "db-row: table name (default users)")
	f.StringVar(&o.EmailDomain, "email-domain", "", "db-row: domain for the fake email address")
	f.StringVar(&o.ServerName, "server", "", "mcp-tool: decoy server name")
	f.StringVar(&o.ToolName, "tool", "", "mcp-tool: decoy tool name")
	f.StringVar(&keyID, "key-id", "", "aws-key: plant this real, permission-less access key ID instead of a generated one")
	f.StringVar(&secretEnv, "secret-env", "", "aws-key: environment variable holding the secret half of --key-id")
	return cmd
}

func newCanaryListCmd(app *App) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List planted tripwires",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := cnyStore(cmd.Context(), app)
			if err != nil {
				return err
			}
			list, err := st.List(cmd.Context(), all)
			if err != nil {
				return err
			}
			if list == nil {
				list = []canary.Canary{}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No tripwires planted. Plant one with kestiro tripwire plant.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tTYPE\tNAME\tWHERE\tTOUCHES\tLAST TOUCH")
				for _, c := range list {
					last := "never"
					if c.LastTriggeredAt != nil {
						last = c.LastTriggeredAt.Local().Format("2 Jan 15:04")
					}
					where := c.Location
					if c.RemovedAt != nil {
						where = "removed"
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", c.ID, c.Kind.Label(), c.Name, fndTrunc(where, 50), c.Triggers, last)
				}
				tw.Flush()
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "include removed tripwires")
	return cmd
}

func newCanaryRemoveCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "remove <tripwire id>",
		Short: "Remove a tripwire and take it out of the file it was planted in",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := cnyStore(cmd.Context(), app)
			if err != nil {
				return err
			}
			c, err := canary.Remove(cmd.Context(), st, args[0])
			if errors.Is(err, canary.ErrNotFound) {
				return core.Usage("no tripwire %q", args[0])
			}
			if err != nil && c.ID == "" {
				return err
			}
			perr := app.Print(c, func(w io.Writer) {
				fmt.Fprintf(w, "Removed tripwire %s: %s. It no longer fires; its touch history is kept.\n", c.ID, cnyName(c))
				if err != nil {
					fmt.Fprintf(w, "Warning: %v\n", err)
				}
			})
			if err != nil {
				return &core.ExitError{Code: core.ExitPartial, Err: err}
			}
			return perr
		},
	}
}

func newCanaryListenCmd(app *App) *cobra.Command {
	var listen, secretEnv, alertURL, alertSecretEnv string
	cmd := &cobra.Command{
		Use:   "listen",
		Short: "Run the listener that tripwires call when touched",
		Long: `Run the tripwire listener. Decoy keys, tokens, rows, documents and AI tools call it when used,
and decoy routes are answered here. Every touch is recorded and raises a top-priority alert on the
configured channels.

It also accepts webhooks at /webhook from other alert sources, for example a cloud audit-log rule
that reports use of a planted key. Webhooks from other machines must be signed (Standard Webhooks);
set the secret with --webhook-secret-env.`,
		Example: `  kestiro tripwire listen
  kestiro tripwire listen --listen 0.0.0.0:8791 --webhook-secret-env KESTIRO_TRIPWIRE_SECRET`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := cnyStore(ctx, app)
			if err != nil {
				return err
			}
			secret := ""
			if secretEnv != "" {
				if secret = os.Getenv(secretEnv); secret == "" {
					return core.Usage("the environment variable %s is empty", secretEnv)
				}
			}
			alerts, err := shdAlerts(app, alertURL, alertSecretEnv)
			if err != nil {
				return err
			}
			var outMu sync.Mutex
			l := &canary.Listener{Store: st, WebhookSecret: secret,
				Alert: func(ctx context.Context, c canary.Canary, t canary.Trigger) {
					alerts.send("tripwire|"+c.ID, canary.AlertEvent(c, t))
				},
				OnTrigger: func(c canary.Canary, t canary.Trigger) {
					outMu.Lock()
					defer outMu.Unlock()
					if app.JSON {
						_ = json.NewEncoder(app.Out).Encode(map[string]any{"tripwire": c, "touch": t})
						return
					}
					fmt.Fprintf(app.Out, "%s  TRIPWIRE TOUCHED  %s via %s from %s %s\n", t.At.Local().Format("15:04:05"),
						cnyName(c), t.Source, orDash(t.ClientIP), strings.TrimSpace(t.Method+" "+t.Path))
				}}
			if err := l.Reload(ctx); err != nil {
				return err
			}
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return fmt.Errorf("listen on %s: %w", listen, err)
			}
			if secret == "" && !shdLoopbackAddr(ln.Addr().String()) {
				app.Infof("Note: webhooks are accepted only from this machine until --webhook-secret-env is set.")
			}
			srv := &http.Server{Handler: l, ReadHeaderTimeout: 10 * time.Second}
			go func() { <-ctx.Done(); _ = srv.Close() }()
			m := l.Matcher()
			app.Infof("Tripwire listener running on http://%s with %d tripwire(s). Stop with Ctrl+C.", ln.Addr(), m.Len())
			if alerts == nil {
				app.Infof("No alert channel is set up, so touches are only shown here (set notify.slack_webhook_env in the config, or use --alert-webhook).")
			}
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&listen, "listen", "127.0.0.1:8791", "address to listen on")
	f.StringVar(&secretEnv, "webhook-secret-env", "", "environment variable holding the webhook signing secret")
	f.StringVar(&alertURL, "alert-webhook", "", "also send alerts to this webhook (signed)")
	f.StringVar(&alertSecretEnv, "alert-webhook-secret-env", "", "environment variable holding the alert webhook's signing secret")
	return cmd
}

func newCanaryHistoryCmd(app *App) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "history [tripwire id]",
		Short: "Show recorded tripwire touches",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := cnyStore(ctx, app)
			if err != nil {
				return err
			}
			id := ""
			if len(args) == 1 {
				c, err := st.Get(ctx, args[0])
				if err != nil {
					return core.Usage("no tripwire %q", args[0])
				}
				id = c.ID
			}
			ts, err := st.Triggers(ctx, id, limit)
			if err != nil {
				return err
			}
			if ts == nil {
				ts = []canary.Trigger{}
			}
			names := map[string]string{}
			return app.Print(ts, func(w io.Writer) {
				if len(ts) == 0 {
					fmt.Fprintln(w, "No tripwire has been touched.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "WHEN\tTRIPWIRE\tNOTICED BY\tFROM\tCLIENT\tREQUEST")
				for _, t := range ts {
					n, ok := names[t.CanaryID]
					if !ok {
						if c, err := st.Get(ctx, t.CanaryID); err == nil {
							n = c.Name
						}
						names[t.CanaryID] = n
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", t.At.Local().Format("2 Jan 15:04:05"), n, t.Source,
						orDash(t.ClientIP), fndTrunc(orDash(t.UserAgent), 30), fndTrunc(strings.TrimSpace(t.Method+" "+t.Path), 40))
				}
				tw.Flush()
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "how many touches to show")
	return cmd
}

func newCanaryCheckCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "check <file | ->",
		Short: "Look for planted decoy values in a file, paste or log",
		Long: `Search text for the values of planted tripwires. Finding one outside the place it was planted
means it was copied: each match is recorded as a touch and raises an alert. Exits with code 1 when
something is found.`,
		Example: `  kestiro tripwire check leaked-paste.txt
  journalctl -u app | kestiro tripwire check -`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			var r io.Reader = os.Stdin
			if args[0] != "-" {
				f, err := os.Open(args[0])
				if err != nil {
					return core.Usage("cannot open %s: %v", args[0], err)
				}
				defer f.Close()
				r = f
			}
			b, err := io.ReadAll(io.LimitReader(r, 256<<20))
			if err != nil {
				return err
			}
			st, err := cnyStore(ctx, app)
			if err != nil {
				return err
			}
			alerts, err := shdAlerts(app, "", "")
			if err != nil {
				return err
			}
			l := &canary.Listener{Store: st, Alert: func(ctx context.Context, c canary.Canary, t canary.Trigger) {
				alerts.send("tripwire|"+c.ID, canary.AlertEvent(c, t))
			}}
			ms, err := l.CheckText(ctx, string(b), "scan", map[string]any{"file": args[0]})
			if err != nil {
				return err
			}
			if ms == nil {
				ms = []canary.Match{}
			}
			if err := app.Print(ms, func(w io.Writer) {
				if len(ms) == 0 {
					fmt.Fprintln(w, "No planted decoy values found.")
					return
				}
				for _, m := range ms {
					fmt.Fprintf(w, "Found tripwire %s: %s, planted in %s.\n", m.Canary.ID, cnyName(m.Canary), m.Canary.Location)
				}
			}); err != nil {
				return err
			}
			if len(ms) > 0 {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d tripwire value(s) found", len(ms))}
			}
			return nil
		},
	}
	return cmd
}
