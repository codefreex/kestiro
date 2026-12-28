// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/protection"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/pubkeys"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
)

// addRuntimeCommands adds connected apps, the receiver and the protection
// layers to `kestiro runtime`.
func addRuntimeCommands(app *App, parent *cobra.Command) {
	parent.AddCommand(newRuntimeLayersCmd(app), newRuntimeAppsCmd(app), newRuntimeReceiverCmd(app), newWrongAlarmCmd(app))
}

func protOpen(ctx context.Context, app *App) (protection.Store, *shdStores, error) {
	st, err := shdOpen(ctx, app)
	if err != nil {
		return protection.Store{}, nil, err
	}
	home, err := store.Home()
	if err != nil {
		return protection.Store{}, nil, err
	}
	return protection.Store{DB: st.db.DB, Home: home, Actor: fndActor()}, st, nil
}

// protPerson makes sure that a person wants less protection: with the
// passphrase that only they know, as the console asks for their device. A
// coding agent that runs kestiro cannot switch off what holds it.
func protPerson(cmd *cobra.Command, app *App, what string, now ...any) error {
	if !grdInteractive() {
		return core.Refused("%s protects less than before, so a person has to confirm it. Run this in a terminal, or change it in the console (kestiro ui)", what)
	}
	svc, err := grdApprovals(cmd.Context(), app)
	if err != nil {
		return err
	}
	fmt.Fprintf(app.Err, "%s protects less than before.\n", what)
	_, err = confirmHere(cmd, app, svc, approvals.Request{Source: approvals.SourceAutonomy, Kind: "protection_lower", Who: "Kestiro",
		What: what, Target: "Protection", Undo: "Set it back with the same command",
		Digest: approvals.ActionDigest(append([]any{"protection_lower", what}, now...)...)})
	return err
}

// protUpdate changes the policy, after a person confirmed it when it
// lowers the protection of anything.
func protUpdate(cmd *cobra.Command, app *App, st *shdStores, what string, change func(*shield.Policy) error) (shield.Policy, error) {
	ctx := cmd.Context()
	cur, err := st.policies.Load(ctx)
	if err != nil {
		return cur, err
	}
	next, err := st.policies.Load(ctx) // a copy of its own to try the change on
	if err != nil {
		return cur, err
	}
	if err := change(&next); err != nil {
		return cur, core.Usage("%v", err)
	}
	apps, err := (&shield.AppStore{DB: st.db.DB}).List(ctx, false)
	if err != nil {
		return cur, err
	}
	var modes []shield.Mode
	for _, a := range apps {
		if a.Mode != "" {
			modes = append(modes, a.Mode)
		}
	}
	if cur.Lowers(&next, modes...) {
		if err := protPerson(cmd, app, what, cur.Version); err != nil {
			return cur, err
		}
	}
	p, err := st.policies.Update(ctx, fndActor(), change)
	if err != nil {
		return p, core.Usage("%v", err)
	}
	return p, nil
}

// ---------------------------------------------------------------------------
// layers (IRD-005)

func newRuntimeLayersCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "layers",
		Short: "Show and set how each protection layer behaves",
		Long: `Kestiro protects a running system in layers: in front of your app, inside your app, on the
server, around AI agents and at package installs. This shows what each layer does with an attack
(watch or block), what it does when Kestiro cannot be reached, and whether it is running now.

Changes reach running programs without a restart.`,
		Example: `  kestiro runtime layers
  kestiro runtime layers set app block
  kestiro runtime layers set host monitor
  kestiro runtime layers set edge --when-away block`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ps, _, err := protOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			return protPrintLayers(cmd.Context(), app, ps, "")
		},
	}
	var away string
	set := &cobra.Command{
		Use:   "set <layer> [monitor | block | off]",
		Short: "Set what one layer does with an attack, or when Kestiro is away",
		Long: `Layers are edge (the proxy), app (libraries inside your apps), host (the server sensor), agents
(Guard hooks in coding agents) and packages (the package firewall).

--when-away says what the layer does when it cannot reach its settings for a minute:
  keep           go on with the last settings
  monitor        record only
  block          refuse
  block_changes  refuse what deletes, sends or pushes; reading and file edits go on

A change that protects less asks for the passphrase in a terminal, so an agent cannot make it.`,
		Example: `  kestiro runtime layers set app block
  kestiro runtime layers set packages --when-away block`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			l, err := shield.ParseLayer(args[0])
			if err != nil {
				return core.Usage("%v", err)
			}
			var m shield.Mode
			if len(args) == 2 {
				if m, err = shield.ParseMode(args[1]); err != nil {
					return core.Usage("%v", err)
				}
			}
			if m == "" && away == "" {
				return core.Usage("say what to change: a mode, --when-away, or both")
			}
			ps, _, err := protOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := shield.SetLayer(&shield.Policy{}, l, m, away); err != nil {
				return core.Usage("%v", err)
			}
			ls, err := ps.Layers(cmd.Context())
			if err != nil {
				return err
			}
			for _, cur := range ls {
				if cur.ID != l || (m == "" || !m.Weaker(cur.Mode)) && (away == "" || !shield.AwayWeaker(away, cur.WhenAway)) {
					continue
				}
				var to []string
				if m != "" && m != cur.Mode {
					to = append(to, m.Label())
				}
				if away != "" && away != cur.WhenAway {
					to = append(to, "when Kestiro is away: "+shield.AwayLabel(away))
				}
				if err := protPerson(cmd, app, fmt.Sprintf("Setting %q to %s", cur.Name, strings.Join(to, ", ")), cur.Mode, cur.WhenAway); err != nil {
					return err
				}
			}
			if err := ps.SetLayer(cmd.Context(), l, m, away); err != nil {
				return core.Usage("%v", err)
			}
			return protPrintLayers(cmd.Context(), app, ps, "Saved. Running programs use it within a few seconds.\n\n")
		},
	}
	set.Flags().StringVar(&away, "when-away", "", "what the layer does when Kestiro cannot be reached: keep, monitor, block or block_changes")
	cmd.AddCommand(set)
	return cmd
}

func protPrintLayers(ctx context.Context, app *App, ps protection.Store, first string) error {
	ls, err := ps.Layers(ctx)
	if err != nil {
		return err
	}
	return app.Print(map[string]any{"layers": ls}, func(w io.Writer) {
		fmt.Fprint(w, first)
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "Layer\t\tNow\tWhen Kestiro is away\tRunning")
		for _, l := range ls {
			running := "no; start it with: " + l.Start
			if n := len(l.Running); n > 0 {
				names := make([]string, 0, 3)
				for _, r := range l.Running[:min(n, 3)] {
					names = append(names, r.About)
				}
				running = strings.Join(names, ", ")
				if n > 3 {
					running += fmt.Sprintf(" and %d more", n-3)
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", l.ID, l.Name, l.ModeLabel, l.Away, running)
		}
		tw.Flush()
		for _, l := range ls {
			if l.Note != "" {
				fmt.Fprintf(w, "\n%s: %s\n", l.Name, l.Note)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// apps (MON-002, MON-003)

func newRuntimeAppsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "apps",
		Short: "Connect apps that have the Kestiro library inside",
		Long: `The library runs inside your app. It sees each request and the database, shell, file, web,
template and deserialise calls that the request leads to, so it stops an attack at the call it
reaches and leaves everything else alone. It starts in watch-only mode.

Connect an app here, give it the two settings that are shown, and run kestiro runtime receiver.
If Kestiro is not running, your app goes on working with the last settings.`,
		Example: `  kestiro runtime apps add shop --language node
  kestiro runtime apps
  kestiro runtime apps mode shop block`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			ps, _, err := protOpen(ctx, app)
			if err != nil {
				return err
			}
			list, err := ps.Apps(ctx)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"apps": list}, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No app is connected yet. Connect one with: kestiro runtime apps add <name> --language node")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "Name\tKind\tMode\tLibrary\tLast seen")
				for _, a := range list {
					kind, mode := "app", "follows the app layer"
					if a.Kind == shield.KindLogs {
						kind, mode = "logs", "-"
					} else if a.Mode != "" {
						mode = a.Mode.Label()
					}
					seen := "never"
					if a.SeenAt != nil {
						seen = a.SeenAt.Local().Format("2 Jan 15:04")
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.Name, kind, mode, orDash(a.Library), seen)
				}
				tw.Flush()
			})
		},
	}
	cmd.AddCommand(newRuntimeAppsAddCmd(app), newRuntimeAppsRemoveCmd(app), newRuntimeAppsModeCmd(app), newRuntimeAppsRulesCmd(app))
	return cmd
}

func newRuntimeAppsAddCmd(app *App) *cobra.Command {
	var lang, addr string
	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Connect an app and show the two settings it needs",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			var how *protection.Setup
			if lang != "" {
				s, ok := protection.SetupFor(lang)
				if !ok {
					return core.Usage("there is no library for %q yet; put kestiro runtime proxy in front of that app", lang)
				}
				how = &s
			}
			ps, _, err := protOpen(ctx, app)
			if err != nil {
				return err
			}
			key, err := ps.SettingsKey()
			if err != nil {
				return err
			}
			a, token, err := (&shield.AppStore{DB: ps.DB}).Add(ctx, args[0], ps.Actor, shield.PublicKey(key))
			if err != nil {
				return core.Usage("%v", err)
			}
			out := map[string]any{"app": a, "env": map[string]string{"KESTIRO_APP_URL": addr, "KESTIRO_APP_TOKEN": token}}
			if how != nil {
				out["setup"] = how
			}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Connected %s. Give the app these two settings. The token is shown only once; keep it with your other secrets.\n\n", a.Name)
				fmt.Fprintf(w, "  KESTIRO_APP_URL=%s\n  KESTIRO_APP_TOKEN=%s\n\n", addr, token)
				if how != nil {
					protPrintSetup(w, *how)
				} else {
					fmt.Fprintln(w, "Add the library to your app: kestiro runtime sdk")
				}
				fmt.Fprintln(w, "\nThen run kestiro runtime receiver. The app starts in the mode of the app layer (watch-only at first).")
			})
		},
	}
	cmd.Flags().StringVar(&lang, "language", "", "show the steps for node, python, php, go, java, dotnet or ruby")
	cmd.Flags().StringVar(&addr, "receiver-url", "http://"+protection.ReceiverAddr, "address where the app reaches kestiro runtime receiver")
	return cmd
}

func protPrintSetup(w io.Writer, s protection.Setup) {
	fmt.Fprintf(w, "%s (%s)\n", s.Name, strings.Join(s.Works, ", "))
	for _, part := range [][2]string{{"  Install:  ", s.Install}, {"  Start:    ", s.Code}} {
		label := part[0]
		for _, l := range strings.Split(part[1], "\n") {
			fmt.Fprintln(w, label+l)
			label = "            "
		}
	}
}

func newRuntimeAppsRemoveCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "remove <name>",
		Short: "Disconnect an app or a log source",
		Long:  "Disconnect an app or a log source. Its key stops working at once. The app itself goes on running with its last settings.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ps, _, err := protOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			a, err := (&shield.AppStore{DB: ps.DB}).Revoke(cmd.Context(), args[0], ps.Actor)
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(a, func(w io.Writer) { fmt.Fprintf(w, "Disconnected %s.\n", a.Name) })
		},
	}
}

func newRuntimeAppsModeCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "mode <name> <monitor | block | off | follow>",
		Short: "Set the mode of one app",
		Long: `Set the mode of one connected app. "follow" goes back to the mode of the app layer. Settings for
a route or a kind of call (kestiro runtime mode --route, --call) still win over it.`,
		Example: `  kestiro runtime apps mode shop block
  kestiro runtime apps mode shop follow`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			var m shield.Mode
			if args[1] != "follow" {
				var err error
				if m, err = shield.ParseMode(args[1]); err != nil {
					return core.Usage("unknown mode %q (use monitor, block, off or follow)", args[1])
				}
			}
			ps, st, err := protOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			p, err := st.policies.Load(cmd.Context())
			if err != nil {
				return err
			}
			apps := &shield.AppStore{DB: ps.DB}
			a, err := apps.Get(cmd.Context(), args[0])
			if err != nil {
				return core.Usage("%v", err)
			}
			or := func(m shield.Mode) shield.Mode {
				if m == "" {
					return p.LayerSetting(shield.LayerApp).Mode
				}
				return m
			}
			if or(m).Weaker(or(a.Mode)) {
				if err := protPerson(cmd, app, "Setting "+a.Name+" to "+or(m).Label(), a.ID, a.Mode); err != nil {
					return err
				}
			}
			a, err = apps.SetMode(cmd.Context(), a.ID, m)
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(a, func(w io.Writer) {
				if m == "" {
					fmt.Fprintf(w, "%s follows the app layer.\n", a.Name)
					return
				}
				fmt.Fprintf(w, "%s: %s. The app uses it at once, without a restart.\n", a.Name, m.Label())
			})
		},
	}
}

func newRuntimeAppsRulesCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "rules <file>",
		Short: "Give connected apps a newer rule file from Kestiro",
		Long: `Every library comes with rules inside. A newer rule file from a Kestiro release (app-rules.json)
reaches all connected apps without updating or restarting them. The file must be signed by Kestiro,
and each library checks the signature again.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := os.ReadFile(expandHome(args[0]))
			if err != nil {
				return core.Usage("cannot read the rule file: %v", err)
			}
			key, err := pubkeys.Release()
			if err != nil {
				return err
			}
			ps, _, err := protOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			v, err := (&shield.AppStore{DB: ps.DB}).AddRules(cmd.Context(), b, key, ps.Actor)
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(map[string]any{"version": v}, func(w io.Writer) {
				fmt.Fprintf(w, "Rules version %d is on its way to every connected app.\n", v)
			})
		},
	}
}

// ---------------------------------------------------------------------------
// receiver (MON-002, MON-006)

func newRuntimeReceiverCmd(app *App) *cobra.Command {
	var listen, cert, key, alertURL, alertSecretEnv, googleAudience, googleAccount string
	var plain bool
	cmd := &cobra.Command{
		Use:   "receiver",
		Short: "Serve connected apps, and take in live traces and logs",
		Long: `Run the address that connected apps and log senders use. It gives each app its signed settings and
records what the app saw. It also takes in OpenTelemetry traces and logs (HTTP and gRPC on the same
address), AWS, Azure and Google Cloud logs, and plain web server lines, and looks in them for brute
force, credential stuffing, scraping, enumeration, impossible travel and attacks.

Send logs and traces with the key from kestiro runtime logs connect:
  OpenTelemetry   OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:7415
  AWS             a Firehose stream or an EventBridge destination to /v1/aws
  Azure           an Event Grid or Function delivery of exported logs to /v1/azure
  Google Cloud    a Pub/Sub push subscription to /v1/google
  Web servers     POST new lines to /v1/lines, or kestiro runtime logs <file> --follow`,
		Example: `  kestiro runtime receiver
  kestiro runtime receiver --listen 0.0.0.0:7415 --tls-cert cert.pem --tls-key key.pem`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if (cert == "") != (key == "") {
				return core.Usage("--tls-cert and --tls-key belong together")
			}
			if cert == "" && !plain && !shdLoopbackAddr(listen) {
				return core.Usage("other computers can reach %s, so keys would travel unprotected; add --tls-cert and --tls-key, or --plain-http when something else adds TLS", listen)
			}
			if (googleAudience == "") != (googleAccount == "") {
				return core.Usage("--google-audience and --google-account belong together")
			}
			ps, st, err := protOpen(ctx, app)
			if err != nil {
				return err
			}
			kill, err := grdKill(ctx, app)
			if err != nil {
				return err
			}
			go kill.Watch(ctx, 0)
			alerts, err := shdAlerts(app, alertURL, alertSecretEnv)
			if err != nil {
				return err
			}
			var mu sync.Mutex
			rec := shield.NewRecorder(st.events, 4096, func(e shield.Event) {
				mu.Lock()
				if app.JSON {
					_ = json.NewEncoder(app.Out).Encode(e)
				} else {
					shdEventLine(app.Out, e)
				}
				mu.Unlock()
				if e.Severity.Rank() >= core.SevHigh.Rank() {
					alerts.send("receiver|"+e.RuleID, notify.Event{Type: notify.EventMonitorAlert, Time: e.At, Title: e.Title,
						Severity: e.Severity, Summary: shield.ActionLabel(e.Action) + ": " + strings.TrimSpace(e.Method+" "+e.Path)})
				}
			})
			defer rec.Close()
			r, err := ps.NewReceiver(ctx, kill, rec, func(err error) { app.Infof("Warning: %v", err) })
			if err != nil {
				return err
			}
			if googleAudience != "" {
				if app.Offline {
					return core.Usage("Google's signing keys cannot be read with --offline; send Google logs with a log key instead")
				}
				r.Google = &shield.GoogleSender{Audience: googleAudience, Account: googleAccount}
			}
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return fmt.Errorf("listen on %s: %w", listen, err)
			}
			scheme := "http"
			if cert != "" {
				scheme = "https"
			}
			app.Infof("Connected apps and log senders can reach Kestiro at %s://%s. Stop with Ctrl+C.", scheme, ln.Addr())
			return r.Serve(ctx, ln, cert, key)
		},
	}
	f := cmd.Flags()
	f.StringVar(&listen, "listen", protection.ReceiverAddr, "address to listen on")
	f.StringVar(&cert, "tls-cert", "", "certificate file for HTTPS")
	f.StringVar(&key, "tls-key", "", "private key file for HTTPS")
	f.BoolVar(&plain, "plain-http", false, "allow other computers to connect without TLS (only behind something that adds it)")
	f.StringVar(&googleAudience, "google-audience", "", "accept Pub/Sub messages signed by Google for this audience")
	f.StringVar(&googleAccount, "google-account", "", "the service account the Pub/Sub push subscription signs as")
	f.StringVar(&alertURL, "alert-webhook", "", "also send alerts to this webhook (signed)")
	f.StringVar(&alertSecretEnv, "alert-webhook-secret-env", "", "environment variable holding the webhook signing secret")
	return cmd
}

// newRuntimeLogsConnectCmd gives a log sender its key.
func newRuntimeLogsConnectCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "connect <name>",
		Short: "Create a key for a sender of live logs and traces",
		Example: `  kestiro runtime logs connect otel-collector
  kestiro runtime logs connect aws-production`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ps, _, err := protOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			a, key, err := (&shield.AppStore{DB: ps.DB}).AddLogs(cmd.Context(), args[0], ps.Actor)
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(map[string]any{"source": a, "key": key}, func(w io.Writer) {
				fmt.Fprintf(w, "Connected %s. The key is shown only once:\n\n  %s\n\n", a.Name, key)
				fmt.Fprintf(w, `Send it as the header X-Kestiro-Key, or:
  OpenTelemetry   OTEL_EXPORTER_OTLP_ENDPOINT=http://%s
                  OTEL_EXPORTER_OTLP_HEADERS="x-kestiro-key=<key>"
  AWS Firehose    HTTP endpoint .../v1/aws with the key as access key
  Azure           .../v1/azure with the header
  Google Cloud    .../v1/google (or --google-audience, which needs no key)
  Web servers     curl -H "X-Kestiro-Key: <key>" --data-binary @access.log http://%s/v1/lines

Run kestiro runtime receiver to take the logs in.
`, protection.ReceiverAddr, protection.ReceiverAddr)
			})
		},
	}
}

// followLog watches one log file until ctx ends.
func followLog(ctx context.Context, app *App, path, format string, keep bool) error {
	ps, st, err := protOpen(ctx, app)
	if err != nil {
		return err
	}
	an := shield.NewLogAnalyzer(shield.DefaultLogThresholds())
	an.Again = time.Hour
	entries, skipped, found := 0, 0, 0
	var mu sync.Mutex
	go (&shield.RunningStore{DB: ps.DB}).Keep(ctx, shield.Running{Layer: "logs", Instance: protection.Instance(), About: path}, func() map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return map[string]any{"entries": entries, "skipped": skipped, "detections": found}
	})
	app.Infof("Watching %s. Stop with Ctrl+C.", path)
	err = shield.FollowLog(ctx, path, format, false, func(list []shield.LogEntry, bad int) {
		mu.Lock()
		defer mu.Unlock()
		entries, skipped = entries+len(list), skipped+bad
		for _, e := range list {
			for _, ev := range an.Add(e) {
				found++
				if keep {
					if stored, err := st.events.Insert(context.Background(), ev); err == nil {
						ev = stored
					} else {
						app.Infof("Warning: %v", err)
					}
				}
				if app.JSON {
					_ = json.NewEncoder(app.Out).Encode(ev)
				} else {
					shdEventLine(app.Out, ev)
				}
			}
		}
	})
	if errors.Is(err, os.ErrNotExist) {
		return core.Usage("%v", err)
	}
	return err
}
