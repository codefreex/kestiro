// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/alerts"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/store"
)

// cloudWebAddress is the web address of the Kestiro Cloud this computer is
// linked to, or empty. The API of Kestiro Cloud is api.<domain> and its
// console app.<domain>; an own server has both at one address.
func cloudWebAddress() string {
	home, err := store.Home()
	if err != nil {
		return ""
	}
	p, err := cloudclient.LoadProfile(home)
	if err != nil || p.MachineID == "" {
		return ""
	}
	u, err := url.Parse(p.Server)
	if err != nil || u.Host == "" {
		return ""
	}
	if rest, ok := strings.CutPrefix(u.Host, "api."); ok {
		u.Host = "app." + rest
	}
	return u.Scheme + "://" + u.Host
}

func newAlertsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "alerts",
		Short: "Choose who is told, where, about what and when",
		Long: `Kestiro tells people when an agent waits for an answer, and about serious findings, urgent
advisories, attacks, incidents, budgets and scheduled jobs. Alerts go to Slack, Microsoft Teams,
Discord, email, a signed webhook, PagerDuty and this computer. Choose for each channel what it
gets, set quiet hours, and send a test.

An alert about a held action says what the agent wants to do, the risk and the time left, and is
repeated before the time runs out. Nobody answering means denied. Alerts never contain secrets.

With a Slack app (not only a webhook) people on the list of approvers can approve, deny and use
Stop agents from Slack. Actions that need a confirmation on a registered device can be denied in
Slack, but not approved.

Kestiro sends alerts while kestiro ui or kestiro alerts run is running, and starts a small helper
in the background when a hook or a command has something to say.`,
		Example: `  kestiro alerts add slack
  kestiro alerts add slack-app --slack-channel "#security"
  kestiro alerts add email --host smtp.example.com --from kestiro@example.com --to security@example.com
  kestiro alerts add pagerduty --only approvals,incidents
  kestiro alerts test slack
  kestiro alerts rules --quiet 22:00-07:00 --timezone Europe/Berlin`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newAlertsListCmd(app), newAlertsAddCmd(app), newAlertsSetCmd(app), newAlertsRemoveCmd(app), newAlertsTestCmd(app),
		newAlertsRulesCmd(app), newAlertsPeopleCmd(app), newAlertsSentCmd(app), newAlertsRunCmd(app))
	return cmd
}

func openAlerts(ctx context.Context, app *App) (*store.DB, *notify.ChannelStore, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, nil, err
	}
	return db, alertChannels(app, db), nil
}

func alertErr(err error) error {
	switch {
	case errors.Is(err, notify.ErrNoChannel):
		return core.Usage("there is no such alert channel; list them with kestiro alerts list")
	case errors.Is(err, notify.ErrBadChannel):
		return core.Usage("%s", strings.TrimPrefix(err.Error(), notify.ErrBadChannel.Error()+": "))
	case errors.Is(err, approvals.ErrNoPerson):
		return core.Usage("there is no such approver; list them with kestiro alerts people")
	}
	return err
}

func catNames(cats []notify.Category) string {
	if len(cats) == 0 {
		return "nothing"
	}
	out := make([]string, len(cats))
	for i, c := range cats {
		out[i] = string(c)
	}
	return strings.Join(out, ", ")
}

func newAlertsListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List the alert channels", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, st, err := openAlerts(cmd.Context(), app)
			if err != nil {
				return err
			}
			list, err := st.List(cmd.Context())
			if err != nil {
				return err
			}
			if list == nil {
				list = []notify.Channel{}
			}
			last := map[string]notify.Delivery{}
			if ds, err := (&notify.DeliveryLog{DB: db.DB}).Recent(cmd.Context(), 200); err == nil {
				for _, d := range ds {
					if _, ok := last[d.Channel]; !ok {
						last[d.Channel] = d
					}
				}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No alert channels yet, so nobody is told when an agent waits for an answer. Add one: kestiro alerts add slack")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tKIND\tSTATE\tGETS\tLAST ALERT")
				for _, c := range list {
					state, l := "on", "none yet"
					if !c.Enabled {
						state = "off"
					}
					if d, ok := last[c.ID]; ok {
						l = when(d.CreatedAt)
						if !d.OK {
							l += ", failed: " + fndTrunc(d.Error, 60)
						}
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.ID, notify.KindLabel(c.Kind), state, catNames(c.Categories), l)
				}
				tw.Flush()
				for _, c := range list {
					if why := alerts.ListenProblem(cmd.Context(), st, c); why != "" {
						fmt.Fprintf(w, "%s: %s.\n", c.ID, why)
					}
				}
			})
		},
	}
}

// alertFlags are what add and set share.
type alertFlags struct {
	label, host, security, username, from, url, slackChannel string
	to, only, env                                            []string
	port                                                     int
	quiet, on, off, newSecret                                bool
}

func (f *alertFlags) add(cmd *cobra.Command, fresh bool) {
	fl := cmd.Flags()
	fl.StringVar(&f.label, "name", "", "name of the channel")
	fl.StringSliceVar(&f.only, "only", nil, "alerts it gets: "+catNames(alertCategoryIDs())+` ("all" for everything)`)
	fl.BoolVar(&f.quiet, "ignore-quiet-hours", false, "send to this channel in quiet hours too")
	fl.StringVar(&f.host, "host", "", "email: SMTP server")
	fl.IntVar(&f.port, "port", 0, "email: port (default 587)")
	fl.StringVar(&f.security, "security", "", "email: starttls (default) or tls")
	fl.StringVar(&f.username, "username", "", "email: user name at the server")
	fl.StringVar(&f.from, "from", "", "email: sender address")
	fl.StringSliceVar(&f.to, "to", nil, "email: who gets it (repeat); approvers with an address get held actions too")
	fl.StringVar(&f.url, "url", "", "webhook: address that takes the signed alerts")
	fl.StringVar(&f.slackChannel, "slack-channel", "", `slack-app: channel the app posts in, for example "#security"`)
	fl.StringSliceVar(&f.env, "secret-env", nil, "read a secret from an environment variable each time, as name=VARIABLE (repeat)")
	if !fresh {
		fl.BoolVar(&f.on, "on", false, "turn the channel on")
		fl.BoolVar(&f.off, "off", false, "turn the channel off")
		fl.BoolVar(&f.newSecret, "new-secret", false, "give the channel new secrets")
	}
}

func alertCategoryIDs() []notify.Category {
	var out []notify.Category
	for _, c := range notify.Categories {
		out = append(out, c.ID)
	}
	return out
}

func (f *alertFlags) apply(cmd *cobra.Command, c *notify.Channel) error {
	ch := cmd.Flags().Changed
	s := &c.Settings
	for name, set := range map[string]func(){
		"name": func() { s.Label = f.label }, "host": func() { s.Host = f.host }, "port": func() { s.Port = f.port },
		"security": func() { s.Security = f.security }, "username": func() { s.Username = f.username }, "from": func() { s.From = f.from },
		"to": func() { s.To = f.to }, "url": func() { s.URL = f.url }, "slack-channel": func() { s.SlackChannel = f.slackChannel },
		"ignore-quiet-hours": func() { c.IgnoreQuiet = f.quiet },
	} {
		if ch(name) {
			set()
		}
	}
	if ch("only") {
		c.Categories = []notify.Category{}
		for _, o := range f.only {
			o = strings.ToLower(strings.TrimSpace(o))
			if o == "all" {
				c.Categories = alertCategoryIDs()
				break
			}
			if !notify.Category(o).Known() {
				return core.Usage("there is no alert group %q; choose from %s", o, catNames(alertCategoryIDs()))
			}
			c.Categories = append(c.Categories, notify.Category(o))
		}
	}
	if len(f.env) > 0 {
		env := map[string]string{}
		for k, v := range s.Env {
			env[k] = v
		}
		for _, e := range f.env {
			k, v, ok := strings.Cut(e, "=")
			if !ok || k == "" {
				return core.Usage("write --secret-env as name=VARIABLE, for example url=SLACK_WEBHOOK")
			}
			env[k] = v
		}
		s.Env = env
	}
	if f.on && f.off {
		return core.Usage("choose --on or --off")
	}
	if f.on {
		c.Enabled = true
	}
	if f.off {
		c.Enabled = false
	}
	return nil
}

// alertAsks says what to paste for each secret.
var alertAsks = map[string]map[string]string{
	notify.KindSlack:   {"url": "Slack webhook address (Slack: your app, Incoming Webhooks)"},
	notify.KindTeams:   {"url": "Microsoft Teams webhook address (Teams: the channel's Workflows, \"Post to a channel when a webhook request is received\")"},
	notify.KindDiscord: {"url": "Discord webhook address (Discord: channel settings, Integrations, Webhooks)"},
	notify.KindSlackApp: {"bot_token": "Slack bot token, xoxb-... (your Slack app, OAuth & Permissions; it needs chat:write)",
		"app_token":      "Slack app-level token, xapp-... for the buttons (Basic Information, App-Level Tokens, connections:write). Leave empty for alerts that only link to Kestiro",
		"signing_secret": "Slack signing secret, only if Slack posts to your own address (Basic Information). Leave empty with Socket Mode"},
	notify.KindEmail:     {"password": "Password for the mail server"},
	notify.KindPagerDuty: {"routing_key": "PagerDuty integration key (service, Integrations, Events API v2)"},
	notify.KindWebhook:   {"secret": "Signing secret, whsec_... (leave empty to make one)"},
}

func (f *alertFlags) secrets(app *App, c notify.Channel) (map[string]string, error) {
	out := map[string]string{}
	in, isFile := connectIn.(*os.File)
	if !isFile || !term.IsTerminal(int(in.Fd())) {
		return out, nil
	}
	for _, name := range notify.SecretNames(c.Kind) {
		if c.Settings.Env[name] != "" || (name == "password" && c.Settings.Username == "") {
			continue
		}
		fmt.Fprintf(app.Err, "%s (it is not shown): ", alertAsks[c.Kind][name])
		b, err := term.ReadPassword(int(in.Fd()))
		fmt.Fprintln(app.Err)
		if err != nil {
			return nil, err
		}
		out[name] = strings.TrimSpace(string(b))
	}
	return out, nil
}

func saveAlertChannel(cmd *cobra.Command, app *App, st *notify.ChannelStore, c notify.Channel, secrets map[string]string, fresh bool) error {
	shown := ""
	if c.Kind == notify.KindWebhook && fresh && secrets["secret"] == "" && c.Settings.Env["secret"] == "" {
		s, err := notify.NewSecret()
		if err != nil {
			return err
		}
		secrets, shown = map[string]string{"secret": s}, s
	}
	before, err := st.List(cmd.Context())
	if err != nil {
		return err
	}
	c, err = st.Save(cmd.Context(), c, secrets, fndActor())
	if err != nil {
		return alertErr(err)
	}
	if len(before) == 0 {
		// The first channel gets news, not history.
		db, err := app.DB(cmd.Context())
		if err != nil {
			return err
		}
		if err := alertTeller(app, db).Hub.Prime(cmd.Context()); err != nil {
			return err
		}
	}
	out := map[string]any{"channel": c}
	if shown != "" {
		out["signing_secret"] = shown
	}
	return app.Print(out, func(w io.Writer) {
		state := "on"
		if !c.Enabled {
			state = "off"
		}
		fmt.Fprintf(w, "%s (%s) is %s and gets: %s\n", c.Name(), c.ID, state, catNames(c.Categories))
		if shown != "" {
			fmt.Fprintf(w, "Signing secret, shown only now. Give it to the receiver so it can check the signature:\n  %s\n", shown)
		}
		fmt.Fprintf(w, "Send a test with kestiro alerts test %s\n", c.ID)
	})
}

func newAlertsAddCmd(app *App) *cobra.Command {
	var f alertFlags
	cmd := &cobra.Command{
		Use: "add <" + strings.Join(notify.Kinds, "|") + ">", Short: "Add a channel for alerts", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("choosing where alerts go"); err != nil {
				return err
			}
			_, st, err := openAlerts(cmd.Context(), app)
			if err != nil {
				return err
			}
			c := notify.Channel{Kind: strings.ToLower(args[0]), Enabled: true}
			if err := f.apply(cmd, &c); err != nil {
				return err
			}
			c.ID = notify.ChannelID(c.Kind, c.Settings.Label)
			if old, err := st.Get(cmd.Context(), c.ID); err == nil && !old.FromFile {
				return core.Usage("there is a channel %s already; change it with kestiro alerts set %s, or give this one a name with --name", c.ID, c.ID)
			}
			sec, err := f.secrets(app, c)
			if err != nil {
				return err
			}
			return saveAlertChannel(cmd, app, st, c, sec, true)
		},
	}
	f.add(cmd, true)
	return cmd
}

func newAlertsSetCmd(app *App) *cobra.Command {
	var f alertFlags
	cmd := &cobra.Command{
		Use: "set <id>", Short: "Change a channel", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("choosing where alerts go"); err != nil {
				return err
			}
			_, st, err := openAlerts(cmd.Context(), app)
			if err != nil {
				return err
			}
			c, err := st.Get(cmd.Context(), args[0])
			if err != nil {
				return alertErr(err)
			}
			if err := f.apply(cmd, &c); err != nil {
				return err
			}
			var sec map[string]string
			if f.newSecret {
				if sec, err = f.secrets(app, c); err != nil {
					return err
				}
			}
			return saveAlertChannel(cmd, app, st, c, sec, f.newSecret)
		},
	}
	f.add(cmd, false)
	return cmd
}

func newAlertsRemoveCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "remove <id>", Short: "Remove a channel and its secrets", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("removing an alert channel"); err != nil {
				return err
			}
			_, st, err := openAlerts(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := st.Remove(cmd.Context(), args[0]); err != nil {
				return alertErr(err)
			}
			app.Infof("Removed %s.", args[0])
			return nil
		},
	}
}

func newAlertsTestCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "test <id>", Short: "Send a test alert to one channel", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, err := openAlerts(cmd.Context(), app)
			if err != nil {
				return err
			}
			res, err := st.Test(cmd.Context(), args[0])
			if err != nil {
				return alertErr(err)
			}
			if err := app.Print(res, func(w io.Writer) {
				if res.OK {
					fmt.Fprintln(w, "The test alert was accepted. Check that it arrived.")
				}
			}); err != nil {
				return err
			}
			if !res.OK {
				return core.Refused("the test alert was not accepted: %s", res.Error)
			}
			return nil
		},
	}
}

func newAlertsPeopleCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "people",
		Short: "Who is told about held actions, and which Slack member is which approver",
		Long: `Lists the approvers. When a Guard policy names approvers, only those are told about an action it
holds; otherwise everyone on this list is. The name is the one policies use and the audit trail
shows. A person can answer from Slack only when their Slack member id is here.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			list, err := approvals.New(db, approvals.Options{}).People(cmd.Context())
			if err != nil {
				return err
			}
			if list == nil {
				list = []approvals.Person{}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No approvers yet. Add one: kestiro alerts people add <name> --email <address>")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "NAME\tEMAIL\tSLACK\tROLES")
				for _, p := range list {
					sl := "-"
					if p.SlackUser != "" {
						sl = strings.TrimPrefix(p.SlackTeam+"/"+p.SlackUser, "/")
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Name, orDash(p.Email), sl, orDash(strings.Join(p.Roles, ", ")))
				}
				tw.Flush()
			})
		},
	}
	var p approvals.Person
	add := &cobra.Command{
		Use: "add <name>", Short: "Add or change an approver", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("changing who may answer"); err != nil {
				return err
			}
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			p.Name = args[0]
			saved, err := approvals.New(db, approvals.Options{}).SavePerson(cmd.Context(), p, fndActor())
			if err != nil {
				return core.Usage("%s", err.Error())
			}
			return app.Print(saved, func(w io.Writer) { fmt.Fprintf(w, "Saved %s.\n", saved.Name) })
		},
	}
	add.Flags().StringVar(&p.Email, "email", "", "address that gets held actions")
	add.Flags().StringVar(&p.SlackTeam, "slack-team", "", "Slack team id (T...)")
	add.Flags().StringVar(&p.SlackUser, "slack-member", "", "Slack member id (U...; in Slack: profile, Copy member ID)")
	add.Flags().StringSliceVar(&p.Roles, "role", nil, "role the person holds, as policies name it (repeat)")
	rm := &cobra.Command{
		Use: "remove <name>", Short: "Remove an approver", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("changing who may answer"); err != nil {
				return err
			}
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			if err := approvals.New(db, approvals.Options{}).RemovePerson(cmd.Context(), args[0], fndActor()); err != nil {
				return alertErr(err)
			}
			app.Infof("Removed %s.", args[0])
			return nil
		},
	}
	cmd.AddCommand(add, rm)
	return cmd
}

func newAlertsSentCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "sent", Short: "Show the alerts that were sent, or could not be", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			list, err := (&notify.DeliveryLog{DB: db.DB}).Recent(cmd.Context(), 50)
			if err != nil {
				return err
			}
			if list == nil {
				list = []notify.Delivery{}
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No alert was sent yet.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "TIME\tCHANNEL\tALERT\tRESULT")
				for _, d := range list {
					res := "accepted"
					if !d.OK {
						res = "failed: " + fndTrunc(d.Error, 80)
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", when(d.CreatedAt), d.Channel, d.EventType, res)
				}
				tw.Flush()
			})
		},
	}
}

func newAlertsRunCmd(app *App) *cobra.Command {
	var untilIdle bool
	var slackAddr, slackID string
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Send alerts until you stop it, without the console",
		Long: `Reads what happens on this computer and sends the alerts, as kestiro ui does while it is open.
Only one Kestiro program sends at a time; the others wait and take over when it ends.

Slack buttons need no public address: Kestiro opens a connection to Slack (Socket Mode). If your
team's Slack app posts to an address instead, give --slack-requests an address on this computer
and put your own HTTPS address in front of it. Every request must carry Slack's signature.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			hub, err := alertHub(ctx, app, db)
			if err != nil {
				return err
			}
			if untilIdle {
				return hub.RunUntilIdle(ctx)
			}
			if slackAddr != "" {
				end, err := serveSlackRequests(ctx, app, db, hub.Channels, slackAddr, slackID)
				if err != nil {
					return err
				}
				defer end()
			}
			app.Infof("Sending alerts. Press Ctrl+C to stop.")
			return hub.Run(ctx)
		},
	}
	cmd.Flags().BoolVar(&untilIdle, "until-idle", false, "end when nothing waits any more")
	cmd.Flags().StringVar(&slackAddr, "slack-requests", "", "take signed button clicks from Slack at this address on this computer, for example 127.0.0.1:7421")
	cmd.Flags().StringVar(&slackID, "slack-channel-id", "slack-app", "the Kestiro channel those clicks belong to")
	return cmd
}

func serveSlackRequests(ctx context.Context, app *App, db *store.DB, st *notify.ChannelStore, addr, id string) (func(), error) {
	host, _, err := net.SplitHostPort(addr)
	if ip := net.ParseIP(host); err != nil || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
		return nil, core.Usage("--slack-requests takes an address on this computer, for example 127.0.0.1:7421; put your HTTPS address in front of it")
	}
	ch, err := st.Get(ctx, id)
	if err != nil {
		return nil, alertErr(err)
	}
	if ch.Kind != notify.KindSlackApp {
		return nil, core.Usage("%s is not a Slack app channel", id)
	}
	gp, err := guard.DefaultPaths()
	if err != nil {
		return nil, err
	}
	kill, err := killswitch.Open(ctx, db, killswitch.Options{SignalPath: gp.KillSignal})
	if err != nil {
		return nil, err
	}
	l, err := api.SlackListener(ch, st, approvals.New(db, approvals.Options{}), kill, app.Infof)
	if err != nil {
		return nil, err
	}
	if l.SigningSecret == "" {
		return nil, core.Usage("the channel %s has no signing secret; add it with kestiro alerts set %s --new-secret", id, id)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen for Slack: %w", err)
	}
	hs := &http.Server{Handler: l.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	go func() { _ = hs.Serve(ln) }()
	app.Infof("Taking signed button clicks from Slack at http://%s", ln.Addr())
	return func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}, nil
}
