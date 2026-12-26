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
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/protection"
	"github.com/codefreex/kestiro/pkg/alerts"
	"github.com/codefreex/kestiro/pkg/canary"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/store"
)

// newShieldCmd builds `kestiro runtime` (MON-001 to MON-006): runtime
// monitoring of live traffic, hosts and logs.
func newShieldCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "runtime",
		Aliases: []string{legacyRuntimeName},
		Short:   "Watch and block live attacks (runtime monitoring)",
		Long: `Runtime monitoring watches live traffic and stops attacks before they reach your app.

Put the proxy in front of your app and it checks every request for SQL injection, cross-site
scripting, path traversal, command injection, server-side request forgery, request smuggling,
attack scanners and floods. It starts in monitor mode: attacks are recorded and let through, so
you can see what blocking would do. Switch to block mode for the whole app, one route or one kind
of attack at any time; running proxies pick the change up within seconds, with no restart.

A library inside your app stops attacks at the database, shell, file or web call they reach
(kestiro runtime apps), and kestiro runtime layers shows and sets every layer in one place.

When a finding is confirmed, a temporary block rule stops that exploit at the proxy until the fix
ships, and a live attack becomes a finding to verify and fix.`,
		Example: `  kestiro runtime proxy --upstream http://127.0.0.1:3000 --listen :8080
  kestiro runtime events --follow
  kestiro runtime mode block --route /admin
  kestiro runtime rules add --finding KST-12
  kestiro runtime logs /var/log/nginx/access.log
  kestiro runtime apps add shop --language node
  kestiro runtime layers`,
	}
	cmd.AddCommand(newShieldProxyCmd(app), newShieldEventsCmd(app), newShieldModeCmd(app), newShieldPolicyCmd(app),
		newShieldRulesCmd(app), newShieldLogsCmd(app), newShieldSensorCmd(app), newShieldSDKCmd(app))
	addRuntimeCommands(app, cmd)
	hideLegacyAlias(cmd, app, legacyRuntimeName)
	return cmd
}

type shdStores struct {
	db       *store.DB
	policies *shield.PolicyStore
	rules    *shield.RuleStore
	events   *shield.EventStore
}

func shdOpen(ctx context.Context, app *App) (*shdStores, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	return &shdStores{db: db, policies: &shield.PolicyStore{DB: db.DB}, rules: &shield.RuleStore{DB: db.DB},
		events: &shield.EventStore{DB: db.DB}}, nil
}

// shdAlerter tells people about attacks: on the alert channels (kestiro
// alerts), and on an optional webhook given on the command line.
type shdAlerter struct {
	d     *notify.Dispatcher // the webhook, or nil
	tell  *alerts.Teller
	mu    sync.Mutex
	last  map[string]time.Time
	every time.Duration
	warn  func(string, ...any)
}

func shdAlerts(app *App, webhookURL, webhookSecretEnv string) (*shdAlerter, error) {
	db, err := app.DB(context.Background())
	if err != nil {
		return nil, err
	}
	a := &shdAlerter{tell: alertTeller(app, db), last: map[string]time.Time{}, every: time.Minute, warn: app.Infof}
	var nc notify.Config
	if webhookURL != "" && !app.Offline {
		if webhookSecretEnv == "" {
			return nil, core.Usage("--alert-webhook needs --alert-webhook-secret-env, the name of the environment variable holding the signing secret")
		}
		nc.Webhooks = []notify.WebhookConfig{{Label: "alerts", URL: webhookURL, SecretEnv: webhookSecretEnv}}
	}
	if len(nc.Webhooks) == 0 {
		return a, nil
	}
	chans, err := nc.Channels(os.Getenv)
	if err != nil {
		return nil, core.Usage("alert channel: %v", err)
	}
	a.d = &notify.Dispatcher{Channels: chans}
	return a, nil
}

// nobody reports whether alerts are only shown in the terminal.
func (a *shdAlerter) nobody(ctx context.Context) bool {
	return a.d == nil && !a.tell.Hub.Center().Active(ctx, notify.CatAttacks)
}

// send delivers an alert in the background, at most once a minute per key.
func (a *shdAlerter) send(key string, ev notify.Event) {
	if a == nil {
		return
	}
	a.mu.Lock()
	if t, ok := a.last[key]; ok && time.Since(t) < a.every {
		a.mu.Unlock()
		return
	}
	a.last[key] = time.Now()
	a.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if a.d != nil {
			if _, err := a.d.Send(ctx, ev); err != nil {
				a.warn("Warning: an alert was not delivered: %v", err)
			}
		}
		var err error
		switch ev.Type {
		case notify.EventShieldAttackBlocked, notify.EventCanaryTriggered:
			// Recorded in the database, where the alerts are made from it.
			err = a.tell.Wake(ctx)
		default:
			ev.Type = notify.EventAttackSeen
			_, err = a.tell.Tell(ctx, alerts.KeyOf(ev), ev)
		}
		if err != nil {
			a.warn("Warning: an alert was not queued: %v", err)
		}
	}()
}

// shdTripwires lets the proxy recognise planted tripwires.
type shdTripwires struct{ l *canary.Listener }

func (t shdTripwires) MatchRequest(r *http.Request, values []string) (shield.TripwireHit, bool) {
	m := t.l.Matcher()
	if m == nil {
		return shield.TripwireHit{}, false
	}
	hit, ok := m.MatchRequest(r, values)
	if !ok {
		return shield.TripwireHit{}, false
	}
	return shield.TripwireHit{ID: hit.Canary.ID, Name: hit.Canary.Name, Kind: string(hit.Canary.Kind), How: hit.How}, true
}

func shdEventLine(w io.Writer, e shield.Event) {
	where := strings.TrimSpace(e.Method + " " + e.Path)
	if where == "" {
		where = e.Sample
	}
	from := ""
	if e.ClientIP != "" {
		from = " from " + e.ClientIP
	}
	ref := ""
	if e.FindingRef != "" {
		ref = " (" + e.FindingRef + ")"
	}
	at := e.At.Local()
	when := at.Format("15:04:05")
	if at.Format(time.DateOnly) != time.Now().Format(time.DateOnly) {
		when = at.Format("2 Jan 15:04:05")
	}
	fmt.Fprintf(w, "%s  %-24s %-22s %s%s: %s%s%s\n", when, shield.ActionLabel(e.Action),
		e.Category.Label(), fndTrunc(where, 60), from, e.Title, ref, shdWho(e))
}

// shdWho says who was behind an event, as far as Kestiro knows (MON-007).
func shdWho(e shield.Event) string {
	var parts []string
	switch e.ActorKind {
	case shield.ActorAgent:
		parts = append(parts, "agent "+orDash(e.AgentID))
	case shield.ActorHuman:
		parts = append(parts, "a person")
	case shield.ActorService:
		parts = append(parts, "a service")
	}
	str := func(k string) string { v, _ := e.Detail[k].(string); return v }
	if p, n := str("program"), shdNumber(e.Detail["process_id"]); str("app") != "" {
		// The app that was attacked reports its own program.
		parts = append(parts, fmt.Sprintf("in app %s, process %s", str("app"), n))
	} else if p != "" {
		parts = append(parts, fmt.Sprintf("program %s (process %s)", p, n))
	}
	if c := str("credential_fingerprint"); c != "" {
		parts = append(parts, "credential "+c)
	}
	if len(parts) == 0 {
		return ""
	}
	return " [" + strings.Join(parts, ", ") + "]"
}

// shdNumber writes a whole number from an event. Stored events hold them as
// floating-point numbers, which would be written as 2.1e+06.
func shdNumber(v any) string {
	if f, ok := v.(float64); ok {
		return strconv.FormatInt(int64(f), 10)
	}
	return fmt.Sprint(v)
}

func shdLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ---------------------------------------------------------------------------
// proxy

func newShieldProxyCmd(app *App) *cobra.Command {
	var upstream, listen, modeFlag, tlsCert, tlsKey, adminListen, autoRules, alertURL, alertSecretEnv string
	var noFindings, upstreamHost, autoFix bool
	var poll time.Duration
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Run the protecting proxy in front of your app",
		Long: `Run a reverse proxy in front of your app. Send traffic to the proxy's address and it passes
each request on to the app after checking it.

Monitor mode (the default) records attacks and lets them through. Block mode refuses them with a
short page that shows a reference number. The mode, route overrides and temporary block rules are
read from the local database and reloaded every few seconds, so kestiro runtime mode and
kestiro runtime rules change a running proxy without a restart.

Confirmed findings get a temporary block rule automatically (--auto-rules), removed again when the
finding is fixed. Attacks seen live are recorded as unconfirmed findings for the project
(--no-findings turns this off). Touching a planted tripwire raises a top-priority alert.`,
		Example: `  kestiro runtime proxy --upstream http://127.0.0.1:3000 --listen :8080
  kestiro runtime proxy --upstream http://127.0.0.1:3000 --listen :443 --tls-cert cert.pem --tls-key key.pem --mode block
  kestiro runtime proxy --upstream http://127.0.0.1:3000 --admin-listen 127.0.0.1:8793`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if upstream == "" {
				return core.Usage("give the app's address with --upstream, for example --upstream http://127.0.0.1:3000")
			}
			up, err := url.Parse(upstream)
			if err != nil || (up.Scheme != "http" && up.Scheme != "https") || up.Host == "" {
				return core.Usage("--upstream must be an http:// or https:// address, for example http://127.0.0.1:3000")
			}
			var autoMode shield.Mode
			switch autoRules {
			case "off":
			case "monitor", "block":
				autoMode = shield.Mode(autoRules)
			default:
				return core.Usage("--auto-rules must be block, monitor or off")
			}
			if adminListen != "" && !shdLoopbackAddr(adminListen) {
				return core.Usage("--admin-listen must be an address on this machine, for example 127.0.0.1:8793")
			}
			st, err := shdOpen(ctx, app)
			if err != nil {
				return err
			}
			pol, err := st.policies.Load(ctx)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("mode") {
				m, err := shield.ParseMode(modeFlag)
				if err != nil || m == shield.ModeOff {
					return core.Usage("--mode must be monitor or block")
				}
				if m.Weaker(pol.Mode) && !grdInteractive() {
					// A service that starts again must come up, and must not
					// switch off what a person switched on.
					fmt.Fprintf(app.Err, "The mode stays %s. To protect less, run this in a terminal: kestiro runtime mode %s\n", strings.ToLower(pol.Mode.Label()), m)
				} else if pol, err = protUpdate(cmd, app, st, "Setting the proxy to "+m.Label(), func(p *shield.Policy) error { p.Mode = m; return nil }); err != nil {
					return err
				}
			}
			rules, err := st.rules.Active(ctx)
			if err != nil {
				return err
			}
			eng := shield.NewEngine(pol, rules)

			alerts, err := shdAlerts(app, alertURL, alertSecretEnv)
			if err != nil {
				return err
			}
			// Tripwires (MON-014): the proxy answers decoy routes itself and
			// notices decoy tokens in requests.
			cst := &canary.Store{DB: st.db.DB}
			trip := &canary.Listener{Store: cst, Alert: func(ctx context.Context, c canary.Canary, t canary.Trigger) {
				alerts.send("tripwire|"+c.ID, canary.AlertEvent(c, t))
			}}
			_ = trip.Reload(ctx)
			eng.SetTripwires(shdTripwires{l: trip})

			// Findings (MON-005) and temporary rules from confirmed findings (MON-004).
			var prom *shield.Promoter
			var fst *findings.Store
			var projectID string
			if !noFindings || autoMode != "" {
				fst, err = fndOpen(ctx, app)
				if err != nil {
					return err
				}
				prj, err := fndProject(ctx, app, fst, true)
				if err != nil {
					return err
				}
				projectID = prj.ID
				if !noFindings {
					prom = &shield.Promoter{Findings: fst, ProjectID: projectID}
				}
			}
			promote := make(chan shield.Event, 256)
			var workers sync.WaitGroup
			workers.Add(1)
			go func() {
				defer workers.Done()
				for e := range promote {
					if prom == nil {
						continue
					}
					id, err := prom.Promote(context.Background(), e)
					if err != nil {
						app.Infof("Warning: could not record a finding for a live attack: %v", err)
					} else if id != "" {
						app.Infof("Recorded the live attack on %s as %s (unconfirmed). Verify it with kestiro verify %s.", e.Path, id, id)
						if autoFix {
							go shdAutoFix(context.Background(), app, id)
						}
					}
				}
			}()
			out := app.Out
			var outMu sync.Mutex
			rec := shield.NewRecorder(st.events, 4096, func(e shield.Event) {
				outMu.Lock()
				if app.JSON {
					_ = json.NewEncoder(out).Encode(e)
				} else {
					shdEventLine(out, e)
				}
				outMu.Unlock()
				select {
				case promote <- e:
				default:
				}
				if e.Action == shield.ActionBlocked && e.Category != shield.CatRate && e.Category != shield.CatBot {
					// One alert per rule a minute: the path is chosen by the
					// attacker, so keying on it would let a scan flood the channel.
					alerts.send("blocked|"+e.RuleID, notify.Event{Type: notify.EventShieldAttackBlocked,
						Time: e.At, Title: "Attack blocked: " + e.Category.Label() + " on " + e.Path, Severity: e.Severity,
						Summary: "Runtime monitoring refused a request that matched " + e.Title + ".",
						Fields:  []notify.Field{{Label: "From address", Value: e.ClientIP}, {Label: "Reference", Value: e.RequestID}}})
				}
			})
			px, err := shield.NewProxy(shield.ProxyConfig{Upstream: up, Engine: eng, Sink: rec, UpstreamHost: upstreamHost,
				OnTripwire: func(hit shield.TripwireHit, r *http.Request, ip string) {
					c, err := cst.Get(context.Background(), hit.ID)
					if err != nil {
						return
					}
					_, _ = trip.Fire(context.Background(), c, canary.Trigger{Source: "proxy", How: hit.How, ClientIP: ip,
						UserAgent: r.UserAgent(), Method: r.Method, Path: r.URL.Path})
				},
				ErrorLog: func(msg string) { app.Debugf("%s", msg) }})
			if err != nil {
				return core.Usage("%v", err)
			}
			live := &shield.Live{Engine: eng, Policies: st.policies, Rules: st.rules, Every: poll,
				OnTick: func(ctx context.Context) { _ = trip.Reload(ctx) },
				OnReload: func(what string) {
					app.Infof("Loaded the changed %s.", map[string]string{"policy": "mode and settings", "rules": "temporary block rules"}[what])
				}}
			if autoMode != "" && fst != nil {
				sync := func() {
					res, err := st.rules.SyncFindings(ctx, fst, projectID, autoMode, "kestiro")
					if err != nil {
						app.Debugf("temporary rules: %v", err)
						return
					}
					for _, r := range res.Created {
						app.Infof("Added a temporary block rule for %s on %s (%s, %s).", r.FindingRef, r.Path, r.AttackLabel(), r.Mode.Label())
					}
					for _, r := range res.Removed {
						app.Infof("Removed the temporary block rule for %s: %s.", r.FindingRef, strings.TrimPrefix(r.RemovedReason, "auto: "))
					}
				}
				sync()
				go func() {
					t := time.NewTicker(30 * time.Second)
					defer t.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-t.C:
							sync()
						}
					}
				}()
			}

			go (&shield.RunningStore{DB: st.db.DB}).Keep(ctx, shield.Running{Layer: shield.LayerEdge, Instance: protection.Instance(), About: "proxy on " + listen + " for " + up.Host},
				func() map[string]any { return map[string]any{"events": rec.Written(), "events_dropped": rec.Dropped()} })
			_ = live.Refresh(ctx)
			go live.Run(ctx, func(err error) { app.Debugf("reload: %v", err) })

			if adminListen != "" {
				mux := http.NewServeMux()
				mux.Handle("/events/stream", shield.StreamHandler(st.events, time.Second))
				mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
				mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
					p := eng.Policy()
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"upstream": up.Redacted(), "mode": p.Mode, "policy": p,
						"temporary_rules": len(eng.Rules()), "events_stored": rec.Written(), "events_dropped": rec.Dropped()})
				})
				admin := &http.Server{Addr: adminListen, Handler: shield.LocalOnly(mux), ReadHeaderTimeout: 10 * time.Second}
				go func() {
					if err := admin.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						app.Infof("Warning: the status address could not start: %v", err)
					}
				}()
				go func() { <-ctx.Done(); _ = admin.Close() }()
			}

			srv := &shield.Server{Addr: listen, Handler: px, TLSCertFile: tlsCert, TLSKeyFile: tlsKey,
				OnMalformed: func(remote string, problems []string) {
					rec.Record(shield.MalformedEvent(remote, problems, eng.Policy().Mode))
				},
				Ready: func(a net.Addr) {
					scheme := "http"
					if tlsCert != "" {
						scheme = "https"
					}
					app.Infof("Runtime monitoring is running on %s://%s and passing requests to %s.", scheme, a, up.Redacted())
					app.Infof("Mode: %s. %d temporary block rule(s) active. Change the mode with kestiro runtime mode. Stop with Ctrl+C.",
						eng.Policy().Mode.Label(), len(eng.Rules()))
					if alerts.nobody(ctx) {
						app.Infof("No alert channel is set up, so alerts are only shown here (add one with kestiro alerts add, or use --alert-webhook).")
					}
				}}
			err = srv.ListenAndServe(ctx)
			rec.Close()
			close(promote)
			workers.Wait()
			if prom != nil {
				_ = prom.Close(context.Background())
			}
			if err != nil {
				return err
			}
			if d := rec.Dropped(); d > 0 {
				app.Infof("Warning: %d events could not be stored.", d)
			}
			app.Infof("Runtime monitoring stopped.")
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&upstream, "upstream", "", "your app's address, e.g. http://127.0.0.1:3000")
	f.StringVar(&listen, "listen", ":8080", "address the proxy listens on")
	f.StringVar(&modeFlag, "mode", "monitor", "monitor (record only) or block; saved as the default mode")
	f.StringVar(&tlsCert, "tls-cert", "", "certificate file for HTTPS")
	f.StringVar(&tlsKey, "tls-key", "", "private key file for HTTPS")
	f.StringVar(&adminListen, "admin-listen", "", "address on this machine for the status page and live event stream")
	f.StringVar(&autoRules, "auto-rules", "block", "temporary block rules for confirmed findings: block, monitor or off")
	f.BoolVar(&noFindings, "no-findings", false, "do not record live attacks as findings")
	f.BoolVar(&autoFix, "auto-fix", false, "verify each live-attack finding and prepare a fix; open a draft pull request only when automation allows it")
	f.BoolVar(&upstreamHost, "upstream-host", false, "send the app's own host name instead of the client's")
	f.DurationVar(&poll, "reload-every", 2*time.Second, "how often settings and rules are reloaded")
	f.StringVar(&alertURL, "alert-webhook", "", "also send alerts to this webhook (signed)")
	f.StringVar(&alertSecretEnv, "alert-webhook-secret-env", "", "environment variable holding the webhook signing secret")
	return cmd
}

// ---------------------------------------------------------------------------
// events

func newShieldEventsCmd(app *App) *cobra.Command {
	var follow bool
	var category, action, source, rule string
	var limit int
	var since, prune time.Duration
	cmd := &cobra.Command{
		Use:   "events",
		Short: "Show recorded attacks and alerts",
		Long: `Show what runtime monitoring recorded: blocked and recorded requests, tripwire touches, host
alerts and detections from logs. With --follow, new events are shown as they arrive from every
proxy, sensor and log import using this machine's database.`,
		Example: `  kestiro runtime events
  kestiro runtime events --follow
  kestiro runtime events --category sqli --since 24h
  kestiro runtime events --prune-older-than 2160h`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := shdOpen(ctx, app)
			if err != nil {
				return err
			}
			if prune > 0 {
				n, err := st.events.Prune(ctx, time.Now().Add(-prune))
				if err != nil {
					return err
				}
				return app.Print(map[string]any{"deleted": n}, func(w io.Writer) {
					fmt.Fprintf(w, "Deleted %d events older than %s.\n", n, prune)
				})
			}
			f := shield.EventFilter{Action: action, Source: source, RuleID: rule, Limit: limit}
			if category != "" {
				c, ok := shield.ParseCategory(category)
				if !ok {
					found := false
					for _, x := range shield.Categories {
						if string(x) == category {
							c, found = x, true
						}
					}
					if !found {
						return core.Usage("unknown category %q", category)
					}
				}
				f.Category = c
			}
			if since > 0 {
				f.Since = time.Now().Add(-since)
			}
			evs, err := st.events.List(ctx, f)
			if err != nil {
				return err
			}
			for i, j := 0, len(evs)-1; i < j; i, j = i+1, j-1 {
				evs[i], evs[j] = evs[j], evs[i]
			}
			if !follow {
				if evs == nil {
					evs = []shield.Event{}
				}
				return app.Print(evs, func(w io.Writer) {
					if len(evs) == 0 {
						fmt.Fprintln(w, "No events recorded yet.")
						return
					}
					for _, e := range evs {
						shdEventLine(w, e)
					}
				})
			}
			var last int64
			for _, e := range evs {
				if app.JSON {
					_ = json.NewEncoder(app.Out).Encode(e)
				} else {
					shdEventLine(app.Out, e)
				}
				last = e.ID
			}
			if last == 0 {
				if last, err = st.events.LastID(ctx); err != nil {
					return err
				}
			}
			app.Infof("Watching for new events. Stop with Ctrl+C.")
			f.Since = time.Time{}
			return st.events.Follow(ctx, last, time.Second, f, func(e shield.Event) error {
				if app.JSON {
					return json.NewEncoder(app.Out).Encode(e)
				}
				shdEventLine(app.Out, e)
				return nil
			})
		},
	}
	f := cmd.Flags()
	f.BoolVarP(&follow, "follow", "f", false, "keep showing new events")
	f.StringVar(&category, "category", "", "only this kind: sqli, xss, traversal, cmdi, ssrf, smuggling, bot, rate, ...")
	f.StringVar(&action, "action", "", "only blocked, logged or alert")
	f.StringVar(&source, "source", "", "only proxy, app, sensor or log")
	f.StringVar(&rule, "rule", "", "only this rule ID")
	f.IntVar(&limit, "limit", 50, "how many events to show")
	f.DurationVar(&since, "since", 0, "only events newer than this, e.g. 24h")
	f.DurationVar(&prune, "prune-older-than", 0, "delete events older than this, e.g. 2160h (90 days)")
	return cmd
}

// ---------------------------------------------------------------------------
// mode and policy

func shdPrintPolicy(w io.Writer, p shield.Policy) {
	fmt.Fprintf(w, "Default mode: %s\n", p.Mode.Label())
	if len(p.Routes) > 0 {
		fmt.Fprintln(w, "Routes:")
		for _, r := range p.Routes {
			m := r.Method
			if m == "" {
				m = "any method"
			}
			if r.Mode != "" {
				fmt.Fprintf(w, "  %-30s %-12s %s\n", r.Path, m, r.Mode.Label())
			}
			for _, k := range shield.CallKinds {
				if cm, ok := r.Calls[k]; ok {
					fmt.Fprintf(w, "  %-30s %-12s %s: %s\n", r.Path, m, shield.CallLabel(k), cm.Label())
				}
			}
		}
	}
	if len(p.Calls) > 0 {
		fmt.Fprintln(w, "Calls inside your apps:")
		for _, k := range shield.CallKinds {
			if cm, ok := p.Calls[k]; ok {
				fmt.Fprintf(w, "  %-40s %s\n", shield.CallLabel(k), cm.Label())
			}
		}
	}
	if len(p.Rules) > 0 {
		fmt.Fprintln(w, "Rules and kinds of attack:")
		var ks []string
		for k := range p.Rules {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			label := k
			if c, ok := shield.ParseCategory(k); ok {
				label = c.Label()
			}
			fmt.Fprintf(w, "  %-40s %s\n", label, p.Rules[k].Label())
		}
	}
	if p.RateLimit.Enabled {
		fmt.Fprintf(w, "Rate limit: %.0f requests a second per address (bursts up to %d)\n", p.RateLimit.PerSecond, p.RateLimit.Burst)
	} else {
		fmt.Fprintln(w, "Rate limit: off")
	}
	fmt.Fprintf(w, "Body checked: first %d KiB", p.MaxBodyInspect/1024)
	if p.FailClosed {
		fmt.Fprint(w, " (larger bodies are refused in block mode)")
	}
	fmt.Fprintln(w)
	if len(p.TrustedProxies) > 0 {
		fmt.Fprintf(w, "Trusted proxies: %s\n", strings.Join(p.TrustedProxies, ", "))
	}
	if p.Version > 0 {
		fmt.Fprintf(w, "Settings version %d\n", p.Version)
	}
}

func newShieldModeCmd(app *App) *cobra.Command {
	var route, method, rule, call string
	var clear bool
	cmd := &cobra.Command{
		Use:   "mode [monitor | block | off]",
		Short: "Switch between monitor and block, for the app, a route or a kind of attack",
		Long: `Without an argument, show the current modes. With monitor or block, change the default, a route
(--route) or a rule or kind of attack (--rule). "off" turns a route or rule off. A route setting
wins over a rule setting, which wins over the default. Running proxies pick the change up within
a few seconds; nothing needs a restart.

--call sets one kind of dangerous call inside connected apps: sql, shell, file, web, deserialize or
template. With --route it counts for that route only.

A change that protects less asks for the passphrase in a terminal, so an agent cannot make it.`,
		Example: `  kestiro runtime mode
  kestiro runtime mode block
  kestiro runtime mode block --route /admin
  kestiro runtime mode monitor --route /legacy --method POST
  kestiro runtime mode block --rule sqli
  kestiro runtime mode off --rule bot.scanner
  kestiro runtime mode --clear --route /admin
  kestiro runtime mode block --call shell
  kestiro runtime mode block --call sql --route /search`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := shdOpen(ctx, app)
			if err != nil {
				return err
			}
			if route != "" && rule != "" {
				return core.Usage("give --route or --rule, not both")
			}
			kind := ""
			if call != "" {
				if rule != "" {
					return core.Usage("give --call or --rule, not both")
				}
				if kind, err = shield.ParseCallKind(call); err != nil {
					return core.Usage("%v", err)
				}
			}
			scope := route
			if rule != "" {
				scope = rule
			}
			if route != "" && !strings.HasPrefix(route, "/") {
				return core.Usage("--route must start with /")
			}
			if len(args) == 0 && !clear {
				p, err := st.policies.Load(ctx)
				if err != nil {
					return err
				}
				return app.Print(p, func(w io.Writer) { shdPrintPolicy(w, p) })
			}
			var p shield.Policy
			about := strings.Join(strings.Fields(strings.ToUpper(method)+" "+scope+" "+call), " ")
			if clear {
				if scope == "" && kind == "" {
					return core.Usage("--clear needs --route, --rule or --call")
				}
				removed := false
				p, err = protUpdate(cmd, app, st, "Taking away the setting for "+about, func(p *shield.Policy) error {
					if kind != "" {
						removed = shield.ClearCallMode(p, kind, route, method)
					} else {
						removed = shield.ClearMode(p, scope, method)
					}
					return nil
				})
				if err != nil {
					return err
				}
				if !removed {
					return core.Usage("there is no setting for %s", strings.TrimSpace(scope+" "+call))
				}
			} else {
				m, err := shield.ParseMode(args[0])
				if err != nil {
					return core.Usage("%v", err)
				}
				if about == "" {
					about = "your app"
				}
				p, err = protUpdate(cmd, app, st, "Setting "+about+" to "+m.Label(), func(p *shield.Policy) error {
					if kind != "" {
						return shield.SetCallMode(p, kind, route, method, m)
					}
					return shield.SetMode(p, scope, method, m)
				})
				if err != nil {
					return err
				}
			}
			return app.Print(p, func(w io.Writer) {
				fmt.Fprintln(w, "Saved. Running proxies and connected apps use the new settings within a few seconds.")
				fmt.Fprintln(w)
				shdPrintPolicy(w, p)
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&route, "route", "", "apply to this path and everything under it, e.g. /admin")
	f.StringVar(&method, "method", "", "with --route, only this HTTP method")
	f.StringVar(&rule, "rule", "", "apply to a rule ID or kind of attack (sqli, xss, traversal, cmdi, ssrf, smuggling, bot, rate)")
	f.StringVar(&call, "call", "", "apply to one kind of call inside connected apps: sql, shell, file, web, deserialize or template")
	f.BoolVar(&clear, "clear", false, "remove the setting for --route, --rule or --call")
	return cmd
}

func newShieldPolicyCmd(app *App) *cobra.Command {
	var rate float64
	var burst int
	var rateLimit, failClosed bool
	var maxBody int64
	var trust string
	cmd := &cobra.Command{
		Use:   "settings",
		Short: "Show or change rate limits, body checks and trusted proxies",
		Long: `Show or change the proxy settings that are not modes: the rate limit per client address, how much
of each request body is checked, whether a larger body is refused in block mode, and which
proxies in front of Kestiro may report the client address in X-Forwarded-For.`,
		Example: `  kestiro runtime settings
  kestiro runtime settings --rate 20 --burst 40
  kestiro runtime settings --rate-limit=false
  kestiro runtime settings --trust-proxy 10.0.0.0/8,192.168.1.5 --fail-closed`,
		Aliases: []string{"policy"},
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := shdOpen(ctx, app)
			if err != nil {
				return err
			}
			fl := cmd.Flags()
			changed := fl.Changed("rate") || fl.Changed("burst") || fl.Changed("rate-limit") || fl.Changed("max-body") ||
				fl.Changed("fail-closed") || fl.Changed("trust-proxy")
			var p shield.Policy
			if changed {
				p, err = protUpdate(cmd, app, st, "This change of the settings", func(p *shield.Policy) error {
					if fl.Changed("rate") {
						p.RateLimit.PerSecond, p.RateLimit.Enabled = rate, true
					}
					if fl.Changed("burst") {
						p.RateLimit.Burst, p.RateLimit.Enabled = burst, true
					}
					if fl.Changed("rate-limit") {
						p.RateLimit.Enabled = rateLimit
					}
					if fl.Changed("max-body") {
						p.MaxBodyInspect = maxBody
					}
					if fl.Changed("fail-closed") {
						p.FailClosed = failClosed
					}
					if fl.Changed("trust-proxy") {
						p.TrustedProxies = splitList(trust)
					}
					return nil
				})
				if err != nil {
					return err
				}
			} else if p, err = st.policies.Load(ctx); err != nil {
				return err
			}
			return app.Print(p, func(w io.Writer) {
				if changed {
					fmt.Fprintln(w, "Saved. Running proxies use the new settings within a few seconds.")
					fmt.Fprintln(w)
				}
				shdPrintPolicy(w, p)
			})
		},
	}
	f := cmd.Flags()
	f.Float64Var(&rate, "rate", 50, "requests a second allowed per client address")
	f.IntVar(&burst, "burst", 100, "short bursts allowed above the rate")
	f.BoolVar(&rateLimit, "rate-limit", true, "turn the rate limit on or off")
	f.Int64Var(&maxBody, "max-body", shield.DefaultMaxBody, "how many bytes of each request body are checked")
	f.BoolVar(&failClosed, "fail-closed", false, "in block mode, refuse bodies larger than --max-body")
	f.StringVar(&trust, "trust-proxy", "", "comma-separated addresses or prefixes of proxies in front of Kestiro")
	return cmd
}

// ---------------------------------------------------------------------------
// rules

func shdPrintRules(w io.Writer, rs []shield.TempRule) {
	if len(rs) == 0 {
		fmt.Fprintln(w, "No temporary block rules.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tFINDING\tROUTE\tPARAMETER\tSTOPS\tMODE\tSTATE")
	for _, r := range rs {
		state := "active"
		switch {
		case r.RemovedAt != nil:
			state = "removed: " + strings.TrimPrefix(r.RemovedReason, "auto: ")
		case r.ExpiresAt != nil && time.Now().After(*r.ExpiresAt):
			state = "expired"
		case r.ExpiresAt != nil:
			state = "until " + r.ExpiresAt.Local().Format("2 Jan 15:04")
		}
		route := r.Path
		if r.Method != "" {
			route = r.Method + " " + route
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, orDash(r.FindingRef), route, orDash(r.Param),
			r.AttackLabel(), r.Mode.Label(), state)
	}
	tw.Flush()
}

func newShieldRulesCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Temporary block rules that stop a known exploit until the fix ships",
		Long: `A temporary block rule stops one exploit at the proxy while the code fix is on its way. Rules are
made from confirmed findings (kestiro runtime rules add --finding KST-12, or automatically by the
proxy) and removed when the finding is fixed. You can also add one by route.`,
		Example: `  kestiro runtime rules list
  kestiro runtime rules add --finding KST-12
  kestiro runtime rules add --route /api/search --attack sqli --param q
  kestiro runtime rules mode tbr_1a2b3c block
  kestiro runtime rules remove tbr_1a2b3c
  kestiro runtime rules builtin`,
	}
	cmd.AddCommand(newShieldRulesListCmd(app), newShieldRulesAddCmd(app), newShieldRulesRemoveCmd(app),
		newShieldRulesModeCmd(app), newShieldRulesSyncCmd(app), newShieldRulesBuiltinCmd(app))
	return cmd
}

func newShieldRulesListCmd(app *App) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List temporary block rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := shdOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			rs, err := st.rules.List(cmd.Context(), all)
			if err != nil {
				return err
			}
			if rs == nil {
				rs = []shield.TempRule{}
			}
			return app.Print(rs, func(w io.Writer) { shdPrintRules(w, rs) })
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "include removed and expired rules")
	return cmd
}

func newShieldRulesAddCmd(app *App) *cobra.Command {
	var finding, route, method, param, allow, attack, modeFlag string
	var blockAll bool
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add a temporary block rule from a confirmed finding or for a route",
		Long: `Add a temporary block rule. With --finding, the route, parameter and kind of attack are read from
a confirmed finding (give --route or --param when they cannot be read). Without --finding, give
--route and --attack.

With a parameter, the rule refuses any value of that parameter that carries the characters the
attack needs (for SQL injection: quotes, comment markers and SQL words), which is stricter than the
normal rules. --allow sets a pattern every value must match instead, for example '\d+'.`,
		Example: `  kestiro runtime rules add --finding KST-12
  kestiro runtime rules add --finding KST-12 --route /api/items --param id --allow '\d+'
  kestiro runtime rules add --route /api/search --attack sqli --param q --ttl 72h
  kestiro runtime rules add --route /old-upload --attack all --mode block`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := shdOpen(ctx, app)
			if err != nil {
				return err
			}
			m, err := shield.ParseMode(modeFlag)
			if err != nil || m == shield.ModeOff {
				return core.Usage("--mode must be monitor or block")
			}
			var r shield.TempRule
			if finding != "" {
				fst, err := fndOpen(ctx, app)
				if err != nil {
					return err
				}
				prj, err := fndProject(ctx, app, fst, false)
				if err != nil {
					return fndErr(err)
				}
				f, err := fst.Get(ctx, prj.ID, finding)
				if err != nil {
					return fndErr(err)
				}
				r, err = shield.RuleFromFinding(f, shield.FromFinding{Method: method, Path: route, Param: param, Allow: allow,
					Mode: m, BlockAll: blockAll, Actor: fndActor(), TTL: ttl}, time.Now())
				if err != nil {
					return core.Refused("%v", err)
				}
			} else {
				if route == "" || attack == "" {
					return core.Usage("give --finding, or --route and --attack (sqli, xss, traversal, cmdi, ssrf or all)")
				}
				a := shield.AttackAll
				if attack != "all" {
					c, ok := shield.ParseCategory(attack)
					if !ok {
						return core.Usage("--attack must be sqli, xss, traversal, cmdi, ssrf or all")
					}
					a = c
				}
				r = shield.TempRule{Source: shield.SourceManual, Attack: a, Method: method, Path: route, Param: param,
					AllowPattern: allow, Mode: m, CreatedBy: fndActor()}
				if ttl > 0 {
					x := time.Now().Add(ttl)
					r.ExpiresAt = &x
				}
			}
			saved, err := st.rules.Add(ctx, r)
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(saved, func(w io.Writer) {
				fmt.Fprintf(w, "Added temporary block rule %s (%s on %s, %s).\n", saved.ID, saved.AttackLabel(), saved.Path, saved.Mode.Label())
				if saved.Param != "" {
					fmt.Fprintf(w, "It checks the parameter %q.\n", saved.Param)
				}
				fmt.Fprintln(w, "Running proxies use it within a few seconds.")
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&finding, "finding", "", "confirmed finding, e.g. KST-12")
	f.StringVar(&route, "route", "", "path the rule covers (and everything under it)")
	f.StringVar(&method, "method", "", "only this HTTP method")
	f.StringVar(&param, "param", "", "parameter that carries the exploit")
	f.StringVar(&allow, "allow", "", "pattern every value of --param must match, e.g. '\\d+'")
	f.StringVar(&attack, "attack", "", "without --finding: sqli, xss, traversal, cmdi, ssrf or all")
	f.StringVar(&modeFlag, "mode", "block", "monitor or block")
	f.BoolVar(&blockAll, "block-all", false, "with --finding, refuse every request to the route when no attack type fits")
	f.DurationVar(&ttl, "ttl", 0, "remove the rule after this long, e.g. 72h (default: until the finding is fixed)")
	return cmd
}

// shdRulePerson makes sure that a person wants to take away or to loosen a
// rule that blocks now.
func shdRulePerson(cmd *cobra.Command, app *App, st *shdStores, id, what string) error {
	r, err := st.rules.Get(cmd.Context(), id)
	if err != nil {
		return core.Usage("%v", err)
	}
	if r.Mode != shield.ModeBlock || !r.Active(time.Now()) {
		return nil
	}
	return protPerson(cmd, app, what+" the block rule "+r.ID, r.ID, r.Mode)
}

func newShieldRulesRemoveCmd(app *App) *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "remove <rule id>",
		Short: "Remove a temporary block rule",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := shdOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			if reason == "" {
				reason = "removed by " + fndActor()
			}
			if err := shdRulePerson(cmd, app, st, args[0], "Removing"); err != nil {
				return err
			}
			r, err := st.rules.Remove(cmd.Context(), args[0], reason)
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(r, func(w io.Writer) {
				fmt.Fprintf(w, "Removed temporary block rule %s. Running proxies stop using it within a few seconds.\n", r.ID)
				if r.FindingRef != "" {
					fmt.Fprintf(w, "It will not be added again for %s automatically.\n", r.FindingRef)
				}
			})
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "why it was removed (kept in the history)")
	return cmd
}

func newShieldRulesModeCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "mode <rule id> <monitor | block>",
		Short: "Switch a temporary block rule between monitor and block",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := shdOpen(cmd.Context(), app)
			if err != nil {
				return err
			}
			m, err := shield.ParseMode(args[1])
			if err != nil {
				return core.Usage("%v", err)
			}
			if m != shield.ModeBlock {
				if err := shdRulePerson(cmd, app, st, args[0], "Only watching with"); err != nil {
					return err
				}
			}
			r, err := st.rules.SetMode(cmd.Context(), args[0], m)
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(r, func(w io.Writer) {
				fmt.Fprintf(w, "Temporary block rule %s is now %s.\n", r.ID, strings.ToLower(r.Mode.Label()))
			})
		},
	}
}

func newShieldRulesSyncCmd(app *App) *cobra.Command {
	var modeFlag string
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Add rules for confirmed findings and remove rules whose finding is fixed",
		Long: `Bring temporary block rules in step with the project's findings: every confirmed open finding that
a request rule can stop gets one, and rules whose finding is fixed, accepted or not reproduced are
removed. A running proxy does this every 30 seconds by itself.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			m, err := shield.ParseMode(modeFlag)
			if err != nil || m == shield.ModeOff {
				return core.Usage("--mode must be monitor or block")
			}
			st, err := shdOpen(ctx, app)
			if err != nil {
				return err
			}
			fst, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			prj, err := fndProject(ctx, app, fst, false)
			if err != nil {
				return fndErr(err)
			}
			res, err := st.rules.SyncFindings(ctx, fst, prj.ID, m, fndActor())
			if err != nil {
				return err
			}
			return app.Print(res, func(w io.Writer) {
				fmt.Fprintf(w, "%d added, %d removed, %d kept.\n", len(res.Created), len(res.Removed), res.Kept)
				for _, r := range res.Created {
					fmt.Fprintf(w, "  added %s for %s on %s\n", r.ID, r.FindingRef, r.Path)
				}
				for _, r := range res.Removed {
					fmt.Fprintf(w, "  removed %s: %s\n", r.ID, strings.TrimPrefix(r.RemovedReason, "auto: "))
				}
				for _, s := range res.Skipped {
					fmt.Fprintf(w, "  no rule for %s: %s\n", s.Finding, s.Reason)
				}
			})
		},
	}
	cmd.Flags().StringVar(&modeFlag, "mode", "block", "mode for new rules: monitor or block")
	return cmd
}

func newShieldRulesBuiltinCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "builtin",
		Short: "List the built-in detection rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			rs := shield.Rules()
			return app.Print(rs, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "RULE\tKIND\tSEVERITY\tCATCHES")
				for _, r := range rs {
					title := r.Title
					if r.MonitorOnly {
						title += " (recorded, never blocked)"
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.ID, r.Category.Label(), findings.SeverityText(r.Severity), title)
				}
				tw.Flush()
			})
		},
	}
}

// ---------------------------------------------------------------------------
// logs (MON-006)

func newShieldLogsCmd(app *App) *cobra.Command {
	var format, failOn string
	var noStore, toFindings, follow bool
	cmd := &cobra.Command{
		Use:   "logs <file | ->",
		Short: "Find brute force, credential stuffing, scraping and other abuse in logs",
		Long: `Read web server, application, OpenTelemetry, AWS, Azure or Google Cloud logs and look for brute
force, credential stuffing, scraping, enumeration, impossible travel, attack payloads in requests
and risky changes in a cloud account. The format is detected (combined log format, JSON lines, OTLP
JSON, CloudTrail, AWS load balancer, Azure records, Google Cloud entries) or set with --format.
Detections are stored as events; --findings also records them as findings.

With --follow, Kestiro goes on reading as the file grows, also after it is rotated. To send logs and
traces over the network, use kestiro runtime logs connect and kestiro runtime receiver.`,
		Example: `  kestiro runtime logs /var/log/nginx/access.log
  kestiro runtime logs app-logs.jsonl --format json
  kestiro runtime logs otel-export.json --findings
  kestiro runtime logs /var/log/nginx/access.log --follow
  cat access.log | kestiro runtime logs -`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if follow {
				if args[0] == "-" || toFindings {
					return core.Usage("--follow needs a file, and does not go with --findings")
				}
				return followLog(ctx, app, expandHome(args[0]), format, !noStore)
			}
			var r io.Reader = os.Stdin
			if args[0] != "-" {
				f, err := os.Open(args[0])
				if err != nil {
					return core.Usage("cannot open %s: %v", args[0], err)
				}
				defer f.Close()
				r = f
			}
			entries, skipped, err := shield.ParseLogs(r, format)
			if err != nil {
				return core.Usage("%v", err)
			}
			if len(entries) == 0 {
				return core.Usage("%v (%d lines skipped); check --format", shield.ErrNoEntries, skipped)
			}
			evs := shield.AnalyzeLogs(entries, shield.DefaultLogThresholds())
			var ids []string
			if !noStore || toFindings {
				st, err := shdOpen(ctx, app)
				if err != nil {
					return err
				}
				var prom *shield.Promoter
				if toFindings {
					fst, err := fndOpen(ctx, app)
					if err != nil {
						return err
					}
					prj, err := fndProject(ctx, app, fst, true)
					if err != nil {
						return err
					}
					prom = &shield.Promoter{Findings: fst, ProjectID: prj.ID}
				}
				for i, e := range evs {
					if !noStore {
						stored, err := st.events.Insert(ctx, e)
						if err != nil {
							return err
						}
						evs[i] = stored
					}
					if prom != nil {
						if id, err := prom.Promote(ctx, e); err == nil && id != "" {
							ids = append(ids, id)
						}
					}
				}
				if prom != nil {
					_ = prom.Close(ctx)
				}
			}
			threshold := core.Severity("")
			if failOn != "none" {
				s, err := core.ParseSeverity(failOn)
				if err != nil {
					return core.Usage("%v", err)
				}
				threshold = s
			}
			if evs == nil {
				evs = []shield.Event{}
			}
			err = app.Print(map[string]any{"entries": len(entries), "skipped": skipped, "detections": evs, "findings": ids}, func(w io.Writer) {
				fmt.Fprintf(w, "Read %d entries (%d lines skipped). %d detections.\n", len(entries), skipped, len(evs))
				for _, e := range evs {
					fmt.Fprintf(w, "  %s  %-10s %s", e.At.Local().Format("2 Jan 15:04:05"), findings.SeverityText(e.Severity), e.Title)
					if e.ClientIP != "" {
						fmt.Fprintf(w, " (from %s)", e.ClientIP)
					}
					if l, ok := e.Detail["line"]; ok {
						fmt.Fprintf(w, ", line %v", l)
					}
					fmt.Fprintln(w)
				}
				if len(ids) > 0 {
					fmt.Fprintf(w, "Recorded as findings: %s\n", strings.Join(ids, ", "))
				}
			})
			if err != nil {
				return err
			}
			if threshold != "" {
				for _, e := range evs {
					if e.Severity.Rank() >= threshold.Rank() {
						return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("detections at or above %s", threshold)}
					}
				}
			}
			return nil
		},
	}
	f := cmd.Flags()
	cmd.AddCommand(newRuntimeLogsConnectCmd(app))
	f.BoolVar(&follow, "follow", false, "go on reading as the file grows")
	f.StringVar(&format, "format", "auto", strings.Join(shield.LogFormats, ", "))
	f.BoolVar(&noStore, "no-store", false, "do not store detections as events")
	f.BoolVar(&toFindings, "findings", false, "also record detections as findings for the project")
	f.StringVar(&failOn, "fail-on", "high", "exit with code 1 when a detection is at or above this severity (or none)")
	return cmd
}

// ---------------------------------------------------------------------------
// sensor (MON-001)

func newShieldSensorCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sensor",
		Short: "Watch a Linux host for shells, miners, privilege changes and escapes",
		Long: `The host sensor watches a Linux server or Kubernetes node: new processes (reverse shells,
crypto-miners, shells started by a web server, container escape tools), processes that gain root
rights, new outbound connections and opens of sensitive files. It needs Linux and root.`,
		Example: `  kestiro runtime sensor status
  sudo kestiro runtime sensor install --yes
  sudo kestiro runtime sensor run`,
	}
	cmd.AddCommand(newShieldSensorStatusCmd(app), newShieldSensorInstallCmd(app), newShieldSensorRunCmd(app))
	return cmd
}

func newShieldSensorStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Check whether the host sensor can run on this machine",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			st := shield.CheckSensor()
			return app.Print(st, func(w io.Writer) {
				fmt.Fprintln(w, st.Message)
				if st.Kernel != "" {
					fmt.Fprintf(w, "Kernel: %s\n", st.Kernel)
				}
				for _, c := range st.Collectors {
					fmt.Fprintf(w, "  watches %s\n", c)
				}
			})
		},
	}
}

func newShieldSensorInstallCmd(app *App) *cobra.Command {
	var unitDir, data string
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install the host sensor as a system service (Linux, root)",
		Long: `Write a systemd service that runs the host sensor. With --yes the service is also enabled and
started; without it, the commands to start it are printed.

The service runs as root and keeps its settings and alerts in root's Kestiro folder, where no other
user can change them. To see and control the sensor in your own console instead, give your folder
with --data. The kestiro program must belong to root, because root runs it.`,
		Example: `  sudo kestiro runtime sensor install --yes
  sudo kestiro runtime sensor install --yes --data ~/.kestiro`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			st := shield.CheckSensor()
			if runtime.GOOS != "linux" || !st.Supported {
				return core.Usage("%s", st.Message)
			}
			exe, err := os.Executable()
			if err != nil {
				return fmt.Errorf("find the kestiro program: %w", err)
			}
			if err := shield.OnlyRootChanges(exe); err != nil {
				return core.Usage("the service runs kestiro as root, but %v. Put a copy where only root can write, and install the service from there:\n  sudo install -m 755 %s /usr/local/bin/kestiro\n  sudo /usr/local/bin/kestiro runtime sensor install --yes", err, exe)
			}
			home, err := sensorHome(data)
			if err != nil {
				return err
			}
			p, err := shield.InstallSensorUnit(unitDir, exe, home)
			if err != nil {
				return err
			}
			if app.Yes {
				if err := startSensorService(cmd.Context()); err != nil {
					return err
				}
			}
			ask := "sudo KESTIRO_HOME=" + home + " kestiro"
			if data != "" {
				ask = "kestiro"
			} else if h, _ := os.UserHomeDir(); os.Getenv("KESTIRO_HOME") == "" && home == filepath.Join(h, ".kestiro") {
				ask = "sudo kestiro"
			}
			return app.Print(map[string]any{"unit": p, "started": app.Yes, "data": home}, func(w io.Writer) {
				fmt.Fprintf(w, "Wrote %s.\n", p)
				if app.Yes {
					fmt.Fprintln(w, "The host sensor is running.")
				} else {
					fmt.Fprintf(w, "Start it with:\n  systemctl daemon-reload\n  systemctl enable --now %s\n", shield.SensorUnitName)
				}
				fmt.Fprintf(w, "Its settings and alerts are in %s:\n  %s runtime events\n  %s runtime layers set host block\n", home, ask, ask)
			})
		},
	}
	cmd.Flags().StringVar(&unitDir, "unit-dir", shield.SensorUnitDir, "folder for the service file")
	cmd.Flags().StringVar(&data, "data", "", "Kestiro folder for the settings and alerts (default: the folder of the user who runs this)")
	return cmd
}

// sensorHome returns the Kestiro folder that the sensor service will use.
func sensorHome(data string) (string, error) {
	if data == "" {
		home, err := store.Home()
		if err != nil {
			return "", err
		}
		return filepath.Abs(home)
	}
	home, err := filepath.Abs(data)
	if err != nil {
		return "", err
	}
	// Root writes there, so it must be a folder and not a link to somewhere
	// else.
	if st, err := os.Lstat(home); err != nil || !st.IsDir() {
		return "", core.Usage("%s is not a folder. Run kestiro once as the user it belongs to, then try again", home)
	}
	return home, nil
}

// startSensorService starts the service and looks whether it stays up: a
// service that ends at once also "starts".
func startSensorService(ctx context.Context) error {
	run := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	// Restart, because an older one may run with other settings.
	for _, c := range [][]string{{"systemctl", "daemon-reload"}, {"systemctl", "enable", shield.SensorUnitName}, {"systemctl", "restart", shield.SensorUnitName}} {
		if out, err := run(c...); err != nil {
			return fmt.Errorf("%s: %w: %s", strings.Join(c, " "), err, out)
		}
	}
	for range 8 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		if state, _ := run("systemctl", "is-active", shield.SensorUnitName); state != "active" {
			logs, _ := run("journalctl", "-u", shield.SensorUnitName, "-n", "5", "-o", "cat", "--no-pager")
			return fmt.Errorf("the host sensor does not stay running (%s). Its last lines:\n%s", state, logs)
		}
	}
	return nil
}

func newShieldSensorRunCmd(app *App) *cobra.Command {
	var noStore bool
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the host sensor in the foreground",
		Long: `Watch this server until you stop it. By default the sensor records and alerts. With
kestiro runtime layers set host block it also ends the program behind a reverse shell, a crypto
miner, a shell started by a web server, a new root right or an attempt to leave a container. Other
programs are never touched.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := shdOpen(ctx, app)
			if err != nil {
				return err
			}
			pol, err := st.policies.Load(ctx)
			if err != nil {
				return err
			}
			alerts, err := shdAlerts(app, "", "")
			if err != nil {
				return err
			}
			eng := shield.NewEngine(pol, nil)
			live := &shield.Live{Engine: eng, Policies: st.policies, Rules: st.rules, Every: 2 * time.Second, Layer: shield.LayerHost}
			go live.Run(ctx, func(err error) { app.Debugf("reload: %v", err) })
			var mu sync.Mutex
			seen := 0
			status := shield.CheckSensor()
			if status.Supported {
				about := "sensor"
				if status.EBPF {
					about = "sensor (eBPF)"
				}
				load := shield.SensorLoad()
				go (&shield.RunningStore{DB: st.db.DB}).Keep(ctx, shield.Running{Layer: shield.LayerHost, Instance: protection.Instance(), About: about}, func() map[string]any {
					mu.Lock()
					defer mu.Unlock()
					return map[string]any{"observations": seen, "processor_percent": load()}
				})
				app.Infof("The host sensor is watching (%s). Mode: %s. Stop with Ctrl+C.", about, pol.LayerSetting(shield.LayerHost).Mode.Label())
			}
			guard := &shield.HostGuard{Policy: eng.Policy}
			err = shield.RunSensor(ctx, func(he shield.HostEvent) {
				mu.Lock()
				defer mu.Unlock()
				seen++
				for _, e := range guard.Handle(he) {
					if !noStore {
						if stored, err := st.events.Insert(context.Background(), e); err == nil {
							e = stored
						}
					}
					if app.JSON {
						_ = json.NewEncoder(app.Out).Encode(e)
					} else {
						shdEventLine(app.Out, e)
					}
					if e.Severity.Rank() >= core.SevHigh.Rank() {
						alerts.send("host|"+e.RuleID, notify.Event{Type: notify.EventMonitorAlert, Time: e.At,
							Title: e.Title, Severity: e.Severity, Summary: "The host sensor saw: " + e.Sample})
					}
				}
			})
			if errors.Is(err, shield.ErrSensorUnsupported) {
				return core.Usage("%s", shield.CheckSensor().Message)
			}
			return err
		},
	}
	cmd.Flags().BoolVar(&noStore, "no-store", false, "show alerts only; do not store them")
	return cmd
}

// ---------------------------------------------------------------------------
// sdk (MON-002)

func newShieldSDKCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "sdk [language]",
		Short: "Show how to add the library that protects an app from inside",
		Long: `The library checks each request and the database, shell, file, web, template and deserialise calls
it leads to. It starts in watch-only mode and lets your app work when Kestiro is not running. It
reports to your own Kestiro only: what it found, with a short piece of the value that led to it.`,
		Example: `  kestiro runtime sdk
  kestiro runtime sdk python`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			list := protection.Setups
			if len(args) == 1 {
				one, ok := protection.SetupFor(args[0])
				if !ok {
					return core.Usage("there is no library for %q yet; put kestiro runtime proxy in front of that app", args[0])
				}
				list = []protection.Setup{one}
			}
			return app.Print(map[string]any{"languages": list}, func(w io.Writer) {
				fmt.Fprint(w, "1. Connect the app and keep the two settings it shows:  kestiro runtime apps add <name>\n2. Add the library:\n\n")
				for _, l := range list {
					protPrintSetup(w, l)
					fmt.Fprintln(w)
				}
				fmt.Fprint(w, "3. Run kestiro runtime receiver, then switch to block when the events look right:\n   kestiro runtime layers set app block\n\nFor any other language, put kestiro runtime proxy in front of the app. It checks requests, but not the calls inside.\n")
			})
		},
	}
}
