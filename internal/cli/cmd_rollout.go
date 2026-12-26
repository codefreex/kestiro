// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/rollout"
	"github.com/codefreex/kestiro/pkg/store"
)

// newRolloutCmd builds `kestiro rollout`.
func newRolloutCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rollout",
		Short: "Put a new version live in steps, and take it back by itself when it does worse",
		Long: `Put a new version live step by step: first for 10% of the traffic, then for
50%, then for all of it. At each step Kestiro sends requests to the old and the
new version and compares them. It takes the new version back by itself when

  - it fails more often than allowed, or stops answering,
  - it is clearly slower than the old version,
  - the platform says that it crashed or does not start,
  - your own check or a number from your metrics server is not in order.

The old version stays ready until the end, so going back takes seconds.
Pressing Ctrl-C also goes back.`,
		Example: `  kestiro rollout kubernetes shop --image registry.example.com/shop:1.5 --path /health
  kestiro rollout servers --server deploy@web1 --server deploy@web2 --folder /srv/shop --from ./dist --restart "sudo systemctl restart shop" --url http://{host}:8080
  kestiro rollout undo`,
	}
	cmd.AddCommand(
		rolloutKubernetes(app), rolloutServers(app), rolloutVercel(app), rolloutNetlify(app), rolloutCloudflare(app),
		rolloutCloudRun(app), rolloutLambda(app), rolloutRender(app), rolloutHeroku(app),
		newRolloutListCmd(app), newRolloutShowCmd(app), newRolloutUndoCmd(app),
	)
	return cmd
}

// rolloutFlags are the same for every place.
type rolloutFlags struct {
	steps       []int
	hold, ready time.Duration
	paths       []string
	site        string
	maxErrors   float64
	maxSlowdown float64
	maxLatency  time.Duration
	metricsURL  string
	metrics     []string
	command     string
}

func (f *rolloutFlags) add(cmd *cobra.Command, splits bool, hold, ready time.Duration) {
	fl := cmd.Flags()
	if splits {
		fl.IntSliceVar(&f.steps, "steps", []int{10, 50, 100}, "shares of the traffic for the new version, in percent")
	}
	fl.DurationVar(&f.hold, "hold", hold, "how long to watch the new version at each step")
	fl.DurationVar(&f.ready, "ready-within", ready, "how long the new version may take to start")
	fl.StringSliceVar(&f.paths, "path", nil, "path to request on both versions, for example /health (repeat for more)")
	fl.Float64Var(&f.maxErrors, "max-errors", 1, "go back when more than this percentage of the requests fail")
	fl.Float64Var(&f.maxSlowdown, "max-slowdown", 50, "go back when the new version is slower than the old one by this percentage")
	fl.DurationVar(&f.maxLatency, "max-latency", 0, "go back when 95 of 100 answers are not faster than this, for example 500ms")
	fl.StringVar(&f.metricsURL, "metrics-url", "", "address of a Prometheus server to watch real traffic")
	fl.StringArrayVar(&f.metrics, "metric", nil, "query with a limit, for example 'sum(rate(http_errors[1m])) < 0.5' (repeat for more)")
	fl.StringVar(&f.command, "health-command", "", "your own check; anything but success twice in a row goes back")
}

var metricLimit = regexp.MustCompile(`(?s)^(.+?)\s*<=?\s*([0-9][0-9.eE+-]*)\s*$`)

func (f *rolloutFlags) options() (rollout.Options, error) {
	o := rollout.Options{Shares: f.steps, Hold: f.hold, Ready: f.ready, Public: f.site,
		Limits: rollout.Limits{MaxErrors: f.maxErrors / 100, MaxSlowdown: f.maxSlowdown / 100, MaxLatency: f.maxLatency}}
	for i, s := range f.steps {
		if s < 1 || s > 100 || i > 0 && s <= f.steps[i-1] {
			return o, core.Usage("--steps must go up, from 1 to 100, for example 10,50,100")
		}
	}
	if f.steps != nil && (len(f.steps) == 0 || f.steps[len(f.steps)-1] != 100) {
		return o, core.Usage("--steps must end with 100")
	}
	if f.hold < 5*time.Second || f.hold > 24*time.Hour {
		return o, core.Usage("--hold must be between 5s and 24h")
	}
	if f.ready < time.Second || f.ready > 24*time.Hour {
		return o, core.Usage("--ready-within must be between 1s and 24h")
	}
	if f.maxErrors <= 0 || f.maxErrors > 100 || f.maxSlowdown <= 0 || f.maxLatency < 0 {
		return o, core.Usage("--max-errors must be above 0 and at most 100, --max-slowdown above 0")
	}
	for _, p := range f.paths {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \r\n#") {
			return o, core.Usage("--path must start with /, for example /health")
		}
		o.Paths = append(o.Paths, p)
	}
	if f.site != "" {
		if err := webAddress("--site", f.site); err != nil {
			return o, err
		}
	}
	if (f.metricsURL == "") != (len(f.metrics) == 0) {
		return o, core.Usage("--metrics-url and --metric belong together")
	}
	if f.metricsURL != "" {
		if err := webAddress("--metrics-url", f.metricsURL); err != nil {
			return o, err
		}
	}
	for _, m := range f.metrics {
		parts := metricLimit.FindStringSubmatch(m)
		if parts == nil {
			return o, core.Usage("--metric needs a limit at its end, for example 'sum(rate(http_errors[1m])) < 0.5'")
		}
		limit, err := strconv.ParseFloat(parts[2], 64)
		if err != nil {
			return o, core.Usage("%q is not a number", parts[2])
		}
		p := rollout.Prometheus{URL: f.metricsURL, Query: parts[1], Max: limit}
		if tok := os.Getenv("KESTIRO_METRICS_TOKEN"); tok != "" {
			p.Header = http.Header{"Authorization": {"Bearer " + tok}}
		}
		o.Checks = append(o.Checks, rollout.Check{Name: "The metric " + parts[1], Run: p.Check})
	}
	if f.command != "" {
		line := f.command
		o.Checks = append(o.Checks, rollout.Check{Name: "Your check", Run: func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			var out bytes.Buffer
			c := infraShell(ctx, line)
			c.Stdout, c.Stderr = &out, &out
			if err := c.Run(); err != nil {
				return fmt.Errorf("%w: %s", err, infraTail(out.String(), 200))
			}
			return nil
		}})
	}
	return o, nil
}

func webAddress(flag, s string) error {
	u, err := url.Parse(strings.ReplaceAll(s, "{host}", "host"))
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" || u.User != nil {
		return core.Usage("%s must be a full address, for example https://example.com", flag)
	}
	return nil
}

// rolloutSpec has what the person asked for, by the name of the flag. It is
// kept with the rollout, so it never has a token in it.
type rolloutSpec = map[string]string

// rolloutToken reads a token from the environment.
func rolloutToken(names ...string) (string, error) {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v, nil
		}
	}
	return "", core.Usage("set the environment variable %s first. Kestiro reads the token only from there and does not keep it", names[0])
}

func googleToken(ctx context.Context) (string, error) {
	if t, err := rolloutToken("GOOGLE_OAUTH_ACCESS_TOKEN"); err == nil {
		return t, nil
	}
	name := "gcloud"
	if runtime.GOOS == "windows" {
		name = "gcloud.cmd"
	}
	out, err := exec.CommandContext(ctx, name, "auth", "print-access-token").Output()
	if err != nil || strings.TrimSpace(string(out)) == "" {
		return "", core.Usage("sign in with \"gcloud auth login\", or set the environment variable GOOGLE_OAUTH_ACCESS_TOKEN")
	}
	return strings.TrimSpace(string(out)), nil
}

// rolloutTarget makes the target again from what the person asked for.
func rolloutTarget(ctx context.Context, app *App, kind string, s rolloutSpec) (rollout.Target, error) {
	switch kind {
	case "kubernetes":
		return &rollout.Kubernetes{Context: s["context"], Namespace: s["namespace"], Deployment: s["deployment"], Container: s["container"], Image: s["image"], Port: s["port"]}, nil
	case "servers":
		return &rollout.Servers{Hosts: strings.Split(s["server"], ","), Folder: s["folder"], Source: s["from"], Release: s["release"], Restart: s["restart"], Verify: s["check"], URL: s["url"]}, nil
	}
	if app.Offline {
		return nil, core.Refused("this needs the internet, and Kestiro is set to work offline")
	}
	var tok string
	var err error
	switch kind {
	case "vercel":
		if tok, err = rolloutToken("VERCEL_TOKEN"); err == nil {
			return rolloutReady(rollout.NewVercel(tok, s["project"], s["team"], s["deployment"], s["site"], os.Getenv("VERCEL_AUTOMATION_BYPASS_SECRET")))
		}
	case "netlify":
		if tok, err = rolloutToken("NETLIFY_AUTH_TOKEN"); err == nil {
			return rolloutReady(rollout.NewNetlify(tok, s["site-id"], s["deploy"]))
		}
	case "cloudflare":
		if tok, err = rolloutToken("CLOUDFLARE_API_TOKEN", "KESTIRO_CLOUDFLARE_API_TOKEN"); err == nil {
			return rolloutReady(rollout.NewCloudflare(tok, s["account"], s["script"], s["version"], s["site"]))
		}
	case "cloud-run":
		if tok, err = googleToken(ctx); err == nil {
			return rolloutReady(rollout.NewCloudRun(tok, s["project"], s["region"], s["service"], s["revision"], s["image"]))
		}
	case "lambda":
		var id string
		if id, err = rolloutToken("AWS_ACCESS_KEY_ID"); err == nil {
			if tok, err = rolloutToken("AWS_SECRET_ACCESS_KEY"); err == nil {
				return rolloutReady(rollout.NewLambda(rollout.AWSKeys{ID: id, Secret: tok, Session: os.Getenv("AWS_SESSION_TOKEN")}, s["region"], s["function"], s["alias"], s["version"], s["site"]))
			}
		}
	case "render":
		if tok, err = rolloutToken("RENDER_API_KEY"); err == nil {
			return rolloutReady(rollout.NewRender(tok, s["service"], s["commit"], s["image"], s["site"]))
		}
	case "heroku":
		if tok, err = rolloutToken("HEROKU_API_KEY"); err == nil {
			return rolloutReady(rollout.NewHeroku(tok, s["app"], s["slug"], s["image"], s["site"]))
		}
	default:
		err = fmt.Errorf("this version of Kestiro does not know the place %q", kind)
	}
	return nil, err
}

func rolloutReady[T rollout.Target](t T, err error) (rollout.Target, error) {
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	return t, nil
}

func rolloutStore() (rollout.Store, error) {
	home, err := store.Home()
	return rollout.Store{Dir: filepath.Join(home, "rollout")}, err
}

// rolloutFor builds the command for one place. need lists the flags that
// must be there; arg is the name of the argument in the spec.
func rolloutFor(app *App, cmd *cobra.Command, f *rolloutFlags, kind, arg string, need []string, spec func() rolloutSpec) *cobra.Command {
	cmd.Args = cobra.ExactArgs(1)
	if arg == "" {
		cmd.Args = cobra.NoArgs
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		s := spec()
		if arg != "" {
			s[arg] = args[0]
		}
		if f.site != "" {
			s["site"] = f.site
		}
		for _, n := range need {
			if s[n] == "" {
				return core.Usage("--%s is needed", n)
			}
		}
		for k, v := range s {
			if v == "" {
				delete(s, k)
			}
		}
		return rolloutRun(cmd, app, f, kind, s)
	}
	return cmd
}

func rolloutRun(cmd *cobra.Command, app *App, f *rolloutFlags, kind string, spec rolloutSpec) error {
	// A terminal that is closed goes back too.
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	o, err := f.options()
	if err != nil {
		return err
	}
	t, err := rolloutTarget(ctx, app, kind, spec)
	if err != nil {
		return err
	}
	old, next, err := t.Versions(ctx)
	if err != nil {
		return core.Usage("%v", err)
	}
	if old == next {
		return core.Usage("%s is already live", next)
	}
	shares := t.Shares(o.Shares)
	app.Infof("%s\n  live now  %s\n  new       %s\n  steps     %s, each watched for %s", t.Name(), old, next, percentList(shares), o.Hold)
	if len(shares) == 1 && len(f.steps) > 1 {
		app.Infof("  Smaller steps are not possible here, so all traffic moves at once.")
	}
	if !app.Yes && (app.JSON || !rcvConfirm(cmd, app, "Put the new version live?")) {
		return core.Usage("Nothing was changed. Run again with --yes to start.")
	}
	if err := infraNotStopped(ctx, app); err != nil {
		return err
	}
	kill, err := grdKill(ctx, app)
	if err != nil {
		return err
	}
	switch p := t.(type) {
	case *rollout.Kubernetes:
		if len(o.Paths) == 0 && p.PathFromProbe != "" {
			o.Paths = []string{p.PathFromProbe}
		}
	case *rollout.Servers:
		spec["release"] = p.Release
	}
	rec := rollout.Record{ID: core.NewID("rol"), Kind: kind, Spec: spec}
	if err := rolloutAllowed(ctx, app, rec.ID, t.Name()+": "+old+" to "+next); err != nil {
		return err
	}
	st, err := rolloutStore()
	if err != nil {
		return err
	}
	o.Save = st.Save
	go kill.Watch(ctx, 0) // Stop agents may be pressed in another program
	o.Stopped = func() bool { _, on := kill.Stopped("", ""); return on }
	o.Tell = func(e rollout.Event) { app.Infof("%s  %s", e.Time.Local().Format("15:04:05"), e.Text) }
	runErr := rollout.Run(ctx, t, o, &rec)
	if err := app.Print(rec, func(w io.Writer) { printRollout(w, rec, false) }); err != nil {
		return err
	}
	switch rec.Status {
	case rollout.StatusDone:
		return nil
	case rollout.StatusStopped:
		return core.Refused("everything was stopped (Stop agents) with %d%% of the traffic on the new version. Go back with: kestiro rollout undo %s", rec.Share, rec.ID)
	case rollout.StatusNeedsPerson:
		return &core.ExitError{Code: core.ExitPartial, Err: runErr}
	case rollout.StatusTakenBack:
		return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("the new version was taken back: %w", runErr)}
	}
	return runErr
}

// rolloutAllowed asks the automation rules and writes the answer into the
// record of actions. The person who runs the command, or who put --yes into
// a pipeline, is the approval that a change of a live service needs. The
// target counts as proven, because only its owner has the access used here.
func rolloutAllowed(ctx context.Context, app *App, id, what string) error {
	rec, err := grdRecorder(ctx, app)
	if err != nil {
		return err
	}
	if _, err := rec.StartSession(ctx, recorder.SessionStart{ID: id, Agent: "kestiro-rollout", Team: "kestiro", Source: "autonomy", Mode: "enforce"}); err != nil {
		return err
	}
	rt := autonomy.Router{Config: rcvAutonomy, Recorder: autonomy.ChainRecorder{R: rec}, SessionID: id}
	d, err := rt.Route(ctx, autonomy.Request{Action: autonomy.ActDeploy, AssetVerified: true, Notes: what})
	if err != nil {
		return err
	}
	if !d.Outcome.Runs() && d.Outcome != autonomy.OutcomeNeedsApproval {
		return core.Refused("%s", d.Summary())
	}
	return nil
}

func percentList(v []int) string {
	var out []string
	for _, p := range v {
		out = append(out, strconv.Itoa(p)+"%")
	}
	return strings.Join(out, ", ")
}

func printRollout(w io.Writer, r rollout.Record, events bool) {
	fmt.Fprintf(w, "\n%s  %s\n  %s\n  old version  %s\n  new version  %s\n", r.ID, rolloutState(r), r.Target, r.Old, r.New)
	if r.Reason != "" {
		fmt.Fprintf(w, "  why          %s\n", r.Reason)
	}
	if r.BackTook != "" {
		fmt.Fprintf(w, "  went back in %s\n", r.BackTook)
	}
	if events {
		fmt.Fprintln(w)
		for _, e := range r.Events {
			fmt.Fprintf(w, "  %s  %s\n", e.Time.Local().Format("2006-01-02 15:04:05"), e.Text)
		}
	}
	if r.Status == rollout.StatusDone || r.Status == rollout.StatusStopped || r.Status == rollout.StatusNeedsPerson {
		fmt.Fprintf(w, "\nGo back with: kestiro rollout undo %s\n", r.ID)
	}
}

func rolloutState(r rollout.Record) string {
	switch r.Status {
	case rollout.StatusDone:
		return "The new version is live"
	case rollout.StatusTakenBack:
		return "The new version was taken back"
	case rollout.StatusStopped:
		return fmt.Sprintf("Stopped, with %d%% of the traffic on the new version", r.Share)
	case rollout.StatusNeedsPerson:
		return "Going back failed: a person has to look at it"
	}
	return fmt.Sprintf("Running, with %d%% of the traffic on the new version", r.Share)
}

func newRolloutListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List rollouts, newest first", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			st, err := rolloutStore()
			if err != nil {
				return err
			}
			all, err := st.List()
			if err != nil {
				return err
			}
			return app.Print(all, func(w io.Writer) {
				if len(all) == 0 {
					fmt.Fprintln(w, "No rollouts yet. Start one with: kestiro rollout kubernetes --help")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
				for _, r := range all {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s to %s\t%s\n", r.ID, r.Started.Local().Format("2006-01-02 15:04"), r.Target, r.Old, r.New, rolloutState(r))
				}
				_ = tw.Flush()
			})
		},
	}
}

func newRolloutShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "show [id]", Short: "Show what happened in a rollout", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			r, err := rolloutGet(args)
			if err != nil {
				return err
			}
			return app.Print(r, func(w io.Writer) { printRollout(w, r, true) })
		},
	}
}

func rolloutGet(args []string) (rollout.Record, error) {
	id := ""
	if len(args) > 0 {
		id = args[0]
	}
	st, err := rolloutStore()
	if err != nil {
		return rollout.Record{}, err
	}
	r, err := st.Get(id)
	if errors.Is(err, rollout.ErrNotFound) {
		if id == "" {
			return r, core.Usage("there are no rollouts yet")
		}
		return r, core.Usage("there is no rollout %s. See: kestiro rollout list", id)
	}
	return r, err
}

func newRolloutUndoCmd(app *App) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "undo [id]",
		Short: "Make the old version live again",
		Long: `Make the version live again that was there before a rollout. Without an id it
takes the newest rollout.

When another version has gone live since then, nothing is changed unless you
add --force. This works while everything is stopped (Stop agents), because you
do it yourself.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			r, err := rolloutGet(args)
			if err != nil {
				return err
			}
			switch {
			case r.Status == rollout.StatusTakenBack:
				return core.Usage("%s was already taken back", r.ID)
			case r.Status == rollout.StatusRunning && !force:
				return core.Refused("%s may still be running. Press Ctrl-C there to go back, or add --force when that program is gone", r.ID)
			}
			if r.Status == rollout.StatusDone && !force {
				now, err := rolloutTarget(ctx, app, r.Kind, r.Spec)
				if err != nil {
					return err
				}
				live, _, err := now.Versions(ctx)
				if err != nil {
					return core.Refused("%s: %v. Nothing was changed. Add --force to go back to %s anyway", r.Target, err, r.Old)
				}
				if live != r.New && !slices.Contains([]string{r.State["new"], r.State["live_as"]}, live) {
					return core.Refused("%s is live now, which this rollout did not put there. Nothing was changed. Add --force to go back to %s anyway", live, r.Old)
				}
			}
			if !app.Yes && (app.JSON || !rcvConfirm(cmd, app, fmt.Sprintf("%s: go back from %s to %s?", r.Target, r.New, r.Old))) {
				return core.Usage("Nothing was changed. Run again with --yes to go back.")
			}
			t, err := rolloutTarget(ctx, app, r.Kind, r.Spec)
			if err != nil {
				return err
			}
			t.Recall(r.State)
			if err := rolloutAllowed(ctx, app, core.NewID("rol"), t.Name()+": back to "+r.Old); err != nil {
				return err
			}
			began := time.Now()
			berr := rollout.Back(ctx, t)
			r.Ended, r.Reason = time.Now().UTC(), "undone by a person"
			if berr == nil {
				r.Status, r.Share, r.BackTook = rollout.StatusTakenBack, 0, time.Since(began).Round(time.Second).String()
				r.Events = append(r.Events, rollout.Event{Time: r.Ended, Text: r.Old + " is live again: undone by a person"})
			} else {
				r.Status, r.Reason = rollout.StatusNeedsPerson, berr.Error()
			}
			st, err := rolloutStore()
			if err != nil {
				return err
			}
			if err := st.Save(r); err != nil {
				return err
			}
			if err := app.Print(r, func(w io.Writer) { printRollout(w, r, false) }); err != nil {
				return err
			}
			if berr != nil {
				return &core.ExitError{Code: core.ExitPartial, Err: berr}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "go back although something else is live now, or although the rollout seems to run")
	return cmd
}
