// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/protection"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/pkgfw"
	"github.com/codefreex/kestiro/pkg/shield"
)

// newPkgfwCmd builds `kestiro packages` (MON-013, MON-010): the package
// firewall and the new-advisory watch.
func newPkgfwCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "packages",
		Aliases: []string{legacyPackagesName},
		Short:   "Block malicious and brand-new packages before they install",
		Long: `The package firewall sits between npm or pip and the public registries. It refuses releases
reported as malicious and holds back releases younger than a set age (48 hours by default), which is
where hijacked versions hide. Installs then fall back to the newest acceptable release; a direct
request for a refused release fails with the reason.

Kestiro ships a small built-in list of known malicious releases. Download the full OSV list of
malicious packages and vulnerabilities with kestiro packages update.`,
		Example: `  kestiro packages update
  kestiro packages serve
  kestiro packages check npm:event-stream@3.3.6
  kestiro packages check --lockfile package-lock.json
  kestiro packages watch --every 30m`,
	}
	cmd.AddCommand(newPkgfwServeCmd(app), newPkgfwCheckCmd(app), newPkgfwUpdateCmd(app), newPkgfwWatchCmd(app),
		newPkgfwLogCmd(app))
	hideLegacyAlias(cmd, app, legacyPackagesName)
	return cmd
}

type pfwPolicyFlags struct {
	minAge         time.Duration
	installScripts bool
	allowScripts   string
	lookAlikes     bool
	allow          string
	failClosed     bool
	osv            []string
}

func (p *pfwPolicyFlags) bind(cmd *cobra.Command) {
	f := cmd.Flags()
	f.DurationVar(&p.minAge, "min-age", pkgfw.DefaultMinAge, "hold back releases younger than this (0 turns it off)")
	f.BoolVar(&p.installScripts, "block-install-scripts", false, "refuse npm releases that run a script when installed")
	f.StringVar(&p.allowScripts, "allow-scripts", "", "with --block-install-scripts, comma-separated packages allowed to run scripts")
	f.BoolVar(&p.lookAlikes, "block-look-alikes", false, "refuse names that imitate a popular package (otherwise a warning)")
	f.StringVar(&p.allow, "allow", "", "comma-separated name or name@version entries exempt from the age, script and look-alike checks")
	f.BoolVar(&p.failClosed, "fail-closed", false, "refuse a release when its release date cannot be found")
	f.StringSliceVar(&p.osv, "osv", nil, "extra OSV advisory files or folders, e.g. a copy of the OSSF malicious-packages list")
}

func (p *pfwPolicyFlags) policy() pkgfw.Policy {
	return pkgfw.Policy{MinAge: p.minAge, BlockInstallScripts: p.installScripts, AllowInstallScripts: splitList(p.allowScripts),
		BlockLookAlikes: p.lookAlikes, Allow: splitList(p.allow), FailOpen: !p.failClosed}
}

// pfwDB loads the advisory database and says whether a downloaded list was used.
func pfwDB(app *App, extra []string) (*pkgfw.DB, bool, error) {
	dir, err := pkgfw.Dir()
	if err != nil {
		return nil, false, err
	}
	for i, p := range extra {
		extra[i] = expandHome(p)
	}
	db, downloaded, err := pkgfw.LoadDefault(dir, extra...)
	if err != nil {
		return nil, false, core.Usage("%v", err)
	}
	return db, downloaded, nil
}

func pfwVerdictMark(v pkgfw.Verdict) string {
	switch v {
	case pkgfw.Block:
		return "✗ Blocked"
	case pkgfw.Warn:
		return "! Warning"
	}
	return "✓ Allowed"
}

// pfwLive returns the policy in force while the firewall runs. The mode and
// what happens when a release date is missing come from the package layer
// (kestiro runtime layers); a flag on the command line wins.
func pfwLive(ctx context.Context, app *App, cmd *cobra.Command, base pkgfw.Policy) (func() pkgfw.Policy, error) {
	ps, _, err := protOpen(ctx, app)
	if err != nil {
		return nil, err
	}
	var failClosed *bool
	if fl := cmd.Flags().Lookup("fail-closed"); fl != nil && fl.Changed {
		v := !base.FailOpen
		failClosed = &v
	}
	var now atomic.Pointer[pkgfw.Policy]
	load := func() error {
		p, err := ps.Packages(ctx, base, failClosed)
		if err == nil {
			now.Store(&p)
		}
		return err
	}
	if err := load(); err != nil {
		return nil, err
	}
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := load(); err != nil {
					app.Debugf("reload: %v", err)
				}
			}
		}
	}()
	go (&shield.RunningStore{DB: ps.DB}).Keep(ctx, shield.Running{Layer: shield.LayerPackages, Instance: protection.Instance(), About: "package firewall"}, nil)
	return func() pkgfw.Policy { return *now.Load() }, nil
}

func newPkgfwServeCmd(app *App) *cobra.Command {
	var listen, publicURL, npmUp, pypiUp, filesUp string
	var pf pfwPolicyFlags
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the package firewall for npm and pip",
		Long: `Run the registry proxy. Point npm and pip at it:

  npm config set registry http://127.0.0.1:8792/
  pip config set global.index-url http://127.0.0.1:8792/pypi/simple/

or for one install: npm install --registry http://127.0.0.1:8792/ and
pip install --index-url http://127.0.0.1:8792/pypi/simple/. uv and Poetry use the same index
address. Publishing is not proxied; publish directly to your registry.`,
		Example: `  kestiro packages serve
  kestiro packages serve --min-age 72h --block-install-scripts --allow-scripts esbuild,sharp
  kestiro packages serve --listen 0.0.0.0:8792 --public-url https://pkgfw.ci.internal`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if app.Offline {
				return core.Usage("the package firewall needs the network to reach the registries; it cannot run with --offline")
			}
			db, downloaded, err := pfwDB(app, pf.osv)
			if err != nil {
				return err
			}
			sdb, err := app.DB(ctx)
			if err != nil {
				return err
			}
			alerts, err := shdAlerts(app, "", "")
			if err != nil {
				return err
			}
			live, err := pfwLive(ctx, app, cmd, pf.policy())
			if err != nil {
				return err
			}
			px := &pkgfw.Proxy{Registry: pkgfw.NewRegistry(npmUp, pypiUp, filesUp),
				Checker:   &pkgfw.Checker{DB: db, Live: live},
				Log:       &pkgfw.Log{DB: sdb.DB},
				PublicURL: publicURL,
				ErrorLog:  func(m string) { app.Debugf("%s", m) },
				OnBlock: func(d pkgfw.Decision, client string) {
					if app.JSON {
						_ = app.Print(d, func(io.Writer) {})
					} else {
						fmt.Fprintf(app.Out, "%s  Blocked %s for %s: %s\n", time.Now().Format("15:04:05"), d.Package, orDash(client), d.Summary())
					}
					for _, r := range d.Reasons {
						if r.Code == pkgfw.ReasonMalicious && r.Blocks {
							alerts.send("pkgfw|"+d.Name, notify.Event{Type: notify.EventMonitorAlert, Time: time.Now(),
								Title: "Malicious package refused: " + d.Name + " " + d.Version, Severity: core.SevCritical,
								Summary: "The package firewall refused an install of a release reported as malicious: " + r.Text,
								Fields:  []notify.Field{{Label: "Requested by", Value: client}, {Label: "Advisory", Value: r.Advisory}}})
						}
					}
				}}
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return fmt.Errorf("listen on %s: %w", listen, err)
			}
			srv := &http.Server{Handler: px, ReadHeaderTimeout: 15 * time.Second}
			go func() { <-ctx.Done(); _ = srv.Close() }()
			base := publicURL
			if base == "" {
				host, port, _ := net.SplitHostPort(ln.Addr().String())
				if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
					host = "127.0.0.1"
				}
				base = "http://" + net.JoinHostPort(host, port)
			}
			app.Infof("Package firewall running on %s (%d advisories loaded).", base, db.Len())
			if !downloaded {
				app.Infof("Only the built-in list of known malicious releases is in use. Run kestiro packages update for the full list.")
			}
			app.Infof("npm:  npm config set registry %s/", base)
			app.Infof("pip:  pip config set global.index-url %s/pypi/simple/", base)
			if pf.minAge > 0 {
				app.Infof("Releases younger than %s are held back. Stop with Ctrl+C.", pf.minAge)
			}
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&listen, "listen", "127.0.0.1:8792", "address to listen on")
	f.StringVar(&publicURL, "public-url", "", "address clients use to reach the firewall (default: from each request)")
	f.StringVar(&npmUp, "npm-upstream", pkgfw.DefaultNPM, "npm registry to protect")
	f.StringVar(&pypiUp, "pypi-upstream", pkgfw.DefaultPyPI, "Python package index to protect")
	f.StringVar(&filesUp, "pypi-files-upstream", pkgfw.DefaultPyPIFiles, "host that serves the index's package files")
	pf.bind(cmd)
	return cmd
}

func newPkgfwCheckCmd(app *App) *cobra.Command {
	var lockfiles []string
	var eco string
	var pf pfwPolicyFlags
	cmd := &cobra.Command{
		Use:   "check [package ...]",
		Short: "Check packages or a lockfile against the firewall rules",
		Long: `Check one or more packages, or every package pinned in a lockfile. Packages are written as
npm:name@version or pypi:name==version (the version defaults to the latest). Online, the registry
is asked for the release date, install scripts and whether the package exists at all (names an AI
assistant made up do not). With --offline, or for lockfiles, only the local lists are used.
Exits with code 1 when anything would be blocked.`,
		Example: `  kestiro packages check npm:event-stream@3.3.6
  kestiro packages check lodash express@4.19.2
  kestiro packages check pypi:requests==2.32.3 pypi:reqeusts
  kestiro packages check --lockfile package-lock.json --lockfile requirements.txt`,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if len(args) == 0 && len(lockfiles) == 0 {
				return core.Usage("give one or more packages, or --lockfile")
			}
			defEco := ""
			if eco != "" {
				e, err := pkgfw.ParseEcosystem(eco)
				if err != nil {
					return core.Usage("%v", err)
				}
				defEco = e
			}
			db, downloaded, err := pfwDB(app, pf.osv)
			if err != nil {
				return err
			}
			c := &pkgfw.Checker{DB: db, Policy: pf.policy()}
			reg := pkgfw.NewRegistry("", "", "")
			var out []pkgfw.Decision
			for _, a := range args {
				p, err := pkgfw.ParseSpec(a, defEco)
				if err != nil {
					return core.Usage("%v", err)
				}
				var d pkgfw.Decision
				if app.Offline {
					d = c.CheckOffline(p)
				} else {
					cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
					d, err = c.CheckOnline(cctx, reg, p)
					cancel()
					if err != nil {
						return core.Usage("%s: %v", a, err)
					}
				}
				out = append(out, d)
			}
			for _, lf := range lockfiles {
				ds, err := c.CheckLockfile(expandHome(lf))
				if err != nil {
					return core.Usage("%v", err)
				}
				out = append(out, ds...)
			}
			blocked, warned := 0, 0
			for _, d := range out {
				switch d.Verdict {
				case pkgfw.Block:
					blocked++
				case pkgfw.Warn:
					warned++
				}
			}
			err = app.Print(map[string]any{"decisions": out, "blocked": blocked, "warnings": warned, "full_list": downloaded}, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				shown := 0
				for _, d := range out {
					if len(lockfiles) > 0 && len(args) == 0 && d.Verdict == pkgfw.Allow {
						continue
					}
					shown++
					fmt.Fprintf(tw, "%s\t%s\t%s\n", pfwVerdictMark(d.Verdict), d.Package, d.Summary())
					for _, r := range d.Reasons {
						if r.URL != "" {
							fmt.Fprintf(tw, "\t\tsee %s %s\n", r.Advisory, r.URL)
						} else if r.Advisory != "" {
							fmt.Fprintf(tw, "\t\tsource: %s\n", r.Advisory)
						}
					}
				}
				tw.Flush()
				if len(lockfiles) > 0 {
					fmt.Fprintf(w, "%d packages checked: %d blocked, %d with warnings.\n", len(out), blocked, warned)
				}
				if !downloaded {
					fmt.Fprintln(w, "Only the built-in list of known malicious releases was used. Run kestiro packages update for the full list.")
				}
				_ = shown
			})
			if err != nil {
				return err
			}
			if blocked > 0 {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d package(s) would be blocked", blocked)}
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&lockfiles, "lockfile", nil, "check every package in this lockfile (repeatable)")
	cmd.Flags().StringVar(&eco, "ecosystem", "", "npm or pypi for packages written without a prefix")
	pf.bind(cmd)
	return cmd
}

func newPkgfwUpdateCmd(app *App) *cobra.Command {
	var ecos, source string
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Download the latest lists of malicious packages and vulnerabilities",
		Long: `Download the OSV lists for npm and PyPI (malicious-package reports and vulnerabilities) into
~/.kestiro/pkgfw. The firewall, check and watch use them. The previous lists stay in place if a
download fails.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.Offline {
				return core.Usage("downloading the lists needs the network; it cannot run with --offline")
			}
			dir, err := pkgfw.Dir()
			if err != nil {
				return err
			}
			var list []string
			for _, e := range splitList(ecos) {
				ce, err := pkgfw.ParseEcosystem(e)
				if err != nil {
					return core.Usage("%v", err)
				}
				list = append(list, ce)
			}
			app.Infof("Downloading advisory lists (this can take a minute)...")
			res, err := pkgfw.Update(cmd.Context(), pkgfw.UpdateOptions{Dir: dir, Ecosystems: list, BaseURL: source})
			if err != nil {
				return err
			}
			return app.Print(res, func(w io.Writer) {
				for _, r := range res {
					fmt.Fprintf(w, "%s: %d advisories, %d of them malicious-package reports.\n", r.Ecosystem, r.Total, r.Malicious)
				}
			})
		},
	}
	cmd.Flags().StringVar(&ecos, "ecosystem", "npm,pypi", "which lists to download")
	cmd.Flags().StringVar(&source, "source", pkgfw.DefaultOSVBase, "where the OSV exports are published")
	return cmd
}

// packagesWatched is one round of the package watcher and what was done about
// the packages it found.
type packagesWatched struct {
	*pkgfw.WatchResult
	Upgrades []deliver.UpgradeOutcome `json:"upgrades,omitempty"`
}

func newPkgfwWatchCmd(app *App) *cobra.Command {
	var every time.Duration
	var once, noUpdate, noUpgrades bool
	var osv []string
	cmd := &cobra.Command{
		Use:   "watch",
		Short: "Open a finding when a new advisory affects a dependency",
		Long: `Check the project's lockfiles against the advisory lists and record a finding for every affected
dependency, with the version that fixes it. Known findings are only marked as seen again. By
default it runs every 30 minutes, downloading fresh lists first, so a new advisory becomes a
finding within the hour. --once runs a single check.

When a version with a fix exists, Kestiro proposes the upgrade as far as the automation level of the
project allows: it only says so, prepares the upgrade and asks you, or opens a draft pull request with the
release notes and the result of your tests. See kestiro fix upgrades. --no-upgrades leaves that out.`,
		Example: `  kestiro packages watch --once
  kestiro packages watch --every 30m
  kestiro --offline packages watch --once`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if every < time.Minute {
				return core.Usage("--every must be at least 1m")
			}
			fst, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			prj, err := fndProject(ctx, app, fst, true)
			if err != nil {
				return err
			}
			dir, err := pkgfw.Dir()
			if err != nil {
				return err
			}
			runOnce := func() error {
				if !app.Offline && !noUpdate {
					if _, err := pkgfw.Update(ctx, pkgfw.UpdateOptions{Dir: dir}); err != nil {
						app.Infof("Warning: the advisory lists could not be refreshed (%v); using the lists already downloaded.", err)
					}
				}
				db, downloaded, err := pfwDB(app, osv)
				if err != nil {
					return err
				}
				w := &pkgfw.Watcher{Findings: fst, ProjectID: prj.ID, Root: prj.Root, DB: db}
				res, err := w.Run(ctx)
				if err != nil {
					return err
				}
				doc := packagesWatched{WatchResult: res}
				if !noUpgrades {
					var ids []string
					for _, m := range res.Matches {
						if m.FixedIn != "" {
							ids = append(ids, m.Finding)
						}
					}
					doc.Upgrades = fixAfterWatch(ctx, app, fst, prj, ids, deliver.OriginPackages)
				}
				return app.Print(doc, func(out io.Writer) {
					fmt.Fprintf(out, "%s  Checked %d dependencies in %d lockfile(s) against %d advisories.\n",
						time.Now().Format("15:04:05"), res.Dependencies, len(res.Lockfiles), res.Advisories)
					if !downloaded {
						also := ""
						if len(osv) > 0 {
							also = " and your own advisory files"
						}
						fmt.Fprintf(out, "No advisory list is downloaded. This check used only the built-in malicious list%s. Run kestiro packages update.\n", also)
					}
					if res.Ingest != nil {
						fmt.Fprintf(out, "%d new finding(s), %d seen again, %d reopened.\n", res.Ingest.Created, res.Ingest.Seen, res.Ingest.Reopened)
					}
					for _, m := range res.Matches {
						fix := "no fix yet"
						if m.FixedIn != "" {
							fix = "fixed in " + m.FixedIn
						}
						fmt.Fprintf(out, "  %-4s %s %s %s (%s): %s, %s\n", orDash(m.Finding), findings.SeverityText(m.Severity),
							m.Name, m.Version, pkgfw.AdvisoryLabel(m.Advisory), fndTrunc(m.Summary, 60), fix)
					}
					for _, e := range res.Errors {
						fmt.Fprintf(out, "  could not read: %s\n", e)
					}
					fixPrintWatched(out, doc.Upgrades)
				})
			}
			if err := runOnce(); err != nil || once {
				return err
			}
			app.Infof("Watching for new advisories every %s. Stop with Ctrl+C.", every)
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-t.C:
					if err := runOnce(); err != nil {
						app.Infof("Warning: %v", err)
					}
				}
			}
		},
	}
	cmd.Flags().DurationVar(&every, "every", 30*time.Minute, "how often to check")
	cmd.Flags().BoolVar(&once, "once", false, "check once and exit")
	cmd.Flags().BoolVar(&noUpdate, "no-update", false, "do not download fresh lists before checking")
	cmd.Flags().BoolVar(&noUpgrades, "no-upgrades", false, "only record findings; propose no upgrades")
	cmd.Flags().StringSliceVar(&osv, "osv", nil, "extra OSV advisory files or folders")
	return cmd
}

func newPkgfwLogCmd(app *App) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "log",
		Short: "Show packages the firewall refused or warned about",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sdb, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			entries, err := (&pkgfw.Log{DB: sdb.DB}).Recent(cmd.Context(), limit)
			if err != nil {
				return err
			}
			if entries == nil {
				entries = []pkgfw.LogEntry{}
			}
			return app.Print(entries, func(w io.Writer) {
				if len(entries) == 0 {
					fmt.Fprintln(w, "Nothing refused yet.")
					return
				}
				for _, e := range entries {
					reason := strings.SplitN(e.Reasons, "\n", 2)[0]
					if i := strings.Index(reason, ": "); i >= 0 {
						reason = reason[i+2:]
					}
					fmt.Fprintf(w, "%s  %-24s %s %s %s: %s\n", e.At.Local().Format("2 Jan 15:04"), e.Verdict.Label(),
						strings.ToLower(e.Ecosystem), e.Name, e.Version, reason)
				}
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "how many entries to show")
	return cmd
}
