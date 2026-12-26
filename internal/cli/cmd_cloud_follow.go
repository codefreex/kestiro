// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/hooks"
	"github.com/codefreex/kestiro/pkg/store"
)

// cloudWorker builds the worker that keeps this computer in step with
// Kestiro Cloud. It returns nil when the computer is not linked.
func cloudWorker(ctx context.Context, app *App, name string) (*gateway.CloudWorker, error) {
	link, err := grdCloudLink(ctx, app)
	if err != nil || link == nil {
		return nil, err
	}
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	ks, err := grdKill(ctx, app)
	if err != nil {
		return nil, err
	}
	paths, err := guard.DefaultPaths()
	if err != nil {
		return nil, err
	}
	return &gateway.CloudWorker{DB: db, Kill: ks, Paths: paths, Home: link.Home, Link: *link, Name: name, Always: name == "background",
		Logf: func(format string, a ...any) { app.Infof(format, a...) }}, nil
}

// cloudExe is the program started in the background (replaced in tests).
var cloudExe = func() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("find the kestiro program: %w", err)
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p, nil
}

// cloudHookLink is what the coding-agent hooks need of Kestiro Cloud.
func cloudHookLink(app *App) hooks.Cloud {
	exe, _ := cloudExe()
	home, _ := store.Home()
	h := gateway.HookLink{Home: home, Exe: exe, Link: func(ctx context.Context) (*gateway.CloudLink, error) { return grdCloudLink(ctx, app) }}
	return hooks.Cloud{
		Before:  h.BeforeHook,
		Reached: gateway.ReachedCloud,
		Wait: func(ctx context.Context, db *store.DB) time.Duration {
			if !gateway.Answerable(ctx, db, home) {
				return 0
			}
			s, _ := gateway.LoadSharing(home)
			return time.Duration(s.HookWait) * time.Second
		},
	}
}

func startCloudBackground(ctx context.Context, app *App, home string) (bool, error) {
	share, err := gateway.LoadSharing(home)
	if err != nil {
		return false, err
	}
	if !share.Background {
		return false, nil
	}
	db, err := app.DB(ctx)
	if err != nil {
		return false, err
	}
	exe, err := cloudExe()
	if err != nil {
		return false, err
	}
	started, err := gateway.StartBackground(ctx, db, home, exe)
	if errors.Is(err, gateway.ErrTemporaryBuild) {
		return false, nil
	}
	return started, err
}

func newCloudFollowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "follow",
		Short: "Keep this machine in step with Kestiro Cloud until Ctrl+C",
		Long: `Follows Kestiro Cloud for this machine: "Stop agents" arrives within a second, held actions go to Cloud and
paired phones and their answers come back, your organization's signed policies are applied, and session
history is sent as set in kestiro cloud settings.

You rarely run this yourself. kestiro cloud link starts it in the background, a coding agent's next action
starts it again after a restart, and gateways and the console do the same work while they run. Its log is
cloud-follow.log in the Kestiro folder. Turn it off with: kestiro cloud settings --background off`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.Offline {
				return core.Refused("--offline is set, so Kestiro Cloud was not contacted")
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			name := "background"
			if grdInteractive() {
				name = "terminal"
			}
			w, err := cloudWorker(ctx, app, name)
			if err != nil {
				return err
			}
			if w == nil {
				return core.Usage("this machine is not linked to Kestiro Cloud. Run: kestiro cloud link")
			}
			app.Infof("%s Following Kestiro Cloud for %s.", time.Now().Format(time.RFC3339), w.Link.MachineID)
			if err := w.Run(ctx); err != nil {
				return core.Usage("%v", err)
			}
			return nil
		},
	}
}

// ---------------------------------------------------------------- settings

type cloudSettingsView struct {
	gateway.CloudSharing
	File string `json:"file"`
}

func newCloudSettingsCmd(app *App) *cobra.Command {
	flags := map[string]*string{}
	var wait int
	cmd := &cobra.Command{
		Use:   "settings",
		Short: "Choose what this machine sends to Kestiro Cloud",
		Long: `Shows or changes what this machine sends to Kestiro Cloud. Only a person at this machine can change it; Cloud
cannot.

  --approvals   held actions, with a masked one-line summary, so they can be answered in Cloud and on phones
  --history     sessions: which agent used which tool when, the decision, the rule and the time it took
  --content     also what the tools were given and returned and which files or rows changed, with passwords,
                keys and personal data masked (off unless you turn it on)
  --background  a small program that keeps following Cloud while no gateway or console runs, so a stop also
                reaches coding agents that use only hooks
  --hook-wait   seconds a coding agent waits for an answer from Cloud or a phone before it asks here. Hooks
                installed by an older Kestiro wait 25 at most: run kestiro guard hooks install again

Stops and policies always arrive; they are not a setting.`,
		Example: `  kestiro cloud settings
  kestiro cloud settings --content on
  kestiro cloud settings --hook-wait 0`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := store.Home()
			if err != nil {
				return err
			}
			s, err := gateway.LoadSharing(home)
			if err != nil {
				return err
			}
			changed := false
			for name, p := range map[string]*bool{"approvals": &s.Approvals, "history": &s.History, "content": &s.Content, "background": &s.Background} {
				switch v := *flags[name]; v {
				case "":
				case "on", "off":
					*p, changed = v == "on", true
				default:
					return core.Usage("--%s must be on or off", name)
				}
			}
			if cmd.Flags().Changed("hook-wait") {
				if wait < 0 || wait > gateway.MaxHookWait {
					return core.Usage("--hook-wait must be between 0 and %d seconds", gateway.MaxHookWait)
				}
				s.HookWait, changed = wait, true
			}
			if changed {
				// An agent must not decide what leaves this computer, or stop
				// stops from arriving.
				if !grdInteractive() && !app.Yes {
					return core.Refused("changing what is sent to Kestiro Cloud needs a person at an interactive terminal (or --yes)")
				}
				if err := s.Save(home); err != nil {
					return err
				}
				if s.Background && *flags["background"] == "on" && !app.Offline {
					if _, err := startCloudBackground(cmd.Context(), app, home); err != nil {
						app.Infof("The background program did not start: %v", err)
					}
				}
			}
			return app.Print(cloudSettingsView{s, filepath.Join(home, gateway.SharingFile)}, func(w io.Writer) { printCloudSettings(w, s) })
		},
	}
	for _, name := range []string{"approvals", "history", "content", "background"} {
		v := ""
		flags[name] = &v
		cmd.Flags().StringVar(flags[name], name, "", "on or off")
	}
	cmd.Flags().IntVar(&wait, "hook-wait", 45, fmt.Sprintf("seconds a coding agent's held action waits for an answer from Cloud or a phone before it asks here (0 to %d)", gateway.MaxHookWait))
	return cmd
}

func printCloudSettings(w io.Writer, s gateway.CloudSharing) {
	on := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "approvals\t%s\tHeld actions with a masked summary, to answer them in Cloud and on phones\n", on(s.Approvals))
	fmt.Fprintf(tw, "history\t%s\tWhich agent used which tool when, the decision and the rule\n", on(s.History))
	fmt.Fprintf(tw, "content\t%s\tAlso what tools were given and returned and what changed, masked\n", on(s.History && s.Content))
	fmt.Fprintf(tw, "background\t%s\tFollow Cloud while no gateway or console runs\n", on(s.Background))
	fmt.Fprintf(tw, "hook-wait\t%s s\tHow long a coding agent waits for an answer from elsewhere\n", strconv.Itoa(s.HookWait))
	tw.Flush()
}

// ------------------------------------------------------------------ phones

func newCloudPhonesCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "phones",
		Short: "Phones that may confirm money, recovery and key changes here",
		Long: `Lists the phones that answered held actions of this machine.

Any phone paired with your organization can answer ordinary held actions. Moving money, applying a recovery
and rotating keys need more: a phone this machine trusts. When such an action is approved on a phone that is
not trusted yet, compare the code shown here with the code on the phone, and trust it once. Trusting it needs
what you confirm with on this machine (kestiro guard devices), so no program can do it for you.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := app.DB(cmd.Context())
			if err != nil {
				return err
			}
			list, err := gateway.CloudPhones(cmd.Context(), db)
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"phones": list}, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintln(w, "No phone has answered a held action of this machine yet. Pair one in Kestiro Cloud under Phones.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "CODE\tPHONE\tPERSON\tTRUSTED HERE")
				for _, p := range list {
					trusted := "no (kestiro cloud phones trust " + p.Code + ")"
					if p.TrustedAt != nil {
						trusted = "since " + p.TrustedAt.Local().Format("2 Jan 2006")
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Code, p.Name, p.Person, trusted)
				}
				tw.Flush()
			})
		},
	}
	change := func(use, short string, trust bool) *cobra.Command {
		return &cobra.Command{
			Use: use + " <code>", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if trust && !grdInteractive() {
					return core.Refused("trusting a phone needs a person at an interactive terminal, so an agent cannot approve through a phone of its own")
				}
				db, err := app.DB(cmd.Context())
				if err != nil {
					return err
				}
				known, err := gateway.FindPhone(cmd.Context(), db, args[0])
				if errors.Is(err, gateway.ErrNoPhone) {
					return core.Usage("%v. See: kestiro cloud phones", err)
				}
				if err != nil {
					return err
				}
				if trust && known.TrustedAt == nil {
					if err := confirmPhone(cmd, app, known); err != nil {
						return err
					}
				}
				p, err := gateway.TrustPhone(cmd.Context(), db, known.ID, grdActor(), trust)
				if err != nil {
					return err
				}
				return app.Print(p, func(w io.Writer) {
					if trust {
						fmt.Fprintf(w, "%s (%s) can now confirm money, recovery and key changes on this machine.\n", p.Name, p.Person)
						return
					}
					fmt.Fprintf(w, "%s (%s) cannot confirm money, recovery and key changes on this machine any more.\n", p.Name, p.Person)
				})
			},
		}
	}
	cmd.AddCommand(change("trust", "Trust a phone after comparing its code", true), change("remove", "Stop trusting a phone", false))
	return cmd
}

// confirmPhone asks the person to confirm that a phone may confirm for them:
// a phone is one more such device, so the rules for devices hold for it too.
func confirmPhone(cmd *cobra.Command, app *App, p gateway.CloudPhone) error {
	svc, err := grdApprovals(cmd.Context(), app)
	if err != nil {
		return err
	}
	home, err := store.Home()
	if err != nil {
		return err
	}
	have, here, err := terminalDevice(cmd, svc, home)
	if err != nil {
		return err
	}
	req := approvals.Request{Source: approvals.SourceAutonomy, Kind: "device", What: "Trust the phone " + p.Name + " of " + p.Person + ", with the code " + p.Code,
		Target: "Device confirmation on this computer", Who: "Kestiro", Digest: approvals.ActionDigest("phone_trust", p.ID, p.Code)}
	if here || len(have) == 0 {
		_, err := confirmHere(cmd, app, svc, req)
		return err
	}
	_, err = svc.Confirmed(cmd.Context(), req, "")
	var need *approvals.NeedsDevice
	if !errors.As(err, &need) {
		return err
	}
	fmt.Fprintf(app.Err, "Confirm with %s: open Approvals in the console (kestiro ui). Waiting...\n", have[0].Label)
	r, err := svc.Wait(cmd.Context(), need.Request.ID, time.Until(need.Request.ExpiresAt))
	if err != nil {
		return err
	}
	if !r.Approved() {
		return core.Refused("not confirmed (%s), so the phone is not trusted", strings.ToLower(r.Status.Label()))
	}
	_, err = svc.Confirmed(cmd.Context(), req, r.ID)
	return err
}

// ------------------------------------------------------------------ unlink

func newCloudUnlinkCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "unlink",
		Short: "Disconnect this machine from your organization",
		Long: `Disconnects this machine: its credential, your organization's signed policies and its key are removed from
this machine, and nothing is sent to Kestiro Cloud any more. Guard keeps working with your local policy.
Stops that are active stay active until you lift them here (kestiro guard resume).

An Owner or Admin can also remove the machine from the list in Kestiro Cloud under Machines.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ce, err := openCloud(cmd.Context(), app)
			if err != nil {
				return err
			}
			p := ce.profile
			if p.MachineID == "" {
				return core.Usage("this machine is not linked to Kestiro Cloud")
			}
			if !grdInteractive() && !app.Yes {
				return core.Refused("disconnecting takes your organization's policies off this machine, so it needs a person at an interactive terminal (or --yes)")
			}
			if !app.Yes && !rcvConfirm(cmd, app, "Disconnect "+p.MachineName+" from "+p.MachineOrg+"? Its policies stop applying here.") {
				return core.Refused("still linked")
			}
			paths, err := guard.DefaultPaths()
			if err != nil {
				return err
			}
			name, org, orgID := p.MachineName, p.MachineOrg, p.MachineOrgID
			if err := ce.secrets.Delete(cloudclient.SecretMachine); err != nil && !errors.Is(err, cloudclient.ErrNoSecret) {
				return fmt.Errorf("remove the machine credential: %w", err)
			}
			p.MachineID, p.MachineName, p.MachineOrgID, p.MachineOrg, p.LinkedAt, p.SigningKey = "", "", "", "", nil, nil
			if err := p.Save(ce.home); err != nil {
				return err
			}
			if err := gateway.RemoveCentralPolicies(paths, orgID); err != nil {
				return err
			}
			// Stops that are active stay active: a stop of this machine's team
			// needs the team until someone resumes it here.
			if ks, err := grdKill(cmd.Context(), app); err != nil {
				return err
			} else if e, on := ks.Stopped("", ""); !on || e.Scope != killswitch.ScopeTeam {
				var sigErr *killswitch.SignalError
				if err := ks.SetMachineTeam(cmd.Context(), ""); err != nil && !errors.As(err, &sigErr) {
					return err
				}
			}
			return app.Print(map[string]any{"unlinked": true, "machine": name, "organization": org}, func(w io.Writer) {
				fmt.Fprintf(w, "Disconnected %s from %s. Guard keeps working with your local policy.\n", name, org)
			})
		},
	}
}

// ------------------------------------------------- after linking and status

// cloudLinked is what happened right after linking.
type cloudLinked struct {
	Following string // background, running or off
	problems  []string
}

// finishCloudLink applies the machine's team and the organization's policies
// and starts following Cloud, so a freshly linked machine is protected at
// once.
func finishCloudLink(ctx context.Context, app *App, team, home string) cloudLinked {
	var out cloudLinked
	ks, err := grdKill(ctx, app)
	if err == nil {
		err = ks.SetMachineTeam(ctx, team)
	}
	var sigErr *killswitch.SignalError
	if err != nil && !errors.As(err, &sigErr) {
		out.problems = append(out.problems, err.Error())
	}
	if w, err := cloudWorker(ctx, app, "terminal"); err != nil {
		out.problems = append(out.problems, err.Error())
	} else if _, err := w.SyncPolicies(ctx); err != nil && cloudclient.StatusOf(err) != 404 {
		out.problems = append(out.problems, err.Error())
	}
	started, err := startCloudBackground(ctx, app, home)
	if err != nil {
		out.problems = append(out.problems, err.Error())
	}
	out.Following = "off"
	if db, derr := app.DB(ctx); started {
		out.Following = "background"
	} else if fs, ferr := []gateway.CloudFollowerInfo(nil), derr; ferr == nil {
		if fs, ferr = gateway.CloudFollowers(ctx, db); ferr == nil && len(fs) > 0 {
			out.Following = "running"
		}
	}
	return out
}

func (c cloudLinked) print(w io.Writer) {
	if c.Following != "off" {
		fmt.Fprintln(w, "This machine follows Kestiro Cloud in the background now. Held actions can be answered in Cloud and on paired phones.")
	}
	for _, p := range c.problems {
		fmt.Fprintln(w, capitalise(p))
	}
	fmt.Fprintln(w, "What is sent: held actions with a masked summary, and session history without contents. Change it with: kestiro cloud settings")
}

// cloudLocalStatus is the part of kestiro cloud status this machine knows.
type cloudLocalStatus struct {
	Following []gateway.CloudFollowerInfo `json:"following"`
	Applied   int                         `json:"policies_in_force"`
	Untrusted []gateway.CloudPhone        `json:"phones_not_trusted"`
	Sharing   gateway.CloudSharing        `json:"sharing"`
	Note      string                      `json:"note,omitempty"`
}

func readCloudLocal(ctx context.Context, app *App, home string) cloudLocalStatus {
	s := cloudLocalStatus{Following: []gateway.CloudFollowerInfo{}, Untrusted: []gateway.CloudPhone{}}
	var errs []error
	note := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	var err error
	s.Sharing, err = gateway.LoadSharing(home)
	note(err)
	if paths, err := guard.DefaultPaths(); err == nil {
		refs, _, err := gateway.AppliedPolicies(paths)
		note(err)
		s.Applied = len(refs)
	}
	db, err := app.DB(ctx)
	if note(err); err == nil {
		fs, err := gateway.CloudFollowers(ctx, db)
		note(err)
		s.Following = append(s.Following, fs...)
		phones, err := gateway.CloudPhones(ctx, db)
		note(err)
		for _, p := range phones {
			if p.TrustedAt == nil {
				s.Untrusted = append(s.Untrusted, p)
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		s.Note = err.Error()
	}
	return s
}

func (s cloudLocalStatus) print(w io.Writer) {
	fmt.Fprintf(w, "Policies in force here: %d.\n", s.Applied)
	switch {
	case len(s.Following) == 0 && s.Sharing.Background:
		fmt.Fprintln(w, "Nothing on this machine follows Kestiro Cloud right now. The next agent action starts it, or run: kestiro cloud follow")
	case len(s.Following) == 0:
		fmt.Fprintln(w, "Nothing on this machine follows Kestiro Cloud right now, and the background program is off, so stops arrive only while a gateway or the console runs. Turn it on with: kestiro cloud settings --background on")
	case s.Following[0].Always:
		fmt.Fprintln(w, "Stops from Cloud arrive at any time: the background program is running.")
	default:
		fmt.Fprintf(w, "Stops from Cloud arrive while this runs: %s.\n", s.Following[0].Name)
	}
	for _, p := range s.Untrusted {
		fmt.Fprintf(w, "%s (%s) cannot confirm money, recovery or key changes here yet. If it shows the code %s, run: kestiro cloud phones trust %s\n", p.Name, p.Person, p.Code, p.Code)
	}
	if s.Note != "" {
		fmt.Fprintln(w, capitalise(s.Note))
	}
}

// followCloudWhileRunning keeps this machine in step with Kestiro Cloud
// while a long-running program (the console) runs, also when the machine is
// linked later. The returned function ends it and waits.
func followCloudWhileRunning(ctx context.Context, app *App, name string) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		said := ""
		for ctx.Err() == nil {
			var w *gateway.CloudWorker
			var err error
			if !app.Offline {
				w, err = cloudWorker(ctx, app, name)
			}
			if w != nil {
				err = w.Run(ctx)
			}
			if err != nil && ctx.Err() == nil && err.Error() != said {
				said = err.Error()
				app.Infof("Kestiro Cloud: %s", capitalise(said))
			}
			select {
			case <-ctx.Done():
			case <-time.After(15 * time.Second):
			}
		}
	}()
	return func() { cancel(); <-done }
}
