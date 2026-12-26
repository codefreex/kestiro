// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

// Device confirmation in a terminal (GAP-077). The approvals that matter
// most need a passphrase the person types. It has no flag and no
// environment variable, so a coding agent that runs kestiro cannot give it.

// readPassphrase reads a line without showing it. Tests replace it.
var readPassphrase = func(app *App, prompt string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", core.Refused("the passphrase can only be typed in a terminal")
	}
	fmt.Fprint(app.Err, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(app.Err)
	if err != nil {
		return "", fmt.Errorf("read the passphrase: %w", err)
	}
	return string(b), nil
}

// choosePassphrase asks for a new passphrase twice.
func choosePassphrase(app *App) (string, error) {
	for range 3 {
		a, err := readPassphrase(app, "New passphrase: ")
		if err != nil {
			return "", err
		}
		if n := approvals.MinPassphrase; len([]rune(strings.TrimSpace(a))) < n {
			fmt.Fprintf(app.Err, "Use at least %d characters, for example four words.\n", n)
			continue
		}
		b, err := readPassphrase(app, "Type it again: ")
		if err != nil {
			return "", err
		}
		if a == b {
			return a, nil
		}
		fmt.Fprintln(app.Err, "The two do not match.")
	}
	return "", core.Refused("no passphrase was set")
}

// terminalDevice finds this computer's passphrase among the person's
// devices.
func terminalDevice(cmd *cobra.Command, svc *approvals.Service, home string) (have []approvals.Device, set bool, err error) {
	if have, err = svc.Devices(cmd.Context(), grdActor()); err != nil {
		return nil, false, err
	}
	id, err := approvals.TerminalKeyID(home)
	if errors.Is(err, approvals.ErrNoTerminalKey) {
		return have, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	for _, d := range have {
		set = set || d.ID == id
	}
	return have, set, nil
}

// addTerminalDevice sets a passphrase. When the person already has a
// device, that one confirms first.
func addTerminalDevice(cmd *cobra.Command, app *App, svc *approvals.Service, home string) (string, approvals.Device, error) {
	pass, err := choosePassphrase(app)
	if err != nil {
		return "", approvals.Device{}, err
	}
	pub, save, err := approvals.NewTerminalKey(pass)
	if err != nil {
		return "", approvals.Device{}, err
	}
	name, _ := os.Hostname()
	label := strings.TrimSpace("Passphrase on " + name)
	d, err := svc.EnrollKey(cmd.Context(), grdActor(), pub, label, "")
	var need *approvals.NeedsDevice
	if errors.As(err, &need) {
		fmt.Fprintln(app.Err, "Confirm the new passphrase with a device you already use: open Approvals in the console (kestiro ui). Waiting...")
		r, werr := svc.Wait(cmd.Context(), need.Request.ID, time.Until(need.Request.ExpiresAt))
		if werr != nil {
			return "", d, werr
		}
		if !r.Approved() {
			return "", d, core.Refused("not confirmed (%s), so no passphrase was set", strings.ToLower(r.Status.Label()))
		}
		d, err = svc.EnrollKey(cmd.Context(), grdActor(), pub, label, need.Request.ID)
	}
	if err != nil {
		return "", d, err
	}
	return pass, d, save(home)
}

// deviceAnswer asks the person at the terminal to confirm r.
func deviceAnswer(cmd *cobra.Command, app *App, svc *approvals.Service, r approvals.Record) (*approvals.Presence, error) {
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	have, set, err := terminalDevice(cmd, svc, home)
	if err != nil {
		return nil, err
	}
	switch {
	case set:
	case len(have) == 0:
		fmt.Fprintf(app.Err, "This needs a passphrase that only you know, so that no program can approve it for you.\nChoose one now. Kestiro cannot recover it; you can also use a fingerprint, face or PIN in the console (kestiro ui).\n")
		pass, d, err := addTerminalDevice(cmd, app, svc, home)
		if err != nil {
			return nil, err
		}
		if d.WorksFrom != nil {
			return nil, core.Refused("your devices were reset, so the new passphrase works from %s", d.WorksFrom.Local().Format("2 January 15:04"))
		}
		return approvals.ConfirmWithPassphrase(home, pass, r)
	default:
		return nil, core.Refused("you confirm with %s. Open Approvals in the console (kestiro ui), or set a passphrase for terminals with: kestiro guard devices add", have[0].Label)
	}
	for range 3 {
		pass, err := readPassphrase(app, "Your confirmation passphrase: ")
		if err != nil {
			return nil, err
		}
		p, err := approvals.ConfirmWithPassphrase(home, pass, r)
		if !errors.Is(err, approvals.ErrPassphrase) {
			return p, err
		}
		fmt.Fprintln(app.Err, "That passphrase does not match.")
	}
	return nil, core.Refused("not approved: the passphrase did not match")
}

// approveHere approves a request as the person at the terminal, with their
// device when the request is a gate.
func approveHere(cmd *cobra.Command, app *App, svc *approvals.Service, r approvals.Record, reason string) (approvals.Record, error) {
	d := approvals.Decision{Approve: true, By: grdActor(), Reason: reason}
	if r.Gate && r.Status == approvals.StatusPending {
		p, err := deviceAnswer(cmd, app, svc, r)
		if err != nil {
			return r, err
		}
		d.Presence = p
	}
	return svc.Decide(cmd.Context(), r.ID, d)
}

// confirmHere asks for, gives and uses the approval of one action by the
// person at the terminal.
func confirmHere(cmd *cobra.Command, app *App, svc *approvals.Service, req approvals.Request) (approvals.Record, error) {
	req.Gate = true
	r, err := svc.Request(cmd.Context(), req)
	if err != nil {
		return r, err
	}
	if _, err := approveHere(cmd, app, svc, r, "approved at the terminal"); err != nil {
		_, _ = svc.Cancel(cmd.Context(), r.ID, grdActor(), "not confirmed at the terminal")
		if errors.Is(err, approvals.ErrStepUp) {
			return r, core.Refused("%v", err)
		}
		return r, err
	}
	return svc.Consume(cmd.Context(), r.ID, req.Digest)
}

// ---------------------------------------------------------------------------
// kestiro guard devices

func init() { RegisterGuardSubcommand(newGuardDevicesCmd) }

func newGuardDevicesCmd(app *App) *cobra.Command {
	list := func(cmd *cobra.Command, args []string) error {
		svc, err := grdApprovals(cmd.Context(), app)
		if err != nil {
			return err
		}
		have, err := svc.Devices(cmd.Context(), grdActor())
		if err != nil {
			return err
		}
		return app.Print(map[string]any{"devices": have}, func(w io.Writer) {
			if len(have) == 0 {
				fmt.Fprintln(w, "No device is set up yet. The first approval that needs one asks you to add it.")
				return
			}
			for _, d := range have {
				kind := "fingerprint, face or PIN in the console"
				if d.Kind == approvals.DevicePassphrase {
					kind = "passphrase in the terminal"
				}
				fmt.Fprintf(w, "%s  %s (%s), added %s", shortDevice(d.ID), d.Label, kind, grdTime(d.AddedAt))
				if d.WorksFrom != nil {
					fmt.Fprintf(w, ", works from %s", grdTime(*d.WorksFrom))
				}
				fmt.Fprintln(w)
			}
			if len(have) == 1 {
				fmt.Fprintln(w, "Only one device can confirm for you. Add a second one, so that losing it does not lock you out.")
			}
		})
	}
	cmd := &cobra.Command{
		Use:   "devices",
		Short: "Show and change what you confirm important approvals with",
		Long: `Applying a recovery, moving money, rotating a key, merging a fix, raising what automation may do and lifting
a stop need more than a click: a fingerprint, face or PIN in the console, a passphrase in the terminal, or a
phone you trust (kestiro cloud phones). A program running as you, such as a coding agent, cannot give any of them.

The first device is taken on trust. After that, a new device needs a confirmation from one you already use.`,
		Args: cobra.NoArgs,
		RunE: list,
	}
	person := func(run func(cmd *cobra.Command, svc *approvals.Service, home string, args []string) error) func(*cobra.Command, []string) error {
		return func(cmd *cobra.Command, args []string) error {
			if !grdInteractive() {
				return core.Refused("changing your devices needs an interactive terminal")
			}
			svc, err := grdApprovals(cmd.Context(), app)
			if err != nil {
				return err
			}
			home, err := store.Home()
			if err != nil {
				return err
			}
			return run(cmd, svc, home, args)
		}
	}
	add := &cobra.Command{
		Use: "add", Short: "Set a passphrase for this terminal", Args: cobra.NoArgs,
		RunE: person(func(cmd *cobra.Command, svc *approvals.Service, home string, _ []string) error {
			if _, set, err := terminalDevice(cmd, svc, home); err != nil {
				return err
			} else if set {
				return core.Usage("a passphrase is already set on this computer. To change it, remove it first: kestiro guard devices remove <id>")
			}
			_, d, err := addTerminalDevice(cmd, app, svc, home)
			if err != nil {
				return err
			}
			return app.Print(d, func(w io.Writer) {
				fmt.Fprintf(w, "Added: %s.\n", d.Label)
				if d.WorksFrom != nil {
					fmt.Fprintf(w, "It works from %s, because your devices were reset.\n", grdTime(*d.WorksFrom))
				}
			})
		}),
	}
	remove := &cobra.Command{
		Use: "remove <id>", Short: "Take a device away", Args: cobra.ExactArgs(1),
		RunE: person(func(cmd *cobra.Command, svc *approvals.Service, home string, args []string) error {
			have, err := svc.Devices(cmd.Context(), grdActor())
			if err != nil {
				return err
			}
			for _, d := range have {
				if d.ID != args[0] && shortDevice(d.ID) != args[0] {
					continue
				}
				err := svc.RemoveConfirmed(cmd.Context(), grdActor(), d.ID, "")
				var need *approvals.NeedsDevice
				if errors.As(err, &need) {
					if _, err := approveHere(cmd, app, svc, need.Request, "approved at the terminal"); err != nil {
						return err
					}
					err = svc.RemoveConfirmed(cmd.Context(), grdActor(), d.ID, need.Request.ID)
				}
				if err != nil {
					return err
				}
				return app.Print(map[string]any{"removed": d.ID}, func(w io.Writer) { fmt.Fprintf(w, "Removed: %s.\n", d.Label) })
			}
			return core.Usage("there is no device %s; see kestiro guard devices", args[0])
		}),
	}
	reset := &cobra.Command{
		Use: "reset", Short: "Start over when you lost every device", Args: cobra.NoArgs,
		Long: `Removes every device you confirm with, for when you lost them or forgot the passphrase. The next device you
add works after 24 hours, so someone who resets them without you cannot approve anything at once.`,
		RunE: person(func(cmd *cobra.Command, svc *approvals.Service, home string, _ []string) error {
			if !rcvConfirm(cmd, app, "Remove every device you confirm with? The next one works after 24 hours.") {
				return core.Refused("nothing was changed")
			}
			from, err := svc.ResetDevices(cmd.Context(), grdActor())
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"works_from": from}, func(w io.Writer) {
				fmt.Fprintf(w, "Your devices were removed. The next one you add works from %s.\n", grdTime(from))
			})
		}),
	}
	cmd.AddCommand(add, remove, reset)
	return cmd
}

func shortDevice(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
