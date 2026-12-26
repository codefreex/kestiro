// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
)

// newAssetsCmd builds `kestiro assets`: the list of systems you own and have
// proven you own. Live tests only run against verified assets.
func newAssetsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "assets",
		Short: "Register and verify the assets you own",
		Long: `Kestiro only runs live tests against systems you own. Register a domain,
host, web address, cloud account, database, store or AI agent, then prove
ownership with a DNS TXT record or a file on the website. Proof is checked
again every 30 days; if the record or file is removed, testing stops.

Loopback and private addresses can only be tested as a local lab
registered on this machine (--env lab). Cloud metadata addresses are never
tested.`,
		Example: `  kestiro assets add https://staging.example.com --env staging
  kestiro assets verify staging.example.com
  kestiro assets list
  kestiro assets check https://staging.example.com/login`,
	}
	cmd.AddCommand(newAssetsAddCmd(app), newAssetsVerifyCmd(app), newAssetsListCmd(app),
		newAssetsRemoveCmd(app), newAssetsCheckCmd(app))
	return cmd
}

func openAssetRegistry(ctx context.Context, app *App) (*assets.Registry, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	return assets.New(db), nil
}

func assetsDate(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2 Jan 2006")
}

// assetProofInstructions describes how to prove ownership of an asset.
type assetProofInstructions struct {
	DNSName     string   `json:"dns_name,omitempty"`
	DNSValue    string   `json:"dns_value,omitempty"`
	FileURLs    []string `json:"file_urls,omitempty"`
	FileContent string   `json:"file_content,omitempty"`
	Note        string   `json:"note,omitempty"`
}

func assetProofFor(a assets.Asset) assetProofInstructions {
	var p assetProofInstructions
	if a.Kind == assets.KindCloudAccount {
		p.Note = cloudAccountProof(a)
		return p
	}
	isIP := net.ParseIP(a.Host) != nil
	if !isIP {
		p.DNSName = a.Host
		p.DNSValue = a.ProofRecord()
	}
	if a.Kind != assets.KindDomain || isIP {
		for _, u := range assets.FileProofURLs(a) {
			p.FileURLs = append(p.FileURLs, u.String())
		}
		p.FileContent = a.ProofRecord()
	}
	return p
}

func newAssetsAddCmd(app *App) *cobra.Command {
	var kind, env string
	cmd := &cobra.Command{
		Use:   "add <domain | host | web address | cloud account>",
		Short: "Register an asset you own",
		Long: `Register an asset. It cannot be tested until you prove ownership with
kestiro assets verify.

The kind is guessed from what you type (example.com is a domain,
https://host is a host, https://host/path is a web address, aws:123456789012
is a cloud account); use --kind to choose. The environment defaults to
production, which only allows non-destructive checks.`,
		Example: `  kestiro assets add example.com --env production
  kestiro assets add https://staging.example.com/app --env staging
  kestiro assets add http://localhost:3000 --env lab`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			req := assets.AddRequest{Target: args[0]}
			if kind != "" {
				k, err := assets.ParseKind(kind)
				if err != nil {
					return core.Usage("%v", err)
				}
				req.Kind = k
			}
			envGiven := env != ""
			if envGiven {
				e, err := assets.ParseEnv(env)
				if err != nil {
					return core.Usage("%v", err)
				}
				req.Env = e
			}
			t, _ := assets.ParseTarget(args[0])
			reg, err := openAssetRegistry(ctx, app)
			if err != nil {
				return err
			}
			a, err := reg.Add(ctx, req)
			if err != nil {
				return err
			}
			inst := assetProofFor(a)
			return app.Print(map[string]any{"asset": a, "proof": inst}, func(w io.Writer) {
				fmt.Fprintf(w, "Added %s (%s, %s). Id: %s\n", a.Value, a.Kind.Label(), a.Env.Label(), a.ID)
				if t.HadCredentials {
					fmt.Fprintln(w, "The user name and password in the address were not saved.")
				}
				if !envGiven {
					fmt.Fprintln(w, "Marked as production, so only non-destructive checks will run. Use --env staging or --env lab when adding to change this.")
				}
				if a.Env == assets.EnvLab {
					fmt.Fprintln(w, "This lab is tied to this machine. It cannot be tested from another computer or from Kestiro Cloud.")
				}
				fmt.Fprintln(w)
				printAssetProof(w, a, inst)
			})
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "", "domain, host, url, cloud_account, db, store or agent (default: guessed)")
	cmd.Flags().StringVar(&env, "env", "", "lab, staging or production (default production)")
	return cmd
}

func printAssetProof(w io.Writer, a assets.Asset, p assetProofInstructions) {
	if p.Note != "" {
		fmt.Fprintln(w, p.Note)
		return
	}
	fmt.Fprintln(w, "Prove you own it with one of these, then run: kestiro assets verify "+a.Value)
	n := 1
	if p.DNSName != "" {
		fmt.Fprintf(w, "\n  %d. DNS record", n)
		if a.Kind == assets.KindDomain {
			fmt.Fprint(w, " (also covers sub-domains)")
		}
		fmt.Fprintf(w, "\n     Add a TXT record on %s (or on _kestiro-verify.%s) with the value:\n       %s\n", p.DNSName, p.DNSName, p.DNSValue)
		n++
	}
	if len(p.FileURLs) > 0 {
		fmt.Fprintf(w, "\n  %d. Website file\n     Publish this line:\n       %s\n     at %s", n, p.FileContent, p.FileURLs[0])
		if len(p.FileURLs) > 1 {
			fmt.Fprintf(w, "\n     (labs may use %s)", p.FileURLs[1])
		}
		fmt.Fprintln(w, "\n     Serve it directly, without a redirect.")
	}
}

type assetVerifyOutput struct {
	Value     string   `json:"value"`
	ID        string   `json:"id"`
	Verified  bool     `json:"verified"`
	Method    string   `json:"method,omitempty"`
	ValidTill string   `json:"valid_until,omitempty"`
	Tried     []string `json:"tried,omitempty"`
	Problems  []string `json:"problems,omitempty"`
	Revoked   bool     `json:"proof_withdrawn,omitempty"`
	Error     string   `json:"error,omitempty"`
}

func newAssetsVerifyCmd(app *App) *cobra.Command {
	var method string
	var all bool
	cmd := &cobra.Command{
		Use:   "verify [asset]",
		Short: "Prove ownership of an asset (DNS record, website file or cloud role)",
		Long: `Check the DNS TXT record or website file for an asset, or the read-only role in your
cloud account. A cloud account is proven with the role that kestiro accounts connect
uses, and a server or web address inside a proven account needs no record of its own.
A proof stays valid for 30 days. If the proof is gone, the asset is marked unverified
and testing it is blocked until you verify again. Use --all to re-check every asset.`,
		Example: `  kestiro assets verify staging.example.com
  kestiro assets verify example.com --method dns
  kestiro assets verify aws:123456789012
  kestiro assets verify --all`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			m, err := assets.ParseMethod(method)
			if err != nil {
				return core.Usage("%v", err)
			}
			if all == (len(args) == 1) {
				return core.Usage("give one asset, or --all")
			}
			if app.Offline {
				return core.Usage("Checking ownership needs the network; run again without --offline.")
			}
			reg, err := openAssetRegistry(ctx, app)
			if err != nil {
				return err
			}
			refs := args
			if all {
				list, err := reg.List(ctx)
				if err != nil {
					return err
				}
				refs = nil
				for _, a := range list {
					refs = append(refs, a.ID)
				}
				if len(refs) == 0 {
					return app.Print([]assetVerifyOutput{}, func(w io.Writer) {
						fmt.Fprintln(w, "No assets yet. Add one with: kestiro assets add <domain or address>")
					})
				}
			}
			var outs []assetVerifyOutput
			failed := 0
			for _, ref := range refs {
				res, verr := reg.Verify(ctx, ref, m)
				if errors.Is(verr, assets.ErrNotFound) {
					return core.Usage("%s is not in your asset list. Add it with: kestiro assets add %s", ref, ref)
				}
				if core.CodeOf(verr) == core.ExitUsage {
					return verr
				}
				o := assetVerifyOutput{Value: res.Asset.Value, ID: res.Asset.ID, Verified: res.Verified, Method: res.Method,
					Tried: res.Tried, Problems: res.Problems, Revoked: res.Revoked}
				if res.Verified {
					o.ValidTill = res.Asset.ExpiresAt().Format(time.RFC3339)
				}
				if verr != nil {
					failed++
					o.Error = verr.Error()
					if o.Value == "" {
						o.Value = ref
					}
				}
				outs = append(outs, o)
			}
			var result any = outs
			if !all {
				result = outs[0]
			}
			if err := app.Print(result, func(w io.Writer) {
				for _, o := range outs {
					if o.Verified {
						t, _ := time.Parse(time.RFC3339, o.ValidTill)
						fmt.Fprintf(w, "Verified %s with a %s. Valid until %s.\n", o.Value, strings.ToLower(o.Method), assetsDate(t))
						continue
					}
					fmt.Fprintf(w, "Could not verify %s.\n", o.Value)
					if len(o.Problems) == 0 && o.Error != "" {
						fmt.Fprintf(w, "  - %s\n", o.Error)
					}
					for _, p := range o.Problems {
						fmt.Fprintf(w, "  - %s\n", p)
					}
					if o.Revoked {
						fmt.Fprintln(w, "  The earlier proof was withdrawn; testing this asset is blocked until it is verified again.")
					}
				}
			}); err != nil {
				return err
			}
			if failed > 0 {
				if len(outs) == 1 {
					return &core.ExitError{Code: core.ExitRefused, Err: errors.New("ownership not proven; testing stays blocked")}
				}
				return &core.ExitError{Code: core.ExitRefused, Err: fmt.Errorf("%d of %d assets could not be verified; testing them stays blocked", failed, len(outs))}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&method, "method", "auto", "auto, dns, file or cloud")
	cmd.Flags().BoolVar(&all, "all", false, "verify every registered asset")
	return cmd
}

type assetListRow struct {
	assets.Asset
	Status      assets.Status `json:"status"`
	StatusLabel string        `json:"status_label"`
	ValidUntil  time.Time     `json:"valid_until,omitzero"`
}

func newAssetsListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show registered assets and whether they are verified",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			reg, err := openAssetRegistry(ctx, app)
			if err != nil {
				return err
			}
			list, err := reg.List(ctx)
			if err != nil {
				return err
			}
			now := time.Now()
			rows := make([]assetListRow, 0, len(list))
			for _, a := range list {
				s := a.StatusAt(now, reg.MachineID)
				rows = append(rows, assetListRow{Asset: a, Status: s, StatusLabel: s.Label(), ValidUntil: a.ExpiresAt()})
			}
			return app.Print(rows, func(w io.Writer) {
				if len(rows) == 0 {
					fmt.Fprintln(w, "No assets yet. Add one with: kestiro assets add <domain or address>")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ASSET\tKIND\tENVIRONMENT\tSTATUS\tPROOF\tVALID UNTIL\tID")
				for _, r := range rows {
					valid := "-"
					if r.Status == assets.StatusVerified || r.Status == assets.StatusExpired {
						valid = assetsDate(r.ValidUntil)
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Value, r.Kind.Label(), r.Env.Label(),
						r.StatusLabel, r.ProofMethod.Label(), valid, r.ID)
				}
				tw.Flush()
			})
		},
	}
}

func newAssetsRemoveCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "remove <asset>",
		Aliases: []string{"rm"},
		Short:   "Remove an asset; it can no longer be tested",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			reg, err := openAssetRegistry(ctx, app)
			if err != nil {
				return err
			}
			a, err := reg.Remove(ctx, args[0])
			if errors.Is(err, assets.ErrNotFound) {
				return core.Usage("%s is not in your asset list", args[0])
			}
			if err != nil {
				return err
			}
			return app.Print(map[string]any{"removed": a}, func(w io.Writer) {
				fmt.Fprintf(w, "Removed %s. Kestiro will refuse to test it. You can delete its DNS record or file now.\n", a.Value)
			})
		},
	}
}

func newAssetsCheckCmd(app *App) *cobra.Command {
	var env string
	var prod, recheck bool
	cmd := &cobra.Command{
		Use:   "check <target>",
		Short: "Show whether a target may be tested, and where traffic would go",
		Long: `Run the same scope check every live test runs: the target must belong to
a verified asset, proven within 30 days, and its address must be allowed.
The address is looked up once and fixed for the test.`,
		Example: `  kestiro assets check https://staging.example.com/login
  kestiro assets check www.example.com --i-own-this-production-system --recheck`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			var opts []assets.Option
			if env != "" {
				e, err := assets.ParseEnv(env)
				if err != nil {
					return core.Usage("%v", err)
				}
				opts = append(opts, assets.WithEnv(e))
			}
			if prod {
				opts = append(opts, assets.WithProductionConfirmed())
			}
			if recheck {
				opts = append(opts, assets.WithRecheck())
			}
			if app.Offline {
				return core.Usage("The scope check looks up the target's address and needs the network; run again without --offline.")
			}
			reg, err := openAssetRegistry(ctx, app)
			if err != nil {
				return err
			}
			d, err := reg.ScopeCheck(ctx, args[0], opts...)
			if err != nil {
				if r, ok := assets.AsRefusal(err); ok && app.JSON {
					_ = app.Print(map[string]any{"allowed": false, "refusal": r}, nil)
				}
				return err
			}
			return app.Print(map[string]any{"allowed": true, "decision": d}, func(w io.Writer) {
				fmt.Fprintf(w, "In scope: %s\n", d.Target.String())
				fmt.Fprintf(w, "  Asset:        %s (%s, %s)\n", d.Asset.Value, d.Asset.Kind.Label(), d.Env.Label())
				if d.PinnedIP != nil {
					fmt.Fprintf(w, "  Address:      %s (fixed for this test)\n", d.PinnedIP)
				}
				fmt.Fprintf(w, "  Proof valid:  until %s\n", assetsDate(d.ProofExpiresAt))
				switch {
				case d.DestructiveAllowed:
					fmt.Fprintln(w, "  Allowed:      all checks, including destructive ones (local lab)")
				case d.NonDestructiveOnly:
					fmt.Fprintln(w, "  Allowed:      non-destructive checks only (production)")
				default:
					fmt.Fprintln(w, "  Allowed:      standard checks")
				}
			})
		},
	}
	cmd.Flags().StringVar(&env, "env", "", "environment you intend to test (lab, staging or production)")
	cmd.Flags().BoolVar(&prod, "i-own-this-production-system", false, "confirm you own this production system")
	cmd.Flags().BoolVar(&recheck, "recheck", false, "check the DNS record or file again now")
	return cmd
}
