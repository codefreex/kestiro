// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/pubkeys"
	"github.com/codefreex/kestiro/pkg/skills/registry"
)

func openRegistries(ctx context.Context, app *App) (*registry.Client, error) {
	st, err := openSkills(ctx, app)
	if err != nil {
		return nil, err
	}
	gp, err := guard.DefaultPaths()
	if err != nil {
		return nil, err
	}
	return api.SkillRegistries(st.DB, st, gp, app.Offline), nil
}

// registryErr says plainly why nothing was installed: content that is not
// signed as it should be is refused (exit 5), the rest is a wrong input.
func registryErr(err error) error {
	for _, e := range []error{registry.ErrUnsigned, registry.ErrTampered, registry.ErrOld, registry.ErrRevoked, registry.ErrNoKeys, registry.ErrMoved} {
		if errors.Is(err, e) {
			return core.Refused("%v", err)
		}
	}
	if errors.Is(err, registry.ErrNoItem) {
		return core.Usage("%v", err)
	}
	return installErr(err)
}

func kindWord(kind string) string {
	if kind == registry.KindGuardPolicy {
		return "Guard policy"
	}
	return "skill"
}

func newSkillsBrowseCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "browse [registry]", Short: "List what a signed registry offers", Args: cobra.MaximumNArgs(1),
		Long: `Reads the index of a registry (Kestiro's own when you name none), checks that enough of the
maintainers you trust signed it, and lists its skills and Guard policies. Installed skills whose
version the maintainers withdrew are turned off.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := registry.Official
			if len(args) == 1 {
				name = args[0]
			}
			c, err := openRegistries(cmd.Context(), app)
			if err != nil {
				return err
			}
			ix, by, err := c.Open(cmd.Context(), name)
			if err != nil {
				return registryErr(err)
			}
			gone, err := c.Withdrawn(cmd.Context(), name)
			if err != nil {
				return registryErr(err)
			}
			items := ix.Newest()
			return app.Print(map[string]any{"registry": name, "signed_by": by, "expires_at": ix.ExpiresAt, "items": items, "withdrawn": gone}, func(w io.Writer) {
				fmt.Fprintf(w, "%s: signature checked, signed by %d trusted maintainers, good until %s\n\n", name, len(by), ix.ExpiresAt.Format("2 January 2006"))
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tKIND\tVERSION\tWHAT IT IS")
				for _, it := range items {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.ID, kindWord(it.Kind), it.Version, fndTrunc(it.Description, 80))
				}
				tw.Flush()
				ids := make([]string, 0, len(gone))
				for id := range gone {
					ids = append(ids, id)
				}
				sort.Strings(ids)
				for _, id := range ids {
					fmt.Fprintf(w, "\n%s was withdrawn by its maintainers and is off: %s\n", id, gone[id])
				}
			})
		},
	}
}

func newSkillsInstallCmd(app *App) *cobra.Command {
	var from, version, digest string
	var pol, look bool
	cmd := &cobra.Command{
		Use:   "install <id>",
		Short: "Install a skill or a Guard policy from a signed registry",
		Long: `Checks the signatures and every file, shows what it is, which tools it asks for and what changes,
and installs it after you agree. A skill starts turned off. Content that is unsigned, changed,
withdrawn or out of date is refused.`,
		Example: `  kestiro skills install header-review
  kestiro skills install header-review --from team --version 1.2.0
  kestiro skills install no-writes --from team --guard-policy`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := openRegistries(cmd.Context(), app)
			if err != nil {
				return err
			}
			p := registry.Pick{Registry: from, Kind: registry.KindSkill, ID: args[0], Version: version, Digest: digest}
			if pol {
				p.Kind = registry.KindGuardPolicy
			}
			rv, err := c.Review(cmd.Context(), p)
			if err != nil {
				return registryErr(err)
			}
			if look {
				return app.Print(rv, func(w io.Writer) { printReview(w, rv) })
			}
			if err := needPerson("installing from a registry"); err != nil {
				return err
			}
			if digest == "" {
				printReview(app.Err, rv)
				if !rcvConfirm(cmd, app, "Install it?") {
					app.Infof("Nothing was installed.")
					return nil
				}
			}
			// Install exactly what was shown.
			p.Version, p.Digest = rv.Item.Version, rv.Item.Digest
			got, err := c.Install(cmd.Context(), p, fndActor())
			if err != nil {
				return registryErr(err)
			}
			return app.Print(got, func(w io.Writer) {
				if got.Skill != nil {
					fmt.Fprintf(w, "Installed %s %s. It is off; turn it on with kestiro skills enable %s\n", got.Item.Name, got.Item.Version, got.Skill.ID)
					return
				}
				fmt.Fprintf(w, "Installed the Guard policy %s. Use it for a job with kestiro scheduled-jobs set <job> --guard-policy %s\n", got.Item.Name, got.Item.ID)
			})
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&from, "from", registry.Official, "registry to install from (kestiro skills registry list)")
	fl.StringVar(&version, "version", "", "version (default: the newest)")
	fl.BoolVar(&pol, "guard-policy", false, "install a Guard policy instead of a skill")
	fl.BoolVar(&look, "show", false, "only show it, install nothing")
	fl.StringVar(&digest, "digest", "", "the digest you looked at before (from --show --json); skips the question")
	return cmd
}

func printReview(w io.Writer, rv *registry.Review) {
	it := rv.Item
	fmt.Fprintf(w, "%s (%s %s, version %s)\n%s\n", it.Name, kindWord(it.Kind), it.ID, it.Version, it.Description)
	fmt.Fprintf(w, "Signature checked. Signed by %s\n", strings.Join(rv.SignedBy, ", "))
	if it.Kind == registry.KindSkill {
		fmt.Fprintf(w, "Tools it asks for: %s · Useful from: %s · Licence: %s\n", orDash(strings.Join(it.Tools, ", ")), orDash(it.MinLevel), orDash(it.Licence))
	}
	if len(rv.Scripts) > 0 {
		fmt.Fprintf(w, "Files that look runnable (Kestiro never runs them): %s\n", strings.Join(rv.Scripts, ", "))
	}
	switch {
	case rv.Blocked != "":
		fmt.Fprintf(w, "It cannot be installed. %s\n", rv.Blocked)
	case rv.Same:
		fmt.Fprintf(w, "You have exactly this version already.\n")
	case rv.Installed != "":
		fmt.Fprintf(w, "It replaces version %s. Jobs that use it pause until you review them again.\n", rv.Installed)
		if len(rv.NewTools) > 0 {
			fmt.Fprintf(w, "It asks for more than before: %s\n", strings.Join(rv.NewTools, ", "))
		}
		for _, c := range rv.Changes {
			fmt.Fprintf(w, "  %s %s\n", c.State, c.Path)
		}
	}
	fmt.Fprintf(w, "\n--- text (shown as data) ---\n%s\n--- end ---\n", strings.TrimSpace(rv.Text))
}

func newSkillsRegistryCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "registry",
		Short: "Choose the signed registries you trust, or publish one",
		Long: `A registry is a folder or an https address with skills and Guard policies, an index with the hash
of every file, and the signatures of its maintainers. You decide whose keys you trust and how many
of them have to sign. Kestiro's own registry needs two maintainers.

To publish your own: put each skill in skills/<id>/<version>/ and each Guard policy in
guard-policies/<id>/<version>/, then run build, and have each maintainer run sign. The same folder
always builds the same index, so every maintainer can check what the others signed.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newRegistryListCmd(app), newRegistryAddCmd(app), newRegistryRemoveCmd(app), newRegistryKeygenCmd(app), newRegistryBuildCmd(app), newRegistrySignCmd(app))
	return cmd
}

func newRegistryListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List the registries", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := openRegistries(cmd.Context(), app)
			if err != nil {
				return err
			}
			all, err := c.List(cmd.Context())
			if err != nil {
				return err
			}
			return app.Print(all, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "NAME\tWHERE\tSIGNATURES NEEDED\tLAST CHECKED")
				for _, r := range all {
					need := fmt.Sprintf("%d of %d keys", r.Need, len(r.Keys))
					if len(r.Keys) < r.Need {
						need += ", so nothing can be installed yet"
					}
					at := "never"
					if !r.CheckedAt.IsZero() {
						at = when(r.CheckedAt)
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Name, r.Location, need, at)
				}
				tw.Flush()
			})
		},
	}
}

func newRegistryAddCmd(app *App) *cobra.Command {
	var keys []string
	var need int
	cmd := &cobra.Command{
		Use: "add <name> <https-address | folder>", Short: "Trust a registry and its maintainers' keys", Args: cobra.ExactArgs(2),
		Example: `  kestiro skills registry add team https://skills.example.com/v1 --key <public key 1> --key <public key 2>`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("trusting a registry"); err != nil {
				return err
			}
			c, err := openRegistries(cmd.Context(), app)
			if err != nil {
				return err
			}
			r, err := c.Add(cmd.Context(), args[0], args[1], keys, need, fndActor())
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(r, func(w io.Writer) {
				fmt.Fprintf(w, "Added %s. %d of its %d keys have to sign.\n", r.Name, r.Need, len(r.Keys))
				for _, k := range r.Keys {
					fmt.Fprintf(w, "  %s\n", k)
				}
				fmt.Fprintf(w, "Compare these fingerprints with the ones the maintainers gave you, then: kestiro skills browse %s\n", r.Name)
			})
		},
	}
	cmd.Flags().StringArrayVar(&keys, "key", nil, "base64 Ed25519 public key of a maintainer you trust (repeat)")
	cmd.Flags().IntVar(&need, "need", 0, "how many of them have to sign (default: two, or one if you give one key)")
	return cmd
}

func newRegistryRemoveCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use: "remove <name>", Short: "Stop trusting a registry (what you installed stays)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("removing a registry"); err != nil {
				return err
			}
			c, err := openRegistries(cmd.Context(), app)
			if err != nil {
				return err
			}
			if err := c.Remove(cmd.Context(), args[0]); err != nil {
				return core.Usage("%v", err)
			}
			app.Infof("Removed %s.", args[0])
			return nil
		},
	}
}

func newRegistryKeygenCmd(app *App) *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use: "keygen", Short: "Make a maintainer's signing key", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if out == "" {
				return core.Usage("say where the private key goes: --output <file>. Keep it out of any repository")
			}
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return core.Usage("cannot write the key (an existing file is never replaced): %v", err)
			}
			_, err = f.WriteString(base64.StdEncoding.EncodeToString(priv) + "\n")
			if err = errors.Join(err, f.Close()); err != nil {
				return err
			}
			b64 := base64.StdEncoding.EncodeToString(pub)
			return app.Print(map[string]string{"private_key_file": out, "public_key": b64, "fingerprint": pubkeys.Fingerprint(pub)}, func(w io.Writer) {
				fmt.Fprintf(w, "Private key: %s (keep it secret)\nPublic key to hand out: %s\nFingerprint: %s\n", out, b64, pubkeys.Fingerprint(pub))
			})
		},
	}
	cmd.Flags().StringVarP(&out, "output", "o", "", "file for the private key")
	return cmd
}

func newRegistryBuildCmd(app *App) *cobra.Command {
	var name, issued string
	var serial int64
	var days int
	var withdraw []string
	cmd := &cobra.Command{
		Use: "build <folder>", Short: "Write the index of a registry folder (then sign it)", Args: cobra.ExactArgs(1),
		Long: `Writes index.json for a folder with this layout:

  skills/<id>/<version>/SKILL.md
  guard-policies/<id>/<version>/policy.yaml and policy.json

The same content, number and date always give the same index, so a second
maintainer can build it again, compare and sign.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			at := time.Now().UTC().Truncate(24 * time.Hour)
			if issued != "" {
				t, err := time.Parse(time.DateOnly, issued)
				if err != nil {
					return core.Usage("write --issued as a date, for example 2026-12-24")
				}
				at = t
			}
			file := filepath.Join(args[0], registry.IndexFile)
			var revoked []registry.Revocation
			if raw, err := os.ReadFile(file); err == nil {
				old, err := registry.ParseIndex(raw)
				if err != nil {
					return core.Usage("the index that is there cannot be read: %v", err)
				}
				revoked = old.Revoked
				if serial == 0 {
					serial = old.Serial + 1
				}
				if name == "" {
					name = old.Name
				}
			}
			if serial == 0 {
				serial = 1
			}
			for _, wd := range withdraw {
				what, reason, ok := strings.Cut(wd, "=")
				id, digest, ok2 := strings.Cut(what, "@")
				if !ok || !ok2 || reason == "" {
					return core.Usage("write --withdraw as <id>@<digest>=<reason>")
				}
				revoked = append(revoked, registry.Revocation{Kind: registry.KindSkill, ID: id, Digest: digest, Reason: reason})
			}
			raw, err := registry.Build(args[0], registry.BuildOptions{Name: name, Serial: serial, IssuedAt: at, Life: time.Duration(days) * 24 * time.Hour, Revoked: revoked})
			if err != nil {
				return core.Usage("%v", err)
			}
			if err := os.WriteFile(file, raw, 0o644); err != nil { //nolint:gosec // it is published
				return err
			}
			// The old signatures are for the old index.
			if err := os.Remove(filepath.Join(args[0], registry.SignatureFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			ix, err := registry.ParseIndex(raw)
			if err != nil {
				return err
			}
			return app.Print(ix, func(w io.Writer) {
				fmt.Fprintf(w, "Wrote index %d (skills and Guard policies: %d), good until %s. Now each maintainer signs it: kestiro skills registry sign %s --key-file <private key>\n", ix.Serial, len(ix.Items), ix.ExpiresAt.Format("2 January 2006"), args[0])
			})
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&name, "name", "", "name of the registry (default: the one of the last index)")
	fl.Int64Var(&serial, "serial", 0, "number of this index (default: one more than the last)")
	fl.StringVar(&issued, "issued", "", "date of the index (default: today); another maintainer gives the same date to build the same index")
	fl.IntVar(&days, "days", 90, "how long the index installs content")
	fl.StringArrayVar(&withdraw, "withdraw", nil, "withdraw a skill version: <id>@<digest>=<reason> (repeat)")
	return cmd
}

func newRegistrySignCmd(app *App) *cobra.Command {
	var keyFile string
	cmd := &cobra.Command{
		Use: "sign <folder>", Short: "Add a maintainer's signature to the index", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if keyFile == "" {
				return core.Usage("name the file with your private key: --key-file <file>")
			}
			kb, err := os.ReadFile(keyFile)
			if err != nil {
				return core.Usage("%v", err)
			}
			key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(kb)))
			if err == nil && len(key) == ed25519.SeedSize {
				key = ed25519.NewKeyFromSeed(key)
			}
			if err != nil || len(key) != ed25519.PrivateKeySize {
				return core.Usage("%s does not hold a base64 Ed25519 private key", keyFile)
			}
			raw, err := os.ReadFile(filepath.Join(args[0], registry.IndexFile))
			if err != nil {
				return core.Usage("there is no index yet: run kestiro skills registry build %s", args[0])
			}
			sigFile := filepath.Join(args[0], registry.SignatureFile)
			sig, err := os.ReadFile(sigFile)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			sig, err = registry.Sign(raw, sig, ed25519.PrivateKey(key))
			if err != nil {
				return core.Usage("%v", err)
			}
			if err := os.WriteFile(sigFile, sig, 0o644); err != nil { //nolint:gosec // it is published
				return err
			}
			pub, _ := ed25519.PrivateKey(key).Public().(ed25519.PublicKey)
			return app.Print(map[string]string{"signature_file": sigFile, "fingerprint": pubkeys.Fingerprint(pub)}, func(w io.Writer) {
				fmt.Fprintf(w, "Signed with %s\n", pubkeys.Fingerprint(pub))
			})
		},
	}
	cmd.Flags().StringVar(&keyFile, "key-file", "", "file with your base64 Ed25519 private key")
	return cmd
}
