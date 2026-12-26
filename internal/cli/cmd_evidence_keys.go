// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
)

func init() {
	// Every proof check in this program (commands, console, API) refuses
	// keys the person revoked.
	evidence.UseRevocations(func() []string {
		dir, err := fndKeyDir()
		if err != nil {
			return nil
		}
		return []string{dir}
	})
}

// addEvidenceKeyCommands adds the key commands under `kestiro evidence`.
func addEvidenceKeyCommands(app *App, root *cobra.Command) {
	for _, c := range root.Commands() {
		if c.Name() == "evidence" {
			c.AddCommand(newEvidenceKeysCmd(app))
		}
	}
}

type evidenceKeys struct {
	// KeptIn is where the private signing key is: file or keychain. Empty when
	// there is no key yet.
	KeptIn string        `json:"kept_in"`
	Keys   []evidenceKey `json:"keys"`
}

type evidenceKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key,omitempty"`
	Status    string `json:"status"` // signing, trusted, revoked
	Reason    string `json:"reason,omitempty"`
	RevokedAt string `json:"revoked_at,omitempty"`
}

func newEvidenceKeysCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keys",
		Short: "List, replace, revoke and publish the keys that sign proof",
		Long: `Kestiro signs proof folders with a key made on this computer. This lists that
key, the keys you trust, and the keys you revoked. Proof signed with a revoked
key is never valid, even if you trusted the key before.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return printEvidenceKeys(app) },
	}
	cmd.AddCommand(newEvidenceRotateCmd(app), newEvidenceMoveCmd(app), newEvidenceRevokeCmd(app), newEvidencePublishCmd(app), newEvidenceImportCmd(app))
	return cmd
}

func listEvidenceKeys() (*evidenceKeys, error) {
	dir, err := fndKeyDir()
	if err != nil {
		return nil, err
	}
	out := &evidenceKeys{Keys: []evidenceKey{}}
	if out.KeptIn, err = evidence.KeyPlace(dir); err != nil {
		return nil, err
	}
	revoked, err := evidence.Revocations(dir)
	if err != nil {
		return nil, err
	}
	bad := map[string]bool{}
	for _, r := range revoked {
		bad[r.KeyID] = true
	}
	trusted, err := fndTrustedKeys(nil, true)
	if err != nil {
		return nil, err
	}
	for i, k := range trusted {
		p := evidence.Publish(k, "evidence", "")
		st := "trusted"
		if i == 0 {
			st = "signing"
		}
		if !bad[p.KeyID] {
			out.Keys = append(out.Keys, evidenceKey{KeyID: p.KeyID, PublicKey: p.PublicKey, Status: st})
		}
	}
	for _, r := range revoked {
		out.Keys = append(out.Keys, evidenceKey{KeyID: r.KeyID, Status: evidence.KeyRevoked, Reason: r.Reason, RevokedAt: r.RevokedAt.UTC().Format(time.RFC3339)})
	}
	return out, nil
}

func printEvidenceKeys(app *App) error {
	list, err := listEvidenceKeys()
	if err != nil {
		return err
	}
	return app.Print(list, func(w io.Writer) {
		if len(list.Keys) == 0 {
			fmt.Fprintln(w, "No keys yet. Kestiro makes one the first time it signs proof.")
		}
		for _, k := range list.Keys {
			fmt.Fprintf(w, "%-8s %s", k.Status, k.KeyID)
			if k.Reason != "" {
				fmt.Fprintf(w, "  %s", k.Reason)
			}
			fmt.Fprintln(w)
		}
		if list.KeptIn != "" {
			fmt.Fprintf(w, "\nThe private signing key is %s.\n", evidencePlaceText(list.KeptIn))
			if list.KeptIn == evidence.KeyInFile {
				fmt.Fprintln(w, "To keep it in the system keychain: kestiro evidence keys move keychain")
			}
		}
	})
}

func newEvidenceRotateCmd(app *App) *cobra.Command {
	var compromised bool
	cmd := &cobra.Command{
		Use:   "rotate",
		Short: "Make a new signing key",
		Long: `Make a new signing key. Proof signed with the old key stays valid.

If someone else may have the old key, add --compromised: the old key is then
revoked, and proof signed with it is no longer valid. Run the checks again to
sign new proof.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if compromised && !rcvConfirm(cmd, app, "Revoke the old key? Every proof it signed stops being valid.") {
				return core.Refused("nothing was changed")
			}
			dir, err := fndKeyDir()
			if err != nil {
				return err
			}
			if _, _, err := evidence.Rotate(dir, compromised, "replaced because it may have been copied", time.Now()); err != nil {
				return err
			}
			return printEvidenceKeys(app)
		},
	}
	cmd.Flags().BoolVar(&compromised, "compromised", false, "someone else may have the old key: revoke it")
	return cmd
}

func newEvidenceRevokeCmd(app *App) *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "revoke <key id>",
		Short: "Stop accepting proof signed with a key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := fndKeyDir()
			if err != nil {
				return err
			}
			if list, err := listEvidenceKeys(); err != nil {
				return err
			} else if k := list.Keys; len(k) > 0 && k[0].Status == "signing" && k[0].KeyID == strings.ToLower(args[0]) {
				return core.Refused("this is the key this computer signs with. To replace and revoke it in one step, run: kestiro evidence keys rotate --compromised")
			}
			if !rcvConfirm(cmd, app, "Revoke this key? Every proof it signed stops being valid, and this cannot be taken back.") {
				return core.Refused("nothing was changed")
			}
			if err := evidence.RevokeKey(dir, strings.ToLower(args[0]), reason, time.Now()); err != nil {
				return core.Usage("%v", err)
			}
			return printEvidenceKeys(app)
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "why, shown when proof signed with it is checked")
	return cmd
}

func newEvidencePublishCmd(app *App) *cobra.Command {
	var owner string
	cmd := &cobra.Command{
		Use:   "publish",
		Short: "Print your public keys as a list others can check your proof with",
		Long: `Print your public keys, and the ones you revoked, as a JSON list. Put it on your
site as /.well-known/kestiro-evidence-keys.json; other people then run
kestiro evidence keys import https://your-site/.well-known/kestiro-evidence-keys.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := fndKeyDir()
			if err != nil {
				return err
			}
			l, err := evidence.OwnKeyList(dir, owner, time.Now())
			if err != nil {
				return err
			}
			b, err := json.MarshalIndent(l, "", "  ")
			if err != nil {
				return err
			}
			return app.Print(*l, func(w io.Writer) { fmt.Fprintf(w, "%s\n", b) })
		},
	}
	cmd.Flags().StringVar(&owner, "owner", "", "whose keys these are")
	return cmd
}

func newEvidenceImportCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "import <file or https address>",
		Short: "Trust the active keys of someone's key list, and revoke the revoked ones",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readKeyList(cmd.Context(), app, args[0])
			if err != nil {
				return err
			}
			l, err := evidence.ParseKeyList(raw)
			if err != nil {
				return core.Usage("%v", err)
			}
			dir, err := fndKeyDir()
			if err != nil {
				return err
			}
			n, revoked := 0, 0
			for _, k := range l.Keys {
				switch {
				case k.Status == evidence.KeyRevoked:
					revoked++
				case k.Use == "evidence":
					n++
				}
			}
			q := fmt.Sprintf("Trust proof signed by %s (%s)?", nonEmpty(l.Owner, "the owner of this list"), fndCount(n, "key"))
			if revoked > 0 {
				q += fmt.Sprintf(" The list also revokes %s; proof signed with it is then never valid.", fndCount(revoked, "key"))
			}
			if !rcvConfirm(cmd, app, q) {
				return core.Refused("nothing was changed")
			}
			if err := evidence.Trust(dir, l); errors.Is(err, evidence.ErrOwnKey) {
				return core.Refused("%v", err)
			} else if err != nil {
				return err
			}
			return printEvidenceKeys(app)
		},
	}
}

func nonEmpty(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func readKeyList(ctx context.Context, app *App, src string) ([]byte, error) {
	const limit = 1 << 20
	if !strings.HasPrefix(src, "https://") {
		if strings.HasPrefix(src, "http://") {
			return nil, core.Usage("key lists are only read over https")
		}
		b, err := os.ReadFile(src)
		if err != nil {
			return nil, core.Usage("%v", err)
		}
		return b, nil
	}
	if app.Offline {
		return nil, core.Refused("--offline is on: download the list and give the file name instead")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	req.Header.Set("User-Agent", "kestiro/"+core.Version)
	// The list decides which proof is believed, so it never travels in the
	// open, not even after a redirect.
	client := *http.DefaultClient
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" {
			return fmt.Errorf("the address leads to %s, which is not https", r.URL.Redacted())
		}
		if len(via) >= 5 {
			return fmt.Errorf("too many redirects")
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read the key list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("read the key list: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}
