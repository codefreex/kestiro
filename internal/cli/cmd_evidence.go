// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
)

// newEvidenceCmd builds `kestiro evidence` (ENT-016): signed proof that
// works offline in every edition.
func newEvidenceCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "evidence",
		Short: "Bundle and verify signed proof",
		Long: `Signed proof lets anyone check, offline, that a set of files (logs, requests, test output, reports) is
exactly what Kestiro produced. "bundle" signs every file in a folder with your local Kestiro key;
"verify" checks a folder and exits 0 when it is valid, 1 when it is not, and 2 when it cannot be decided
(for example when no trusted key is available).`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newEvidenceBundleCmd(app), newEvidenceVerifyCmd(app), newEvidenceKeyCmd(app))
	return cmd
}

type fndBundleOut struct {
	Folder string   `json:"folder"`
	Files  []string `json:"files"`
	KeyID  string   `json:"key_id"`
	Kind   string   `json:"kind,omitempty"`
}

func newEvidenceBundleCmd(app *App) *cobra.Command {
	var kind, repo, commit string
	var scans, models []string
	var dirty bool
	cmd := &cobra.Command{
		Use:   "bundle <folder>",
		Short: "Sign every file in a folder",
		Long: `Sign every file in a folder with your local Kestiro key (created on first use in ~/.kestiro/keys).
The folder must be flat (no sub-folders). A signed evidence file, evidence.dsse.json, is written next to the
other files. Changing, adding or removing any file afterwards makes the proof invalid.`,
		Example: `  kestiro evidence bundle ./proof --kind finding-proof --commit $(git rev-parse HEAD)`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := args[0]
			st, err := os.Stat(dir)
			if err != nil || !st.IsDir() {
				return core.Usage("%s is not a folder", dir)
			}
			keyDir, err := fndKeyDir()
			if err != nil {
				return err
			}
			signer, err := evidence.LoadOrCreateSigner(keyDir)
			if err != nil {
				return fmt.Errorf("load signing key: %w", err)
			}
			pred := evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: kind, Repository: repo,
				Commit: commit, Dirty: dirty, ScanIDs: scans, Models: models}
			if _, err := evidence.Bundle(dir, pred, signer); err != nil {
				return core.Usage("%v", err)
			}
			rep := evidence.Verify(dir, []ed25519.PublicKey{signer.Pub})
			out := fndBundleOut{Folder: dir, KeyID: signer.KeyID(), Kind: kind}
			if rep.Statement != nil {
				for _, s := range rep.Statement.Subject {
					out.Files = append(out.Files, s.Name)
				}
			}
			if out.Files == nil {
				out.Files = []string{}
			}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Signed %s in %s with key %s.\n", fndCount(len(out.Files), "file"), dir, fndShort(out.KeyID))
				fmt.Fprintf(w, "Check it any time, offline, with: kestiro evidence verify %s\n", dir)
			})
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&kind, "kind", "", "what the proof is about, e.g. finding-proof, recovery, report")
	fl.StringVar(&repo, "repo", "", "repository URL to record")
	fl.StringVar(&commit, "commit", "", "commit to record")
	fl.BoolVar(&dirty, "dirty", false, "record that the working tree had uncommitted changes")
	fl.StringArrayVar(&scans, "scan", nil, "scan id to record (repeatable)")
	fl.StringArrayVar(&models, "model-used", nil, "model used to produce the files (repeatable)")
	return cmd
}

type fndVerifyOut struct {
	Result  string         `json:"result"`
	Valid   bool           `json:"valid"`
	Reasons []string       `json:"reasons,omitempty"`
	KeyID   string         `json:"key_id,omitempty"`
	Files   []string       `json:"files,omitempty"`
	Tool    string         `json:"tool,omitempty"`
	Version string         `json:"tool_version,omitempty"`
	Kind    string         `json:"kind,omitempty"`
	Commit  string         `json:"commit,omitempty"`
	Signed  string         `json:"signed_at,omitempty"`
	Counts  map[string]int `json:"counts,omitempty"`
}

func newEvidenceVerifyCmd(app *App) *cobra.Command {
	var keys []string
	var noLocal bool
	cmd := &cobra.Command{
		Use:   "verify <folder>",
		Short: "Check signed proof offline (exit 0 valid, 1 invalid, 2 cannot decide)",
		Long: `Check that every file in a signed proof folder is unchanged and that the signature comes from a trusted key.
Trusted keys are your local Kestiro key, any *.pub file in ~/.kestiro/keys/trusted, and each --key.
Use --no-local-key with --key to check proof from someone else against their published key only.

Exit codes: 0 valid, 1 invalid (a file changed, was added or removed, or the signature does not match),
2 cannot decide (no signed evidence file, or no trusted key to check the signature with).`,
		Example: `  kestiro evidence verify ./proof
  kestiro evidence verify ./proof --no-local-key --key vendor-key.pub`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := args[0]
			if st, err := os.Stat(dir); err != nil || !st.IsDir() {
				return core.Usage("%s is not a folder", dir)
			}
			trusted, err := fndTrustedKeys(keys, !noLocal)
			if err != nil {
				return err
			}
			rep := evidence.Verify(dir, trusted)
			out := fndVerifyOut{Result: rep.Result.String(), Valid: rep.Result == evidence.Valid, Reasons: rep.Reasons, KeyID: rep.KeyID}
			if s := rep.Statement; s != nil {
				for _, sub := range s.Subject {
					out.Files = append(out.Files, sub.Name)
				}
				out.Tool, out.Version, out.Kind, out.Commit = s.Predicate.Tool, s.Predicate.ToolVersion, s.Predicate.Kind, s.Predicate.Commit
				out.Counts = s.Predicate.Counts
				if !s.Predicate.SignedAt.IsZero() {
					out.Signed = s.Predicate.SignedAt.UTC().Format("2006-01-02T15:04:05Z")
				}
			}
			if err := app.Print(out, func(w io.Writer) { fndPrintVerify(w, dir, out, rep.Result) }); err != nil {
				return err
			}
			switch rep.Result {
			case evidence.Valid:
				return nil
			case evidence.Invalid:
				return &core.ExitError{Code: 1, Err: errors.New("the signed proof is not valid")}
			default:
				return &core.ExitError{Code: 2, Err: errors.New("the signed proof could not be checked")}
			}
		},
	}
	cmd.Flags().StringArrayVar(&keys, "key", nil, "trust this Ed25519 public key (base64, or a file holding it); repeatable")
	cmd.Flags().BoolVar(&noLocal, "no-local-key", false, "do not trust the local Kestiro key or ~/.kestiro/keys/trusted")
	return cmd
}

func fndPrintVerify(w io.Writer, dir string, out fndVerifyOut, r evidence.Result) {
	switch r {
	case evidence.Valid:
		fmt.Fprintf(w, "Valid. The %s in %s match the signature from trusted key %s.\n", fndCount(len(out.Files), "file"), dir, fndShort(out.KeyID))
	case evidence.Invalid:
		fmt.Fprintf(w, "Not valid. Do not rely on the files in %s.\n", dir)
	default:
		fmt.Fprintf(w, "Cannot decide whether %s is valid.\n", dir)
	}
	for _, reason := range out.Reasons {
		fmt.Fprintf(w, "  - %s\n", fndReason(reason))
	}
	if out.Signed != "" {
		what := out.Kind
		if what == "" {
			what = "files"
		}
		fmt.Fprintf(w, "Signed %s by %s %s on %s.\n", what, out.Tool, out.Version, out.Signed)
	}
}

// fndReason rewrites verifier reasons in plain words.
func fndReason(r string) string {
	switch {
	case strings.HasPrefix(r, "no "+evidence.EnvelopeFile):
		return "the folder has no signed evidence file (" + evidence.EnvelopeFile + ")"
	case strings.HasPrefix(r, "envelope is not valid JSON"), strings.HasPrefix(r, "payload is not base64"),
		strings.HasPrefix(r, "statement is not valid JSON"), strings.HasPrefix(r, "unexpected payload type"):
		return "the signed evidence file is damaged"
	case strings.HasPrefix(r, "not a Kestiro evidence statement"):
		return "the signed evidence file was not made by Kestiro"
	}
	return r
}

type fndKeyOut struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Path      string `json:"path"`
}

func newEvidenceKeyCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "key",
		Short: "Show your public signing key so others can check your proof",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			keyDir, err := fndKeyDir()
			if err != nil {
				return err
			}
			signer, err := evidence.LoadOrCreateSigner(keyDir)
			if err != nil {
				return fmt.Errorf("load signing key: %w", err)
			}
			pubPath := filepath.Join(keyDir, "evidence_ed25519.pub")
			b64 := base64.StdEncoding.EncodeToString(signer.Pub)
			// Rewrite the public key file when it is missing or does not match
			// the signing key (for example left over from an older key), so the
			// file people are told to share always checks this key's proofs.
			if cur, err := os.ReadFile(pubPath); err != nil || strings.TrimSpace(string(cur)) != b64 {
				if err := os.WriteFile(pubPath, []byte(b64), 0o600); err != nil {
					return fmt.Errorf("write public key: %w", err)
				}
			}
			out := fndKeyOut{KeyID: signer.KeyID(), PublicKey: b64, Path: pubPath}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Public key (share this; it cannot sign anything):\n  %s\nKey id: %s\nFile:   %s\n", out.PublicKey, out.KeyID, out.Path)
			})
		},
	}
}
