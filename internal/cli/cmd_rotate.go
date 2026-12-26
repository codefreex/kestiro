// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/rotate"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify"
)

type rotRun struct {
	dryRun       bool
	stores       []string
	newFromEnv   string
	newStdin     bool
	valueFromEnv string
	keyID        string
	approve      bool
	approval     string
	wait         time.Duration
	awsAdmin     bool
	dbHost       string
}

func newRotateCmd(app *App) *cobra.Command {
	var run rotRun
	cmd := &cobra.Command{
		Use:   "rotate <finding>",
		Short: "Rotate a leaked credential",
		Long: `Replaces a leaked credential through its provider, puts the replacement where your app reads it, revokes
the old one and checks until the provider rejects it. A person always approves a rotation first.

Kestiro creates the replacement itself for AWS access keys, Google Cloud service account keys, Azure client
secrets, Twilio and SendGrid keys, OpenAI keys (with an admin key in OPENAI_ADMIN_KEY and the project in
OPENAI_PROJECT_ID), and PostgreSQL, MySQL and MariaDB users. For GitHub, Stripe, Slack and about 40 more
services, which do not let other apps create keys, you make the replacement and pass it in. For every other
kind, --dry-run shows the steps to do it by hand.

Approval: with --approve, the person at this terminal approves now. Otherwise Kestiro creates an approval
request and stops; a person approves it with kestiro guard approvals approve <request>, then you run the
same command again with --approval <request>.

Where the replacement goes (--store, repeatable):
  file:<path>                          a .env or settings file that is not committed to Git
  github-actions:<owner/repo>:<NAME>   a GitHub Actions secret (needs the gh tool); AWS adds :<ID_NAME>
  gitlab-ci:<group/project>:<NAME>     a GitLab CI variable (token in GITLAB_TOKEN)
  aws-secrets:<region>:<name>[:<key>]  AWS Secrets Manager
  vault:<mount>/<path>:<key>           HashiCorp Vault (VAULT_ADDR and VAULT_TOKEN)
  kubernetes:<namespace>/<name>:<key>  a Kubernetes secret (needs kubectl)

Examples:
  kestiro rotate KST-4 --dry-run
  kestiro rotate KST-4 --store file:.env --approve
  kestiro rotate KST-9 --new-from-env NEW_GITHUB_TOKEN --store github-actions:acme/shop:DEPLOY_TOKEN --approval apr_1f2e...`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return runRotate(cmd, app, run, args[0]) },
	}
	f := cmd.Flags()
	f.BoolVar(&run.dryRun, "dry-run", false, "show the plan; send nothing and change nothing")
	f.StringArrayVar(&run.stores, "store", nil, "where the app reads the credential: file:<path>, github-actions:, gitlab-ci:, aws-secrets:, vault: or kubernetes:")
	f.StringVar(&run.newFromEnv, "new-from-env", "", "read the replacement you made from this environment variable")
	f.BoolVar(&run.newStdin, "new-stdin", false, "read the replacement you made from standard input")
	f.StringVar(&run.valueFromEnv, "value-from-env", "", "read the leaked value from this environment variable (when it is no longer in the file)")
	f.StringVar(&run.keyID, "key-id", "", "for AWS with --value-from-env: the access key ID")
	f.BoolVar(&run.approve, "approve", false, "approve the rotation now (needs an interactive terminal)")
	f.StringVar(&run.approval, "approval", "", "use an approval request a person already approved")
	f.DurationVar(&run.wait, "wait", 0, "how long to wait for the old credential to stop working (default 2m, or 15m when you revoke it yourself)")
	f.BoolVar(&run.awsAdmin, "aws-admin-from-env", false, "make AWS changes with the key in AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY instead of the leaked key")
	f.StringVar(&run.dbHost, "database-host", "", "allow a connection to this database server (needed when it is not this computer)")
	return cmd
}

// rotOutput is what kestiro rotate prints.
type rotOutput struct {
	ID         string         `json:"id"`
	Report     *rotate.Report `json:"report"`
	Guide      *rotate.Guide  `json:"guide,omitempty"`
	ApprovalID string         `json:"approval_id,omitempty"`
	Waiting    bool           `json:"waiting_for_approval,omitempty"`
	Status     string         `json:"finding_status,omitempty"`
}

type rotWaiting struct{ id string }

func (e rotWaiting) Error() string { return "waiting for approval " + e.id }

func runRotate(cmd *cobra.Command, app *App, run rotRun, ref string) error {
	ctx := cmd.Context()
	if run.approve && run.approval != "" {
		return core.Usage("use --approve or --approval, not both")
	}
	if run.newFromEnv != "" && run.newStdin {
		return core.Usage("use --new-from-env or --new-stdin, not both")
	}
	if app.Offline && !run.dryRun {
		return core.Usage("rotating a credential talks to its provider, so it cannot run with --offline (a --dry-run works offline)")
	}
	env, err := vfyOpen(ctx, app)
	if err != nil {
		return err
	}
	f, err := env.st.Get(ctx, env.project.ID, ref)
	if err != nil {
		return vfyErr(err)
	}
	if scan.Kind(f.Kind) != scan.KindSecrets {
		return core.Usage("%s is not a leaked credential; kestiro rotate works on secrets findings", f.ID)
	}
	byHand := func(err error) error {
		if !run.dryRun {
			return err
		}
		g := secretGuide(f)
		return app.Print(rotOutput{ID: f.ID, Guide: g}, func(w io.Writer) {
			printGuide(w, g)
			fmt.Fprintf(w, "\nNote: %v\n", err)
		})
	}
	old, err := rotCredential(env.project.Root, f, run)
	if err != nil {
		return byHand(err)
	}
	opts, err := rotOptions(run)
	if err != nil {
		return err
	}
	prov, err := rotate.NewProvider(old.Provider, opts)
	if err != nil {
		return byHand(err)
	}
	var stores []rotate.Store
	for _, s := range run.stores {
		st, err := rotate.ParseStore(s)
		if err != nil {
			return err
		}
		if fs, ok := st.(*rotate.FileStore); ok {
			if !filepath.IsAbs(fs.Path) {
				fs.Path = filepath.Join(app.Project(), fs.Path)
			}
			if rotTracked(ctx, fs.Path) {
				return core.Refused("%s is committed to Git; writing the replacement there would leak it again. Keep secrets in a file Git ignores, or in a secret store", fs.Path)
			}
		}
		stores = append(stores, st)
	}
	var nc *rotate.Credential
	switch {
	case run.newFromEnv != "":
		v := strings.TrimSpace(os.Getenv(run.newFromEnv))
		if v == "" {
			return core.Usage("the environment variable %s is empty", run.newFromEnv)
		}
		nc = &rotate.Credential{Provider: old.Provider, Kind: old.Kind, Value: v}
	case run.newStdin:
		line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
		if v := strings.TrimSpace(line); v != "" {
			nc = &rotate.Credential{Provider: old.Provider, Kind: old.Kind, Value: v}
		} else {
			return core.Usage("nothing was read from standard input")
		}
	}
	if nc != nil && prov.CanCreate() {
		return core.Usage("Kestiro creates the replacement %s itself; do not pass one", strings.ToLower(old.Kind))
	}
	if nc != nil {
		if p, _, ok := rotate.Detect(nc.Value); ok && p != old.Provider {
			return core.Usage("the replacement does not look like a %s credential", prov.Label())
		}
	}

	var approvalID string
	approve := func(ctx context.Context, plan rotate.Plan) (string, error) {
		by, id, err := rotApprove(cmd, app, run, f, old, plan)
		approvalID = id
		return by, err
	}
	rep, rerr := rotate.Rotate(ctx, rotate.Request{Old: old, Provider: prov, Stores: stores, New: nc, DryRun: run.dryRun,
		Approve: approve, ConfirmTimeout: run.wait, Notify: func(s string) { app.Infof("%s", s) }})
	out := rotOutput{ID: f.ID, Report: rep, ApprovalID: approvalID}
	var wait rotWaiting
	if errors.As(rerr, &wait) {
		out.Waiting = true
		_ = app.Print(out, func(w io.Writer) {
			rotPrintPlan(w, f, rep)
			fmt.Fprintf(w, "\nWaiting for approval: %s\n", wait.id)
			fmt.Fprintf(w, "A person approves with: kestiro guard approvals approve %s\n", wait.id)
			fmt.Fprintf(w, "Then run this command again with --approval %s\n", wait.id)
		})
		return &core.ExitError{Code: core.ExitRefused, Err: fmt.Errorf("waiting for approval %s", wait.id)}
	}
	if rep != nil && (rep.Outcome == rotate.OutcomeRotated || rep.Outcome == rotate.OutcomeAlreadyDead) {
		reason := "credential rotated; the provider now rejects the old one"
		if rep.Outcome == rotate.OutcomeAlreadyDead {
			reason = "the provider already rejects this credential"
		}
		if nf, err := env.st.UpdateStatus(ctx, env.project.ID, f.UID, findings.StatusChange{To: core.StatusFixed, Reason: reason, Actor: fndActor()}); err == nil {
			out.Status = string(nf.Status)
		}
	}
	if rep == nil {
		return rerr
	}
	if err := app.Print(out, func(w io.Writer) {
		rotPrintPlan(w, f, rep)
		fmt.Fprintln(w)
		switch rep.Outcome {
		case rotate.OutcomePlanned:
			fmt.Fprintln(w, "Plan only: nothing was sent and nothing changed.")
		default:
			fmt.Fprintf(w, "Result: %s\n", rep.Message)
			if rep.ApprovedBy != "" {
				fmt.Fprintf(w, "Approved by: %s\n", rep.ApprovedBy)
			}
			if rep.NewID != "" {
				fmt.Fprintf(w, "Replacement: %s\n", rep.NewID)
			}
			if out.Status != "" {
				fmt.Fprintf(w, "%s is now marked %s. The old value is still in your code and Git history; remove it.\n", f.ID, strings.ToLower(findings.StatusText(core.FindingStatus(out.Status))))
			}
		}
	}); err != nil {
		return err
	}
	return rerr
}

// rotCredential finds the leaked value.
func rotCredential(root string, f *findings.Finding, run rotRun) (rotate.Credential, error) {
	if run.valueFromEnv != "" {
		v := strings.TrimSpace(os.Getenv(run.valueFromEnv))
		if v == "" {
			return rotate.Credential{}, core.Usage("the environment variable %s is empty", run.valueFromEnv)
		}
		if run.keyID != "" {
			return rotate.Credential{Provider: "aws", Kind: "AWS access key", ID: run.keyID, Value: v}, nil
		}
		p, kind, ok := rotate.Detect(v)
		if !ok {
			return rotate.Credential{}, core.Usage("Kestiro cannot tell which provider the value in %s belongs to (for AWS, pass the secret access key and --key-id)", run.valueFromEnv)
		}
		c := rotate.Credential{Provider: p, Kind: kind, Value: v}
		c.Complete()
		return c, nil
	}
	c, ok := verify.SecretAt(root, f)
	if !ok {
		return rotate.Credential{}, core.Usage("the credential is no longer at %s line %d, or Kestiro cannot rotate this kind yet. Pass the value with --value-from-env <VARIABLE>",
			f.Location.File, f.Location.StartLine)
	}
	if c.Provider == "aws" && c.Value == "" {
		return rotate.Credential{}, core.Usage("the AWS secret access key for %s is not in %s; pass it with --value-from-env <VARIABLE> --key-id %s", c.ID, f.Location.File, c.ID)
	}
	return c, nil
}

// rotTracked reports whether path is committed to a Git repository.
func rotTracked(ctx context.Context, path string) bool {
	_, err := verify.Git(ctx, filepath.Dir(path), "ls-files", "--error-unmatch", "--", filepath.Base(path))
	return err == nil
}

// rotApprove gets a person's approval for the exact plan. It returns who
// approved and the request id.
func rotApprove(cmd *cobra.Command, app *App, run rotRun, f *findings.Finding, old rotate.Credential, plan rotate.Plan) (string, string, error) {
	ctx := cmd.Context()
	db, err := app.DB(ctx)
	if err != nil {
		return "", "", err
	}
	svc := approvals.New(db, approvals.Options{})
	digest := approvals.ActionDigest("rotate", f.UID, old.Provider, old.Masked(), keyMark(old), plan.Stores)
	req := approvals.Request{
		Source: approvals.SourceFix, Kind: "secret_rotation",
		What:   fmt.Sprintf("Rotate the leaked %s %s (%s) and revoke the old one", old.Kind, old.Masked(), f.ID),
		Target: rotTarget(plan), Who: "kestiro rotate", Gate: true, Digest: digest,
		Data: map[string]any{"finding": f.ID, "provider": plan.Provider, "credential": old.Masked(), "stores": plan.Stores},
	}
	switch {
	case run.approval != "":
		r, err := svc.Get(ctx, run.approval)
		if errors.Is(err, approvals.ErrNotFound) {
			return "", "", core.Usage("no approval request %s", run.approval)
		}
		if err != nil {
			return "", "", err
		}
		if r.Source != approvals.SourceFix || r.Kind != "secret_rotation" {
			return "", "", core.Refused("approval %s is not for a credential rotation", run.approval)
		}
		if _, err := svc.Consume(ctx, run.approval, digest); err != nil {
			switch {
			case errors.Is(err, approvals.ErrDigestMismatch):
				return "", "", core.Refused("approval %s was given for a different rotation (credential or places to update changed); ask for a new approval", run.approval)
			case errors.Is(err, approvals.ErrNotApproved):
				return "", "", core.Refused("approval %s is %s", run.approval, strings.ToLower(r.Status.Label()))
			default:
				return "", "", core.Refused("%v", err)
			}
		}
		return r.DecidedBy, r.ID, nil
	case run.approve:
		if !grdInteractive() {
			return "", "", core.Refused("approving needs an interactive terminal, so an agent cannot approve a rotation. Run without --approve to ask a person")
		}
		if !app.JSON {
			rotPrintPlan(app.Err, f, &rotate.Report{Plan: plan})
		}
		if !rcvConfirm(cmd, app, "Rotate this credential now?") {
			return "", "", core.Refused("not rotated")
		}
		r, err := confirmHere(cmd, app, svc, req)
		if err != nil {
			return "", r.ID, err
		}
		return r.DecidedBy, r.ID, nil
	default:
		r, err := svc.Request(ctx, req)
		if err != nil {
			return "", "", err
		}
		return "", r.ID, rotWaiting{id: r.ID}
	}
}

func rotTarget(p rotate.Plan) string {
	t := p.Provider
	if len(p.Stores) > 0 {
		t += "; updates " + strings.Join(p.Stores, ", ")
	}
	return t
}

func rotPrintPlan(w io.Writer, f *findings.Finding, rep *rotate.Report) {
	p := rep.Plan
	fmt.Fprintf(w, "Rotate %s %s (%s)\n", orWord(p.Kind, "credential"), p.Credential, f.ID)
	for _, s := range p.Steps {
		mark := "      "
		switch {
		case s.Done:
			mark = "[done]"
		case !s.Automatic:
			mark = "[you] "
		}
		line := fmt.Sprintf("  %d. %s %s", s.N, mark, s.Text)
		if s.Detail != "" {
			line += ": " + s.Detail
		}
		fmt.Fprintln(w, line)
	}
	for _, n := range p.Notes {
		fmt.Fprintf(w, "  Note: %s\n", n)
	}
	fmt.Fprintf(w, "  Undo: %s\n", p.Undo)
}

func orWord(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
