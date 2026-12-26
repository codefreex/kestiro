// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify"
)

// checkout puts the code of the deployed version into a folder of its own.
func (d *deployRun) checkout(ctx context.Context) error {
	ri := verify.Inspect(ctx, d.Root, "")
	if !ri.IsGit {
		return core.Usage("%s is not a Git repository, so the deployed version cannot be read", d.Root)
	}
	if strings.HasPrefix(d.Commit, "-") {
		return core.Usage("%q is not a version", d.Commit)
	}
	sha, err := verify.Git(ctx, d.Root, "rev-parse", "--verify", "--quiet", "--end-of-options", d.Commit+"^{commit}")
	if err != nil {
		return core.Usage("the version %s is not in this folder; get it first with git fetch --all --tags", d.Commit)
	}
	d.Commit = strings.TrimSpace(sha)
	if d.tmp, err = os.MkdirTemp(d.TempDir, "kestiro-deploy-"); err != nil {
		return fmt.Errorf("create a folder for the deployed version: %w", err)
	}
	wt := filepath.Join(d.tmp, "wt")
	if _, err := verify.Git(ctx, d.Root, "worktree", "add", "--detach", "-q", wt, d.Commit); err != nil {
		os.RemoveAll(d.tmp)
		return err
	}
	d.dir = filepath.Join(wt, filepath.FromSlash(ri.Prefix))
	if fi, err := os.Stat(d.dir); err != nil || !fi.IsDir() {
		d.close()
		return core.Usage("the folder %s does not exist in the version %s", ri.Prefix, short(d.Commit))
	}
	return nil
}

func (d *deployRun) close() {
	if d.tmp == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, _ = verify.Git(ctx, d.Root, "worktree", "remove", "--force", filepath.Join(d.tmp, "wt"))
	_ = os.RemoveAll(d.tmp)
	_, _ = verify.Git(ctx, d.Root, "worktree", "prune")
}

// contains reports whether the deployed version has the merged fix (nil when
// this folder does not know the merge).
func (d *deployRun) contains(ctx context.Context, merge string) *bool {
	if _, err := verify.Git(ctx, d.Root, "cat-file", "-e", merge+"^{commit}"); err != nil {
		return nil
	}
	_, err := verify.Git(ctx, d.Root, "merge-base", "--is-ancestor", merge, d.Commit)
	has := err == nil
	return &has
}

// version checks a flaw of the code on the code of the deployed version.
func (d *deployRun) version(ctx context.Context, f *findings.Finding, rec *Record, c *DeployCheck) error {
	at := "version " + short(d.Commit)
	switch scan.Kind(f.Kind) {
	case scan.KindDeps:
		p, err := fix.PackageNow(ctx, d.dir, f)
		if err != nil {
			return err
		}
		d.extra["dependency"] = p.DependencyFacts
		d.extra["versions"] = append(slices.Clone(p.Flawed), p.Clean...)
		name := p.Package.Name
		switch {
		case p.Unknown != "":
			c.Detail = fmt.Sprintf("The version of %s in %s is not known. %s.", name, at, strings.TrimSuffix(p.Unknown, "."))
		case !p.Found:
			c.State, c.Detail = DeployFixed, fmt.Sprintf("%s is no longer used in %s.", name, at)
		case len(p.Flawed) > 0 && p.Fixed == "":
			c.Detail = fmt.Sprintf("%s %s is in %s, and no fixed version is known.", name, p.Flawed[0], at)
		case p.Fixed == "":
			c.Detail = fmt.Sprintf("%s is at %s in %s, and no fixed version is known.", name, strings.Join(p.Clean, " and "), at)
		case len(p.Flawed) > 0:
			c.State, c.Detail = DeployStill, fmt.Sprintf("%s is still at %s in %s. The fix is in %s.", name, strings.Join(p.Flawed, " and "), at, p.Fixed)
		default:
			c.State, c.Detail = DeployFixed, fmt.Sprintf("%s is at %s in %s, which has the fix (%s).", name, strings.Join(p.Clean, " and "), at, p.Fixed)
		}
		return nil
	case scan.KindConfig, scan.KindCI:
		lines, err := verify.RuleLines(ctx, d.dir, f)
		if err != nil {
			return err
		}
		d.extra["lines"] = lines
		if len(lines) > 0 {
			c.State, c.Detail = DeployStill, fmt.Sprintf("The same check still reports %s (line %d) in %s.", f.Location.File, lines[0], at)
		} else {
			c.State, c.Detail = DeployFixed, fmt.Sprintf("The same check no longer reports %s in %s.", f.Location.File, at)
		}
		return nil
	case scan.KindSecrets:
		if _, there := verify.SecretAt(d.dir, f); there {
			c.State, c.Detail = DeployStill, fmt.Sprintf("The value is still in %s in %s.", f.Location.File, at)
		} else {
			c.Detail = fmt.Sprintf("The value is no longer in %s in %s. It can be used until it is replaced: check that with kestiro verify %s --live.", f.Location.File, at, f.ID)
		}
		return nil
	}
	return d.runProof(ctx, f, rec, c, at)
}

// runProof runs the test that showed the flaw on the code of the deployed
// version: the one in the signed proof, else the one the fix came with.
func (d *deployRun) runProof(ctx context.Context, f *findings.Finding, rec *Record, c *DeployCheck, at string) error {
	pt := fix.ProofTest(f, d.s.Findings.Trusted())
	if pt == nil {
		pt = regression(ctx, d.Root, rec)
	}
	if pt == nil {
		c.Detail = "No test ever showed this flaw, so there is nothing to run again. Prove it first with kestiro verify " + f.ID + "."
		return nil
	}
	if d.Sandbox == nil {
		c.Detail = "No isolated place to run the test is set up."
		return nil
	}
	lang := verify.DetectLang(d.dir, f.Location.File)
	sb := d.Sandbox.ForLang(lang)
	tr, err := sb.RunProofTest(ctx, sandbox.PurposeVerify, d.dir, pt, lang, !d.Offline && sb.NeedsNetwork(lang))
	if err != nil {
		var pe *verify.PackagesError
		var ee *core.ExitError
		if ctx.Err() == nil && (errors.As(err, &pe) || errors.As(err, &ee) && ee.Code == core.ExitRefused) {
			c.Detail = "The test could not run: " + err.Error()
			return nil
		}
		return err
	}
	d.output = tr.Output
	d.proof["proof-"+filepath.Base(pt.Path)] = pt.Content
	d.extra["test"] = map[string]any{"path": pt.Path, "command": pt.Command, "exit_code": tr.ExitCode, "isolation": tr.Result.Isolation.String()}
	switch {
	case tr.Reproduced():
		c.State, c.Detail = DeployStill, "The test that proves the flaw still shows it in "+at+"."
	case tr.Clean():
		c.State, c.Detail = DeployFixed, "The test that proves the flaw no longer shows it in "+at+"."
	default:
		c.Detail = "The test that proves the flaw did not run to its end in " + at + ", so it says nothing."
	}
	return nil
}

// regression is the test that a fix came with, which failed before it.
func regression(ctx context.Context, root string, rec *Record) *verify.ProofTest {
	if rec == nil || rec.Result == nil || rec.Result.Regression == nil || rec.Result.Commit == "" {
		return nil
	}
	reg := rec.Result.Regression
	p, err := verify.SafeRel(reg.Path)
	if err != nil || !reg.FailedBefore || len(reg.Command) == 0 || !strings.HasPrefix(reg.Marker, verify.MarkerPrefix) {
		return nil
	}
	content, err := verify.GitBytes(ctx, root, "show", rec.Result.Commit+":./"+p)
	if err != nil {
		return nil
	}
	return &verify.ProofTest{Path: p, Command: reg.Command, Nonce: strings.TrimPrefix(reg.Marker, verify.MarkerPrefix), Content: string(content)}
}
