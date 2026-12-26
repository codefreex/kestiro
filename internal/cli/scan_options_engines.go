// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan/artifact"
	"github.com/codefreex/kestiro/pkg/scan/plan"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

// maxPasses caps --passes.
const maxPasses = 5

// engineScanOptions holds the extra `kestiro scan` options: the automatic
// module plan (when --only is not given), --with (installed scanners run
// as separate programs), --passes (repeat and merge) and --artifact (scan
// a built package or image without running it).
type engineScanOptions struct {
	fl       *pflag.FlagSet
	with     []string
	rules    string
	passes   int
	artifact string

	plan     *plan.Plan
	unpacked *artifact.Report
	scanners []toolchain.Status
}

// addFlags registers the extra scan flags.
func (o *engineScanOptions) addFlags(fl *pflag.FlagSet) {
	o.fl = fl
	fl.StringSliceVar(&o.with, "with", nil, "also run these installed scanners as separate programs and add what they find as unconfirmed: "+strings.Join(toolchain.Scanners, ", "))
	fl.StringVar(&o.rules, "rules", "", "your own rules file or folder for --with semgrep or opengrep")
	fl.IntVar(&o.passes, "passes", 1, "scan this many times (1 to 5) and merge the results; each finding notes how many passes found it")
	fl.StringVar(&o.artifact, "artifact", "", "scan a built package or image file (npm .tgz, .tar, .tar.gz, .zip, .jar, .whl, .nupkg or a container image tar) without running it")
}

// beforeScan checks the options, unpacks an artifact and applies the module
// plan before the core scan starts.
func (o *engineScanOptions) beforeScan(ctx context.Context, app *App, run *scanRun) error {
	if o.passes < 1 || o.passes > maxPasses {
		return core.Usage("--passes must be between 1 and %d", maxPasses)
	}
	env := toolchain.SystemEnv()
	seen := map[string]bool{}
	for _, w := range o.with {
		id := strings.ToLower(strings.TrimSpace(w))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if !toolchain.IsScanner(id) {
			return core.Usage("--with: %q is not a scanner Kestiro can run (use %s)", w, strings.Join(toolchain.Scanners, ", "))
		}
		st, err := toolchain.Require(ctx, env, id)
		if err != nil {
			return core.Usage("--with %s: %v", id, err)
		}
		if (id == "semgrep" || id == "opengrep") && o.rules == "" {
			return core.Usage("--with %s needs your own rules: pass --rules <file or folder>", id)
		}
		o.scanners = append(o.scanners, st)
	}
	if o.artifact != "" {
		if run.Diff != "" || run.Resume != "" {
			return core.Usage("--artifact cannot be combined with --diff or --resume")
		}
		rep, err := unpackArtifact(ctx, o.artifact)
		if err != nil {
			return err
		}
		o.unpacked = rep
		run.Root = rep.Dir
		app.Infof("Unpacked %s (%s, %s) without running it.", rep.File, rep.Type, fndCount(rep.Files, "file"))
		for _, s := range rep.Skipped {
			app.Debugf("left out: %s", s)
		}
	}
	if o.fl != nil && !o.fl.Changed("only") {
		p, err := plan.Make(run.Root)
		if err != nil {
			return err
		}
		o.plan = p
		run.Kinds = p.Kinds()
		app.Infof("%s", p.Text())
	}
	return nil
}

// unpackArtifact extracts an artifact into a folder of its own under the
// Kestiro folder, named after its content, so a re-scan of the same file
// lands in the same project.
func unpackArtifact(ctx context.Context, file string) (*artifact.Report, error) {
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(file); err != nil || fi.IsDir() {
		return nil, core.Usage("--artifact: %s is not a file", file)
	}
	tmp := filepath.Join(home, "artifacts", ".unpacking-"+strconv.Itoa(os.Getpid()))
	_ = os.RemoveAll(tmp)
	rep, err := artifact.Extract(ctx, file, tmp, artifact.Limits{})
	if err != nil {
		_ = os.RemoveAll(tmp)
		if err == artifact.ErrUnknownType {
			return nil, core.Usage("--artifact: %v", err)
		}
		return nil, fmt.Errorf("unpack %s: %w", file, err)
	}
	name := strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '-'
	}, filepath.Base(file))
	dest := filepath.Join(home, "artifacts", name+"-"+rep.SHA256[:12])
	_ = os.RemoveAll(dest)
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.RemoveAll(tmp)
		return nil, err
	}
	rep.Dir = dest
	return rep, nil
}

// afterScan adds the artifact checks, extra passes and extra scanners to the
// stored findings before the report is written.
func (o *engineScanOptions) afterScan(ctx context.Context, app *App, run scanRun, out *scanOutcome) error {
	if out == nil || out.Planned || out.NoChanges || out.Project == nil || out.Scan == nil {
		return nil
	}
	st, err := fndOpen(ctx, app)
	if err != nil {
		return err
	}
	extra := map[string]bool{} // uids added outside the main scan
	if o.unpacked != nil {
		if len(o.unpacked.Findings) > 0 {
			ing, err := st.Ingest(ctx, out.Project.ID, out.Scan.ID, o.unpacked.Findings, findings.IngestOptions{Actor: "kestiro scan --artifact"})
			if err != nil {
				return fndErr(err)
			}
			for _, id := range ing.IDs {
				if id != "" {
					extra[id] = true
				}
			}
		}
		for _, n := range o.unpacked.Notes {
			out.Notes = append(out.Notes, n)
		}
		if len(o.unpacked.Skipped) > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("%s in the artifact were left out (links, unsafe paths or too large); run with -v to list them.", fndCount(len(o.unpacked.Skipped), "entry")))
		}
	}
	if o.passes > 1 {
		if err := o.morePasses(ctx, app, run, out, extra); err != nil {
			return err
		}
	}
	for _, sc := range o.scanners {
		if err := o.runScanner(ctx, app, st, sc, run.Root, out, extra); err != nil {
			out.Notes = append(out.Notes, err.Error())
			out.Partial = true
		}
	}
	if len(extra) == 0 {
		return nil
	}
	list, err := st.List(ctx, findings.Filter{ProjectID: out.Project.ID, ScanID: out.Scan.ID})
	if err != nil {
		return fndErr(err)
	}
	have := map[string]bool{}
	for _, f := range list {
		have[f.UID] = true
		have[f.ID] = true
	}
	for ref := range extra {
		if have[ref] {
			continue
		}
		f, err := st.Get(ctx, out.Project.ID, ref)
		if err != nil || have[f.UID] {
			continue
		}
		have[f.UID] = true
		list = append(list, *f)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Seq < list[j].Seq })
	out.Findings = list
	return nil
}

// morePasses repeats the scan and merges what each pass found. Pattern
// checks give the same answer every time; the passes matter for the model
// review, whose answers can differ between runs.
func (o *engineScanOptions) morePasses(ctx context.Context, app *App, run scanRun, out *scanOutcome, extra map[string]bool) error {
	count := map[string]int{}
	for _, f := range out.Findings {
		count[f.UID]++
	}
	pass := &cobra.Command{Use: "scan"}
	pass.SetContext(ctx)
	pass.Flags().Float64("budget", app.BudgetUSD, "")
	if app.BudgetUSD > 0 {
		_ = pass.Flags().Set("budget", strconv.FormatFloat(app.BudgetUSD, 'f', -1, 64))
	}
	r := run
	r.Plan, r.Resume = false, ""
	for i := 2; i <= o.passes; i++ {
		app.Infof("Pass %d of %d.", i, o.passes)
		po, err := runScan(ctx, pass, app, r)
		if err != nil {
			return err
		}
		if po.Partial {
			out.Partial = true
		}
		for _, f := range po.Findings {
			count[f.UID]++
			if f.UID != "" {
				extra[f.UID] = true
			}
		}
	}
	var partial []string
	for _, f := range out.Findings {
		if count[f.UID] < o.passes {
			partial = append(partial, fmt.Sprintf("%s (%d of %d)", f.ID, count[f.UID], o.passes))
		}
	}
	for uid, n := range count {
		if n < o.passes && !containsUID(out.Findings, uid) {
			partial = append(partial, fmt.Sprintf("%s (%d of %d)", uid, n, o.passes))
		}
	}
	sort.Strings(partial)
	if len(partial) == 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Every one of the %d passes found the same findings.", o.passes))
	} else {
		if len(partial) > 20 {
			partial = append(partial[:20], fmt.Sprintf("and %d more", len(partial)-20))
		}
		out.Notes = append(out.Notes, "Found by only some passes: "+strings.Join(partial, ", ")+".")
	}
	return nil
}

func containsUID(fs []findings.Finding, uid string) bool {
	for _, f := range fs {
		if f.UID == uid {
			return true
		}
	}
	return false
}

// runScanner runs one installed scanner and imports its SARIF as leads.
func (o *engineScanOptions) runScanner(ctx context.Context, app *App, st *findings.Store, sc toolchain.Status, root string, out *scanOutcome, extra map[string]bool) error {
	app.Infof("Running %s %s as a separate program.", sc.Name, sc.Version)
	b, err := toolchain.RunScanner(ctx, sc, root, toolchain.ScanOptions{Rules: o.rules})
	if err != nil {
		return err
	}
	res, err := st.Import(ctx, out.Project.ID, bytes.NewReader(b), findings.FormatSARIF, "kestiro scan --with "+sc.ID)
	if err != nil {
		return fmt.Errorf("%s: could not read its results: %v", sc.Name, err)
	}
	for _, id := range res.IDs {
		if id == "" {
			continue
		}
		extra[id] = true
		f, err := st.Get(ctx, out.Project.ID, id)
		if err != nil || f.Label == core.LabelLead || f.Label == core.LabelVerified {
			continue
		}
		_, _ = st.SetLabel(ctx, out.Project.ID, f.UID, core.LabelLead, "found by "+sc.Name+"; not checked by Kestiro yet", fndActor())
	}
	out.Notes = append(out.Notes, fmt.Sprintf("%s found %s (%d new); they stay unconfirmed until Kestiro verifies them.", sc.Name, fndCount(res.Created+res.Seen, "finding"), res.Created))
	return nil
}
