// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/store"
)

// newFindingsCmd builds `kestiro findings` (DET-020 to DET-023).
func newFindingsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "findings",
		Short: "List, show and manage findings",
		Long: `Findings are the security issues Kestiro (or another scanner you import) has found in this project.
Each one has an ID such as KST-12, a severity, a proof label (Confirmed, Likely or Unconfirmed) and a status
(Open, Being fixed, Fixed, Risk accepted or Not reproduced). A finding is shown as Confirmed only when a signed proof
is attached and checks out.`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newFindingsListCmd(app), newFindingsShowCmd(app), newFindingsUpdateCmd(app), newFindingsVerifyCmd(app),
		newFindingsImportCmd(app), newFindingsExportCmd(app), newFindingsBurndownCmd(app))
	return cmd
}

// ---------------------------------------------------------------------------
// Shared helpers (prefixed fnd to keep the package namespace tidy).

// fndKeyDir is where the local evidence signing key lives (~/.kestiro/keys).
func fndKeyDir() (string, error) {
	h, err := store.Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, "keys"), nil
}

// fndTrustedKeys returns the keys whose signed proofs are accepted: the
// local signing key, every *.pub in ~/.kestiro/keys/trusted, and extra keys
// given as base64 or as a path to a file holding base64.
func fndTrustedKeys(extra []string, includeLocal bool) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	dir, err := fndKeyDir()
	if err != nil {
		return nil, err
	}
	if includeLocal {
		// The private key is the one proofs are signed with, so its public
		// half is trusted; the .pub file is only used when the private key
		// is not on this machine (a stale .pub must not replace the real key).
		if k, err := evidence.LocalPublicKey(dir); err == nil && k != nil {
			keys = append(keys, k)
		} else {
			if b, err := os.ReadFile(filepath.Join(dir, "evidence_ed25519.pub")); err == nil {
				if k, err := evidence.ParsePublicKey(string(b)); err == nil {
					keys = append(keys, k)
				}
			}
		}
		if ents, err := os.ReadDir(filepath.Join(dir, "trusted")); err == nil {
			for _, e := range ents {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub") {
					continue
				}
				b, err := os.ReadFile(filepath.Join(dir, "trusted", e.Name()))
				if err != nil {
					continue
				}
				if k, err := evidence.ParsePublicKey(string(b)); err == nil {
					keys = append(keys, k)
				}
			}
		}
	}
	for _, x := range extra {
		val := x
		if b, err := os.ReadFile(x); err == nil {
			val = string(b)
		}
		k, err := evidence.ParsePublicKey(val)
		if err != nil {
			return nil, core.Usage("--key %q is neither a base64 Ed25519 public key nor a file holding one", x)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func fndOpen(ctx context.Context, app *App) (*findings.Store, error) {
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := fndTrustedKeys(nil, true)
	if err != nil {
		return nil, err
	}
	return findings.New(db, findings.Options{Trusted: keys}), nil
}

// fndProject finds (or, with create, makes) the project for --project.
func fndProject(ctx context.Context, app *App, st *findings.Store, create bool) (*findings.Project, error) {
	root := app.Project()
	if create {
		if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
			return nil, core.Usage("the project folder %s does not exist", root)
		}
		return st.EnsureProject(ctx, root, "")
	}
	return st.ProjectByRoot(ctx, root)
}

// fndErr maps store errors to CLI exit codes.
func fndErr(err error) error {
	if err == nil {
		return nil
	}
	var fe *findings.Error
	if errors.As(err, &fe) {
		switch fe.Kind {
		case findings.KindRefused:
			return core.Refused("%s", fe.Msg)
		default:
			return core.Usage("%s", fe.Msg)
		}
	}
	return err
}

func fndActor() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		name := u.Username
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		return name
	}
	return "local user"
}

func fndTrunc(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func fndWhere(f *findings.Finding) string {
	l := f.Location
	if l.File == "" {
		return ""
	}
	if l.StartLine > 0 {
		return fmt.Sprintf("%s:%d", l.File, l.StartLine)
	}
	return l.File
}

// fndFilter holds the shared filter flags.
type fndFilter struct {
	status, label, severity, kind, source, scan, file, text string
	limit                                                   int
}

func (f *fndFilter) bind(cmd *cobra.Command, defaultStatus string) {
	fl := cmd.Flags()
	fl.StringVar(&f.status, "status", defaultStatus, "statuses to include, comma-separated: open, fixing, fixed, accepted, not-reproduced, or all")
	fl.StringVar(&f.label, "label", "", "proof labels to include: confirmed, likely, unconfirmed")
	fl.StringVar(&f.severity, "severity", "", "lowest severity to include: critical, high, medium, low or info")
	fl.StringVar(&f.kind, "kind", "", "kinds to include, e.g. code,secrets,deps,config")
	fl.StringVar(&f.source, "source", "", "only findings reported by this tool, e.g. kestiro or Semgrep")
	fl.StringVar(&f.scan, "scan", "", "only findings seen in this scan (scan id, or latest)")
	fl.StringVar(&f.file, "file", "", "only findings in files under this path")
	fl.StringVar(&f.text, "search", "", "only findings whose title, description or rule contains this text")
	fl.IntVar(&f.limit, "limit", 0, "show at most this many (0 = all)")
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// build turns flags into a store filter and a plain-words description.
func (f *fndFilter) build(ctx context.Context, st *findings.Store, projectID string) (findings.Filter, string, error) {
	fl := findings.Filter{ProjectID: projectID, Kinds: splitList(f.kind), Sources: splitList(f.source), FilePrefix: f.file, Text: f.text, Limit: f.limit}
	var desc []string
	if s := strings.ToLower(strings.TrimSpace(f.status)); s != "" && s != "all" {
		var words []string
		for _, x := range splitList(s) {
			v, err := findings.ParseStatus(x)
			if err != nil {
				return fl, "", fndErr(err)
			}
			fl.Statuses = append(fl.Statuses, v)
			words = append(words, strings.ToLower(findings.StatusText(v)))
		}
		desc = append(desc, strings.Join(words, ", "))
	}
	for _, x := range splitList(f.label) {
		v, err := findings.ParseLabel(x)
		if err != nil {
			return fl, "", fndErr(err)
		}
		fl.Labels = append(fl.Labels, v)
		desc = append(desc, strings.ToLower(findings.LabelShort(v)))
	}
	if f.severity != "" {
		sev, err := core.ParseSeverity(f.severity)
		if err != nil {
			return fl, "", core.Usage("%v", err)
		}
		fl.MinSeverity = sev
		desc = append(desc, string(sev)+" and above")
	}
	if f.scan != "" {
		id := f.scan
		if strings.EqualFold(id, "latest") {
			scans, err := st.Scans(ctx, projectID, 1)
			if err != nil {
				return fl, "", err
			}
			if len(scans) == 0 {
				return fl, "", core.Usage("this project has no scans yet")
			}
			id = scans[0].ID
		}
		fl.ScanID = id
		desc = append(desc, "scan "+id)
	}
	if f.limit < 0 {
		return fl, "", core.Usage("--limit cannot be negative")
	}
	return fl, strings.Join(desc, "; "), nil
}

// ---------------------------------------------------------------------------
// list

func newFindingsListCmd(app *App) *cobra.Command {
	var ff fndFilter
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List findings for this project, most severe first",
		Example: `  kestiro findings list
  kestiro findings list --severity high --label confirmed
  kestiro findings list --status all --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			proj, err := fndProject(ctx, app, st, false)
			if findings.IsNotFound(err) {
				return app.Print([]findings.Finding{}, func(w io.Writer) {
					fmt.Fprintln(w, "No findings recorded for this project yet. Run kestiro scan, or bring in another tool's results with kestiro findings import.")
				})
			}
			if err != nil {
				return fndErr(err)
			}
			fl, desc, err := ff.build(ctx, st, proj.ID)
			if err != nil {
				return err
			}
			list, err := st.List(ctx, fl)
			if err != nil {
				return fndErr(err)
			}
			return app.Print(list, func(w io.Writer) {
				if len(list) == 0 {
					fmt.Fprintf(w, "No findings match (showing %s). Try --status all.\n", fndDesc(desc))
					return
				}
				tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tSeverity\tProof\tStatus\tTitle\tWhere")
				for i := range list {
					f := &list[i]
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", f.ID, findings.SeverityText(f.Severity), findings.LabelShort(f.Label),
						findings.StatusText(f.Status), fndTrunc(f.Title, 60), fndTrunc(fndWhere(f), 50))
				}
				tw.Flush()
				fmt.Fprintf(w, "\n%s (showing %s). See one with: kestiro findings show %s\n", fndCount(len(list), "finding"), fndDesc(desc), list[0].ID)
			})
		},
	}
	ff.bind(cmd, "open,fixing")
	return cmd
}

func fndDesc(d string) string {
	if d == "" {
		return "all"
	}
	return d
}

// ---------------------------------------------------------------------------
// show

type fndShowOut struct {
	findings.Finding
	History []findings.Event `json:"history"`
	// ProofCheck is the result of checking the attached signed proof again
	// now (valid, invalid or inconclusive); empty when none is attached.
	ProofCheck   string   `json:"proof_check,omitempty"`
	ProofProblem []string `json:"proof_problems,omitempty"`
}

// fndRecheckProof checks a confirmed finding's signed proof again, so a
// proof folder that was changed or deleted after it was attached is shown.
func fndRecheckProof(st *findings.Store, f *findings.Finding) (string, []string) {
	if f.Label != core.LabelVerified || f.EvidenceRef == "" {
		return "", nil
	}
	rep := evidence.Verify(f.EvidenceRef, st.Trusted())
	var why []string
	for _, r := range rep.Reasons {
		why = append(why, fndReason(r))
	}
	return rep.Result.String(), why
}

func newFindingsShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "show <KST-id>",
		Short:   "Show one finding with its proof and history",
		Example: "  kestiro findings show KST-12",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			proj, err := fndProjectOf(ctx, app, st, args[0])
			if err != nil {
				return fndErr(err)
			}
			f, err := st.Get(ctx, proj.ID, args[0])
			if err != nil {
				return fndErr(err)
			}
			hist, err := st.History(ctx, f.UID)
			if err != nil {
				return err
			}
			out := fndShowOut{Finding: *f, History: hist}
			out.ProofCheck, out.ProofProblem = fndRecheckProof(st, f)
			return app.Print(out, func(w io.Writer) {
				fndPrintFinding(w, f, hist)
				if out.ProofCheck != "" && out.ProofCheck != evidence.Valid.String() {
					fmt.Fprintf(w, "\nWarning: the signed proof attached to %s no longer checks out", f.ID)
					if len(out.ProofProblem) > 0 {
						fmt.Fprintf(w, " (%s)", strings.Join(out.ProofProblem, "; "))
					}
					fmt.Fprintf(w, ".\nCheck it with: kestiro evidence verify %s\n", f.EvidenceRef)
				}
			})
		},
	}
}

func fndPrintFinding(w io.Writer, f *findings.Finding, hist []findings.Event) {
	fmt.Fprintf(w, "%s  %s\n\n", f.ID, f.Title)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(tw, "  %s\t%s\n", k, v)
		}
	}
	row("Severity", findings.SeverityText(f.Severity))
	row("Proof", findings.LabelText(f.Label))
	row("Status", findings.StatusText(f.Status))
	row("Where", fndWhere(f))
	if f.Assignee != "" {
		who := f.Assignee
		if f.OwnerWhy != "" {
			who += " (" + f.OwnerWhy + ")"
		}
		row("Assigned to", who)
	}
	rule := f.RuleID
	if f.CWE != "" {
		rule = strings.TrimPrefix(rule+" · "+f.CWE, " · ")
	}
	row("Rule", rule)
	cv := findings.CVSSOf(f.CVSSVector, f.CWE, f.Severity)
	row("CVSS 4.0", strings.TrimSuffix(fmt.Sprintf("%.1f  %s  (%s)", cv.Score, cv.Vector, cv.Note()), "  ()"))
	row("Context score", fmt.Sprintf("%.1f / 10", f.ContextScore))
	if f.Source != findings.SystemActor {
		row("Reported by", f.Source)
	}
	row("First seen", f.FirstSeen.Format("2 Jan 2006 15:04 UTC"))
	row("Last seen", f.LastSeen.Format("2 Jan 2006 15:04 UTC"))
	if f.Label == core.LabelVerified {
		row("Signed proof", f.EvidenceRef)
	}
	if a := f.Acceptance; a != nil {
		row("Risk accepted", fmt.Sprintf("%s (approved by %s until %s)", a.Reason, a.Approver, a.ExpiresAt.Format("2 Jan 2006")))
	}
	tw.Flush()
	if f.Description != "" {
		fmt.Fprintf(w, "\n%s\n", strings.TrimSpace(f.Description))
	}
	if f.Location.Snippet != "" {
		fmt.Fprintln(w)
		for _, l := range strings.Split(strings.TrimRight(f.Location.Snippet, "\n"), "\n") {
			fmt.Fprintf(w, "    %s\n", l)
		}
	}
	if steps := f.Trace(); len(steps) > 0 {
		fmt.Fprintf(w, "\nStep by step\n")
		for i, s := range steps {
			line := s.Text
			if at := s.Where(); at != "" {
				line = strings.TrimSpace(line + "  " + at)
			}
			fmt.Fprintf(w, "  %d. %s\n", i+1, line)
		}
	}
	if f.Remediation != "" {
		fmt.Fprintf(w, "\nHow to fix\n  %s\n", strings.ReplaceAll(strings.TrimSpace(f.Remediation), "\n", "\n  "))
	}
	if len(f.References) > 0 {
		fmt.Fprintf(w, "\nReferences\n")
		for _, r := range f.References {
			fmt.Fprintf(w, "  %s\n", r)
		}
	}
	if len(hist) > 0 {
		fmt.Fprintf(w, "\nHistory\n")
		for _, e := range hist {
			fmt.Fprintf(w, "  %s  %s\n", e.At.Format("2006-01-02 15:04"), fndEventText(e))
		}
	}
}

func fndEventText(e findings.Event) string {
	who := e.Actor
	var what string
	switch e.Kind {
	case findings.EventCreated, findings.EventImported:
		what = strings.TrimSpace(e.Reason)
		if what == "" {
			what = "recorded"
		}
		what = strings.ToUpper(what[:1]) + what[1:]
	case findings.EventStatus:
		what = fmt.Sprintf("%s → %s", findings.StatusText(core.FindingStatus(e.From)), findings.StatusText(core.FindingStatus(e.To)))
		if e.Approver != "" && e.ExpiresAt != nil {
			what += fmt.Sprintf(", approved by %s until %s", e.Approver, e.ExpiresAt.Format("2 Jan 2006"))
		}
		if e.Reason != "" {
			what += ": " + e.Reason
		}
	case findings.EventLabel:
		what = fmt.Sprintf("Proof %s → %s", findings.LabelShort(core.ProofLabel(e.From)), findings.LabelShort(core.ProofLabel(e.To)))
		if e.Reason != "" {
			what += ": " + e.Reason
		}
	case findings.EventAssignee:
		switch {
		case e.To == "":
			what = "Given to nobody"
		case e.From == "":
			what = "Assigned to " + e.To
		default:
			what = fmt.Sprintf("Assigned to %s (was %s)", e.To, e.From)
		}
	case findings.EventImpact:
		what = "Business impact edited"
		if e.To == "cleared" {
			what = "Business impact cleared"
		}
	default:
		what = string(e.Kind)
	}
	return what + " (" + who + ")"
}

// ---------------------------------------------------------------------------
// update

// fndParseExpiry reads "30d", "6w" or a date (YYYY-MM-DD, start of that day UTC).
func fndParseExpiry(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	if n, unit := s[:len(s)-1], s[len(s)-1]; unit == 'd' || unit == 'w' {
		if v, err := strconv.Atoi(n); err == nil && v > 0 {
			days := v
			if unit == 'w' {
				days = v * 7
			}
			return now.Add(time.Duration(days) * 24 * time.Hour), nil
		}
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, core.Usage("--expires %q is not a date (use 2027-01-31) or a period (30d, 6w)", s)
}

func newFindingsUpdateCmd(app *App) *cobra.Command {
	var status, label, reason, approver, expires string
	cmd := &cobra.Command{
		Use:   "update <KST-id>",
		Short: "Change a finding's status or proof label",
		Long: `Change a finding's status or proof label. Every change is kept in the finding's history.

Accepting a risk needs a reason, the name of the person who approved it, and an expiry no more than
90 days away. When the acceptance expires the finding opens again on its own.
To mark a finding confirmed, attach a signed proof with: kestiro findings verify <KST-id> --evidence <folder>`,
		Example: `  kestiro findings update KST-12 --status fixing
  kestiro findings update KST-12 --status accepted --reason "Only reachable from the office network" --approver "Ana Ruiz" --expires 30d
  kestiro findings update KST-7 --status not-reproduced --reason "The test did not trigger it"`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if status == "" && label == "" {
				return core.Usage("nothing to change: pass --status or --label")
			}
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			proj, err := fndProjectOf(ctx, app, st, args[0])
			if err != nil {
				return fndErr(err)
			}
			actor := fndActor()
			// Check every flag before changing anything, and apply the status
			// (which has the stricter rules) first, so a refused status never
			// leaves a half-applied label change behind.
			var newLabel core.ProofLabel
			if label != "" {
				l, err := findings.ParseLabel(label)
				if err != nil {
					return fndErr(err)
				}
				if l == core.LabelVerified {
					return core.Refused("a finding is marked confirmed only with a signed proof; run: kestiro findings verify %s --evidence <folder>", args[0])
				}
				newLabel = l
			}
			var change *findings.StatusChange
			if status != "" {
				to, err := findings.ParseStatus(status)
				if err != nil {
					return fndErr(err)
				}
				if to != core.StatusAccepted && (approver != "" || expires != "") {
					return core.Usage("--approver and --expires are only used with --status accepted")
				}
				exp, err := fndParseExpiry(expires, time.Now().UTC())
				if err != nil {
					return err
				}
				change = &findings.StatusChange{To: to, Reason: reason, Approver: approver, ExpiresAt: exp, Actor: actor}
			} else if approver != "" || expires != "" {
				return core.Usage("--approver and --expires are only used with --status accepted")
			}
			var f *findings.Finding
			if change != nil {
				if f, err = st.UpdateStatus(ctx, proj.ID, args[0], *change); err != nil {
					return fndErr(err)
				}
			}
			if newLabel != "" {
				if f, err = st.SetLabel(ctx, proj.ID, args[0], newLabel, reason, actor); err != nil {
					return fndErr(err)
				}
			}
			return app.Print(f, func(w io.Writer) {
				msg := fmt.Sprintf("%s is now %s, proof %s.", f.ID, findings.StatusText(f.Status), findings.LabelShort(f.Label))
				if a := f.Acceptance; a != nil {
					msg += fmt.Sprintf(" The acceptance ends on %s and the finding then opens again.", a.ExpiresAt.Format("2 Jan 2006"))
				}
				fmt.Fprintln(w, msg)
			})
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&status, "status", "", "new status: open, fixing, fixed, accepted or not-reproduced")
	fl.StringVar(&label, "label", "", "new proof label: likely or unconfirmed")
	fl.StringVar(&reason, "reason", "", "why (required to accept a risk or mark a finding not reproduced)")
	fl.StringVar(&approver, "approver", "", "who approved accepting the risk")
	fl.StringVar(&expires, "expires", "", "when an acceptance ends: a date (2027-01-31) or a period (30d, 6w); at most 90 days")
	return cmd
}

// ---------------------------------------------------------------------------
// verify (attach signed proof)

func newFindingsVerifyCmd(app *App) *cobra.Command {
	var dir string
	var keys []string
	cmd := &cobra.Command{
		Use:   "verify <KST-id> --evidence <folder>",
		Short: "Attach a signed proof to a finding and mark it confirmed",
		Long: `Attach a signed proof folder to a finding. The finding becomes Confirmed only when every file in the folder
matches its signature and the signature comes from a trusted key (your local Kestiro key, keys in
~/.kestiro/keys/trusted, or --key). Otherwise nothing changes and the command exits with code 3.`,
		Example: "  kestiro findings verify KST-12 --evidence ~/.kestiro/evidence/KST-12",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if dir == "" {
				return core.Usage("pass the signed proof folder with --evidence")
			}
			ctx := cmd.Context()
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			trusted, err := fndTrustedKeys(keys, true)
			if err != nil {
				return err
			}
			st := findings.New(db, findings.Options{Trusted: trusted})
			proj, err := fndProject(ctx, app, st, false)
			if err != nil {
				return fndErr(err)
			}
			f, rep, err := st.Verify(ctx, proj.ID, args[0], dir, fndActor())
			if err != nil {
				return fndErr(err)
			}
			return app.Print(f, func(w io.Writer) {
				n := 0
				if rep.Statement != nil {
					n = len(rep.Statement.Subject)
				}
				fmt.Fprintf(w, "%s is now Confirmed (proof attached). Checked %s, signed by key %s.\n", f.ID, fndCount(n, "proof file"), fndShort(rep.KeyID))
			})
		},
	}
	cmd.Flags().StringVar(&dir, "evidence", "", "folder holding the signed proof")
	cmd.Flags().StringArrayVar(&keys, "key", nil, "also trust this Ed25519 public key (base64, or a file holding it); repeatable")
	return cmd
}

// fndCount renders "1 finding" / "3 findings".
func fndCount(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

func fndShort(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// ---------------------------------------------------------------------------
// import

func newFindingsImportCmd(app *App) *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "import <file>",
		Short: "Bring in findings from another scanner (SARIF, Nuclei, GitHub, Dependabot, Snyk, Trivy and others)",
		Long: `Bring in findings from another tool so they can be triaged and fixed here. Findings that Kestiro already
knows about are matched and not added twice. Use - to read from standard input.

Formats: sarif (SARIF 2.1.0 from Semgrep, CodeQL, Snyk and others), nuclei (JSON or JSON lines),
github-code-scanning and dependabot (the GitHub alerts API responses), snyk, semgrep, sonarqube,
trivy, checkmarx, veracode, socket, burp, zap, csv (a table with a title column), kestiro (a Kestiro export).
The format is detected when --format is not given.`,
		Example: `  kestiro findings import semgrep.sarif
  gh api repos/OWNER/REPO/dependabot/alerts | kestiro findings import - --format dependabot`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ff, err := findings.ParseImportFormat(format)
			if err != nil {
				return fndErr(err)
			}
			var r io.Reader
			if args[0] == "-" {
				r = cmd.InOrStdin()
			} else {
				fh, err := os.Open(args[0])
				if err != nil {
					return core.Usage("cannot open %s: %v", args[0], errors.Unwrap(err))
				}
				defer fh.Close()
				r = fh
			}
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			proj, err := fndProject(ctx, app, st, true)
			if err != nil {
				return fndErr(err)
			}
			res, err := st.Import(ctx, proj.ID, r, ff, fndActor())
			if err != nil {
				return fndErr(err)
			}
			return app.Print(res, func(w io.Writer) {
				total := res.Created + res.Seen
				fmt.Fprintf(w, "Imported %s from %s: %d new, %d already known", fndCount(total, "finding"), res.Tool, res.Created, res.Seen)
				if res.Reopened > 0 {
					fmt.Fprintf(w, ", %d opened again", res.Reopened)
				}
				if res.Skipped > 0 {
					fmt.Fprintf(w, ", %d skipped", res.Skipped)
				}
				fmt.Fprintln(w, ".")
				for _, warn := range res.Warnings {
					fmt.Fprintf(w, "  note: %s\n", warn)
				}
				if res.Created > 0 {
					fmt.Fprintln(w, "See them with: kestiro findings list")
				}
			})
		},
	}
	cmd.Flags().StringVar(&format, "format", "auto", "input format: auto, sarif, nuclei, github-code-scanning, dependabot or kestiro")
	return cmd
}

// ---------------------------------------------------------------------------
// export

func newFindingsExportCmd(app *App) *cobra.Command {
	var ff fndFilter
	var format, out string
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export findings as JSON (with history) or SARIF 2.1.0",
		Example: `  kestiro findings export -o findings.json
  kestiro findings export --format sarif --status open,fixing -o kestiro.sarif`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			format = strings.ToLower(format)
			if format != "json" && format != "sarif" {
				return core.Usage("--format must be json or sarif")
			}
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			proj, err := fndProject(ctx, app, st, false)
			if err != nil {
				return fndErr(err)
			}
			fl, _, err := ff.build(ctx, st, proj.ID)
			if err != nil {
				return err
			}
			var data []byte
			var count int
			if format == "json" {
				doc, err := st.Export(ctx, fl)
				if err != nil {
					return fndErr(err)
				}
				count = len(doc.Findings)
				data, err = json.MarshalIndent(doc, "", "  ")
				if err != nil {
					return err
				}
			} else {
				list, err := st.List(ctx, fl)
				if err != nil {
					return fndErr(err)
				}
				count = len(list)
				data, err = json.MarshalIndent(findings.ToSARIF(list, findings.SARIFOptions{}), "", "  ")
				if err != nil {
					return err
				}
			}
			data = append(data, '\n')
			if out == "" || out == "-" {
				_, err := app.Out.Write(data)
				return err
			}
			if err := fndWriteFile(out, data); err != nil {
				return err
			}
			return app.Print(map[string]any{"path": out, "format": format, "findings": count}, func(w io.Writer) {
				fmt.Fprintf(w, "Exported %s to %s.\n", fndCount(count, "finding"), out)
			})
		},
	}
	ff.bind(cmd, "all")
	cmd.Flags().StringVar(&format, "format", "json", "json (Kestiro format, with history) or sarif")
	cmd.Flags().StringVarP(&out, "output", "o", "", "write to this file instead of standard output")
	return cmd
}

// fndWriteFile writes a file Kestiro creates (mode 0600, folders 0700).
func fndWriteFile(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create folder for %s: %w", path, err)
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// burndown

func newFindingsBurndownCmd(app *App) *cobra.Command {
	var days int
	var from, to, severity string
	cmd := &cobra.Command{
		Use:   "burndown",
		Short: "Show how many findings were still open each day",
		Example: `  kestiro findings burndown
  kestiro findings burndown --days 90 --severity high`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := fndOpen(ctx, app)
			if err != nil {
				return err
			}
			proj, err := fndProject(ctx, app, st, false)
			if err != nil {
				return fndErr(err)
			}
			var o findings.BurndownOptions
			if days < 1 {
				return core.Usage("--days must be at least 1")
			}
			now := time.Now().UTC()
			o.To = now
			if to != "" {
				t, err := time.Parse("2006-01-02", to)
				if err != nil {
					return core.Usage("--to %q is not a date like 2026-12-31", to)
				}
				o.To = t
			}
			o.From = o.To.AddDate(0, 0, -(days - 1))
			if from != "" {
				t, err := time.Parse("2006-01-02", from)
				if err != nil {
					return core.Usage("--from %q is not a date like 2026-12-01", from)
				}
				o.From = t
			}
			if severity != "" {
				sev, err := core.ParseSeverity(severity)
				if err != nil {
					return core.Usage("%v", err)
				}
				o.MinSeverity = sev
			}
			pts, err := st.Burndown(ctx, proj.ID, o)
			if err != nil {
				return fndErr(err)
			}
			return app.Print(pts, func(w io.Writer) { fndPrintBurndown(w, pts) })
		},
	}
	cmd.Flags().IntVar(&days, "days", 30, "number of days to show, ending today")
	cmd.Flags().StringVar(&from, "from", "", "first day (YYYY-MM-DD); overrides --days")
	cmd.Flags().StringVar(&to, "to", "", "last day (YYYY-MM-DD); default today")
	cmd.Flags().StringVar(&severity, "severity", "", "count only findings at or above this severity")
	return cmd
}

func fndPrintBurndown(w io.Writer, pts []findings.BurndownPoint) {
	top := 0
	for _, p := range pts {
		if p.Open > top {
			top = p.Open
		}
	}
	const width = 40
	fmt.Fprintln(w, "Open findings at the end of each day")
	for _, p := range pts {
		bar := 0
		if top > 0 {
			bar = (p.Open*width + top - 1) / top
		}
		change := ""
		if p.Opened > 0 || p.Closed > 0 {
			change = fmt.Sprintf("  +%d new, -%d closed", p.Opened, p.Closed)
		}
		fmt.Fprintf(w, "%s  %-*s %d%s\n", p.Date, width, strings.Repeat("█", bar), p.Open, change)
	}
	if len(pts) > 1 {
		first, last := pts[0].Open, pts[len(pts)-1].Open
		switch {
		case last < first:
			fmt.Fprintf(w, "Down %d since %s.\n", first-last, pts[0].Date)
		case last > first:
			fmt.Fprintf(w, "Up %d since %s.\n", last-first, pts[0].Date)
		default:
			fmt.Fprintf(w, "No change since %s.\n", pts[0].Date)
		}
	}
}
