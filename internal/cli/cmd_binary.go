// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/binary"
	"github.com/codefreex/kestiro/pkg/binary/triage"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

// newBinaryCmd builds `kestiro binary`.
func newBinaryCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "binary",
		Short: "Look inside compiled programs: protections, risky calls and call paths",
		Long: `Reads compiled programs (ELF, PE and Mach-O) without running them.

triage needs nothing else: it reports the format, the architecture, the protections the program was
built with (NX, position independence, RELRO, stack protector, fortification, Control Flow Guard,
signature) and the risky library functions it imports.

analyze also builds the call graph with Ghidra, angr or rizin (installed by you, run as a separate
program) and turns every path from input to a risky call into an unconfirmed finding with its call
chain. Nothing here confirms a finding; a crash that shows again in isolation does (kestiro fuzz).`,
	}
	cmd.AddCommand(newBinaryTriageCmd(app), newBinaryAnalyzeCmd(app))
	return cmd
}

func boolWord(p *bool, yes, no string) string {
	if p == nil {
		return ""
	}
	if *p {
		return yes
	}
	return no
}

func printTriage(w io.Writer, r *triage.Report) {
	fmt.Fprintf(w, "%s: %s %s, %d-bit %s\n", r.Path, strings.ToUpper(r.Format), r.Arch, r.Bits, orUnknown(r.Type))
	fmt.Fprintf(w, "SHA-256 %s (%d bytes)\n\n", r.SHA256, r.Size)
	m := r.Mitigations
	rows := [][2]string{
		{"No-execute memory (NX)", boolWord(m.NX, "on", "off")},
		{"Position independent", boolWord(m.PIE, "yes", "no")},
		{"Address randomisation", boolWord(m.ASLR, "on", "off")},
		{"RELRO", m.RELRO},
		{"Stack protector", boolWord(m.StackCanary, "yes", "no")},
		{"Fortified functions", boolWord(m.Fortify, "yes", "no")},
		{"Control Flow Guard", boolWord(m.CFG, "on", "off")},
		{"Embedded signature", boolWord(m.CodeSigned, "present (not checked)", "none")},
	}
	for _, row := range rows {
		if row[1] != "" {
			fmt.Fprintf(w, "  %-24s %s\n", row[0], row[1])
		}
	}
	if ws := r.Weaknesses(); len(ws) > 0 {
		fmt.Fprintln(w, "\nMissing protections:")
		for _, x := range ws {
			fmt.Fprintln(w, "  - "+x)
		}
	}
	if len(r.Dangerous) > 0 {
		fmt.Fprintf(w, "\nRisky imported functions (%d):\n", len(r.Dangerous))
		for _, d := range r.Dangerous {
			fmt.Fprintf(w, "  %-14s %-7s %s: %s\n", d.Name, findings.SeverityWord(d.Severity), d.CWE, d.Why)
		}
	} else if len(r.Imports) > 0 {
		fmt.Fprintf(w, "\nNone of its %d imported functions is on Kestiro's risky list.\n", len(r.Imports))
	}
	for _, n := range r.Notes {
		fmt.Fprintln(w, "Note: "+n)
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "program"
	}
	return s
}

func newBinaryTriageCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "triage <file>",
		Short:   "Report a program's format, protections and risky imports (no other tool needed)",
		Example: "  kestiro binary triage ./build/server\n  kestiro binary triage app.exe --json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out, err := binary.Run(cmd.Context(), args[0], binary.DepthTriage, binary.Options{})
			if err != nil {
				return err
			}
			return app.Print(out.Triage, func(w io.Writer) { printTriage(w, out.Triage) })
		},
	}
}

// binaryRel resolves file inside the project root. Findings are only
// recorded for files inside the project.
func binaryRel(root, file string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(file)
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = r
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		abs = r
	}
	rel, err := filepath.Rel(absRoot, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", core.Refused("%s is outside the project %s; analyse files inside a project you scan (use --project)", file, root)
	}
	return filepath.ToSlash(rel), nil
}

func newBinaryAnalyzeCmd(app *App) *cobra.Command {
	var tool string
	var noSave bool
	cmd := &cobra.Command{
		Use:   "analyze <file>",
		Short: "Find paths from input to risky calls with Ghidra, angr or rizin",
		Long: `Triages the program, then exports its functions and call graph with an analysis tool you installed
(Ghidra headless first, then angr, then rizin; or the one named with --tool) and looks for call paths that
start where input arrives and end in a risky call (strcpy, sprintf, system, ...).

Each path is saved as an unconfirmed finding with its call chain, for the project the file belongs to.
When no tool is installed, the triage is still shown and Kestiro says what to install.`,
		Example: `  kestiro binary analyze ./build/parser
  kestiro binary analyze firmware.elf --tool rizin --json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			root := app.Project()
			rel := ""
			if !noSave {
				var err error
				if rel, err = binaryRel(root, args[0]); err != nil {
					return err
				}
			}
			started := time.Now().UTC()
			out, err := binary.Run(ctx, args[0], binary.DepthAnalyze, binary.Options{Env: toolchain.SystemEnv(), Tool: tool})
			if err != nil {
				return err
			}
			rec := &binary.Analysis{ID: core.NewID("bin"), Path: rel, Depth: binary.DepthAnalyze, Status: "done", Triage: out.Triage,
				Result: out.Result, Tool: out.Tool.ID, Findings: []binary.FindingRef{}, CreatedAt: started}
			if out.Missing != nil {
				rec.Notes = append(rec.Notes, out.Missing.Error())
			}
			if !noSave {
				if err := saveBinaryLeads(ctx, app, root, rel, out, rec); err != nil {
					return err
				}
			}
			if err := app.Print(rec, func(w io.Writer) { printAnalysis(w, rec, out) }); err != nil {
				return err
			}
			if out.Missing != nil {
				return &core.ExitError{Code: core.ExitPartial, Err: errors.New("only the triage ran: " + out.Missing.Error())}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&tool, "tool", "auto", "analysis tool: auto, ghidra, angr or rizin")
	cmd.Flags().BoolVar(&noSave, "no-save", false, "show the results without saving findings")
	return cmd
}

func saveBinaryLeads(ctx context.Context, app *App, root, rel string, out *binary.Outcome, rec *binary.Analysis) error {
	st, err := fndOpen(ctx, app)
	if err != nil {
		return err
	}
	p, err := st.EnsureProject(ctx, root, "")
	if err != nil {
		return fndErr(err)
	}
	rec.ProjectID = p.ID
	if ins := binary.LeadInputs(rel, out); len(ins) > 0 {
		sc, err := st.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"code"}, Source: "kestiro binary analyze"})
		if err != nil {
			return fndErr(err)
		}
		ing, err := st.Ingest(ctx, p.ID, sc.ID, ins, findings.IngestOptions{Actor: fndActor()})
		if err != nil {
			return fndErr(err)
		}
		_, _ = st.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100, Note: "binary analysis of " + rel})
		for _, id := range ing.IDs {
			if id == "" {
				continue
			}
			if f, err := st.Get(ctx, p.ID, id); err == nil {
				rec.Findings = append(rec.Findings, binary.FindingRef{UID: f.UID, ID: f.ID, Title: f.Title})
			}
		}
	}
	now := time.Now().UTC()
	rec.FinishedAt = &now
	db, err := app.DB(ctx)
	if err != nil {
		return err
	}
	return binary.NewStore(db).Put(ctx, rec)
}

func printAnalysis(w io.Writer, rec *binary.Analysis, out *binary.Outcome) {
	printTriage(w, out.Triage)
	fmt.Fprintln(w)
	if out.Result == nil {
		fmt.Fprintln(w, "Deeper analysis did not run.")
		for _, n := range rec.Notes {
			fmt.Fprintln(w, n)
		}
		return
	}
	r := out.Result
	fmt.Fprintf(w, "%s %s: %d functions, %d calls, %s to risky functions.\n", out.Tool.Name, r.ToolVersion, r.Functions, r.Edges, fndCount(len(r.Sinks), "call"))
	if len(r.Leads) == 0 {
		fmt.Fprintln(w, "No call path from input to a risky call was found.")
		return
	}
	fmt.Fprintf(w, "\n%s (unconfirmed):\n", fndCount(len(r.Leads), "path"))
	for i, l := range r.Leads {
		if i == 25 {
			fmt.Fprintf(w, "  and %d more (see --json)\n", len(r.Leads)-25)
			break
		}
		fmt.Fprintf(w, "  %-7s %s\n          %s\n", findings.SeverityWord(l.Severity), l.Title, strings.Join(l.Chain, " → "))
	}
	if len(rec.Findings) > 0 {
		fmt.Fprintf(w, "\nSaved %s. Confirm one by reproducing a crash: kestiro fuzz plan.\n", fndCount(len(rec.Findings), "finding"))
	}
}
