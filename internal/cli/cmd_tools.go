// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/toolchain"
)

// toolsReport is what kestiro tools list and doctor print.
type toolsReport struct {
	Tools     []toolchain.Status `json:"tools"`
	Sandboxes []sandbox.Status   `json:"sandboxes,omitempty"`
	CheckedAt time.Time          `json:"checked_at"`
}

// newToolsCmd builds `kestiro tools`.
func newToolsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "See and set up the external programs deeper analysis can use",
		Long: `Kestiro can use programs you install yourself for deeper work: Ghidra, angr or rizin to analyse
compiled programs, AFL++, libFuzzer or Go's fuzzer to fuzz, syzkaller with QEMU for kernel fuzzing
in a lab, and Gitleaks, Trivy, OSV-Scanner, Checkov, Semgrep CE or OpenGrep as extra scans.

None of them ships with Kestiro. Each is found on PATH, through its install folder variable or at a
path you save with kestiro tools setup, and always runs as a separate program. GPL and LGPL tools
(rizin, QEMU, Semgrep CE, OpenGrep) are only ever used when you have installed them yourself.`,
		Example: `  kestiro tools doctor
  kestiro tools list --json
  kestiro tools setup ghidra --path /opt/ghidra_11.2.1_PUBLIC`,
	}
	list := func(withSandboxes bool) *cobra.Command {
		use, short := "list", "List the external tools, whether each was found, its version and licence"
		if withSandboxes {
			use, short = "doctor", "Check the external tools and the isolation fuzzing needs"
		}
		return &cobra.Command{
			Use:   use,
			Short: short,
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				ctx := cmd.Context()
				rep := toolsReport{Tools: toolchain.Detect(ctx, toolchain.SystemEnv(), nil), CheckedAt: time.Now().UTC()}
				if withSandboxes {
					pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
					rep.Sandboxes = sandbox.Probe(pctx, sandbox.DefaultRunners())
					cancel()
				}
				return app.Print(rep, func(w io.Writer) { printTools(w, rep) })
			},
		}
	}
	cmd.AddCommand(list(false), list(true), newToolsSetupCmd(app))
	return cmd
}

func purposeText(p toolchain.Purpose) string {
	switch p {
	case toolchain.PurposeBinary:
		return "program analysis"
	case toolchain.PurposeFuzzing:
		return "fuzzing"
	case toolchain.PurposeEmulation:
		return "virtual machines"
	case toolchain.PurposeScanning:
		return "extra scan"
	}
	return string(p)
}

func printTools(w io.Writer, rep toolsReport) {
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TOOL\tFOR\tFOUND\tVERSION\tLICENCE\tWHERE")
	for _, s := range rep.Tools {
		found := "no"
		if s.Found {
			found = "yes"
			if s.TooOld {
				found = "too old"
			}
		}
		ver := s.Version
		if ver == "" {
			ver = "-"
		}
		where := s.Path
		if where == "" {
			where = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.Name, purposeText(s.Purpose), found, ver, s.Licence, where)
	}
	tw.Flush()
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Every tool runs as a separate program; none is shipped with or linked into Kestiro.")
	var missing []string
	for _, s := range rep.Tools {
		if !s.Usable() {
			missing = append(missing, s.ID)
		}
		if s.Note != "" && s.Found {
			fmt.Fprintf(w, "%s: %s\n", s.Name, s.Note)
		}
	}
	if len(missing) > 0 {
		fmt.Fprintf(w, "Not installed: %s. See how with kestiro tools setup <tool>.\n", strings.Join(missing, ", "))
	}
	if len(rep.Sandboxes) > 0 {
		fmt.Fprintln(w)
		isolated := false
		for _, s := range rep.Sandboxes {
			state := "ready"
			if !s.Available {
				state = "not available: " + s.Reason
			}
			if s.Available && s.Isolation >= sandbox.LevelContainer {
				isolated = true
			}
			fmt.Fprintf(w, "Isolation %s (%s): %s\n", s.Name, s.Isolation, state)
		}
		if isolated {
			fmt.Fprintln(w, "Fuzzing can run: an isolated container is ready.")
		} else {
			fmt.Fprintln(w, "Fuzzing cannot run yet: it needs Docker or a Linux machine with Firecracker, because fuzz targets never run directly on your computer.")
		}
	}
}

func newToolsSetupCmd(app *App) *cobra.Command {
	var path string
	var forget bool
	cmd := &cobra.Command{
		Use:   "setup <tool>",
		Short: "Show how to install a tool, or save where it is installed",
		Long: `Without --path, shows how to install the tool on this computer. Kestiro never downloads or installs
tools itself. With --path, saves where the tool is installed (a folder for Ghidra, the program itself for
the others) after checking it is there.`,
		Example: `  kestiro tools setup aflplusplus
  kestiro tools setup ghidra --path /opt/ghidra_11.2.1_PUBLIC
  kestiro tools setup rizin --forget`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.ToLower(args[0])
			t, ok := toolchain.Lookup(id)
			if !ok {
				return core.Usage("unknown tool %q (known: %s)", args[0], strings.Join(toolchain.IDs(), ", "))
			}
			if path != "" || forget {
				cfg, err := toolchain.LoadConfig("")
				if err != nil {
					return err
				}
				if forget {
					path = ""
				}
				if err := cfg.SetPath(id, path); err != nil {
					return core.Usage("%v", err)
				}
			}
			st, err := toolchain.Find(cmd.Context(), toolchain.SystemEnv(), id)
			if err != nil {
				return err
			}
			return app.Print(st, func(w io.Writer) {
				fmt.Fprintf(w, "%s (%s, %s)\n%s\n\n", t.Name, purposeText(t.Purpose), t.Licence, t.Uses)
				switch {
				case st.Usable():
					fmt.Fprintf(w, "Found %s at %s.\n", orDashStr(st.Version), st.Path)
				case st.TooOld:
					fmt.Fprintf(w, "Found %s at %s, but Kestiro needs %s or newer.\nTo update: %s\n", st.Version, st.Path, st.MinVersion, st.InstallHint)
				default:
					fmt.Fprintf(w, "Not found.\nTo install: %s\n", st.InstallHint)
					if t.HomeEnv != "" {
						fmt.Fprintf(w, "Kestiro looks in the folder named by %s, on PATH, or at a path saved with --path.\n", t.HomeEnv)
					}
				}
				if t.Copyleft {
					fmt.Fprintln(w, "This tool has a GPL or LGPL licence, so Kestiro never ships it; it runs it only as a program you installed.")
				}
			})
		},
	}
	cmd.Flags().StringVar(&path, "path", "", "where the tool is installed (Ghidra: its folder; others: the program)")
	cmd.Flags().BoolVar(&forget, "forget", false, "forget a saved path")
	return cmd
}

func orDashStr(s string) string {
	if s == "" {
		return "a version Kestiro could not read"
	}
	return "version " + s
}
