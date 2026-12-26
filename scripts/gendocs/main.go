// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Command gendocs writes the CLI reference from the one command tree
// (internal/cli/tree.go), so help text and docs cannot drift apart (CLI-005).
//
//	go run ./scripts/gendocs                    # write docs/reference/*.md
//	go run ./scripts/gendocs -check             # exit 1 if the files differ from the tree
//	go run ./scripts/gendocs -json              # print every command's help text as JSON
//
// Each page embeds the command's exact --help output, plus the exit codes.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/codefreex/kestiro/internal/cli"
	"github.com/codefreex/kestiro/pkg/core"
)

func main() {
	dir := flag.String("dir", filepath.Join("docs", "reference"), "folder for the generated pages (relative to the cli module)")
	check := flag.Bool("check", false, "compare instead of writing; exit 1 on any difference")
	asJSON := flag.Bool("json", false, "print every command's help text as JSON and exit")
	flag.Parse()

	pages, cmds := Generate()
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(cmds); err != nil {
			fail(err)
		}
		return
	}
	if *check {
		diffs, err := Compare(*dir, pages)
		if err != nil {
			fail(err)
		}
		if len(diffs) > 0 {
			fmt.Fprintln(os.Stderr, "gendocs: the CLI reference is out of date with the command tree:")
			for _, d := range diffs {
				fmt.Fprintln(os.Stderr, "  "+d)
			}
			fmt.Fprintln(os.Stderr, "run: go run ./scripts/gendocs")
			os.Exit(1)
		}
		fmt.Printf("gendocs: %d pages match the command tree\n", len(pages))
		return
	}
	if err := Write(*dir, pages); err != nil {
		fail(err)
	}
	fmt.Printf("gendocs: wrote %d pages to %s\n", len(pages), *dir)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "gendocs:", err)
	os.Exit(1)
}

// Flag is one flag in the JSON export.
type Flag struct {
	Name      string `json:"name"`
	Shorthand string `json:"shorthand,omitempty"`
	Usage     string `json:"usage"`
	Default   string `json:"default,omitempty"`
	Global    bool   `json:"global,omitempty"`
}

// Command is one command in the JSON export.
type Command struct {
	Path     string   `json:"path"`
	Use      string   `json:"use"`
	Aliases  []string `json:"aliases,omitempty"`
	Short    string   `json:"short"`
	Long     string   `json:"long,omitempty"`
	Example  string   `json:"example,omitempty"`
	Flags    []Flag   `json:"flags,omitempty"`
	Help     string   `json:"help"`
	Runnable bool     `json:"runnable"`
}

// Tree builds the real command tree the way main does, with a clean
// environment so defaults do not depend on the machine.
func Tree() *cobra.Command {
	_ = os.Unsetenv("NO_COLOR")
	app := &cli.App{Out: io.Discard, Err: io.Discard}
	root := cli.Root(app)
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	root.DisableAutoGenTag = true
	return root
}

// Walk visits every visible command, parents first, siblings by name.
func Walk(c *cobra.Command, fn func(*cobra.Command)) {
	if c.Hidden {
		return
	}
	fn(c)
	kids := append([]*cobra.Command(nil), c.Commands()...)
	sort.Slice(kids, func(i, j int) bool { return kids[i].Name() < kids[j].Name() })
	for _, k := range kids {
		Walk(k, fn)
	}
}

// HelpText is exactly what `<command> --help` prints.
func HelpText(c *cobra.Command) string {
	var b bytes.Buffer
	c.SetOut(&b)
	c.SetErr(&b)
	_ = c.Help()
	c.SetOut(nil)
	c.SetErr(nil)
	return b.String()
}

func pageName(c *cobra.Command) string {
	return strings.ReplaceAll(c.CommandPath(), " ", "_") + ".md"
}

// Generate renders every page and the JSON export.
func Generate() (map[string][]byte, []Command) {
	root := Tree()
	pages := map[string][]byte{}
	var cmds []Command
	var index bytes.Buffer
	index.WriteString("# Kestiro CLI reference\n\n")
	index.WriteString("Generated from the command tree by `go run ./scripts/gendocs`. Do not edit by hand.\n\n")
	index.WriteString("| Command | What it does |\n| --- | --- |\n")
	Walk(root, func(c *cobra.Command) {
		help := HelpText(c)
		cmd := Command{
			Path: c.CommandPath(), Use: c.Use, Aliases: c.Aliases, Short: c.Short,
			Long: c.Long, Example: c.Example, Help: help, Runnable: c.Runnable(),
		}
		addFlags := func(fs *pflag.FlagSet, global bool) {
			fs.VisitAll(func(f *pflag.Flag) {
				if f.Hidden {
					return
				}
				cmd.Flags = append(cmd.Flags, Flag{Name: f.Name, Shorthand: f.Shorthand, Usage: f.Usage, Default: f.DefValue, Global: global})
			})
		}
		addFlags(c.NonInheritedFlags(), false)
		addFlags(c.InheritedFlags(), true)
		cmds = append(cmds, cmd)

		var p bytes.Buffer
		fmt.Fprintf(&p, "# %s\n\n", c.CommandPath())
		if c.Short != "" {
			fmt.Fprintf(&p, "%s\n\n", c.Short)
		}
		p.WriteString("```text\n" + help)
		if !strings.HasSuffix(help, "\n") {
			p.WriteString("\n")
		}
		p.WriteString("```\n")
		if c.HasParent() {
			fmt.Fprintf(&p, "\nPart of [%s](%s).\n", c.Parent().CommandPath(), pageName(c.Parent()))
		}
		if c.HasAvailableSubCommands() {
			p.WriteString("\n## Commands\n\n")
			kids := append([]*cobra.Command(nil), c.Commands()...)
			sort.Slice(kids, func(i, j int) bool { return kids[i].Name() < kids[j].Name() })
			for _, k := range kids {
				if k.IsAvailableCommand() {
					fmt.Fprintf(&p, "- [%s](%s): %s\n", k.CommandPath(), pageName(k), k.Short)
				}
			}
		}
		pages[pageName(c)] = p.Bytes()
		if c.HasParent() {
			fmt.Fprintf(&index, "| [`%s`](%s) | %s |\n", c.CommandPath(), pageName(c), strings.ReplaceAll(c.Short, "|", "\\|"))
		}
	})
	index.WriteString("\n## Exit codes\n\n| Code | Meaning |\n| --- | --- |\n")
	for _, e := range ExitCodes() {
		fmt.Fprintf(&index, "| %d | %s |\n", e.Code, e.Meaning)
	}
	pages["README.md"] = index.Bytes()
	return pages, cmds
}

// ExitCode documents one process exit code.
type ExitCode struct {
	Code    int
	Meaning string
}

// ExitCodes lists every exit code in core (04 §7).
func ExitCodes() []ExitCode {
	return []ExitCode{
		{core.ExitOK, "Success"},
		{core.ExitFindings, "Findings at or above --fail-on"},
		{core.ExitUsage, "Usage error"},
		{core.ExitRefused, "Refused by a safety rule"},
		{core.ExitPartial, "Partly done"},
		{core.ExitInternal, "Internal error"},
	}
}

// Compare lists differences between dir and the generated pages.
func Compare(dir string, pages map[string][]byte) ([]string, error) {
	var diffs []string
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []string{dir + " does not exist"}, nil
	}
	if err != nil {
		return nil, err
	}
	onDisk := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		onDisk[e.Name()] = true
		want, ok := pages[e.Name()]
		if !ok {
			diffs = append(diffs, e.Name()+": no such command any more")
			continue
		}
		got, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(normalise(got), want) {
			diffs = append(diffs, e.Name()+": differs")
		}
	}
	for name := range pages {
		if !onDisk[name] {
			diffs = append(diffs, name+": missing")
		}
	}
	sort.Strings(diffs)
	return diffs, nil
}

func normalise(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")) }

// Write replaces the generated pages in dir, removing pages for commands
// that no longer exist.
func Write(dir string, pages map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if _, keep := pages[e.Name()]; !keep && strings.HasSuffix(e.Name(), ".md") && strings.HasPrefix(e.Name(), "kestiro") {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	for name, b := range pages {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}
