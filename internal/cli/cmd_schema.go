// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/codefreex/kestiro/docs/schemas"
	"github.com/codefreex/kestiro/pkg/core"
)

// newSchemaCmd builds `kestiro schema` (CLI-003).
func newSchemaCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "schema [command]",
		Short: "Print the JSON Schema of a command's --json output",
		Long: `Every Kestiro command accepts --json, and the format of what it prints is
published as a JSON Schema (draft 2020-12). Without a command, this lists the
commands. The same files are in docs/schemas of the source code.

Within a major version of Kestiro, fields may be added but are not renamed or
removed. The exit code says what kind of problem a command had. When it could not
do its work at all, --json prints {"ok": false, "error": "...", "exit_code": 2}
instead of the result.`,
		Example: `  kestiro schema
  kestiro schema scan
  kestiro schema findings list > findings-list.schema.json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				names := schemas.Commands()
				return app.Print(map[string]any{"commands": names}, func(w io.Writer) {
					for _, n := range names {
						fmt.Fprintln(w, n)
					}
				})
			}
			name := strings.TrimPrefix(strings.Join(args, " "), "kestiro ")
			b, ok := schemas.For(name)
			if !ok {
				return core.Usage("there is no command %q. List them with: kestiro schema", name)
			}
			return app.Print(json.RawMessage(b), func(w io.Writer) { fmt.Fprintf(w, "%s\n", strings.TrimSpace(string(b))) })
		},
	}
}

// commandHelp is what `--help --json`, and a command that only groups other
// commands, print with --json.
type commandHelp struct {
	Command     string        `json:"command"`
	Summary     string        `json:"summary"`
	Description string        `json:"description,omitempty"`
	Usage       string        `json:"usage"`
	Commands    []helpCommand `json:"commands"`
	Flags       []helpFlag    `json:"flags"`
}

type helpCommand struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
}

type helpFlag struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
	Default string `json:"default,omitempty"`
}

func describeCommand(c *cobra.Command) commandHelp {
	h := commandHelp{Command: c.CommandPath(), Summary: c.Short, Description: c.Long, Usage: c.UseLine(), Commands: []helpCommand{}, Flags: []helpFlag{}}
	for _, s := range c.Commands() {
		if s.IsAvailableCommand() {
			h.Commands = append(h.Commands, helpCommand{s.Name(), s.Short})
		}
	}
	c.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if !f.Hidden {
			h.Flags = append(h.Flags, helpFlag{f.Name, f.Usage, f.DefValue})
		}
	})
	return h
}

// jsonHelp makes help honour --json, so `kestiro guard --json` (a command
// that only groups others) prints JSON like every other command.
func jsonHelp(app *App, root *cobra.Command) {
	wrap := func(c *cobra.Command) {
		human := c.HelpFunc()
		c.SetHelpFunc(func(cmd *cobra.Command, args []string) {
			if !app.JSON {
				human(cmd, args)
				return
			}
			_ = app.Print(describeCommand(cmd), nil)
		})
	}
	// Some commands set their own help function (renamed commands hide the
	// old name), so each of those is wrapped too, before the root is.
	for _, c := range root.Commands() {
		if c.HasAvailableSubCommands() {
			wrap(c)
		}
	}
	wrap(root)
}
