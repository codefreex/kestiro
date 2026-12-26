// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/extensions/connectors"
)

// connectIn is where tokens are read from (tests replace it).
var connectIn io.Reader = os.Stdin

func newConnectCmd(app *App) *cobra.Command {
	var baseURL string
	var remove, fromStdin bool
	cmd := &cobra.Command{
		Use:   "connect [service]",
		Short: "Connect code hosts, issue trackers, chat, cloud and other services (the key stays on this computer)",
		Long: `Store a token for an outside service so scheduled jobs and extensions can use it. The token
is checked with the service, then kept in your system keychain (or the encrypted key file) and
nowhere else: Kestiro never prints it, logs it or puts it in a prompt, and it never leaves this
computer. Threads on this computer can use the connection once you attach it; threads in Kestiro
Cloud use connections set up in Kestiro Cloud. Type or paste it when asked;
it is never taken from a command-line flag, which would leave it in your shell history.
Without a service name, lists the services and which are connected.`,
		Example: `  kestiro connect
  kestiro connect github
  kestiro connect jira --url https://acme.atlassian.net
  echo "$LINEAR_KEY" | kestiro connect linear --token-stdin
  kestiro connect slack --remove`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := openConnectors(ctx, app)
			if err != nil {
				return err
			}
			if len(args) == 0 {
				all, err := st.List(ctx)
				if err != nil {
					return err
				}
				return app.Print(all, func(w io.Writer) {
					tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
					fmt.Fprintln(tw, "SERVICE\tCATEGORY\tCONNECTED\tACCOUNT")
					for _, c := range all {
						yes := "no"
						if c.Connected {
							yes = "yes"
						}
						fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.ID, connectors.CategoryName(c.Category), yes, c.Account)
					}
					tw.Flush()
				})
			}
			id := strings.ToLower(args[0])
			svc, ok := connectors.ByID(id)
			if !ok {
				return core.Usage("Kestiro has no connector %q; list them with kestiro connect", args[0])
			}
			if remove {
				c, err := st.Disconnect(ctx, id)
				if err != nil {
					return err
				}
				return app.Print(c, func(w io.Writer) { fmt.Fprintf(w, "Disconnected %s; its token is deleted.\n", svc.Name) })
			}
			if err := needPerson("storing a token"); err != nil && !fromStdin {
				return err
			}
			token, err := readToken(app, svc, fromStdin)
			if err != nil {
				return err
			}
			c, err := st.Connect(ctx, id, token, baseURL, fndActor())
			if err != nil {
				switch {
				case errors.Is(err, connectors.ErrInvalid), errors.Is(err, connectors.ErrRejected):
					return core.Usage("%s", err.Error())
				}
				return err
			}
			return app.Print(c, func(w io.Writer) {
				fmt.Fprintf(w, "Connected %s", svc.Name)
				if c.Account != "" {
					fmt.Fprintf(w, " as %s", c.Account)
				}
				fmt.Fprintln(w, ". The token is in your key store.")
			})
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&baseURL, "url", "", "address of a self-hosted instance or your Jira site")
	fl.BoolVar(&remove, "remove", false, "delete the stored token")
	fl.BoolVar(&fromStdin, "token-stdin", false, "read the token from standard input (for scripts)")
	return cmd
}

func readToken(app *App, svc connectors.Service, fromStdin bool) (string, error) {
	if f, ok := connectIn.(*os.File); ok && !fromStdin && term.IsTerminal(int(f.Fd())) {
		fmt.Fprintf(app.Err, "%s\nPaste the %s token (it is not shown): ", svc.TokenHelp, svc.Name)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(app.Err)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	line, err := bufio.NewReader(io.LimitReader(connectIn, 8192)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	tok := strings.TrimSpace(line)
	if tok == "" {
		return "", core.Usage("no token was given; paste it when asked, or pipe it with --token-stdin")
	}
	return tok, nil
}
