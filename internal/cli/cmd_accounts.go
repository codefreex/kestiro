// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/posture"
	"github.com/codefreex/kestiro/pkg/verify"
)

// acctProviders are the names people type.
var acctProviders = []string{"aws", "gcp", "azure", "entra", "google-workspace", "okta", "github", "database"}

func acctProvider(s string) (posture.Provider, error) {
	p, ok := posture.ParseProvider(s)
	if !ok {
		return "", core.Usage("Kestiro checks %s; %q is none of them", strings.Join(acctProviders, ", "), s)
	}
	return p, nil
}

func newAccountsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "accounts",
		Short: "Check cloud accounts, sign-in directories, GitHub and databases",
		Long: `Connects the accounts your company runs on, with read-only access, and checks them for
mistakes that attackers use: public storage, open networks, old keys, administrators without a
second sign-in step, access of other companies, and personal data that too many can read.

Accounts: AWS, Google Cloud, Azure, Microsoft Entra, Google directories, Okta, GitHub organizations,
PostgreSQL and MySQL databases. Kestiro only reads. A request that could change something is
refused before it leaves this computer.

Start with kestiro accounts setup, which prints the texts to copy.`,
		Example: `  kestiro accounts setup aws --account 123456789012
  kestiro accounts connect aws --role arn:aws:iam::123456789012:role/kestiro-read-only --external-id kst-1234
  kestiro accounts check
  kestiro accounts suppliers`,
	}
	cmd.AddCommand(newAccountsSetupCmd(app), newAccountsConnectCmd(app), newAccountsListCmd(app), newAccountsShowCmd(app), newAccountsCheckCmd(app),
		newAccountsDisconnectCmd(app), newAccountsSuppliersCmd(app), newAccountsDataCmd(app), newAccountsProveCmd(app), newAccountsFixCmd(app))
	return cmd
}

func newAccountsSetupCmd(app *App) *cobra.Command {
	in := posture.SetupInput{}
	cmd := &cobra.Command{
		Use:   "setup <" + strings.Join(acctProviders, " | ") + ">",
		Short: "Show how to give Kestiro read-only access",
		Long: `Prints the steps and the texts to copy for one kind of account, with the smallest rights that the
checks need. Nothing is changed and nothing is sent.`,
		Example:   "  kestiro accounts setup aws --account 123456789012 --samples\n  kestiro accounts setup entra",
		Args:      cobra.ExactArgs(1),
		ValidArgs: acctProviders,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := acctProvider(args[0])
			if err != nil {
				return err
			}
			in.Provider = p
			if strings.EqualFold(args[0], "mysql") {
				in.Engine = "mysql"
			}
			if p == posture.AWS && in.ExternalID == "" {
				in.ExternalID = posture.NewExternalID()
			}
			if in.Ref != "" {
				// The proof of ownership names the value to set, when the
				// account is registered.
				reg, err := openAssetRegistry(cmd.Context(), app)
				if err != nil {
					return err
				}
				if a, err := reg.Get(cmd.Context(), (posture.Account{Provider: p, Ref: in.Ref}).Target()); err == nil {
					in.Token = a.Token
				}
			}
			s := posture.SetupFor(in)
			return app.Print(s, func(w io.Writer) { printSetup(w, s) })
		},
	}
	f := cmd.Flags()
	f.StringVar(&in.Ref, "account", "", "account number, project, subscription, directory, domain or organization, to fill into the texts")
	f.StringVar(&in.ExternalID, "external-id", "", "AWS: the external ID to fill in (default: a new one)")
	f.BoolVar(&in.Samples, "samples", false, "also allow samples of stored files and tables, to find personal data")
	return cmd
}

func printSetup(w io.Writer, s posture.Setup) {
	fmt.Fprintf(w, "%s\n%s\n\nKestiro reads:\n", s.Label, s.Summary)
	for _, r := range s.Reads {
		fmt.Fprintf(w, "  - %s\n", r)
	}
	for n, st := range s.Steps {
		fmt.Fprintf(w, "\nStep %d. %s\n", n+1, st.Text)
		if st.Where != "" {
			fmt.Fprintf(w, "  %s\n", st.Where)
		}
		for _, c := range st.Copy {
			// The text starts at the edge, so that it can be copied as it is.
			fmt.Fprintf(w, "\n--- %s ---\n%s\n", c.Label, c.Text)
		}
	}
	if s.Prove != "" {
		fmt.Fprintf(w, "\n%s\n", s.Prove)
	}
	if len(s.Limits) > 0 {
		fmt.Fprintln(w, "\nGood to know:")
		for _, l := range s.Limits {
			fmt.Fprintf(w, "  - %s\n", l)
		}
	}
}

func newAccountsConnectCmd(app *App) *cobra.Command {
	var a posture.Account
	var secretFile string
	var agentHosts []string
	cmd := &cobra.Command{
		Use:   "connect <" + strings.Join(acctProviders, " | ") + ">",
		Short: "Connect an account with read-only access",
		Long: `Signs in once to see that the settings work, and stores the account. A secret, when one is
needed, is asked for with the input hidden, or read from --secret-file. It goes into your key store and
nowhere else, and it is never a command-line argument.

Run the command again for the same account to change its settings.`,
		Example: `  kestiro accounts connect aws --profile default --role arn:aws:iam::123456789012:role/kestiro-read-only --external-id kst-1234
  kestiro accounts connect gcp --account my-project --impersonate kestiro-read@my-project.iam.gserviceaccount.com
  kestiro accounts connect github --account my-company --owner platform-team
  kestiro accounts connect database --samples`,
		Args:      cobra.ExactArgs(1),
		ValidArgs: acctProviders,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if app.Offline {
				return core.Usage("connecting an account needs the network, so it cannot run with --offline")
			}
			p, err := acctProvider(args[0])
			if err != nil {
				return err
			}
			a.Provider = p
			for _, h := range agentHosts {
				who, l, ok := strings.Cut(h, "=")
				if !ok || who == "" || l == "" {
					return core.Usage("write --agent-host as NAME=ADDRESS,ADDRESS")
				}
				if a.Config.AgentHosts == nil {
					a.Config.AgentHosts = map[string][]string{}
				}
				a.Config.AgentHosts[who] = append(a.Config.AgentHosts[who], strings.Split(l, ",")...)
				if !slices.Contains(a.Config.Agents, who) {
					a.Config.Agents = append(a.Config.Agents, who)
				}
			}
			e, err := openPosture(ctx, app)
			if err != nil {
				return err
			}
			secret, err := acctSecret(cmd, e, a, secretFile)
			if err != nil {
				return err
			}
			a, err := e.ConnectWithKey(ctx, a, secret)
			if err != nil {
				return posture.Problem(err)
			}
			return app.Print(a, func(w io.Writer) {
				fmt.Fprintf(w, "Connected %s %s.\nCheck it now with: kestiro accounts check %s\n", a.Provider.Label(), acctName(a), a.Ref)
				if a.EveryHours > 0 {
					fmt.Fprintf(w, "It is checked again every %s while kestiro ui runs, or with: kestiro accounts check --due\n", fndCount(a.EveryHours, "hour"))
				}
			})
		},
	}
	f := cmd.Flags()
	c := &a.Config
	f.StringVar(&a.Ref, "account", "", "account number, project, subscription, directory, domain or organization")
	f.StringVar(&a.Name, "name", "", "name to show for it")
	f.StringVar(&a.Owner, "owner", "", "person or team that gets its findings when nobody else owns them")
	f.StringVar(&a.Code, "code", "", "folder with the Terraform code that manages it, so that fixes go into the code")
	f.IntVar(&a.EveryHours, "every", 24, "check again after this many hours; 0 for only by hand")
	f.StringVar(&c.RoleARN, "role", "", "AWS: the read-only role to use")
	f.StringVar(&c.ExternalID, "external-id", "", "AWS: the external ID of the role")
	f.StringVar(&c.Profile, "profile", "", "AWS: profile of the AWS command line to sign in with")
	f.StringSliceVar(&c.Regions, "regions", nil, "AWS: check only these regions")
	f.StringVar(&c.Impersonate, "impersonate", "", "Google Cloud: the read-only service account to act as")
	f.StringVar(&c.ClientID, "client-id", "", "Azure and Entra: application ID; Okta: client ID")
	f.StringVar(&c.Directory, "directory", "", "Azure: directory ID")
	f.StringVar(&c.AdminEmail, "admin-email", "", "Google directory: the administrator whose view is read")
	f.BoolVar(&c.UseCLI, "use-cli", false, "Azure: use the sign-in of the az command")
	f.BoolVar(&c.SampleData, "samples", false, "look at samples of stored files and tables to find personal data and secrets")
	f.StringSliceVar(&c.Critical, "critical", nil, "names of the systems that matter most in this account")
	f.StringSliceVar(&c.Agents, "agents", nil, "names of the identities that AI agents use")
	f.StringArrayVar(&agentHosts, "agent-host", nil, "where an agent works from, as NAME=ADDRESS,ADDRESS")
	f.StringVar(&c.ChangeWindow, "change-window", "", `when new administrators are expected, for example "Mon-Fri 09:00-17:00 Europe/Berlin"`)
	f.StringVar(&c.BaseURL, "url", "", "address of a GitHub Enterprise server")
	f.StringVar(&secretFile, "secret-file", "", "read the secret from this file (the JSON key file for Google); - for standard input")
	return cmd
}

// acctSecret reads the one secret that an account may need.
func acctSecret(cmd *cobra.Command, e *posture.Engine, a posture.Account, file string) (string, error) {
	raw := ""
	switch file {
	case "":
		ask := ""
		switch a.Provider {
		case posture.Entra, posture.Azure:
			if !a.Config.UseCLI {
				ask = "Client secret of the app: "
			}
		case posture.Okta:
			ask = "Okta API token: "
		case posture.Database:
			ask = "Address of the database (postgres://USER:PASSWORD@HOST/NAME): "
		case posture.Workspace:
			ask = "file"
		case posture.GitHub:
			// The token that is already on this computer only goes to github.com.
			known := ""
			if e.Options.GitHubToken != nil && a.Config.BaseURL == "" {
				known, _ = e.Options.GitHubToken(cmd.Context())
			}
			if known == "" {
				ask = "GitHub token of an owner of the organization: "
			}
		}
		if ask == "" {
			return "", nil // the sign-in of this computer is used
		}
		if known, err := e.Known(cmd.Context(), a); err != nil || known {
			return "", err // connected before: it keeps its secret
		}
		if ask == "file" {
			return "", core.Usage("give the key file of the service account with --secret-file")
		}
		if err := needPerson("storing a sign-in"); err != nil {
			return "", err
		}
		return readSecret(cmd, ask)
	case "-":
		b, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 64<<10))
		if err != nil {
			return "", err
		}
		raw = string(b)
	default:
		b, err := os.ReadFile(file)
		if err != nil {
			return "", core.Usage("the secret cannot be read: %v", err)
		}
		raw = string(b)
	}
	if strings.TrimSpace(raw) == "" {
		return "", core.Usage("the secret is empty")
	}
	s, err := posture.PackSecret(a.Provider, raw)
	if err != nil {
		return "", core.Usage("%v", err)
	}
	return s, nil
}

func acctName(a posture.Account) string {
	if a.Name != "" && !strings.EqualFold(a.Name, a.Ref) {
		return a.Name + " (" + a.Ref + ")"
	}
	return a.Ref
}

var acctStatus = map[string]string{posture.StatusNever: "not checked yet", posture.StatusOK: "checked", posture.StatusPartial: "checked in part", posture.StatusFailed: "failed"}

func newAccountsListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the connected accounts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := openPosture(cmd.Context(), app)
			if err != nil {
				return err
			}
			l, err := e.Store.Accounts(cmd.Context())
			if err != nil {
				return err
			}
			out := struct {
				Accounts []posture.Account `json:"accounts"`
			}{append([]posture.Account{}, l...)}
			return app.Print(out, func(w io.Writer) {
				if len(l) == 0 {
					fmt.Fprintln(w, "No account is connected. Start with: kestiro accounts setup aws")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "KIND\tACCOUNT\tOWNER\tLAST CHECK\tSTATE\tOPEN")
				for _, a := range l {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\n", a.Provider.Label(), acctName(a), orDash(a.Owner), assetsDate(a.LastCheckAt), acctStatus[a.Status], a.Open)
				}
				tw.Flush()
			})
		},
	}
}

// acctView is what the last check of an account saw.
type acctView struct {
	Account    posture.Account `json:"account"`
	TakenAt    *time.Time      `json:"taken_at"`
	Resources  int             `json:"resources"`
	Identities int             `json:"identities"`
	Suppliers  int             `json:"supplier_rights"`
	Reads      int             `json:"reads"`
	Issues     []posture.Issue `json:"issues"`
	Gaps       []posture.Gap   `json:"not_read"`
	Checks     []posture.Check `json:"checks"`
}

func newAccountsShowCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "show <account>",
		Short: "Show what the last check of an account found",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			e, err := openPosture(ctx, app)
			if err != nil {
				return err
			}
			a, err := e.Store.Account(ctx, args[0])
			if err != nil {
				return posture.Problem(err)
			}
			v := acctView{Account: a, Issues: []posture.Issue{}, Gaps: []posture.Gap{}}
			if v.Checks, err = e.Store.Checks(ctx, a.ID, 10); err != nil {
				return err
			}
			sn, err := e.Store.Snapshot(ctx, a.ID)
			if err != nil {
				return err
			}
			if sn != nil {
				t := sn.TakenAt
				v.TakenAt, v.Resources, v.Identities, v.Suppliers, v.Reads = &t, len(sn.Resources), len(sn.Identities), len(sn.Grants), sn.Calls
				v.Issues, v.Gaps = append(v.Issues, sn.Issues...), append(v.Gaps, sn.Gaps...)
				posture.SortIssues(v.Issues)
			}
			return app.Print(v, func(w io.Writer) {
				fmt.Fprintf(w, "%s %s\n", a.Provider.Label(), acctName(a))
				if a.LastError != "" && a.Status == posture.StatusFailed {
					fmt.Fprintf(w, "The last check failed: %s\n", a.LastError)
				}
				if v.TakenAt == nil {
					fmt.Fprintf(w, "Not checked yet. Run: kestiro accounts check %s\n", a.Ref)
					return
				}
				fmt.Fprintf(w, "Checked %s with %s and no change: %s, %d %s, %s of other companies.\n\n", v.TakenAt.Local().Format("2 Jan 2006 15:04"), fndCount(v.Reads, "read"),
					fndCount(v.Resources, "resource"), v.Identities, plural(v.Identities, "identity", "identities"), fndCount(v.Suppliers, "right"))
				printIssues(w, a, v.Issues, v.Gaps)
			})
		},
	}
}

func printIssues(w io.Writer, a posture.Account, l []posture.Issue, gaps []posture.Gap) {
	if len(l) == 0 {
		fmt.Fprintln(w, "No mistakes were found.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSEVERITY\tWHAT\tWHERE\tOWNER")
		for _, i := range l {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", orDash(i.Finding), findings.SeverityWord(i.Severity), i.Title, i.Name, orDash(cmp.Or(i.Owner, a.Owner)))
		}
		tw.Flush()
		if l[0].FindingUID != "" {
			fmt.Fprintf(w, "\nSee the steps to repair one with: kestiro findings show %s\n", l[0].FindingUID)
		}
	}
	if len(gaps) > 0 {
		fmt.Fprintln(w, "\nKestiro could not read these, so they are not checked:")
		for _, g := range gaps {
			fmt.Fprintf(w, "  - %s: %s\n", g.What, g.Why)
		}
	}
}

type acctFailure struct {
	Account string `json:"account"`
	Reason  string `json:"reason"`
}

type acctChecked struct {
	Results []*posture.Result `json:"results"`
	Failed  []acctFailure     `json:"failed"`
}

func newAccountsCheckCmd(app *App) *cobra.Command {
	var due bool
	var failOn string
	cmd := &cobra.Command{
		Use:   "check [account]...",
		Short: "Check connected accounts now",
		Long: `Reads the accounts and reports what is wrong. The results go into your findings, with an owner and
the steps to repair them. A finding closes by itself when the mistake is gone. Without a name every
account is checked. Stop agents ends a running check.`,
		Example: "  kestiro accounts check\n  kestiro accounts check 123456789012 --fail-on high\n  kestiro accounts check --due",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if app.Offline {
				return core.Usage("checking an account needs the network, so it cannot run with --offline")
			}
			var sev core.Severity
			if failOn != "" {
				s, err := core.ParseSeverity(failOn)
				if err != nil {
					return core.Usage("--fail-on: %v", err)
				}
				sev = s
			}
			if due && len(args) > 0 {
				return core.Usage("give either account names or --due")
			}
			e, err := openPosture(ctx, app)
			if err != nil {
				return err
			}
			todo, err := acctTodo(ctx, e, args, due)
			if err != nil {
				return err
			}
			run, end, on, err := vfyStopWithAgents(ctx, app)
			if err != nil {
				return err
			}
			defer end()
			if on != nil {
				return vfyAgentsStopped(on, "kestiro accounts check")
			}
			out := acctChecked{[]*posture.Result{}, []acctFailure{}}
			worst := 0
			for _, a := range todo {
				r, err := e.Check(run, a.ID)
				if err != nil {
					if errors.Is(context.Cause(run), verify.ErrAgentsStopped) {
						return core.Refused("Stop agents ended this check")
					}
					if ctx.Err() != nil {
						return ctx.Err()
					}
					out.Failed = append(out.Failed, acctFailure{a.Provider.Label() + " " + acctName(a), err.Error()})
					continue
				}
				posture.SortIssues(r.Issues)
				for _, i := range r.Issues {
					if sev != "" && i.Severity.Rank() >= sev.Rank() {
						worst++
					}
				}
				out.Results = append(out.Results, r)
			}
			if err := app.Print(out, func(w io.Writer) {
				if len(todo) == 0 {
					fmt.Fprintln(w, "No account is due yet.")
				}
				for n, r := range out.Results {
					if n > 0 {
						fmt.Fprintln(w)
					}
					fmt.Fprintf(w, "%s %s: %s, %d new, %d repaired\n\n", r.Account.Provider.Label(), acctName(r.Account), fndCount(len(r.Issues), "finding"), r.Check.Created, r.Check.Fixed)
					printIssues(w, r.Account, r.Issues, r.Gaps)
				}
				for _, f := range out.Failed {
					fmt.Fprintf(w, "\n%s could not be checked: %s\n", f.Account, f.Reason)
				}
			}); err != nil {
				return err
			}
			switch {
			case len(out.Failed) > 0 && len(out.Results) == 0:
				return &core.ExitError{Code: core.ExitInternal, Err: errors.New("no account could be checked")}
			case len(out.Failed) > 0:
				return &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("%s could not be checked", fndCount(len(out.Failed), "account"))}
			case worst > 0:
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%s at or above %s", fndCount(worst, "finding"), strings.ToLower(findings.SeverityWord(sev)))}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&due, "due", false, "check only the accounts whose time has come")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "end with exit code 1 when a finding has this severity or a higher one")
	return cmd
}

func acctTodo(ctx context.Context, e *posture.Engine, refs []string, due bool) ([]posture.Account, error) {
	var todo []posture.Account
	for _, r := range refs {
		a, err := e.Store.Account(ctx, r)
		if err != nil {
			return nil, posture.Problem(err)
		}
		todo = append(todo, a)
	}
	if len(refs) > 0 {
		return todo, nil
	}
	all, err := e.Store.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, core.Usage("no account is connected; start with kestiro accounts setup aws")
	}
	for _, a := range all {
		if !due || a.Due(time.Now()) {
			todo = append(todo, a)
		}
	}
	return todo, nil
}

func newAccountsDisconnectCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "disconnect <account>",
		Short: "Forget an account and delete its sign-in",
		Long: `Deletes the sign-in from your key store and everything that was read from the account. Its findings stay.
Take the role or app away in the account itself too.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := needPerson("disconnecting an account"); err != nil {
				return err
			}
			e, err := openPosture(cmd.Context(), app)
			if err != nil {
				return err
			}
			a, err := e.Disconnect(cmd.Context(), args[0])
			if err != nil {
				return posture.Problem(err)
			}
			return app.Print(a, func(w io.Writer) {
				fmt.Fprintf(w, "Disconnected %s %s. Remove the read-only access in the account as well.\n", a.Provider.Label(), acctName(a))
			})
		},
	}
}

func newAccountsDataCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "data",
		Short: "Show where personal data and secrets are, and who can reach them",
		Long: `Lists the storage and tables in which the last checks found personal data, card numbers or secrets, with
the people, programs and agents that can reach each place. Kestiro looks at samples and keeps no copy; the
examples are masked. Turn it on for an account with kestiro accounts connect and --samples.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := openPosture(cmd.Context(), app)
			if err != nil {
				return err
			}
			l, off, err := e.DataPlaces(cmd.Context())
			if err != nil {
				return err
			}
			out := struct {
				Places  []posture.DataPlace  `json:"places"`
				Skipped []posture.Unsearched `json:"not_searched"`
			}{l, off}
			return app.Print(out, func(w io.Writer) { printPlaces(w, l, off) })
		},
	}
}

func printPlaces(w io.Writer, l []posture.DataPlace, off []posture.Unsearched) {
	for _, p := range l {
		open := ""
		if p.Public {
			open = ", open to everyone"
		}
		fmt.Fprintf(w, "%s in %s %s%s\n", p.Name, p.Provider.Label(), p.AccountName, open)
		for _, h := range p.Hits {
			fmt.Fprintf(w, "  %s in %s, for example %s\n", posture.DataLabel(h.Kind), h.Place, h.Example)
		}
		var n []string
		for _, r := range p.Readers {
			x := r.Name
			if r.Agent {
				x += " (an agent)"
			}
			n = append(n, x)
		}
		if len(n) > 15 {
			n = append(n[:15:15], fmt.Sprintf("and %d more", len(n)-15))
		}
		if len(n) == 0 {
			n = []string{"nobody was found"}
		}
		fmt.Fprintf(w, "  Who can reach it: %s\n\n", strings.Join(n, ", "))
	}
	if len(l) == 0 && len(off) == 0 {
		fmt.Fprintln(w, "No personal data and no secrets were found.")
	} else if len(l) == 0 {
		fmt.Fprintln(w, "No personal data and no secrets were found in what could be searched.")
	}
	for _, a := range off {
		if a.Why != "" {
			fmt.Fprintf(w, "Not searched completely: %s %s: %s.\n", a.Provider.Label(), a.Name, a.Why)
			continue
		}
		fmt.Fprintf(w, "Not searched: %s %s. Connect it again with --samples to turn the search on.\n", a.Provider.Label(), a.Name)
	}
}

func newAccountsProveCmd(app *App) *cobra.Command {
	var prod bool
	cmd := &cobra.Command{
		Use:   "prove <finding>",
		Short: "Try from outside whether a mistake is really open",
		Long: `Tries a finding about public storage or an open port the way a stranger would: it opens the public list of
files without signing in, or opens a connection to the port and closes it again. Nothing is changed and no
content is kept. When it works, the finding becomes Confirmed with a signed proof.

It needs an account that you proved to own, for example with kestiro assets add aws:123456789012 and then
kestiro assets verify aws:123456789012.`,
		Example: `  kestiro accounts prove KST-12
  kestiro accounts prove KST-12 --i-own-this-production-system`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if app.Offline {
				return core.Usage("this opens a connection, so it cannot run with --offline")
			}
			e, err := openPosture(ctx, app)
			if err != nil {
				return err
			}
			a, f, err := acctFinding(ctx, app, e, args[0])
			if err != nil {
				return err
			}
			db, err := app.DB(ctx)
			if err != nil {
				return err
			}
			run, end, on, err := vfyStopWithAgents(ctx, app)
			if err != nil {
				return err
			}
			defer end()
			if on != nil {
				return vfyAgentsStopped(on, "kestiro accounts prove")
			}
			var opts []assets.Option
			if prod {
				opts = append(opts, assets.WithProductionConfirmed())
			}
			o, err := e.Prove(run, a.ID, f.ID, posture.Scoped(db, opts...))
			if err != nil {
				if errors.Is(context.Cause(run), verify.ErrAgentsStopped) {
					return core.Refused("Stop agents ended this test")
				}
				return posture.Problem(err)
			}
			return app.Print(o, func(w io.Writer) {
				fmt.Fprintln(w, o.Message)
				for _, t := range o.Tried {
					fmt.Fprintf(w, "  %s: %s\n", t.Address, t.Result)
				}
			})
		},
	}
	cmd.Flags().BoolVar(&prod, "i-own-this-production-system", false, "confirm you own this production system")
	return cmd
}

// acctFinding finds a finding of a connected account by its number. Numbers
// count per project, so --project chooses when there are more.
func acctFinding(ctx context.Context, app *App, e *posture.Engine, ref string) (posture.Account, *findings.Finding, error) {
	ps, err := e.Findings.Projects(ctx)
	if err != nil {
		return posture.Account{}, nil, err
	}
	var hits []*findings.Finding
	var of []posture.Account
	for _, p := range ps {
		if app.ProjectDir != "" && !sameFolder(p.Root, app.Project()) {
			continue
		}
		f, err := e.Findings.Get(ctx, p.ID, ref)
		if err != nil {
			continue // not in this project
		}
		a, ok, err := e.OfFinding(ctx, f)
		if err != nil {
			return posture.Account{}, nil, err
		}
		if ok {
			hits, of = append(hits, f), append(of, a)
		}
	}
	switch len(hits) {
	case 0:
		return posture.Account{}, nil, core.Usage("%s is not a finding of a connected account; see kestiro accounts show ACCOUNT", ref)
	case 1:
		return of[0], hits[0], nil
	}
	return posture.Account{}, nil, core.Usage("%s exists in more than one project; name the folder with --project", ref)
}

func sameFolder(a, b string) bool {
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

// cloudAccountProof says how a registered cloud account is proven.
func cloudAccountProof(a assets.Asset) string {
	kind, ref, _ := strings.Cut(a.Value, ":")
	p, ok := posture.ParseProvider(kind)
	if !ok {
		return "This kind of account cannot be proven."
	}
	s := posture.SetupFor(posture.SetupInput{Provider: p, Ref: ref, Token: a.Token})
	return "Connect the account with read-only access; kestiro accounts setup " + kind + " --account " + ref + " shows how. " + s.Prove + " Then run kestiro assets verify " + a.Value + "."
}
