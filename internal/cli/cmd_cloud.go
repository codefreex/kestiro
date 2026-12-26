// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

// Seams replaced by tests.
var (
	// cloudSecrets opens where the Cloud session and machine credential are
	// kept: the system keychain or the encrypted key file, never plain text.
	cloudSecrets = func(ctx context.Context, app *App) (cloudclient.SecretStore, error) {
		cfg, err := loadUserConfig(app)
		if err != nil {
			return nil, err
		}
		ks, err := openKeyStore(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return cloudclient.KeyStore(ks), nil
	}
	cloudSleep       cloudclient.Sleeper = cloudclient.RealSleep
	cloudOpenBrowser                     = openInBrowser
	cloudHostname                        = os.Hostname
)

// newCloudCmd builds `kestiro cloud` (ACC-009): sign in, choose an
// organization, link this machine's Guard and check the connection.
func newCloudCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cloud",
		Short: "Connect this machine to Kestiro Cloud",
		Long: `Connect this machine to Kestiro Cloud.

Sign in with your browser, choose an organization, then link this machine so Guard
receives "Stop agents" commands, signed policies and approval answers from your team.
Scan results can be sent with: kestiro scan --upload

Your session and the machine credential are kept in the system keychain (or the
encrypted key file), never in plain text.

Environment: KESTIRO_SERVER (Cloud address), KESTIRO_TOKEN (an API token to use
instead of signing in), KESTIRO_ORG (the short name or id of your organization).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newCloudLoginCmd(app), newCloudLogoutCmd(app), newCloudWhoamiCmd(app), newCloudOrgCmd(app),
		newCloudLinkCmd(app), newCloudUnlinkCmd(app), newCloudStatusCmd(app), newCloudSyncCmd(app), newCloudFollowCmd(app),
		newCloudSettingsCmd(app), newCloudPhonesCmd(app))
	return cmd
}

// cloudEnv bundles what every cloud command needs.
type cloudEnv struct {
	home    string
	profile *cloudclient.Profile
	secrets cloudclient.SecretStore
}

func openCloud(ctx context.Context, app *App) (*cloudEnv, error) {
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	p, err := cloudclient.LoadProfile(home)
	if err != nil {
		return nil, err
	}
	sec, err := cloudSecrets(ctx, app)
	if err != nil {
		return nil, err
	}
	return &cloudEnv{home: home, profile: p, secrets: sec}, nil
}

// cloudErr turns server answers into exit codes: things the person must fix
// (sign in, permissions, plan, input) are usage errors (2).
func cloudErr(err error) error {
	var ae *cloudclient.APIError
	if !errors.As(err, &ae) {
		return err
	}
	switch ae.Status {
	case http.StatusUnauthorized:
		if ae.Code == "invalid_token" || ae.Code == "unauthorized" {
			return core.Usage("your Kestiro Cloud session is not valid any more. Run: kestiro cloud login")
		}
		return core.Usage("%s", ae.Error())
	case http.StatusForbidden, http.StatusNotFound, http.StatusPaymentRequired, http.StatusConflict, http.StatusUnprocessableEntity:
		return core.Usage("%s", ae.Error())
	}
	return err
}

func openInBrowser(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("not a web address")
	}
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", u.String())
	case "darwin":
		c = exec.Command("open", u.String())
	default:
		c = exec.Command("xdg-open", u.String())
	}
	return c.Start()
}

// ------------------------------------------------------------------ login

func newCloudLoginCmd(app *App) *cobra.Command {
	var server, orgRef string
	var open bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in to Kestiro Cloud with your browser",
		Long: `Sign in to Kestiro Cloud. Kestiro shows a short code and a web address; open it in a
browser where you are signed in, check that the code matches and approve. Nothing is typed
into this terminal.`,
		Example: `  kestiro cloud login
  kestiro cloud login --open
  kestiro cloud login --server https://kestiro.example.com --org acme`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if app.Offline {
				return core.Refused("--offline is set, so Kestiro will not contact Kestiro Cloud")
			}
			ce, err := openCloud(ctx, app)
			if err != nil {
				return err
			}
			srv := cloudclient.ServerFor(server, ce.profile, nil)
			c, err := cloudclient.New(srv)
			if err != nil {
				return err
			}
			dc, err := c.StartDeviceLogin(ctx)
			if err != nil {
				return cloudErr(err)
			}
			link := dc.VerificationURIComplete
			if link == "" {
				link = dc.VerificationURI
			}
			fmt.Fprintf(app.Err, "To sign in, open %s\nand check that it shows the code %s.\n", link, dc.UserCode)
			if open {
				if err := cloudOpenBrowser(link); err != nil {
					fmt.Fprintln(app.Err, "Could not open a browser; open the address yourself.")
				}
			}
			fmt.Fprintln(app.Err, "Waiting for you to approve the sign-in...")
			tok, err := c.PollDeviceToken(ctx, dc, cloudSleep)
			if err != nil {
				if errors.Is(err, cloudclient.ErrDeviceDenied) || errors.Is(err, cloudclient.ErrDeviceExpired) {
					return core.Usage("%v", err)
				}
				return cloudErr(err)
			}
			if err := ce.secrets.Set(cloudclient.SecretSession, tok.AccessToken); err != nil {
				return fmt.Errorf("keep the session safely: %w", err)
			}
			c.Token = tok.AccessToken
			now := time.Now().UTC()
			p := ce.profile
			if p.Server != "" && p.Server != srv {
				p.ClearPerson()
			}
			p.Server, p.UserID, p.Email, p.SignedIn = srv, tok.User.ID, tok.User.Email, &now
			orgs, err := c.Orgs(ctx)
			if err != nil {
				return cloudErr(err)
			}
			chosen, err := pickOrg(orgs, orgRef, p.OrgID)
			if err != nil {
				return err
			}
			if chosen != nil {
				if !chosen.Current {
					if err := c.SwitchOrg(ctx, chosen.ID); err != nil {
						return cloudErr(err)
					}
				}
				setProfileOrg(p, chosen)
			}
			if err := p.Save(ce.home); err != nil {
				return err
			}
			out := map[string]any{"server": srv, "user": tok.User, "organization": chosen, "organizations": len(orgs)}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Signed in as %s.\n", tok.User.Email)
				switch {
				case chosen != nil:
					fmt.Fprintf(w, "Organization: %s (%s).\n", chosen.Name, chosen.RoleLabel)
				case len(orgs) == 0:
					fmt.Fprintln(w, "You are not in an organization yet. Create one in the Kestiro Cloud console.")
				default:
					fmt.Fprintln(w, "Choose an organization with: kestiro cloud org use <name>")
				}
			})
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "Kestiro Cloud address (default: KESTIRO_SERVER, the saved address, or "+cloudclient.DefaultServer+")")
	cmd.Flags().StringVar(&orgRef, "org", "", "organization to use after signing in (name, short name or id)")
	cmd.Flags().BoolVar(&open, "open", false, "open the sign-in page in your browser")
	return cmd
}

func setProfileOrg(p *cloudclient.Profile, o *cloudclient.Org) {
	p.OrgID, p.OrgName, p.OrgSlug, p.OrgRole = o.ID, o.Name, o.Slug, o.RoleLabel
}

// pickOrg chooses an organization: the one named, else the saved one,
// else the session's current one, else the only one.
func pickOrg(orgs []cloudclient.Org, ref, saved string) (*cloudclient.Org, error) {
	if ref != "" {
		return matchOrg(orgs, ref)
	}
	for i := range orgs {
		if orgs[i].ID == saved && saved != "" {
			return &orgs[i], nil
		}
	}
	for i := range orgs {
		if orgs[i].Current {
			return &orgs[i], nil
		}
	}
	if len(orgs) == 1 {
		return &orgs[0], nil
	}
	return nil, nil
}

func matchOrg(orgs []cloudclient.Org, ref string) (*cloudclient.Org, error) {
	return cloudclient.MatchOrg(orgs, ref)
}

// ----------------------------------------------------------------- logout

func newCloudLogoutCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Sign out of Kestiro Cloud on this machine",
		Long:  "Sign out: the session ends on the server and is removed from this machine. A linked machine stays linked; Guard keeps receiving stops.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			ce, err := openCloud(ctx, app)
			if err != nil {
				return err
			}
			tok, err := ce.secrets.Get(cloudclient.SecretSession)
			ended := false
			if err == nil && tok != "" && !app.Offline {
				if c, cerr := cloudclient.New(cloudclient.ServerFor("", ce.profile, nil)); cerr == nil {
					c.Token = tok
					lerr := c.Logout(ctx)
					ended = lerr == nil || cloudclient.StatusOf(lerr) == http.StatusUnauthorized
				}
			}
			if err := ce.secrets.Delete(cloudclient.SecretSession); err != nil && !errors.Is(err, cloudclient.ErrNoSecret) {
				return fmt.Errorf("remove the stored session: %w", err)
			}
			ce.profile.ClearPerson()
			if err := ce.profile.Save(ce.home); err != nil {
				return err
			}
			return app.Print(map[string]any{"signed_out": true, "session_ended_on_server": ended}, func(w io.Writer) {
				fmt.Fprintln(w, "Signed out of Kestiro Cloud.")
				switch {
				case ended || tok == "":
				case app.Offline:
					fmt.Fprintln(w, "Kestiro Cloud was not contacted (--offline); the session was removed from this machine. End it in the console under Sessions.")
				default:
					fmt.Fprintln(w, "The server could not be reached; the session was removed from this machine. You can also end it in the console under Sessions.")
				}
			})
		},
	}
}

// ----------------------------------------------------------------- whoami

func newCloudWhoamiCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show who is signed in and which organization is used",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if app.Offline {
				return core.Refused("--offline is set, so Kestiro will not contact Kestiro Cloud")
			}
			ce, err := openCloud(ctx, app)
			if err != nil {
				return err
			}
			srv := cloudclient.ServerFor("", ce.profile, nil)
			c, err := cloudclient.PersonClient(ctx, srv, ce.secrets, nil)
			if err != nil {
				return err
			}
			out := map[string]any{"server": srv}
			var email, orgLine string
			if strings.HasPrefix(c.Token, "kst_") {
				out["auth"] = "api_token"
				email = "an API token (KESTIRO_TOKEN)"
				if org, err := c.Organization(ctx, ce.profile, nil); err == nil {
					out["org_id"] = org
					orgLine = org
				}
			} else {
				s, err := c.Session(ctx)
				if err != nil {
					return cloudErr(err)
				}
				orgs, err := c.Orgs(ctx)
				if err != nil {
					return cloudErr(err)
				}
				out["auth"], out["user"] = "session", s.User
				email = s.User.Email
				if o, _ := pickOrg(orgs, "", ce.profile.OrgID); o != nil {
					out["organization"] = o
					orgLine = o.Name + " (" + o.RoleLabel + ")"
				}
			}
			if ce.profile.MachineID != "" {
				out["machine"] = map[string]string{"id": ce.profile.MachineID, "name": ce.profile.MachineName, "organization": ce.profile.MachineOrg}
			}
			return app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Signed in to %s as %s.\n", srv, email)
				if orgLine != "" {
					fmt.Fprintf(w, "Organization: %s\n", orgLine)
				} else {
					fmt.Fprintln(w, "No organization chosen. Run: kestiro cloud org use <name>")
				}
				if ce.profile.MachineID != "" {
					fmt.Fprintf(w, "This machine is linked as %s.\n", ce.profile.MachineName)
				}
			})
		},
	}
}

// -------------------------------------------------------------------- org

func newCloudOrgCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "org",
		Short: "List your organizations or choose which one to use",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List your organizations",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			ce, c, err := cloudPerson(ctx, app)
			if err != nil {
				return err
			}
			orgs, err := c.Orgs(ctx)
			if err != nil {
				return cloudErr(err)
			}
			return app.Print(map[string]any{"organizations": orgs}, func(w io.Writer) {
				if len(orgs) == 0 {
					fmt.Fprintln(w, "You are not a member of any organization.")
					return
				}
				for _, o := range orgs {
					mark := " "
					if o.ID == ce.profile.OrgID {
						mark = "*"
					}
					fmt.Fprintf(w, "%s %-30s %-24s %s\n", mark, o.Name, o.Slug, o.RoleLabel)
				}
			})
		},
	}
	use := &cobra.Command{
		Use:     "use <organization>",
		Short:   "Choose the organization this machine uses",
		Example: "  kestiro cloud org use acme",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			ce, c, err := cloudPerson(ctx, app)
			if err != nil {
				return err
			}
			orgs, err := c.Orgs(ctx)
			if err != nil {
				return cloudErr(err)
			}
			o, err := matchOrg(orgs, args[0])
			if err != nil {
				return err
			}
			if !strings.HasPrefix(c.Token, "kst_") {
				if err := c.SwitchOrg(ctx, o.ID); err != nil {
					return cloudErr(err)
				}
			}
			setProfileOrg(ce.profile, o)
			if err := ce.profile.Save(ce.home); err != nil {
				return err
			}
			return app.Print(o, func(w io.Writer) { fmt.Fprintf(w, "Now using %s (%s).\n", o.Name, o.RoleLabel) })
		},
	}
	cmd.AddCommand(list, use)
	return cmd
}

func cloudPerson(ctx context.Context, app *App) (*cloudEnv, *cloudclient.Client, error) {
	if app.Offline {
		return nil, nil, core.Refused("--offline is set, so Kestiro will not contact Kestiro Cloud")
	}
	ce, err := openCloud(ctx, app)
	if err != nil {
		return nil, nil, err
	}
	c, err := cloudclient.PersonClient(ctx, cloudclient.ServerFor("", ce.profile, nil), ce.secrets, nil)
	if err != nil {
		return nil, nil, err
	}
	return ce, c, nil
}

// ------------------------------------------------------------------- link

func newCloudLinkCmd(app *App) *cobra.Command {
	var token, name, team, server string
	var force bool
	cmd := &cobra.Command{
		Use:   "link",
		Short: "Link this machine's Guard to your organization",
		Long: `Link this machine to your organization in Kestiro Cloud. Guard on this machine then
receives "Stop agents" commands within a second, your organization's signed policies and
answers to approval requests, and can send its session history.

Signed in, Kestiro makes a one-time enrollment token for you. On servers and in CI, create
an enrollment token in the console (it lasts 15 minutes) and pass it with --token; no
sign-in is needed then.`,
		Example: `  kestiro cloud link
  kestiro cloud link --name build-runner-3 --team payments
  kestiro cloud link --token ket_live_...`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if app.Offline {
				return core.Refused("--offline is set, so Kestiro will not contact Kestiro Cloud")
			}
			ce, err := openCloud(ctx, app)
			if err != nil {
				return err
			}
			if ce.profile.MachineID != "" && !force {
				if _, err := ce.secrets.Get(cloudclient.SecretMachine); err == nil {
					return core.Usage("this machine is already linked as %s to %s. Use --force to link it again", ce.profile.MachineName, ce.profile.MachineOrg)
				}
			}
			srv := cloudclient.ServerFor(server, ce.profile, nil)
			if name == "" {
				if h, err := cloudHostname(); err == nil {
					name = h
				}
			}
			if strings.TrimSpace(name) == "" {
				return core.Usage("give this machine a name with --name")
			}
			c, err := cloudclient.New(srv)
			if err != nil {
				return err
			}
			if token == "" {
				pc, err := cloudclient.PersonClient(ctx, srv, ce.secrets, nil)
				if err != nil {
					return core.Usage("sign in first (kestiro cloud login) or pass an enrollment token with --token")
				}
				org, err := pc.Organization(ctx, ce.profile, nil)
				if err != nil {
					return cloudErr(err)
				}
				t, err := pc.CreateEnrollmentToken(ctx, org, name, team)
				if err != nil {
					return cloudErr(err)
				}
				token = t.Token
			}
			host, _ := cloudHostname()
			res, err := c.Enroll(ctx, cloudclient.EnrollRequest{Token: token, Name: name, Hostname: host, OS: runtime.GOOS + "/" + runtime.GOARCH,
				Version: core.Version, Team: team})
			if err != nil {
				return cloudErr(err)
			}
			if err := ce.secrets.Set(cloudclient.SecretMachine, res.Credential); err != nil {
				return fmt.Errorf("keep the machine credential safely: %w", err)
			}
			now := time.Now().UTC()
			p := ce.profile
			p.Server = srv
			p.MachineID, p.MachineName, p.MachineOrgID, p.MachineOrg, p.LinkedAt, p.SigningKey = res.Component.ID, res.Component.Name, res.OrgID, res.OrgName, &now, res.SigningKey
			if err := p.Save(ce.home); err != nil {
				return err
			}
			out := map[string]any{"machine": res.Component, "org_id": res.OrgID, "org_name": res.OrgName, "policy_signing_key": res.SigningKey}
			follow := finishCloudLink(ctx, app, res.Component.Team, ce.home)
			out["following"] = follow.Following
			return app.Print(out, func(w io.Writer) {
				defer follow.print(w)
				fmt.Fprintf(w, "Linked this machine as %s to %s.\n", res.Component.Name, res.OrgName)
				if t := res.Component.Team; t != "" {
					fmt.Fprintf(w, "It belongs to the team %s. Stopping that team stops every agent on this machine.\n", t)
				}
				fmt.Fprintln(w, "Guard will now receive \"Stop agents\" commands, signed policies and approval answers from Kestiro Cloud.")
				if res.SigningKey != nil {
					fmt.Fprintf(w, "Policies are trusted only when signed by your organization's key %s.\n", shortKeyID(res.SigningKey.KeyID))
				}
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&token, "token", "", "enrollment token from the console (no sign-in needed)")
	f.StringVar(&name, "name", "", "name for this machine (default: its host name)")
	f.StringVar(&team, "team", "", "team this machine belongs to (team stops and team policies apply)")
	f.StringVar(&server, "server", "", "Kestiro Cloud address")
	f.BoolVar(&force, "force", false, "link again even if this machine is already linked")
	return cmd
}

func shortKeyID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// ----------------------------------------------------------------- status

func newCloudStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Check the connection to Kestiro Cloud and any stopped agents",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			ce, err := openCloud(ctx, app)
			if err != nil {
				return err
			}
			srv := cloudclient.ServerFor("", ce.profile, nil)
			type machineStatus struct {
				ID        string                  `json:"id"`
				Name      string                  `json:"name"`
				Org       string                  `json:"organization"`
				Team      string                  `json:"team,omitempty"`
				Connected bool                    `json:"connected"`
				Problem   string                  `json:"problem,omitempty"`
				Stops     []cloudclient.KillEntry `json:"stops"`
				Policies  []cloudclient.PolicyRef `json:"policies"`
				Key       *cloudclient.SigningKey `json:"policy_signing_key,omitempty"`
				KeyNote   string                  `json:"policy_key_note,omitempty"`
				cloudLocalStatus
			}
			out := struct {
				Server   string         `json:"server"`
				SignedIn bool           `json:"signed_in"`
				Email    string         `json:"email,omitempty"`
				Org      string         `json:"organization,omitempty"`
				Machine  *machineStatus `json:"machine,omitempty"`
			}{Server: srv, Email: ce.profile.Email, Org: ce.profile.OrgName}
			if _, err := ce.secrets.Get(cloudclient.SecretSession); err == nil || os.Getenv(cloudclient.EnvToken) != "" {
				out.SignedIn = true
			}
			if ce.profile.MachineID != "" {
				ms := &machineStatus{ID: ce.profile.MachineID, Name: ce.profile.MachineName, Org: ce.profile.MachineOrg, Stops: []cloudclient.KillEntry{}, Policies: []cloudclient.PolicyRef{}}
				out.Machine = ms
				cred, err := ce.secrets.Get(cloudclient.SecretMachine)
				switch {
				case err != nil:
					ms.Problem = "The machine credential is missing from this computer. Run: kestiro cloud link --force"
				case app.Offline:
					ms.Problem = "Not checked (--offline)."
				default:
					c, err := cloudclient.New(srv)
					if err != nil {
						return err
					}
					c.MachineToken = cred
					st, err := c.Heartbeat(ctx, core.Version)
					switch {
					case cloudclient.IsCode(err, "component_revoked"):
						ms.Problem = "This machine was disconnected from the organization. Run: kestiro cloud link --force"
					case err != nil:
						ms.Problem = err.Error()
					default:
						ms.Connected, ms.Stops, ms.Policies = true, st.Kill, st.Policies
						if st.Team != nil {
							ms.Team = *st.Team
						}
						changed, kerr := ce.profile.FollowPolicyKey(st, time.Now())
						if changed {
							if err := ce.profile.Save(ce.home); err != nil {
								return err
							}
							ms.KeyNote = "This computer now trusts your organization's policy key " + shortKeyID(ce.profile.SigningKey.KeyID) + "."
						} else if kerr != nil {
							ms.KeyNote = capitalise(kerr.Error())
						}
						ms.Key = ce.profile.SigningKey
					}
				}
			}
			if out.Machine != nil {
				out.Machine.cloudLocalStatus = readCloudLocal(ctx, app, ce.home)
			}
			err = app.Print(out, func(w io.Writer) {
				fmt.Fprintf(w, "Kestiro Cloud: %s\n", srv)
				if out.SignedIn {
					who := out.Email
					if who == "" {
						who = "an API token"
					}
					fmt.Fprintf(w, "Signed in as %s", who)
					if out.Org != "" {
						fmt.Fprintf(w, " · organization %s", out.Org)
					}
					fmt.Fprintln(w, ".")
				} else {
					fmt.Fprintln(w, "Not signed in (kestiro cloud login).")
				}
				ms := out.Machine
				if ms == nil {
					fmt.Fprintln(w, "This machine is not linked (kestiro cloud link).")
					return
				}
				if !ms.Connected {
					fmt.Fprintf(w, "Machine %s: not connected. %s\n", ms.Name, ms.Problem)
					return
				}
				fmt.Fprintf(w, "Machine %s: connected to %s, %d signed polic%s.\n", ms.Name, ms.Org, len(ms.Policies), plural(len(ms.Policies), "y", "ies"))
				if ms.Team != "" {
					fmt.Fprintf(w, "Team %s: stopping it stops every agent on this machine.\n", ms.Team)
				}
				ms.cloudLocalStatus.print(w)
				if ms.KeyNote != "" {
					fmt.Fprintln(w, ms.KeyNote)
				}
				if len(ms.Stops) == 0 {
					fmt.Fprintln(w, "No agents are stopped.")
				}
				for _, k := range ms.Stops {
					reason := ""
					if k.Reason != "" {
						reason = ": " + k.Reason
					}
					fmt.Fprintf(w, "STOPPED %s (since %s)%s\n", k.Label, k.ChangedAt.Local().Format("2 Jan 15:04"), reason)
				}
			})
			if err != nil {
				return err
			}
			if out.Machine != nil && !out.Machine.Connected && out.Machine.Problem != "Not checked (--offline)." {
				return &core.ExitError{Code: core.ExitPartial, Err: errors.New("this machine is not connected to Kestiro Cloud")}
			}
			return nil
		},
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// --------------------------------------------------- scan upload support

// cloudUploadScan sends a finished scan to Kestiro Cloud. `kestiro scan
// --upload` calls it after the report is written; complete must be true
// only for a full scan (no --diff, no file list), because findings of the
// scanned kinds that are missing from a complete scan are marked fixed.
func cloudUploadScan(ctx context.Context, app *App, out *scanOutcome, complete bool) (*cloudclient.UploadResult, error) {
	if app.Offline {
		return nil, core.Refused("--offline is set, so the results were not sent to Kestiro Cloud")
	}
	if out == nil || out.Project == nil {
		return nil, core.Usage("there is no scan to send")
	}
	ce, err := openCloud(ctx, app)
	if err != nil {
		return nil, err
	}
	res, err := cloudclient.UploadScan(ctx, cloudclient.UploadOptions{Home: ce.home, Secrets: ce.secrets, Complete: complete, EvidenceKey: vfyLocalPublicKey()},
		out.Project, out.Scan, out.Findings)
	if err != nil {
		return nil, cloudErr(err)
	}
	return res, nil
}

// printCloudUpload is the one-line summary after an upload.
func printCloudUpload(w io.Writer, res *cloudclient.UploadResult) {
	fmt.Fprintf(w, "Sent %d finding%s to Kestiro Cloud: %d new, %d updated, %d reopened, %d fixed. %s\n",
		res.Total, plural(res.Total, "", "s"), res.Created, res.Updated, res.Reopened, res.Resolved, res.URL)
	printCloudProofs(w, res.Proofs)
}
