// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/rotate"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify"
)

// reachOutput is what kestiro reach prints.
type reachOutput struct {
	ID    string        `json:"id"`
	Reach *rotate.Reach `json:"reach,omitempty"`
	Guide *rotate.Guide `json:"guide,omitempty"`
}

// secretGuide is the guide for the kind of credential a finding is about.
func secretGuide(f *findings.Finding) *rotate.Guide {
	for _, t := range scan.SecretTypes() {
		if t.Rule == f.RuleID {
			g := rotate.GuideFor(t.Service, t.What)
			return &g
		}
	}
	g := rotate.GuideFor("", "credential")
	return &g
}

// newReachCmd builds `kestiro reach`.
func newReachCmd(app *App) *cobra.Command {
	var run rotRun
	var last bool
	cmd := &cobra.Command{
		Use:   "reach <finding>",
		Short: "List what a leaked key can open",
		Long: `Asks the service that issued a leaked key what the key can open: accounts, repositories, databases,
payment accounts and permissions. The key is sent only to its own service, and only requests that read
are made; every one of them is listed. Nothing is changed.

The answer is kept with the finding. Show it again with --last, without asking the service.`,
		Example: `  kestiro reach KST-4
  kestiro reach KST-4 --last
  kestiro reach KST-9 --database-host db.example.com`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := vfyOpen(ctx, app)
			if err != nil {
				return err
			}
			f, err := env.st.Get(ctx, env.project.ID, args[0])
			if err != nil {
				return vfyErr(err)
			}
			if scan.Kind(f.Kind) != scan.KindSecrets {
				return core.Usage("%s is not a leaked key; kestiro reach works on findings about leaked keys and passwords", f.ID)
			}
			out := reachOutput{ID: f.ID}
			if last {
				var r rotate.Reach
				ok, err := env.st.Reach(ctx, f.UID, &r)
				if err != nil {
					return err
				}
				if !ok {
					return core.Usage("nobody asked yet what %s opens; run kestiro reach %s", f.ID, f.ID)
				}
				out.Reach = &r
				return app.Print(out, func(w io.Writer) { printReach(w, f, &r) })
			}
			if app.Offline {
				return core.Usage("this asks the service that issued the key, so it cannot run with --offline (kestiro reach %s --last works offline)", f.ID)
			}
			c, err := rotCredential(env.project.Root, f, run)
			if err != nil {
				out.Guide = secretGuide(f)
				_ = app.Print(out, func(w io.Writer) { printGuide(w, out.Guide) })
				return err
			}
			opts, err := rotOptions(run)
			if err != nil {
				return err
			}
			r, err := askReach(ctx, app, env.st, f, c, opts)
			if err != nil {
				return err
			}
			out.Reach = r
			return app.Print(out, func(w io.Writer) { printReach(w, f, r) })
		},
	}
	fl := cmd.Flags()
	fl.BoolVar(&last, "last", false, "show the last answer again; send nothing")
	fl.StringVar(&run.valueFromEnv, "value-from-env", "", "read the leaked value from this environment variable (when it is no longer in the file)")
	fl.StringVar(&run.keyID, "key-id", "", "for AWS with --value-from-env: the access key ID")
	fl.StringVar(&run.dbHost, "database-host", "", "allow a connection to this database server")
	return cmd
}

// askReach asks the service and keeps the answer. Stop agents ends it.
func askReach(ctx context.Context, app *App, st *findings.Store, f *findings.Finding, c rotate.Credential, o rotate.Options) (*rotate.Reach, error) {
	run, end, on, err := vfyStopWithAgents(ctx, app)
	if err != nil {
		return nil, err
	}
	defer end()
	if on != nil {
		return nil, vfyAgentsStopped(on, "the check")
	}
	r, err := rotate.FindReach(run, c, o)
	if err != nil {
		if errors.Is(context.Cause(run), verify.ErrAgentsStopped) {
			return nil, core.Refused("Stop agents ended this check")
		}
		return nil, err
	}
	return r, st.SaveReach(ctx, f.UID, r, fndActor())
}

// uiReachRunner is kestiro reach for the console.
func uiReachRunner(app *App) func(ctx context.Context, root string, f *findings.Finding) (*rotate.Reach, error) {
	return func(ctx context.Context, root string, f *findings.Finding) (*rotate.Reach, error) {
		a := uiJobApp(app, root)
		if a.Offline {
			return nil, core.Refused("Kestiro was started offline, so no service can be asked")
		}
		c, ok := verify.SecretAt(root, f)
		if !ok {
			return nil, core.Refused("The key is no longer in %s at line %d, or Kestiro cannot ask its service about it. The steps to replace it still apply", f.Location.File, f.Location.StartLine)
		}
		if c.Provider == "aws" && c.Value == "" {
			return nil, core.Refused("Only the key ID is in %s, not the secret that belongs to it, so AWS cannot be asked", f.Location.File)
		}
		db, err := a.DB(ctx)
		if err != nil {
			return nil, err
		}
		o, err := rotOptions(rotRun{})
		if err != nil {
			return nil, err
		}
		return askReach(ctx, a, findings.New(db, findings.Options{}), f, c, o)
	}
}

func printReach(w io.Writer, f *findings.Finding, r *rotate.Reach) {
	fmt.Fprintf(w, "%s  %s %s\n", f.ID, r.Kind, r.Credential)
	if !r.Live {
		fmt.Fprintf(w, "%s rejects this key: it opens nothing any more.\n", r.Provider)
		return
	}
	fmt.Fprintf(w, "The key works. %s.\n", strings.TrimSuffix(r.Summary, "."))
	if r.Account != "" {
		fmt.Fprintf(w, "Account: %s\n", r.Account)
	}
	if r.Data != "" {
		fmt.Fprintf(w, "At stake: %s\n", r.Data)
	}
	if len(r.Access) > 0 {
		fmt.Fprintln(w, "\nIt opens:")
		for _, a := range r.Access {
			level := ""
			if a.Level != "" {
				level = " (" + a.Level + ")"
			}
			fmt.Fprintf(w, "  %-16s %s%s\n", a.Kind, a.Name, level)
		}
		if r.Total > len(r.Access) {
			fmt.Fprintf(w, "  and %d more\n", r.Total-len(r.Access))
		}
	}
	for _, l := range r.Limits {
		fmt.Fprintln(w, "Not looked up: "+l)
	}
	fmt.Fprintf(w, "\nKestiro made %s, all of them only reading.\nReplace the key: kestiro rotate %s --dry-run\n", fndCount(len(r.Calls), "request"), f.ID)
}

func printGuide(w io.Writer, g *rotate.Guide) {
	name := strings.TrimSpace(g.Service + " " + g.What)
	fmt.Fprintf(w, "How to replace this %s:\n", name)
	for i, s := range g.Steps {
		fmt.Fprintf(w, "  %d. %s\n", i+1, s)
	}
	if g.Page != "" {
		fmt.Fprintf(w, "Page: %s\n", g.Page)
	}
}

// rotOptions are the settings of a rotation or a look at what a key opens:
// administrator keys from the environment, and the database server the person
// named.
func rotOptions(run rotRun) (rotate.Options, error) {
	opts := vfyRotateOptions()
	if run.awsAdmin {
		id, sec := strings.TrimSpace(os.Getenv("AWS_ACCESS_KEY_ID")), strings.TrimSpace(os.Getenv("AWS_SECRET_ACCESS_KEY"))
		if id == "" || sec == "" {
			return opts, core.Usage("--aws-admin-from-env needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
		}
		opts.AWSActor = &rotate.Credential{Provider: "aws", ID: id, Value: sec}
	}
	for name, vars := range map[string][2]string{"openai": {"OPENAI_ADMIN_KEY", "OPENAI_PROJECT_ID"}, "anthropic": {"ANTHROPIC_ADMIN_KEY", ""}} {
		if v := strings.TrimSpace(os.Getenv(vars[0])); v != "" {
			if opts.Admin == nil {
				opts.Admin = map[string]*rotate.Credential{}
			}
			opts.Admin[name] = &rotate.Credential{Provider: name, Value: v, Owner: strings.TrimSpace(os.Getenv(vars[1]))}
		}
	}
	if run.dbHost != "" {
		opts.AllowHost = func(h string) bool { return strings.EqualFold(h, run.dbHost) }
	}
	return opts, nil
}

// keyMark ties an approval to one exact key without showing any of it. A
// database password may be short enough to guess from a hash, so there the
// user and the server have to do.
func keyMark(c rotate.Credential) string {
	if c.Provider == "database" {
		return ""
	}
	h := sha256.Sum256([]byte(c.Value))
	return hex.EncodeToString(h[:])
}
