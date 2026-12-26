// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/admission"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// newAdmissionCmd builds `kestiro admission`.
func newAdmissionCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admission",
		Short: "Check what goes into a Kubernetes cluster before it runs",
		Long: `Check what goes into a Kubernetes cluster before it runs: safe settings, signed
images, images without flaws that attackers use right now, and who may deploy
where.

Try it on files or on a running cluster first; that changes nothing. Then
install the controller in the cluster with its Helm chart. It only watches at
first. Turn on blocking for one namespace after the other when the report is
empty.

  helm install kestiro-admission deploy/helm/kestiro-admission --namespace kestiro-admission --create-namespace`,
		Example: `  kestiro admission policy > policy.yaml
  kestiro admission check deployment.yaml --policy policy.yaml
  kestiro admission check --running
  kestiro admission report`,
	}
	cmd.AddCommand(newAdmissionCheckCmd(app), newAdmissionPolicyCmd(app), newAdmissionReportCmd(app), newAdmissionBlockCmd(app), newAdmissionServeCmd(app))
	return cmd
}

type admissionFlags struct {
	policy, logins, trust string
	plain                 []string
}

func (f *admissionFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.policy, "policy", "", "policy file (default: the one that kestiro admission policy prints)")
	cmd.Flags().StringVar(&f.logins, "registry-logins", "", "Docker config.json with the sign-ins for private registries")
	cmd.Flags().StringSliceVar(&f.plain, "plain-registry", nil, "registry, with its port, that is asked without encryption (only for tests and closed networks)")
	cmd.Flags().StringVar(&f.trust, "trust", "", "Sigstore trust file for signatures without a key (default: the public Sigstore service)")
}

func (f *admissionFlags) controller() (*admission.Controller, error) {
	p, err := admission.Parse(admission.DefaultPolicy())
	if f.policy != "" {
		p, err = admission.Load(f.policy)
	}
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	t, err := admission.LoadTrustRoot(f.trust)
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	if f.logins != "" {
		if _, err := os.Stat(f.logins); err != nil {
			return nil, core.Usage("--registry-logins: %v", err)
		}
	}
	c := &admission.Controller{Trust: t, Registry: &admission.Registry{Plain: f.plain, Logins: f.logins}}
	c.SetPolicy(p)
	return c, nil
}

type admissionChecked struct {
	Checked int `json:"checked"`
	// NoPod counts objects such as services that hold no pod.
	NoPod     int                  `json:"without_pod"`
	Blocked   int                  `json:"would_block"`
	Images    string               `json:"images"` // checked or not checked
	Workloads []admission.Decision `json:"workloads"`
}

func newAdmissionCheckCmd(app *App) *cobra.Command {
	var f admissionFlags
	var running, noImages bool
	var namespace, cluster string
	cmd := &cobra.Command{
		Use:   "check [file...]",
		Short: "Say what the controller would block, for files or for a running cluster",
		Long: `Say what the controller would block. Give Kubernetes files (- for the standard
input), or --running to look at everything that runs in the cluster of your
kubectl now. Nothing is changed.

Images are looked up in their registries, and what is installed in them is
compared with the public list of flaws that attackers use. That can take a
minute for each image. --no-images leaves it out, and so does --offline.

Exit code 1 means that something would be blocked.`,
		Example: `  kestiro admission check k8s/*.yaml
  helm template shop ./chart | kestiro admission check - --policy policy.yaml
  kestiro admission check --running --no-images`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if running == (len(args) > 0) {
				return core.Usage("give files to check, or --running for the cluster")
			}
			c, err := f.controller()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			out := admissionChecked{Images: "checked", Workloads: []admission.Decision{}}
			if noImages || app.Offline {
				c.Registry, out.Images = nil, "not checked"
			} else {
				dir, err := os.MkdirTemp("", "kestiro-admission-")
				if err != nil {
					return err
				}
				defer os.RemoveAll(dir)
				c.Exploited = admission.NewExploited(c.Registry, dir)
			}
			var objects []admission.Object
			read := func(name string, r io.Reader) error {
				o, n, err := admission.Objects(r)
				if err != nil {
					return core.Usage("%s: %v", name, err)
				}
				objects, out.NoPod = append(objects, o...), out.NoPod+n
				return nil
			}
			if running {
				a := []string{"get", "pods,deployments.apps,statefulsets.apps,daemonsets.apps,replicasets.apps,jobs.batch,cronjobs.batch,replicationcontrollers", "--all-namespaces", "-o", "json"}
				if cluster != "" {
					a = append(a, "--context", cluster)
				}
				b, err := admissionKubectl(cmd, a...)
				if err != nil {
					return err
				}
				if err := read("kubectl", bytes.NewReader(b)); err != nil {
					return err
				}
			}
			for _, a := range args {
				if a == "-" {
					if err := read("the standard input", cmd.InOrStdin()); err != nil {
						return err
					}
					continue
				}
				h, err := os.Open(a)
				if err != nil {
					return core.Usage("%v", err)
				}
				err = read(a, h)
				h.Close()
				if err != nil {
					return err
				}
			}
			for i, o := range objects {
				if c.Exploited != nil {
					app.Infof("[%d/%d] %s %s", i+1, len(objects), o.Kind, o.Name)
				}
				d, err := c.CheckNow(ctx, o.Kind, namespace, o.JSON)
				if err != nil {
					return core.Usage("%s %s: %v", o.Kind, o.Name, err)
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				out.Checked++
				if d.Result == admission.Blocked {
					out.Blocked++
				}
				out.Workloads = append(out.Workloads, d)
			}
			err = app.Print(out, func(w io.Writer) {
				for _, d := range out.Workloads {
					if len(d.Problems) == 0 {
						continue
					}
					fmt.Fprintf(w, "%s %s in %s\n", d.Kind, d.Name, d.Namespace)
					for _, p := range d.Problems {
						fmt.Fprintf(w, "  %-6s %s  (%s)\n", p.Action, p.Text, p.Rule)
					}
				}
				if out.Images != "checked" {
					fmt.Fprintln(w, "Images were not looked up, so signatures and known flaws were not checked.")
				}
				switch {
				case out.Checked == 0:
					fmt.Fprintln(w, "There is no workload to check.")
				case out.Blocked == 0:
					fmt.Fprintf(w, "%d workloads checked. None of them would be blocked.\n", out.Checked)
				default:
					fmt.Fprintf(w, "%d workloads checked. %d would be blocked.\n", out.Checked, out.Blocked)
				}
			})
			if err == nil && out.Blocked > 0 {
				return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("%d of %d workloads would be blocked", out.Blocked, out.Checked)}
			}
			return err
		},
	}
	f.add(cmd)
	cmd.Flags().BoolVar(&running, "running", false, "check everything that runs in the cluster now")
	cmd.Flags().StringVar(&cluster, "context", "", "cluster of kubectl to use with --running")
	cmd.Flags().StringVar(&namespace, "namespace", "default", "namespace for files that name none")
	cmd.Flags().BoolVar(&noImages, "no-images", false, "do not look up images")
	return cmd
}

func admissionKubectl(cmd *cobra.Command, args ...string) ([]byte, error) {
	c := exec.CommandContext(cmd.Context(), "kubectl", args...)
	var out, errs bytes.Buffer
	c.Stdout, c.Stderr = &out, &errs
	if err := c.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, core.Usage("kubectl is not installed; it is needed to talk to the cluster")
		}
		return nil, fmt.Errorf("kubectl: %s", infraTail(errs.String(), 400))
	}
	return out.Bytes(), nil
}

type admissionPolicyOK struct {
	File string `json:"file"`
	OK   bool   `json:"ok"`
	Mode string `json:"mode"`
}

func newAdmissionPolicyCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "policy [file]",
		Short: "Print the policy to start with, or check your own policy file",
		Example: `  kestiro admission policy > policy.yaml
  kestiro admission policy policy.yaml`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return app.Print(map[string]string{"policy": string(admission.DefaultPolicy())}, func(w io.Writer) { _, _ = w.Write(admission.DefaultPolicy()) })
			}
			p, err := admission.Load(args[0])
			if err != nil {
				return core.Usage("%v", err)
			}
			return app.Print(admissionPolicyOK{args[0], true, p.Mode}, func(w io.Writer) {
				fmt.Fprintf(w, "%s is in order. Namespaces without their own entry are in the mode %s.\n", args[0], p.Mode)
			})
		},
	}
}

type admissionReport struct {
	Requests int               `json:"requests"`
	Since    string            `json:"since,omitempty"`
	Entries  []admission.Entry `json:"entries"`
}

func newAdmissionReportCmd(app *App) *cobra.Command {
	var namespace, release, cluster, file string
	var since time.Duration
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Show what the controller in the cluster blocked, or would have blocked",
		Long: `Show what the controller in the cluster blocked, or would have blocked while it
only watches. The report comes from the logs of the controller, so it reaches
back as far as the cluster keeps them.`,
		Example: `  kestiro admission report
  kestiro admission report --since 24h --json
  kestiro admission report --file controller.log`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var b []byte
			var err error
			out := admissionReport{Entries: []admission.Entry{}}
			if file != "" {
				if b, err = os.ReadFile(file); err != nil {
					return core.Usage("%v", err)
				}
			} else {
				out.Since = since.String()
				a := []string{"logs", "--namespace", namespace, "--selector", "app.kubernetes.io/name=kestiro-admission,app.kubernetes.io/instance=" + release, "--tail=-1", "--max-log-requests=20", "--since=" + since.String()}
				if cluster != "" {
					a = append(a, "--context", cluster)
				}
				if b, err = admissionKubectl(cmd, a...); err != nil {
					return err
				}
				if len(b) == 0 {
					return core.Usage("there is no Kestiro controller named %s in the namespace %s", release, namespace)
				}
			}
			ds, err := admission.ReadLog(bytes.NewReader(b))
			if err != nil {
				return err
			}
			out.Requests = len(ds)
			out.Entries = append(out.Entries, admission.Summarize(ds)...)
			return app.Print(out, func(w io.Writer) {
				if len(out.Entries) == 0 {
					fmt.Fprintln(w, "Nothing that came into the cluster broke a rule.")
					return
				}
				tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
				fmt.Fprintln(tw, "NAMESPACE\tWORKLOAD\tRESULT\tTIMES\tLAST\tWHAT")
				for _, e := range out.Entries {
					r := "warning"
					if e.Blocked {
						r = "blocked"
					} else if e.Action == admission.Block {
						r = "would block"
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", e.Namespace, e.Name, r, e.Times, e.Last.Local().Format("2 Jan 15:04"), fndTrunc(e.Text, 110))
				}
				tw.Flush()
			})
		},
	}
	cmd.Flags().StringVar(&namespace, "namespace", "kestiro-admission", "namespace of the controller")
	cmd.Flags().StringVar(&release, "release", "kestiro-admission", "name that you gave to helm install")
	cmd.Flags().StringVar(&cluster, "context", "", "cluster of kubectl to use")
	cmd.Flags().StringVar(&file, "file", "", "read a saved log instead of asking the cluster")
	cmd.Flags().DurationVar(&since, "since", 7*24*time.Hour, "how far to look back")
	return cmd
}

type admissionBlocked struct {
	Image    string   `json:"image"`
	Blocked  bool     `json:"blocked"`
	Added    bool     `json:"added"`
	Reason   string   `json:"reason,omitempty"`
	Findings []string `json:"findings,omitempty"`
}

func newAdmissionBlockCmd(app *App) *cobra.Command {
	var f admissionFlags
	var reason string
	cmd := &cobra.Command{
		Use:   "block <image>",
		Short: "Block an image that was built from this project when it has confirmed critical findings",
		Long: `Block an image that was built from this project when the project has open
critical findings that are confirmed with a proof. The image goes into the
list of blocked images of the policy file, by its digest, so the entry stays
true when the tag moves on. Without such findings nothing is changed.

Run it after kestiro scan and kestiro verify in the pipeline that builds the
image. Give --reason to block an image for another reason.

Exit code 1 means that the image is blocked.`,
		Example: `  kestiro admission block registry.example.com/shop:1.4 --policy policy.yaml
  kestiro admission block registry.example.com/old:2 --policy policy.yaml --reason "Has the leaked key"`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if f.policy == "" {
				return core.Usage("name the policy file with --policy")
			}
			ctx := cmd.Context()
			c, err := f.controller()
			if err != nil {
				return err
			}
			out := admissionBlocked{Image: args[0], Reason: reason}
			if reason == "" {
				st, err := fndOpen(ctx, app)
				if err != nil {
					return err
				}
				proj, err := fndProject(ctx, app, st, false)
				if err != nil {
					return fndErr(err)
				}
				list, err := st.List(ctx, findings.Filter{ProjectID: proj.ID, MinSeverity: core.SevCritical, Labels: []core.ProofLabel{core.LabelVerified}, Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}})
				if err != nil {
					return fndErr(err)
				}
				for _, x := range list {
					out.Findings = append(out.Findings, x.ID)
				}
				if len(list) == 0 {
					return app.Print(out, func(w io.Writer) {
						fmt.Fprintln(w, "This project has no confirmed critical findings, so the image is not blocked.")
					})
				}
				out.Reason = "Confirmed critical findings: " + strings.Join(out.Findings[:min(len(out.Findings), 10)], ", ")
			}
			r, err := admission.ParseRef(args[0])
			if err != nil {
				return core.Usage("%v", err)
			}
			if !app.Offline {
				d, err := c.Registry.Resolve(ctx, r)
				if err != nil {
					return fmt.Errorf("%s cannot be looked up: %w", args[0], err)
				}
				r.Tag, r.Digest = "", d
			}
			out.Image, out.Blocked = r.String(), true
			b, err := os.ReadFile(f.policy)
			if err != nil {
				return core.Usage("%v", err)
			}
			b, out.Added, err = admission.BlockImage(b, out.Image, out.Reason)
			if err != nil {
				return core.Usage("%s: %v", f.policy, err)
			}
			if out.Added {
				if err := admissionWrite(f.policy, b); err != nil {
					return err
				}
			}
			if err := app.Print(out, func(w io.Writer) {
				say := "is blocked now"
				if !out.Added {
					say = "was blocked already"
				}
				fmt.Fprintf(w, "%s %s in %s.\n  %s\nPut the policy into the cluster to make it count.\n", out.Image, say, f.policy, out.Reason)
			}); err != nil {
				return err
			}
			return &core.ExitError{Code: core.ExitFindings, Err: errors.New("the policy blocks this image")}
		},
	}
	f.add(cmd)
	cmd.Flags().StringVar(&reason, "reason", "", "block the image for this reason, without looking at findings")
	return cmd
}

// admissionWrite replaces a file in one step and keeps its rights.
func admissionWrite(file string, b []byte) error {
	fi, err := os.Stat(file)
	if err != nil {
		return err
	}
	t, err := os.CreateTemp(filepath.Dir(file), ".policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	_, err = t.Write(b)
	if err := errors.Join(err, t.Close(), os.Chmod(t.Name(), fi.Mode().Perm())); err != nil {
		return err
	}
	return os.Rename(t.Name(), file)
}

func newAdmissionServeCmd(app *App) *cobra.Command {
	var f admissionFlags
	var cert, key, listen, metrics, data string
	var workers int
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the controller; its Helm chart does this for you",
		Long: `Run the controller that the Kubernetes API server asks about every new workload.
The Helm chart starts it in the cluster with everything it needs. It has no
rights in the cluster: it only answers.

It reads the policy and the certificate again when the files change. Each
decision about a workload that breaks a rule is one line of JSON on the
standard output.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cert == "" || key == "" {
				return core.Usage("--cert and --key are needed")
			}
			c, err := f.controller()
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			tell := func(s string, a ...any) { fmt.Fprintf(app.Err, time.Now().UTC().Format(time.RFC3339)+" "+s+"\n", a...) }
			if workers > 0 {
				c.Exploited = admission.NewExploited(c.Registry, data)
				c.Exploited.Workers, c.Exploited.Tell = workers, tell
			}
			s := &admission.Server{Controller: c, PolicyFile: f.policy, CertFile: cert, KeyFile: key, Log: app.Out, Tell: tell}
			return s.Run(ctx, listen, metrics)
		},
	}
	f.add(cmd)
	cmd.Flags().StringVar(&cert, "cert", "", "certificate file for HTTPS")
	cmd.Flags().StringVar(&key, "key", "", "key file for HTTPS")
	cmd.Flags().StringVar(&listen, "listen", ":8443", "address for the API server")
	cmd.Flags().StringVar(&metrics, "metrics", "", "address for Prometheus, such as :9090")
	cmd.Flags().StringVar(&data, "data", "", "folder that keeps results and downloaded lists")
	cmd.Flags().IntVar(&workers, "image-checks", 2, "images that are checked for known flaws at the same time; 0 turns this check off")
	return cmd
}
