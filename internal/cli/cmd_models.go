// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/cloudclient"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/keys"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/store"
)

// ---------------------------------------------------------------------------
// Shared helpers for every model-driven command (scan, fix, verify, ...).
// ---------------------------------------------------------------------------

// loadUserConfig reads ~/.kestiro/config.yaml (or --config).
func loadUserConfig(app *App) (*config.Config, error) {
	p, err := config.Path(app.ConfigPath)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(p)
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	return cfg, nil
}

// openKeyStore opens the key store chosen in the config.
func openKeyStore(ctx context.Context, cfg *config.Config) (*keys.Store, error) {
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	return keys.Open(ctx, keys.Options{Home: home, Mode: cfg.Keys.Backend})
}

// budgetLimitsFor turns config and the --budget flag into ledger caps. The
// per-job cap is --budget when given, else budget.per_command_usd.
func budgetLimitsFor(cmd *cobra.Command, app *App, cfg *config.Config) budget.Limits {
	perJob := cfg.Budget.PerCommandUSD
	if f := cmd.Flag("budget"); f != nil && f.Changed {
		perJob = app.BudgetUSD
	}
	return budget.Limits{
		PerJobUSD:   perJob,
		PerDayUSD:   cfg.Budget.PerDayUSD,
		PerMonthUSD: cfg.Budget.PerMonthUSD,
		Teams:       cfg.Budget.Teams,
		AlertAt:     cfg.Budget.AlertAt,
	}
}

// modelRuntime bundles what a model-driven command needs. Build it with
// newModelRuntime; every call through Router is redacted, budgeted, retried
// and recorded in the ledger under Scope.
type modelRuntime struct {
	Config *config.Config
	Keys   *keys.Store
	Ledger *budget.Ledger
	Router *router.Router
	Scope  budget.Scope
}

// newModelRuntime builds the router for a command. task names the work
// (review, fix, verify, judge, ...) and is recorded in the ledger.
func newModelRuntime(cmd *cobra.Command, app *App, task string) (*modelRuntime, error) {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, err := loadUserConfig(app)
	if err != nil {
		return nil, err
	}
	if app.BudgetUSD < 0 {
		return nil, core.Usage("--budget cannot be negative")
	}
	ks, err := openKeyStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	db, err := app.main().DB(ctx)
	if err != nil {
		return nil, err
	}
	// A hold covers one model call; if this process dies mid-call, its hold
	// expires shortly after the longest call could have taken.
	holdTTL := time.Duration(cfg.Model.TimeoutSeconds)*time.Second + 10*time.Minute
	ledger := budget.New(db, budgetLimitsFor(cmd, app, cfg), budget.WithHoldTTL(holdTTL))
	keySrc, routes := kestiroRuntime(ctx, app, cfg, ks)
	rt, err := router.New(router.Options{
		Config:      cfg,
		Keys:        keySrc,
		CloudRoutes: routes,
		Ledger:      ledger,
		Offline:     app.Offline,
		OnAlert:     func(a budget.Alert) { app.Infof("Budget: %s", a.Message()) },
		OnEvent: func(ev router.Event) {
			switch ev.Type {
			case "retry":
				app.Debugf("model %s: try %d failed (%s), retrying in %s", ev.Model, ev.Attempt, ev.Err, ev.Delay.Round(time.Millisecond))
			case "fallback":
				app.Debugf("trying the next model: %s", ev.Model)
			case "done":
				app.Debugf("model %s answered in %s", ev.Model, ev.Duration.Round(time.Millisecond))
			}
		},
	})
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	return &modelRuntime{
		Config: cfg, Keys: ks, Ledger: ledger, Router: rt,
		Scope: budget.Scope{JobID: core.NewID("job"), Team: cfg.Budget.Team, Project: app.Project(), Task: task},
	}, nil
}

// ---------------------------------------------------------------------------
// kestiro models
// ---------------------------------------------------------------------------

func newModelsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "models",
		Short: "Connect and test model providers",
		Long: `Kestiro works with your own model key. Keys are kept in your system keychain
(or an encrypted file on machines without one) and are never written in plain text.

Supported providers: anthropic, openai, google (alias gemini), mistral, and any
OpenAI-compatible server such as ollama, vllm and llamacpp, or your own name.

Or use Kestiro AI credits from your Kestiro Cloud organization instead of your own
key: kestiro models connect kestiro-cloud (uses your Kestiro Cloud sign-in).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newModelsListCmd(app), newModelsConnectCmd(app), newModelsDisconnectCmd(app),
		newModelsTestCmd(app), newModelsSetCmd(app))
	return cmd
}

type providerRow struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Endpoint  string   `json:"endpoint"`
	Local     bool     `json:"local"`
	Key       string   `json:"key"`
	Connected bool     `json:"connected"`
	UsedFor   []string `json:"used_for,omitempty"`
}

type modelsListOutput struct {
	Providers []providerRow     `json:"providers"`
	Default   string            `json:"default,omitempty"`
	Verifier  string            `json:"verifier,omitempty"`
	Local     string            `json:"local,omitempty"`
	Tasks     map[string]string `json:"tasks,omitempty"`
	Fallbacks []string          `json:"fallbacks,omitempty"`
	KeyStore  string            `json:"key_store"`
}

func kindLabel(kind string) string {
	switch kind {
	case config.KindAnthropic:
		return "Anthropic"
	case config.KindOpenAI:
		return "OpenAI"
	case config.KindGemini:
		return "Google Gemini"
	case config.KindMistral:
		return "Mistral"
	case config.KindCompat:
		return "OpenAI-compatible"
	}
	return kind
}

// modelUses maps provider name to what the config uses it for.
func modelUses(cfg *config.Config) map[string][]string {
	uses := map[string][]string{}
	add := func(ref, what string) {
		if ref == "" {
			return
		}
		if r, err := router.ParseRef(ref); err == nil {
			uses[r.Provider] = append(uses[r.Provider], what)
		}
	}
	add(cfg.Model.Default, "default")
	add(cfg.Model.Verifier, "verifier")
	add(cfg.Model.Local, "offline")
	tasks := make([]string, 0, len(cfg.Model.Tasks))
	for t := range cfg.Model.Tasks {
		tasks = append(tasks, t)
	}
	sort.Strings(tasks)
	for _, t := range tasks {
		add(cfg.Model.Tasks[t], t)
	}
	for _, f := range cfg.Model.Fallbacks {
		add(f, "fallback")
	}
	return uses
}

func newModelsListCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show providers, which have keys, and which models each task uses",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadUserConfig(app)
			if err != nil {
				return err
			}
			ks, err := openKeyStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			names := []string{"anthropic", "openai", "google", "mistral", "ollama", "vllm", "llamacpp"}
			for n := range cfg.Providers {
				if n != "gemini" && !containsStr(names, n) {
					names = append(names, n)
				}
			}
			sort.Strings(names[7:])
			uses := modelUses(cfg)
			if u, ok := uses["gemini"]; ok {
				uses["google"] = append(uses["google"], u...)
			}
			out := modelsListOutput{Default: cfg.Model.Default, Verifier: cfg.Model.Verifier, Local: cfg.Model.Local,
				Tasks: cfg.Model.Tasks, Fallbacks: cfg.Model.Fallbacks, KeyStore: ks.Backend()}
			if out.KeyStore == "" {
				out.KeyStore = "not available"
			}
			for _, n := range names {
				spec, err := router.ResolveSpec(cfg, n)
				if err != nil {
					return core.Usage("%v", err)
				}
				row := providerRow{Name: n, Type: kindLabel(spec.Kind), Endpoint: spec.BaseURL, Local: spec.Local, UsedFor: uses[n]}
				_, src, kerr := ks.Lookup(router.KeyName(n), spec.KeyEnv...)
				switch {
				case kerr == nil:
					row.Key, row.Connected = "connected ("+src+")", true
				case !spec.NeedsKey:
					row.Key, row.Connected = "no key needed", true
				case errors.Is(kerr, keys.ErrNotFound):
					row.Key = "not connected"
				default:
					row.Key = "cannot read: " + kerr.Error()
				}
				out.Providers = append(out.Providers, row)
			}
			return app.Print(out, func(w io.Writer) {
				tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "PROVIDER\tTYPE\tKEY\tUSED FOR")
				for _, r := range out.Providers {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Name, r.Type, r.Key, strings.Join(r.UsedFor, ", "))
				}
				tw.Flush()
				fmt.Fprintln(w)
				show := func(label, v string) {
					if v == "" {
						v = "(not set)"
					}
					fmt.Fprintf(w, "%-10s %s\n", label+":", v)
				}
				show("Default", out.Default)
				show("Verifier", out.Verifier)
				show("Offline", out.Local)
				for _, t := range config.Tasks {
					if v, ok := out.Tasks[t]; ok {
						show(capitalise(t), v)
					}
				}
				if len(out.Fallbacks) > 0 {
					show("Fallbacks", strings.Join(out.Fallbacks, ", "))
				}
				fmt.Fprintf(w, "Keys kept in: %s\n", out.KeyStore)
				if out.Default == "" {
					fmt.Fprintln(w, "\nNext: kestiro models connect <provider>, then kestiro models set default <provider:model>")
				}
			})
		},
	}
}

func capitalise(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// providerNameRe matches names allowed for providers (same rule as the
// config file and the key store).
var providerNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_\-]{0,63}$`)

func checkProviderName(name string) error {
	if !providerNameRe.MatchString(name) {
		return core.Usage("provider name %q may use only lowercase letters, digits, - and _", name)
	}
	return nil
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// readSecret reads a key without echoing it on a terminal. Keys are never
// taken from command-line arguments, which end up in shell history.
func readSecret(cmd *cobra.Command, prompt string) (string, error) {
	in := cmd.InOrStdin()
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(cmd.ErrOrStderr(), prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(cmd.ErrOrStderr())
		if err != nil {
			return "", fmt.Errorf("read key: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	r := bufio.NewReader(io.LimitReader(in, 8192))
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read key: %w", err)
	}
	return strings.TrimSpace(line), nil
}

func newModelsConnectCmd(app *App) *cobra.Command {
	var baseURL, kind string
	var noKey, keepModels bool
	cmd := &cobra.Command{
		Use:   "connect <provider>",
		Short: "Store your key for a provider, or add an OpenAI-compatible server",
		Long: `Store a provider key in the system keychain. You are asked for the key with
the input hidden; it can also be piped in (echo "$KEY" | kestiro models connect openai).
Keys are never accepted as command-line arguments and never written in plain text.

On machines without a keychain (servers, CI), set KESTIRO_KEY_PASSPHRASE to keep keys
in an encrypted file instead, or provide the provider's usual environment variable
(ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY, MISTRAL_API_KEY) at run time.

Examples:
  kestiro models connect anthropic
  kestiro models connect ollama
  kestiro models connect gpubox --base-url http://10.0.0.5:8000/v1 --no-key
  kestiro models connect kestiro-cloud   (Kestiro AI credits; needs kestiro cloud login)`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.ToLower(args[0])
			if name == "kestiro-cloud" || name == router.KestiroProvider {
				return connectKestiroCloud(cmd, app, keepModels)
			}
			if err := checkProviderName(name); err != nil {
				return err
			}
			cfgPath, err := config.Path(app.ConfigPath)
			if err != nil {
				return err
			}
			cfg, err := loadUserConfig(app)
			if err != nil {
				return err
			}
			builtin := containsStr(config.BuiltinProviders, name)
			_, configured := cfg.Providers[name]
			if !builtin && !configured && baseURL == "" {
				return core.Usage("%s is not a built-in provider. Add it with --base-url <address> (and --kind if it is not OpenAI-compatible)", name)
			}
			if kind != "" && builtin {
				return core.Usage("--kind is only for providers you name yourself")
			}
			var changes [][2]string
			if baseURL != "" {
				if !builtin && !configured {
					k := kind
					if k == "" {
						k = config.KindCompat
					}
					changes = append(changes, [2]string{"providers." + name + ".kind", k})
				}
				changes = append(changes, [2]string{"providers." + name + ".base_url", baseURL})
			}
			if noKey {
				changes = append(changes, [2]string{"providers." + name + ".no_key", "true"})
			}
			if len(changes) > 0 {
				if cfg, err = config.SetMany(cfgPath, changes); err != nil {
					return mapConfigErr(err)
				}
			}
			spec, err := router.ResolveSpec(cfg, name)
			if err != nil {
				return core.Usage("%v", err)
			}
			ks, err := openKeyStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			out := map[string]any{"provider": name, "endpoint": spec.BaseURL, "key_stored": false}
			if spec.NeedsKey && !noKey {
				if app.Offline && !spec.Local {
					return core.Refused("offline mode: %s is not on this machine or network", name)
				}
				secret, err := readSecret(cmd, fmt.Sprintf("Paste your %s key (input hidden): ", name))
				if err != nil {
					return err
				}
				if secret == "" {
					return core.Usage("no key was entered")
				}
				if err := ks.Set(router.KeyName(name), secret); err != nil {
					return err
				}
				out["key_stored"] = true
				out["stored_in"] = ks.Backend()
			}
			plainHTTP := out["key_stored"] == true && spec.KeyInClear()
			if plainHTTP {
				out["warning"] = "plain_http"
			}
			return app.Print(out, func(w io.Writer) {
				if out["key_stored"] == true {
					fmt.Fprintf(w, "Connected %s. Your key is kept in the %s.\n", name, ks.Backend())
					if plainHTTP {
						fmt.Fprintf(w, "Warning: %s uses plain http and is not on this machine, so Kestiro will not send your key there.\n"+
							"Use an https address, or if the server is on your own network: kestiro config set providers.%s.allow_http true\n", spec.BaseURL, name)
					}
				} else {
					fmt.Fprintf(w, "Connected %s at %s (no key needed).\n", name, spec.BaseURL)
				}
				fmt.Fprintf(w, "Check it: kestiro models test %s\n", name)
				if cfg.Model.Default == "" {
					fmt.Fprintf(w, "Choose a model: kestiro models set default %s:<model>\n", name)
				}
			})
		},
	}
	cmd.Flags().BoolVar(&keepModels, "keep-models", false, "kestiro-cloud: add Kestiro AI credits as a provider but keep routing tasks with your own model settings")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "server address, e.g. http://127.0.0.1:11434/v1")
	cmd.Flags().StringVar(&kind, "kind", "", "API type for a provider you name yourself: openai-compatible (default), anthropic, openai, gemini or mistral")
	cmd.Flags().BoolVar(&noKey, "no-key", false, "the server needs no key")
	return cmd
}

func newModelsDisconnectCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "disconnect <provider>",
		Short: "Remove a stored provider key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.ToLower(args[0])
			if name == "kestiro-cloud" || name == router.KestiroProvider {
				return disconnectKestiroCloud(app)
			}
			if err := checkProviderName(name); err != nil {
				return err
			}
			cfg, err := loadUserConfig(app)
			if err != nil {
				return err
			}
			ks, err := openKeyStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			if err := ks.Delete(router.KeyName(name)); err != nil {
				return err
			}
			return app.Print(map[string]any{"provider": name, "removed": true}, func(w io.Writer) {
				fmt.Fprintf(w, "Removed the stored %s key (if there was one).\n", name)
			})
		},
	}
}

type testRow struct {
	Target   string  `json:"target"`
	OK       bool    `json:"ok"`
	Skipped  bool    `json:"skipped,omitempty"`
	Detail   string  `json:"detail"`
	KeyFrom  string  `json:"key_from,omitempty"`
	Millis   int64   `json:"duration_ms"`
	CostUSD  float64 `json:"cost_usd,omitempty"`
	InTokens int64   `json:"input_tokens,omitempty"`
	OutToken int64   `json:"output_tokens,omitempty"`
}

func newModelsTestCmd(app *App) *cobra.Command {
	var plan bool
	cmd := &cobra.Command{
		Use:   "test [provider | provider:model]",
		Short: "Check that providers answer; with provider:model, send a tiny test prompt",
		Long: `Without arguments, checks every provider your settings use by listing its
models. This spends nothing.

With provider:model, sends one short prompt through the full path (privacy
redaction, budget, retries) and shows the answer time, tokens and cost.
Use --plan to see the cost estimate without sending anything.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rt, err := newModelRuntime(cmd, app, "model-test")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			var rows []testRow
			failed := 0
			if len(args) == 1 && strings.Contains(args[0], ":") {
				ref, err := router.ParseRef(args[0])
				if err != nil {
					return err
				}
				req := router.Request{
					Task: "model-test", Model: ref.String(), NoFallback: true, MaxTokens: 16, Scope: rt.Scope,
					System:   "You are a connectivity check.",
					Messages: []router.Message{{Role: router.RoleUser, Content: "Reply with the single word OK."}},
				}
				if plan {
					p, err := rt.Router.Plan(ctx, req, 1)
					if err != nil {
						return err
					}
					return printCostPlan(app, p)
				}
				start := time.Now()
				res, err := rt.Router.Complete(ctx, req)
				row := testRow{Target: ref.String(), Millis: time.Since(start).Milliseconds()}
				if err != nil {
					row.Detail = err.Error()
					failed++
				} else {
					row.OK = true
					row.Detail = "answered: " + oneLine(res.Text, 60)
					row.CostUSD, row.InTokens, row.OutToken = res.CostUSD, res.Usage.InputTokens, res.Usage.OutputTokens
				}
				rows = append(rows, row)
			} else {
				if plan {
					return core.Usage("--plan needs provider:model")
				}
				var names []string
				if len(args) == 1 {
					names = []string{strings.ToLower(args[0])}
				} else {
					uses := modelUses(rt.Config)
					for n := range uses {
						names = append(names, n)
					}
					sort.Strings(names)
					if len(names) == 0 {
						return core.Usage("no model is set yet. Run kestiro models connect <provider>, then kestiro models set default <provider:model>")
					}
				}
				for _, n := range names {
					start := time.Now()
					src, err := rt.Router.Ping(ctx, n)
					row := testRow{Target: n, KeyFrom: src, Millis: time.Since(start).Milliseconds()}
					var re *router.Error
					switch {
					case err == nil:
						row.OK, row.Detail = true, "reachable, key accepted"
					case errors.As(err, &re) && re.Kind == router.KindOfflineDenied:
						row.Skipped, row.Detail = true, "skipped in offline mode"
					default:
						row.Detail = err.Error()
						failed++
					}
					rows = append(rows, row)
				}
			}
			err = app.Print(map[string]any{"results": rows}, func(w io.Writer) {
				for _, r := range rows {
					mark := "ok  "
					if r.Skipped {
						mark = "skip"
					} else if !r.OK {
						mark = "FAIL"
					}
					fmt.Fprintf(w, "[%s] %s: %s (%d ms)", mark, r.Target, r.Detail, r.Millis)
					if r.InTokens > 0 {
						fmt.Fprintf(w, ", %d+%d tokens, $%.6f", r.InTokens, r.OutToken, r.CostUSD)
					}
					fmt.Fprintln(w)
				}
			})
			if err != nil {
				return err
			}
			if failed > 0 {
				return &core.ExitError{Code: core.ExitInternal, Err: fmt.Errorf("%d of %d checks failed", failed, len(rows))}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&plan, "plan", false, "show the cost estimate and send nothing")
	return cmd
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// printCostPlan prints a cost plan (shared by every command with --plan).
func printCostPlan(app *App, p *budget.CostPlan) error {
	return app.Print(p, func(w io.Writer) {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "STEP\tMODEL\tCALLS\tTOKENS IN\tMAX OUT\tESTIMATE")
		for _, l := range p.Lines {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t$%.4f to $%.4f\n", l.Label, l.Model, max(l.Calls, 1), l.InputTokens, l.MaxOutputTokens, l.LowUSD, l.HighUSD)
		}
		tw.Flush()
		fmt.Fprintf(w, "\nEstimated cost: $%.4f to $%.4f\n", p.LowUSD, p.HighUSD)
		for _, b := range p.Windows {
			fmt.Fprintf(w, "%s: $%.4f left of $%.2f\n", capitalise(b.Window.Label(b.Team)), b.RemainingUSD, b.LimitUSD)
		}
		switch {
		case p.RemainingUSD < 0:
		case p.Fits:
			fmt.Fprintln(w, "Fits within your budget.")
		case p.MayStopEarly:
			fmt.Fprintln(w, "May stop early: the high estimate is over budget. Results up to that point are kept.")
		default:
			fmt.Fprintln(w, "Over budget: raise it with --budget, or narrow the job.")
		}
		for _, n := range p.Notes {
			fmt.Fprintln(w, "Note: "+n)
		}
		fmt.Fprintln(w, "Nothing was sent.")
	})
}

func newModelsSetCmd(app *App) *cobra.Command {
	roles := append([]string{"default", "verifier", "local", "fallbacks"}, config.Tasks...)
	return &cobra.Command{
		Use:   "set <default|verifier|local|fallbacks|task> <provider:model[,provider:model...]>",
		Short: "Choose the model for a task",
		Long: `Choose which model Kestiro uses.

  default    used when a task has no model of its own
  verifier   reviews another model's work (verify and judge); best from a different provider
  local      used with --offline
  fallbacks  comma-separated list tried in order when a model fails
  ` + strings.Join(config.Tasks, ", ") + `
             a model for that task only

Examples:
  kestiro models set default anthropic:claude-sonnet-5-5
  kestiro models set fix openai:gpt-6-luna
  kestiro models set fallbacks mistral:mistral-large,ollama:qwen3-coder`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			role, value := strings.ToLower(args[0]), strings.TrimSpace(args[1])
			if !containsStr(roles, role) {
				return core.Usage("unknown task %q; use one of %s", role, strings.Join(roles, ", "))
			}
			var refs []string
			for _, p := range strings.Split(value, ",") {
				if p = strings.TrimSpace(p); p == "" {
					continue
				}
				ref, err := router.ParseRef(p)
				if err != nil {
					return err
				}
				refs = append(refs, ref.String())
			}
			if len(refs) == 0 || (role != "fallbacks" && len(refs) != 1) {
				return core.Usage("give one provider:model (or a comma-separated list for fallbacks)")
			}
			key := "model." + role
			val := refs[0]
			if role == "fallbacks" {
				val = "[" + strings.Join(refs, ", ") + "]"
			} else if containsStr(config.Tasks, role) {
				key = "model.tasks." + role
			}
			p, err := config.Path(app.ConfigPath)
			if err != nil {
				return err
			}
			if _, err := config.Set(p, key, val); err != nil {
				return mapConfigErr(err)
			}
			return app.Print(map[string]any{"setting": key, "value": refs}, func(w io.Writer) {
				fmt.Fprintf(w, "%s now uses %s.\n", capitalise(role), strings.Join(refs, ", "))
			})
		},
	}
}

// mapConfigErr turns config errors into exit codes: secrets are refused (3),
// everything else is a usage error (2).
func mapConfigErr(err error) error {
	if errors.Is(err, config.ErrSecretValue) {
		return core.Refused("%v", err)
	}
	var ee *core.ExitError
	if errors.As(err, &ee) {
		return err
	}
	return core.Usage("%v", err)
}

// ---------------------------------------------------------------------------
// Kestiro AI credits (managed model usage from the Kestiro Cloud organization)
// ---------------------------------------------------------------------------

// cloudRoutesTTL is how long fetched Cloud routes are reused before a model
// command asks Kestiro Cloud again.
const cloudRoutesTTL = 10 * time.Minute

// refreshKestiroBaseURL points the kestiro provider at the Cloud address
// and organization signed in now, not the values saved at connect time.
func refreshKestiroBaseURL(app *App, cfg *config.Config) {
	if cfg == nil {
		return
	}
	p, ok := cfg.Providers[router.KestiroProvider]
	if !ok {
		return
	}
	home, err := store.Home()
	if err != nil {
		return
	}
	prof, err := cloudclient.LoadProfile(home)
	if err != nil || prof.OrgID == "" {
		return
	}
	p.BaseURL = router.CloudBaseURL(cloudclient.ServerFor("", prof, nil), prof.OrgID)
	cfg.Providers[router.KestiroProvider] = p
}

// kestiroFetch reads the organization's routes (a seam for tests).
var kestiroFetch = router.FetchCloudRoutes

// cloudToken returns the Kestiro Cloud credential: KESTIRO_TOKEN, else the
// stored sign-in. It never leaves the key store except for the request.
func cloudToken(ctx context.Context, app *App) func() (string, error) {
	return func() (string, error) {
		if tok := strings.TrimSpace(os.Getenv(cloudclient.EnvToken)); tok != "" {
			return tok, nil
		}
		sec, err := cloudSecrets(ctx, app)
		if err != nil {
			return "", err
		}
		return sec.Get(cloudclient.SecretSession)
	}
}

// kestiroRuntime wires the kestiro provider when Kestiro AI credits are
// connected: the Cloud sign-in as its key and the organization's routes
// (fresh, or the last ones fetched when Cloud cannot be reached).
func kestiroRuntime(ctx context.Context, app *App, cfg *config.Config, ks *keys.Store) (router.KeySource, *router.CloudRoutes) {
	if _, ok := cfg.Providers[router.KestiroProvider]; !ok {
		return ks, nil
	}
	refreshKestiroBaseURL(app, cfg)
	tok := cloudToken(ctx, app)
	src := router.CloudKeys{Base: ks, Token: tok}
	if cfg.Model.Routing != router.RoutingKestiro || app.Offline {
		return src, nil
	}
	home, err := store.Home()
	if err != nil {
		return src, nil
	}
	cachePath := router.RoutesCacheFile(home)
	cached := router.LoadCloudRoutes(cachePath)
	if cached != nil && time.Since(cached.FetchedAt) < cloudRoutesTTL {
		return src, cached
	}
	p, err := cloudclient.LoadProfile(home)
	if err != nil {
		return src, cached
	}
	token, err := tok()
	if err != nil || token == "" {
		return src, cached
	}
	fctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	org, err := cloudOrgID(fctx, p, token)
	if err != nil {
		return src, cached
	}
	fresh, err := kestiroFetch(fctx, nil, cloudclient.ServerFor("", p, nil), org, token)
	if err != nil {
		app.Debugf("Kestiro Cloud routes not refreshed: %v", err)
		return src, cached
	}
	_ = router.SaveCloudRoutes(cachePath, fresh)
	return src, fresh
}

// cloudOrgID is the id of the chosen organization.
func cloudOrgID(ctx context.Context, p *cloudclient.Profile, token string) (string, error) {
	c, err := cloudclient.New(cloudclient.ServerFor("", p, nil))
	if err != nil {
		return "", err
	}
	c.Token = token
	return c.Organization(ctx, p, nil)
}

func connectKestiroCloud(cmd *cobra.Command, app *App, keepModels bool) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if app.Offline {
		return core.Refused("offline mode: Kestiro AI credits need Kestiro Cloud")
	}
	ce, err := openCloud(ctx, app)
	if err != nil {
		return err
	}
	server := cloudclient.ServerFor("", ce.profile, nil)
	token, err := cloudToken(ctx, app)()
	if err != nil || strings.TrimSpace(token) == "" {
		return cloudclient.ErrNotSignedIn
	}
	fctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	org, err := cloudOrgID(fctx, ce.profile, token)
	if err != nil {
		return cloudErr(err)
	}
	routes, err := kestiroFetch(fctx, nil, server, org, token)
	if err != nil {
		var re *router.Error
		if errors.As(err, &re) && re.Status == http.StatusServiceUnavailable {
			return core.Usage("Kestiro AI credits are not available for your organization yet: %s", re.Message)
		}
		if errors.As(err, &re) && (re.Status == http.StatusUnauthorized || re.Status == http.StatusForbidden || re.Status == http.StatusNotFound) {
			return core.Usage("Kestiro Cloud refused: %s. Check kestiro cloud whoami, or ask an organization admin for access to AI credits", re.Message)
		}
		return err
	}
	cfgPath, err := config.Path(app.ConfigPath)
	if err != nil {
		return err
	}
	changes := [][2]string{
		{"providers.kestiro.kind", config.KindCompat},
		{"providers.kestiro.base_url", router.CloudBaseURL(server, org)},
	}
	if !keepModels {
		changes = append(changes, [2]string{"model.routing", router.RoutingKestiro})
	}
	cfg, err := config.SetMany(cfgPath, changes)
	if err != nil {
		return mapConfigErr(err)
	}
	if home, err := store.Home(); err == nil {
		_ = router.SaveCloudRoutes(router.RoutesCacheFile(home), routes)
	}
	tasks := map[string]string{}
	for _, t := range routes.Tasks {
		if len(t.Chain) > 0 {
			tasks[t.Task] = strings.Join(t.Chain, ", ")
		}
	}
	out := map[string]any{"provider": router.KestiroProvider, "organization": ce.profile.OrgName, "endpoint": router.CloudBaseURL(server, org),
		"routing": cfg.Model.Routing, "routes": tasks, "key_stored": false}
	return app.Print(out, func(w io.Writer) {
		name := ce.profile.OrgName
		if name == "" {
			name = org
		}
		fmt.Fprintf(w, "Connected Kestiro AI credits for %s. Requests are paid from the organization's AI credits;\n", name)
		fmt.Fprintln(w, "no new key was stored (your Kestiro Cloud sign-in is used).")
		if cfg.Model.Routing == router.RoutingKestiro {
			fmt.Fprintln(w, "Tasks without a model of your own now use the models your organization chose:")
			names := make([]string, 0, len(tasks))
			for t := range tasks {
				names = append(names, t)
			}
			sort.Strings(names)
			for _, t := range names {
				fmt.Fprintf(w, "  %-13s %s\n", t, tasks[t])
			}
			if len(cfg.Model.Fallbacks) == 0 {
				fmt.Fprintln(w, "No fallback is set: when credits run out or Cloud cannot be reached, those tasks stop.")
				fmt.Fprintln(w, "Add one with: kestiro models set fallbacks <provider:model>")
			}
		} else {
			fmt.Fprintln(w, "Your own model settings still route tasks. Use a credit model with: kestiro models set task <task> kestiro:task:<task>")
		}
	})
}

func disconnectKestiroCloud(app *App) error {
	cfgPath, err := config.Path(app.ConfigPath)
	if err != nil {
		return err
	}
	cfg, err := loadUserConfig(app)
	if err != nil {
		return err
	}
	if cfg.Model.Routing == router.RoutingKestiro {
		if _, err := config.Set(cfgPath, "model.routing", "local"); err != nil {
			return mapConfigErr(err)
		}
	}
	if home, err := store.Home(); err == nil {
		_ = os.Remove(router.RoutesCacheFile(home))
	}
	return app.Print(map[string]any{"provider": router.KestiroProvider, "routing": "local"}, func(w io.Writer) {
		fmt.Fprintln(w, "Tasks use your own model settings again. Kestiro AI credits stay available as kestiro:<model> if you name it.")
	})
}
