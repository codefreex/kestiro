// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package config loads, validates and edits the user configuration file
// ~/.kestiro/config.yaml (04-cli-spec section 6) and the user's own copy of a
// project's settings.
//
// Model keys are never stored here: they live in the OS keychain or the
// encrypted key file (package keys). Set refuses values that look like secrets.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

// FileName is the user config file inside the Kestiro home folder.
const FileName = "config.yaml"

// Config is the user configuration.
type Config struct {
	Model     Model               `yaml:"model" json:"model"`
	Providers map[string]Provider `yaml:"providers,omitempty" json:"providers,omitempty"`
	Prices    map[string]Price    `yaml:"prices,omitempty" json:"prices,omitempty"`
	Budget    Budget              `yaml:"budget" json:"budget"`
	Redaction Redaction           `yaml:"redaction,omitempty" json:"redaction,omitempty"`
	Keys      Keys                `yaml:"keys,omitempty" json:"keys,omitempty"`
	Telemetry string              `yaml:"telemetry" json:"telemetry"`
	Sandbox   string              `yaml:"sandbox" json:"sandbox"`
	Notify    Notify              `yaml:"notify,omitempty" json:"notify,omitempty"`
	Guard     Guard               `yaml:"guard,omitempty" json:"guard,omitempty"`

	// Path is where the config was loaded from (or will be saved to).
	Path string `yaml:"-" json:"-"`
	// Exists is false when no file was found and defaults are in use.
	Exists bool `yaml:"-" json:"-"`
}

// Model selects which models each task uses.
type Model struct {
	// Default is used when a task has no model of its own. Format provider:model.
	Default string `yaml:"default,omitempty" json:"default,omitempty"`
	// Verifier reviews another model's work (verify and judge tasks).
	Verifier string `yaml:"verifier,omitempty" json:"verifier,omitempty"`
	// Local is the model used with --offline.
	Local string `yaml:"local,omitempty" json:"local,omitempty"`
	// Tasks maps a task (review, fix, verify, judge, ...) to a model.
	Tasks map[string]string `yaml:"tasks,omitempty" json:"tasks,omitempty"`
	// Fallbacks are tried in order when the chosen model fails.
	Fallbacks []string `yaml:"fallbacks,omitempty" json:"fallbacks,omitempty"`
	// TimeoutSeconds bounds one request to a model. While it is the default,
	// a model on your own computers gets more time (router.LocalTimeout).
	TimeoutSeconds int `yaml:"timeout_seconds" json:"timeout_seconds"`
	// MaxAttempts is how many times one model is tried before falling back.
	MaxAttempts int `yaml:"max_attempts" json:"max_attempts"`
	// MaxOutputTokens caps each answer (and bounds the cost estimate).
	MaxOutputTokens int `yaml:"max_output_tokens" json:"max_output_tokens"`
	// Routing is "local" (default: the models set here) or "kestiro": tasks
	// without a model of their own go to Kestiro AI credits, routed by the
	// Kestiro Cloud organization ("kestiro models connect kestiro-cloud").
	Routing string `yaml:"routing,omitempty" json:"routing,omitempty"`
	// Proxy is an HTTP or HTTPS proxy for model requests. Empty uses the
	// HTTPS_PROXY and HTTP_PROXY environment variables. A proxy that needs
	// a password is set only in those variables, never in this file.
	Proxy string `yaml:"proxy,omitempty" json:"proxy,omitempty"`
}

// Provider describes a model provider endpoint. Built-in providers need no
// entry; add one to change a base URL or to name an OpenAI-compatible server.
type Provider struct {
	// Kind is anthropic, openai, gemini, mistral or openai-compatible.
	Kind string `yaml:"kind" json:"kind"`
	// BaseURL overrides the provider's default endpoint.
	BaseURL string `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	// API selects the OpenAI API flavour: responses (default) or chat.
	API string `yaml:"api,omitempty" json:"api,omitempty"`
	// KeyEnv names an environment variable that may hold the key (read only).
	KeyEnv string `yaml:"key_env,omitempty" json:"key_env,omitempty"`
	// NoKey marks endpoints that need no key (local servers).
	NoKey bool `yaml:"no_key,omitempty" json:"no_key,omitempty"`
	// Local marks the endpoint as on this machine or network, allowed with --offline.
	Local bool `yaml:"local,omitempty" json:"local,omitempty"`
	// AllowHTTP lets a key be sent to a plain http:// address that is not on
	// this machine. Without it (or local: true) Kestiro refuses, because the
	// key would cross the network unencrypted.
	AllowHTTP bool `yaml:"allow_http,omitempty" json:"allow_http,omitempty"`
}

// Price is the cost of one million tokens in USD.
type Price struct {
	InputPerMTok  float64 `yaml:"input_per_mtok" json:"input_per_mtok"`
	OutputPerMTok float64 `yaml:"output_per_mtok" json:"output_per_mtok"`
}

// Budget holds spending caps in USD. Zero means no cap for that period.
type Budget struct {
	PerCommandUSD float64            `yaml:"per_command_usd" json:"per_command_usd"`
	PerDayUSD     float64            `yaml:"per_day_usd" json:"per_day_usd"`
	PerMonthUSD   float64            `yaml:"per_month_usd" json:"per_month_usd"`
	Teams         map[string]float64 `yaml:"teams,omitempty" json:"teams,omitempty"`
	Team          string             `yaml:"team,omitempty" json:"team,omitempty"`
	AlertAt       float64            `yaml:"alert_at" json:"alert_at"`
	// UnknownPrice is the cautious estimate used for models with no price set.
	UnknownPrice Price `yaml:"unknown_price" json:"unknown_price"`
}

// Redaction adds values to hide from model calls on top of the built-in
// detectors (secrets, emails, IPs, host names, card and phone numbers,
// people's names).
type Redaction struct {
	// Terms are exact words to hide (customer names, project code names).
	Terms []string `yaml:"terms,omitempty" json:"terms,omitempty"`
	// HostSuffixes hides every host name ending in one of these, e.g. corp.example.com.
	// Names under .internal, .intranet, .corp, .lan, .localdomain and
	// .home.arpa are always hidden.
	HostSuffixes []string `yaml:"host_suffixes,omitempty" json:"host_suffixes,omitempty"`
	// ShowHosts sends the host names in web addresses to the model as they
	// are. By default they are hidden, except those of public services such as
	// github.com. Internal names and HostSuffixes stay hidden either way.
	ShowHosts bool `yaml:"show_hosts,omitempty" json:"show_hosts,omitempty"`
}

// Keys selects where model keys are kept.
type Keys struct {
	// Backend is auto, keychain or file.
	Backend string `yaml:"backend,omitempty" json:"backend,omitempty"`
}

// Notify holds notification settings. Secrets are referenced by env var name.
type Notify struct {
	SlackWebhookEnv string `yaml:"slack_webhook_env,omitempty" json:"slack_webhook_env,omitempty"`
}

// Guard holds the Guard settings that are personal to this computer. What
// Guard allows and blocks is in its policy, not here.
type Guard struct {
	AICheck AICheck `yaml:"ai_check,omitempty" json:"ai_check,omitempty"`
}

// AICheck asks a model whether a tool result tries to give the agent orders.
// It is off unless the user turns it on, because it sends tool results to
// that model.
type AICheck struct {
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Model reads the results. Format provider:model. No other model is tried.
	Model string `yaml:"model,omitempty" json:"model,omitempty"`
	// TimeoutSeconds bounds one check (default DefaultAICheckSeconds).
	TimeoutSeconds int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
}

// The gateway waits 30 seconds for a checked result, so a check must end
// well before that.
const (
	DefaultAICheckSeconds = 10
	MaxAICheckSeconds     = 20
)

// Tasks Kestiro routes to models. Config keys under model.tasks must be one of these.
var Tasks = []string{"review", "fix", "verify", "judge", "plan", "triage", "summarize", "pentest", "redteam", "threat-model", "tasks"}

// BuiltinProviders lists provider names that work without a providers entry.
var BuiltinProviders = []string{"anthropic", "openai", "google", "gemini", "mistral", "ollama", "vllm", "llamacpp"}

// Kinds of provider APIs.
const (
	KindAnthropic = "anthropic"
	KindOpenAI    = "openai"
	KindGemini    = "gemini"
	KindMistral   = "mistral"
	KindCompat    = "openai-compatible"
)

// Defaults returns the configuration used when nothing is set.
func Defaults() *Config {
	return &Config{
		Model: Model{
			TimeoutSeconds:  DefaultTimeoutSeconds,
			MaxAttempts:     3,
			MaxOutputTokens: 4096,
		},
		Budget: Budget{
			PerCommandUSD: 5,
			PerDayUSD:     25,
			AlertAt:       0.8,
			// Deliberately high so budgets hold when a price is missing.
			UnknownPrice: Price{InputPerMTok: 15, OutputPerMTok: 75},
		},
		Keys:      Keys{Backend: "auto"},
		Telemetry: "off",
		Sandbox:   "auto",
	}
}

// Path returns the config file to use: override, else ~/.kestiro/config.yaml.
func Path(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	h, err := store.Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, FileName), nil
}

// Load reads and validates the config. A missing file gives the defaults.
func Load(path string) (*Config, error) {
	cfg := Defaults()
	cfg.Path = path
	b, err := core.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := decodeInto(b, cfg); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	cfg.Exists = true
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func decodeInto(b []byte, cfg *Config) error {
	if len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return friendlyYAML(err)
	}
	return nil
}

func friendlyYAML(err error) error {
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "yaml: ")
	msg = strings.ReplaceAll(msg, "unmarshal errors:\n  ", "")
	msg = regexp.MustCompile(`field (\S+) not found in type \S+`).ReplaceAllString(msg, "unknown setting $1")
	msg = regexp.MustCompile(`cannot unmarshal !!(\w+) `+"`"+`([^`+"`"+`]*)`+"`"+` into \S+`).ReplaceAllString(msg, "value $2 has the wrong type")
	return errors.New(msg)
}

// ValidationError lists every problem found.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	if len(e.Problems) == 1 {
		return e.Problems[0]
	}
	return "settings have problems:\n  - " + strings.Join(e.Problems, "\n  - ")
}

var refRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_\-]*:\S+$`)
var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_\-]*$`)

// Validate checks every setting.
func (c *Config) Validate() error {
	var p []string
	add := func(f string, a ...any) { p = append(p, fmt.Sprintf(f, a...)) }

	checkRef := func(field, ref string) {
		if ref == "" {
			return
		}
		if !refRe.MatchString(ref) {
			add("%s: %q must look like provider:model, e.g. anthropic:claude-sonnet-5-5", field, ref)
			return
		}
		prov := ref[:strings.IndexByte(ref, ':')]
		if !c.KnownProvider(prov) {
			add("%s: unknown provider %q (built in: %s; add others under providers)", field, prov, strings.Join(BuiltinProviders, ", "))
		}
	}
	checkRef("model.default", c.Model.Default)
	checkRef("model.verifier", c.Model.Verifier)
	checkRef("model.local", c.Model.Local)
	taskNames := make([]string, 0, len(c.Model.Tasks))
	for t := range c.Model.Tasks {
		taskNames = append(taskNames, t)
	}
	sort.Strings(taskNames)
	for _, t := range taskNames {
		if !IsTask(t) {
			add("model.tasks: unknown task %q (use one of %s)", t, strings.Join(Tasks, ", "))
			continue
		}
		checkRef("model.tasks."+t, c.Model.Tasks[t])
	}
	for i, f := range c.Model.Fallbacks {
		checkRef(fmt.Sprintf("model.fallbacks[%d]", i), f)
	}
	if c.Model.TimeoutSeconds < 1 || c.Model.TimeoutSeconds > 3600 {
		add("model.timeout_seconds must be between 1 and 3600")
	}
	if c.Model.MaxAttempts < 1 || c.Model.MaxAttempts > 10 {
		add("model.max_attempts must be between 1 and 10")
	}
	if c.Model.MaxOutputTokens < 1 || c.Model.MaxOutputTokens > 1_000_000 {
		add("model.max_output_tokens must be between 1 and 1000000")
	}
	switch c.Model.Routing {
	case "", "local":
	case "kestiro":
		if _, ok := c.Providers["kestiro"]; !ok {
			add("model.routing: kestiro needs Kestiro AI credits connected (kestiro models connect kestiro-cloud)")
		}
	default:
		add("model.routing must be local or kestiro")
	}
	if c.Model.Proxy != "" {
		u, err := url.Parse(c.Model.Proxy)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("model.proxy must be an http or https address")
		} else if u.User != nil {
			add("model.proxy must not contain a user name or password; set HTTPS_PROXY for a proxy that needs a sign-in")
		} else if u.RawQuery != "" || (u.Path != "" && u.Path != "/") {
			add("model.proxy must be only the proxy address, with no path or query")
		}
	}

	provNames := make([]string, 0, len(c.Providers))
	for n := range c.Providers {
		provNames = append(provNames, n)
	}
	sort.Strings(provNames)
	for _, n := range provNames {
		pr := c.Providers[n]
		if !nameRe.MatchString(n) {
			add("providers: name %q may use only lowercase letters, digits, - and _", n)
		}
		switch pr.Kind {
		case KindAnthropic, KindOpenAI, KindGemini, KindMistral, KindCompat:
		case "":
			if !isBuiltin(n) {
				add("providers.%s.kind is required (anthropic, openai, gemini, mistral or openai-compatible)", n)
			}
		default:
			add("providers.%s.kind %q is not supported (use anthropic, openai, gemini, mistral or openai-compatible)", n, pr.Kind)
		}
		if pr.BaseURL != "" {
			u, err := url.Parse(pr.BaseURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				add("providers.%s.base_url must be an http or https address", n)
			} else if u.User != nil {
				add("providers.%s.base_url must not contain a user name or password; connect a key with kestiro models connect", n)
			} else if u.RawQuery != "" {
				add("providers.%s.base_url must not contain a query string", n)
			}
		} else if pr.Kind == KindCompat && !isBuiltin(n) {
			add("providers.%s.base_url is required for an OpenAI-compatible server", n)
		}
		if pr.API != "" && pr.API != "responses" && pr.API != "chat" {
			add("providers.%s.api must be responses or chat", n)
		}
		if pr.KeyEnv != "" && !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(pr.KeyEnv) {
			add("providers.%s.key_env must be an environment variable name", n)
		}
	}

	priceNames := make([]string, 0, len(c.Prices))
	for n := range c.Prices {
		priceNames = append(priceNames, n)
	}
	sort.Strings(priceNames)
	for _, n := range priceNames {
		pr := c.Prices[n]
		if !refRe.MatchString(n) {
			add("prices: %q must look like provider:model or provider:*", n)
		}
		if pr.InputPerMTok < 0 || pr.OutputPerMTok < 0 {
			add("prices.%s: prices cannot be negative", n)
		}
	}

	b := c.Budget
	if b.PerCommandUSD < 0 || b.PerDayUSD < 0 || b.PerMonthUSD < 0 {
		add("budget: amounts cannot be negative (use 0 for no cap)")
	}
	for team, v := range b.Teams {
		if v < 0 {
			add("budget.teams.%s cannot be negative", team)
		}
	}
	if b.AlertAt <= 0 || b.AlertAt > 1 {
		add("budget.alert_at must be more than 0 and at most 1 (0.8 means alert at 80%%)")
	}
	if b.UnknownPrice.InputPerMTok < 0 || b.UnknownPrice.OutputPerMTok < 0 {
		add("budget.unknown_price cannot be negative")
	}

	for _, s := range c.Redaction.HostSuffixes {
		if strings.TrimSpace(s) == "" || strings.ContainsAny(s, " /:") {
			add("redaction.host_suffixes: %q is not a host name suffix", s)
		}
	}
	for _, s := range c.Redaction.Terms {
		if len(strings.TrimSpace(s)) < 3 {
			add("redaction.terms: %q is too short (at least 3 characters)", s)
		}
	}

	switch c.Keys.Backend {
	case "", "auto", "keychain", "file":
	default:
		add("keys.backend must be auto, keychain or file")
	}
	switch c.Telemetry {
	case "off", "on":
	default:
		add("telemetry must be on or off")
	}
	switch c.Sandbox {
	case "auto", "microvm", "docker", "gvisor":
	default:
		add("sandbox must be auto, microvm, docker or gvisor")
	}
	checkRef("guard.ai_check.model", c.Guard.AICheck.Model)
	if c.Guard.AICheck.Enabled && c.Guard.AICheck.Model == "" {
		add("guard.ai_check.model is required before the AI check can be turned on. Write it as provider:model")
	}
	if n := c.Guard.AICheck.TimeoutSeconds; n < 0 || n > MaxAICheckSeconds {
		add("guard.ai_check.timeout_seconds must be between 1 and %d (0 uses the default, %d)", MaxAICheckSeconds, DefaultAICheckSeconds)
	}
	if e := c.Notify.SlackWebhookEnv; e != "" && !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(e) {
		add("notify.slack_webhook_env must be an environment variable name, not the webhook address")
	}
	if len(p) > 0 {
		return &ValidationError{Problems: p}
	}
	return nil
}

// IsTask reports whether t is a routable task name.
func IsTask(t string) bool {
	for _, k := range Tasks {
		if k == t {
			return true
		}
	}
	return false
}

func isBuiltin(name string) bool {
	for _, b := range BuiltinProviders {
		if b == name {
			return true
		}
	}
	return false
}

// KnownProvider reports whether name is built in or configured.
func (c *Config) KnownProvider(name string) bool {
	if isBuiltin(name) {
		return true
	}
	_, ok := c.Providers[name]
	return ok
}

// Save writes the whole config (comments are not kept; use Set to edit one value).
func (c *Config) Save() error {
	if err := c.Validate(); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	return writeFile(c.Path, buf.Bytes())
}

// writeFile writes atomically with mode 0600 inside a 0700 folder.
func writeFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create folder: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".kestiro-*.tmp")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil && !isWindows() {
		tmp.Close()
		return fmt.Errorf("protect %s: %w", path, err)
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := core.ReplaceFile(name, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)
	return nil
}
