// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package connectors

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/codefreex/kestiro/pkg/rewind"
)

// Categories, in display order.
const (
	CodeHost        = "code_host"
	IssueTracker    = "issue_tracker"
	Chat            = "chat"
	Cloud           = "cloud"
	SecretsIdentity = "secrets_identity"
	Observability   = "observability"
	Database        = "database"
	AIModels        = "ai_models"
	SecurityTools   = "security_tools"
	SitesShops      = "sites_shops"
)

// Category is a group of services.
type Category struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Categories in display order.
var Categories = []Category{
	{CodeHost, "Code hosting"},
	{IssueTracker, "Issue tracking"},
	{Chat, "Chat and alerts"},
	{Cloud, "Cloud providers"},
	{SecretsIdentity, "Secrets and identity"},
	{Observability, "Observability"},
	{Database, "Databases"},
	{AIModels, "AI models"},
	{SecurityTools, "Security tools"},
	{SitesShops, "Websites and shops"},
}

// Service describes one connector.
type Service struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	// Icon names the service's logo in the console's icon set; empty means
	// a plain glyph.
	Icon string `json:"icon,omitempty"`
	// DefaultURL is the public service's API address.
	DefaultURL string `json:"default_url"`
	// NeedsURL is true when there is no public default (a Jira site).
	NeedsURL bool `json:"needs_url"`
	// TokenHelp says what to paste.
	TokenHelp string `json:"token_help"`
	// SharesModelKey is true for AI model providers: the key is the same
	// one Settings, Models uses.
	SharesModelKey bool `json:"shares_model_key,omitempty"`
	check          func(ctx context.Context, hc *http.Client, base, token string) (string, error)
}

func bearer(t string) map[string]string { return map[string]string{"Authorization": "Bearer " + t} }

// getField checks a token with GET base+path and returns one string field
// of the JSON answer (dot path) as the account.
func getField(path string, hdr func(string) map[string]string, field string) func(context.Context, *http.Client, string, string) (string, error) {
	return func(ctx context.Context, hc *http.Client, base, token string) (string, error) {
		var out any
		if err := call(ctx, hc, "GET", base+path, nil, hdr(token), &out); err != nil {
			return "", err
		}
		return dig(out, field), nil
	}
}

func dig(v any, path string) string {
	if path == "" {
		return ""
	}
	for _, p := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = m[p]
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return fmt.Sprintf("%.0f", x)
	}
	return ""
}

// Services are the connectors Kestiro knows, in display order.
var Services = []Service{
	// Code hosting
	{ID: "github", Name: "GitHub", Category: CodeHost, Icon: "github", DefaultURL: "https://api.github.com",
		TokenHelp: "A fine-grained personal access token with read access to code, issues and pull requests. To open fix pull requests it also needs write access to contents and pull requests, and to commit statuses for the note on the commit.", check: checkGitHub},
	{ID: "gitlab", Name: "GitLab", Category: CodeHost, Icon: "gitlab", DefaultURL: "https://gitlab.com",
		TokenHelp: "A personal or project access token with the api scope, which opening merge requests needs (read_api to read only).", check: checkGitLab},
	{ID: "bitbucket", Name: "Bitbucket", Category: CodeHost, Icon: "bitbucket", DefaultURL: "https://api.bitbucket.org",
		TokenHelp: "A workspace or repository access token, or your Atlassian account email and an API token written as email:token. It needs read access to repositories, and write access to repositories and pull requests to open fix pull requests.",
		check:     checkBitbucket},
	{ID: "azure_devops", Name: "Azure DevOps", Category: CodeHost, NeedsURL: true,
		TokenHelp: "A personal access token with Code (read and write) access, and your organization's address, for example https://dev.azure.com/your-organization. For your own server, give the address of the collection.",
		check:     checkAzure},
	// Issue tracking
	{ID: "jira", Name: "Jira", Category: IssueTracker, Icon: "jira", NeedsURL: true,
		TokenHelp: "Your Atlassian account email and an API token, written as email:token, and your site address.", check: checkJira},
	{ID: "linear", Name: "Linear", Category: IssueTracker, Icon: "linear", DefaultURL: "https://api.linear.app",
		TokenHelp: "A personal API key from Linear settings.", check: checkLinear},
	// Chat and alerts
	{ID: "slack", Name: "Slack", Category: Chat, DefaultURL: "https://slack.com",
		TokenHelp: "A bot token (starts with xoxb-) for an app installed in your workspace, with channels:read and chat:write.", check: checkSlack},
	{ID: "pagerduty", Name: "PagerDuty", Category: Chat, Icon: "pagerduty", DefaultURL: "https://api.pagerduty.com",
		TokenHelp: "A read-only or full REST API key.",
		check:     getField("/abilities", func(t string) map[string]string { return map[string]string{"Authorization": "Token token=" + t} }, "")},
	{ID: "opsgenie", Name: "Opsgenie", Category: Chat, Icon: "opsgenie", DefaultURL: "https://api.opsgenie.com",
		TokenHelp: "An API key from an Opsgenie integration.",
		check:     getField("/v2/account", func(t string) map[string]string { return map[string]string{"Authorization": "GenieKey " + t} }, "data.name")},
	// Cloud providers
	{ID: "cloudflare", Name: "Cloudflare", Category: Cloud, Icon: "cloudflare", DefaultURL: "https://api.cloudflare.com",
		TokenHelp: "An API token with only the permissions Kestiro needs.",
		check:     getField("/client/v4/user/tokens/verify", bearer, "result.status")},
	{ID: "vercel", Name: "Vercel", Category: Cloud, Icon: "vercel", DefaultURL: "https://api.vercel.com",
		TokenHelp: "An access token from your Vercel account settings.", check: getField("/v2/user", bearer, "user.username")},
	{ID: "digitalocean", Name: "DigitalOcean", Category: Cloud, Icon: "digitalocean", DefaultURL: "https://api.digitalocean.com",
		TokenHelp: "A personal access token, read scope is enough to look around.", check: getField("/v2/account", bearer, "account.email")},
	// Secrets and identity
	{ID: "vault", Name: "Vault", Category: SecretsIdentity, Icon: "vault", NeedsURL: true,
		TokenHelp: "A Vault token with a narrow policy, and your Vault address.",
		check:     getField("/v1/auth/token/lookup-self", func(t string) map[string]string { return map[string]string{"X-Vault-Token": t} }, "data.display_name")},
	{ID: "okta", Name: "Okta", Category: SecretsIdentity, Icon: "okta", NeedsURL: true,
		TokenHelp: "A read-only API token, and your Okta address (https://your-org.okta.com).",
		check:     getField("/api/v1/users/me", func(t string) map[string]string { return map[string]string{"Authorization": "SSWS " + t} }, "profile.login")},
	{ID: "1password", Name: "1Password", Category: SecretsIdentity, Icon: "1password", NeedsURL: true,
		TokenHelp: "A Connect server token, and your 1Password Connect server address.",
		check:     getField("/v1/vaults", bearer, "")},
	// Observability
	{ID: "sentry", Name: "Sentry", Category: Observability, Icon: "sentry", DefaultURL: "https://sentry.io",
		TokenHelp: "A user auth token with project:read and event:read.", check: getField("/api/0/", bearer, "user.email")},
	{ID: "datadog", Name: "Datadog", Category: Observability, Icon: "datadog", DefaultURL: "https://api.datadoghq.com",
		TokenHelp: "An API key. For EU or other sites, give your site's API address.",
		check:     getField("/api/v1/validate", func(t string) map[string]string { return map[string]string{"DD-API-KEY": t} }, "")},
	{ID: "grafana", Name: "Grafana", Category: Observability, Icon: "grafana", NeedsURL: true,
		TokenHelp: "A service account token with the Viewer role, and your Grafana address.", check: getField("/api/user", bearer, "login")},
	// Databases
	{ID: "neon", Name: "Neon", Category: Database, Icon: "neon", DefaultURL: "https://console.neon.tech",
		TokenHelp: "A Neon API key.", check: getField("/api/v2/users/me", bearer, "email")},
	{ID: "supabase", Name: "Supabase", Category: Database, Icon: "supabase", DefaultURL: "https://api.supabase.com",
		TokenHelp: "A personal access token from your Supabase account.", check: getField("/v1/projects", bearer, "")},
	// AI models
	{ID: "anthropic", Name: "Anthropic", Category: AIModels, Icon: "anthropic", DefaultURL: "https://api.anthropic.com", SharesModelKey: true,
		TokenHelp: "An API key from the Anthropic Console. It is the same key Settings, Models uses.",
		check: getField("/v1/models", func(t string) map[string]string {
			return map[string]string{"x-api-key": t, "anthropic-version": "2023-06-01"}
		}, "")},
	{ID: "openai", Name: "OpenAI", Category: AIModels, DefaultURL: "https://api.openai.com", SharesModelKey: true,
		TokenHelp: "An API key from the OpenAI platform. It is the same key Settings, Models uses.", check: getField("/v1/models", bearer, "")},
	{ID: "mistral", Name: "Mistral AI", Category: AIModels, Icon: "mistralai", DefaultURL: "https://api.mistral.ai", SharesModelKey: true,
		TokenHelp: "An API key from La Plateforme. It is the same key Settings, Models uses.", check: getField("/v1/models", bearer, "")},
	// Security tools
	{ID: "snyk", Name: "Snyk", Category: SecurityTools, Icon: "snyk", DefaultURL: "https://api.snyk.io",
		TokenHelp: "A personal or service account API token.",
		check:     getField("/rest/self?version=2024-10-15", func(t string) map[string]string { return map[string]string{"Authorization": "token " + t} }, "data.attributes.username")},
	{ID: "semgrep", Name: "Semgrep", Category: SecurityTools, DefaultURL: "https://semgrep.dev",
		TokenHelp: "A Semgrep AppSec Platform API token with Web API access.", check: getField("/api/v1/me", bearer, "user.name")},
	// Websites and shops
	{ID: "wordpress", Name: "WordPress", Category: SitesShops, Icon: "wordpress", NeedsURL: true,
		TokenHelp: "Your user name and an application password (Users, Profile, Application Passwords), written as name:password, and the address of the site. An administrator lets Kestiro see plugins and people.",
		check:     checkSite("wordpress", "/wp-json/wp/v2/users/me?context=edit", "username")},
	{ID: "woocommerce", Name: "WooCommerce", Category: SitesShops, Icon: "woocommerce", NeedsURL: true,
		TokenHelp: "A REST API key (WooCommerce, Settings, Advanced, REST API), written as consumer key:consumer secret, and the address of the shop. Read is enough to look; undoing changes needs write.",
		check:     checkSite("woocommerce", "/wp-json/wc/v3/system_status", "environment.site_url")},
	{ID: "shopify", Name: "Shopify", Category: SitesShops, Icon: "shopify", NeedsURL: true,
		TokenHelp: "The Admin API access token of a custom app (Settings, Apps), and the address https://your-shop.myshopify.com. Read access is enough to look; undoing changes needs write.",
		check:     checkSite("shopify", "/admin/api/"+shopifyVersion+"/shop.json", "shop.name")},
	{ID: "stripe", Name: "Stripe", Category: SitesShops, Icon: "stripe", DefaultURL: rewind.StripeAddress,
		TokenHelp: "A restricted key with read access (Developers, API keys). Undoing changes to customers, products and prices needs write access to those. Kestiro never moves money.", check: checkStripe},
}

// CategoryName returns a category's display name.
func CategoryName(id string) string {
	for _, c := range Categories {
		if c.ID == id {
			return c.Name
		}
	}
	return "Other"
}
