// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// tokenAPI describes a service whose credential is one token and whose API
// has a harmless call that says who the token belongs to. Every request
// listed here only reads; the token travels in a header, never in an address.
type tokenAPI struct {
	name, label, kind string
	// match recognises the token on its own. named is true when the value
	// has no mark of its own, so Detect skips it and only a finding rule
	// names the service.
	match string
	named bool
	// base is the address of the API, path its "who am I" call.
	base, path string
	// auth says how the token is sent: bearer (default), token, Token,
	// pagerduty (Authorization: Token token=), plain, bot,
	// basic (token as the user name), user:<name> (token as the password),
	// api-key (Authorization: Api-Key), or the name of a header.
	auth    string
	headers string // extra headers: "Name: value\nName: value"
	// body turns the call into a POST; only for services that offer their
	// "who am I" call that way.
	body string
	// deadIf is a text in a refusal that means the token itself is invalid,
	// for services that do not answer 401.
	deadIf string
	// account and scopes are places in the JSON answer ("user.login|email").
	account, scopes string
	// lists are further calls that name what the token opens.
	lists []listCall
	// gives is what such a token can do as a rule, and data the class of
	// what it touches.
	gives, data string
	// page is where a person makes and removes tokens.
	page string
	// revoke is the call with which a token removes itself.
	revoke string
}

// listCall names things a token can open.
type listCall struct {
	path  string // GET
	items string // where the list is ("" = the answer itself)
	name  string // fields of an item, first one that is set
	level string // field that holds the level of access
	kind  string // "repository", "project"
}

const (
	dataModels = "model use and spending"
	dataCode   = "source code"
	dataInfra  = "servers and hosting"
	dataPeople = "customer data"
	dataMoney  = "payments"
	dataMail   = "messages sent in your name"
	dataWork   = "company documents and tasks"
)

var tokenAPIs = []*tokenAPI{
	{name: "gitlab", label: "GitLab", kind: "GitLab access token", match: `^glpat-[A-Za-z0-9_\-.]{20,}(?:\.[a-z0-9]{9})?$`, base: "https://gitlab.com", path: "/api/v4/personal_access_tokens/self", auth: "PRIVATE-TOKEN", account: "name", scopes: "scopes",
		lists: []listCall{{path: "/api/v4/projects?membership=true&per_page=100&order_by=last_activity_at", name: "path_with_namespace", level: "permissions.project_access.access_level", kind: "repository"}},
		gives: "Reads and changes the projects of its owner", data: dataCode, page: "https://gitlab.com/-/user_settings/personal_access_tokens", revoke: "DELETE /api/v4/personal_access_tokens/self"},
	{name: "openai", label: "OpenAI", kind: "OpenAI API key", match: `^sk-(?:proj-|svcacct-|None-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}$`, base: "https://api.openai.com", path: "/v1/models", gives: "Runs models on the account's bill and reads its files, fine-tuned models and stored answers", data: dataModels, page: "https://platform.openai.com/api-keys"},
	{name: "openai-admin", label: "OpenAI", kind: "OpenAI admin key", match: `^sk-admin-[A-Za-z0-9_\-]{40,}$`, base: "https://api.openai.com", path: "/v1/organization/projects?limit=100", lists: []listCall{{path: "/v1/organization/projects?limit=100", items: "data", name: "name", kind: "project"}}, gives: "Manages the members, projects and keys of the organization", data: dataModels, page: "https://platform.openai.com/settings/organization/admin-keys"},
	{name: "anthropic", label: "Anthropic", kind: "Anthropic API key", match: `^sk-ant-api\d\d-[A-Za-z0-9_\-]{80,}$`, base: "https://api.anthropic.com", path: "/v1/models", auth: "x-api-key", headers: "anthropic-version: 2023-06-01", gives: "Runs models on the organization's bill and reads the files stored in its workspace", data: dataModels, page: "https://console.anthropic.com/settings/keys"},
	{name: "anthropic-admin", label: "Anthropic", kind: "Anthropic admin key", match: `^sk-ant-admin\d\d-[A-Za-z0-9_\-]{80,}$`, base: "https://api.anthropic.com", path: "/v1/organizations/me", auth: "x-api-key", headers: "anthropic-version: 2023-06-01", account: "name", lists: []listCall{{path: "/v1/organizations/workspaces?limit=100", items: "data", name: "name", kind: "workspace"}}, gives: "Manages the members, workspaces and keys of the organization", data: dataModels, page: "https://console.anthropic.com/settings/admin-keys"},
	{name: "openrouter", label: "OpenRouter", kind: "OpenRouter API key", match: `^sk-or-v1-[a-f0-9]{64}$`, base: "https://openrouter.ai", path: "/api/v1/key", account: "data.label", gives: "Runs models on the account's credits", data: dataModels, page: "https://openrouter.ai/settings/keys"},
	{name: "groq", label: "Groq", kind: "Groq API key", match: `^gsk_[A-Za-z0-9]{52}$`, base: "https://api.groq.com", path: "/openai/v1/models", gives: "Runs models on the account's bill", data: dataModels, page: "https://console.groq.com/keys"},
	{name: "xai", label: "xAI", kind: "xAI API key", match: `^xai-[A-Za-z0-9]{80}$`, base: "https://api.x.ai", path: "/v1/api-key", deadIf: "Incorrect API key", account: "name", scopes: "acls", gives: "Runs models on the team's bill", data: dataModels, page: "https://console.x.ai"},
	{name: "replicate", label: "Replicate", kind: "Replicate API token", match: `^r8_[A-Za-z0-9]{37,}$`, base: "https://api.replicate.com", path: "/v1/account", account: "username", gives: "Runs models on the account's bill and reads its models and past runs", data: dataModels, page: "https://replicate.com/account/api-tokens"},
	{name: "huggingface", label: "Hugging Face", kind: "Hugging Face token", match: `^hf_[A-Za-z]{34}$`, base: "https://huggingface.co", path: "/api/whoami-v2", account: "name", scopes: "auth.accessToken.role", lists: []listCall{{path: "/api/whoami-v2", items: "orgs", name: "name", level: "roleInOrg", kind: "organization"}}, gives: "Reads, and with write access changes, private models and datasets", data: dataCode, page: "https://huggingface.co/settings/tokens"},
	{name: "elevenlabs", label: "ElevenLabs", kind: "ElevenLabs API key", match: `^sk_[a-f0-9]{48}$`, base: "https://api.elevenlabs.io", path: "/v1/user", auth: "xi-api-key", account: "first_name", gives: "Makes speech on the account's credits and reads its voices and history", data: dataModels, page: "https://elevenlabs.io/app/settings/api-keys"},
	{name: "npm", label: "npm", kind: "npm access token", match: `^npm_[A-Za-z0-9]{36}$`, base: "https://registry.npmjs.org", path: "/-/whoami", account: "username", lists: []listCall{{path: "/-/user/{account}/package", items: "*", kind: "package"}}, gives: "Reads private packages and, unless it is read-only, publishes new versions of the packages of its owner", data: dataCode, page: "https://www.npmjs.com/settings/~/tokens"},
	{name: "digitalocean", label: "DigitalOcean", kind: "DigitalOcean access token", match: `^do[opr]_v1_[a-f0-9]{64}$`, base: "https://api.digitalocean.com", path: "/v2/account", account: "account.team.name|account.email",
		lists: []listCall{{path: "/v2/droplets?per_page=100", items: "droplets", name: "name", kind: "server"}, {path: "/v2/databases", items: "databases", name: "name", kind: "database"}, {path: "/v2/kubernetes/clusters", items: "kubernetes_clusters", name: "name", kind: "cluster"}},
		gives: "Controls the servers, databases and storage of the account", data: dataInfra, page: "https://cloud.digitalocean.com/account/api/tokens"},
	{name: "heroku", label: "Heroku", kind: "Heroku API key", match: `^HRKU-[A-Za-z0-9_\-]{30,}$`, base: "https://api.heroku.com", path: "/account", headers: "Accept: application/vnd.heroku+json; version=3", account: "email", lists: []listCall{{path: "/apps", name: "name", kind: "app"}}, gives: "Controls the apps of its owner, including their settings and databases", data: dataInfra, page: "https://dashboard.heroku.com/account/applications"},
	{name: "vercel", label: "Vercel", kind: "Vercel access token", match: `^vc[pkirao]_[A-Za-z0-9_\-]{40,}$`, base: "https://api.vercel.com", path: "/v2/user", deadIf: "invalidToken", account: "user.username", lists: []listCall{{path: "/v9/projects?limit=100", items: "projects", name: "name", kind: "project"}}, gives: "Deploys projects and reads their settings", data: dataInfra, page: "https://vercel.com/account/settings/tokens"},
	{name: "netlify", label: "Netlify", kind: "Netlify access token", match: `^nf[pcuob]_[A-Za-z0-9_\-]{36,}$`, base: "https://api.netlify.com", path: "/api/v1/user", account: "full_name|email", lists: []listCall{{path: "/api/v1/sites?per_page=100", name: "name", kind: "site"}}, gives: "Deploys sites and reads their settings", data: dataInfra, page: "https://app.netlify.com/user/applications"},
	{name: "render", label: "Render", kind: "Render API key", match: `^rnd_[A-Za-z0-9]{28,}$`, base: "https://api.render.com", path: "/v1/owners?limit=100", lists: []listCall{{path: "/v1/services?limit=100", name: "service.name", kind: "service"}}, gives: "Controls services and databases of the workspace", data: dataInfra, page: "https://dashboard.render.com/u/settings#api-keys"},
	{name: "supabase", label: "Supabase", kind: "Supabase access token", match: `^sbp_[a-f0-9]{40}$`, base: "https://api.supabase.com", path: "/v1/projects", lists: []listCall{{path: "/v1/projects", name: "name", kind: "database"}}, gives: "Manages the projects and databases of its owner", data: dataPeople, page: "https://supabase.com/dashboard/account/tokens"},
	{name: "neon", label: "Neon", kind: "Neon API key", match: `^napi_[a-z0-9]{60,}$`, base: "https://console.neon.tech", path: "/api/v2/users/me", account: "email", lists: []listCall{{path: "/api/v2/projects?limit=100", items: "projects", name: "name", kind: "database"}}, gives: "Manages the databases of its owner", data: dataPeople, page: "https://console.neon.tech/app/settings/api-keys"},
	{name: "terraform-cloud", label: "HCP Terraform", kind: "HCP Terraform token", match: `^[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,}$`, base: "https://app.terraform.io", path: "/api/v2/account/details", account: "data.attributes.username", lists: []listCall{{path: "/api/v2/organizations", items: "data", name: "attributes.name", kind: "organization"}}, gives: "Reads and changes infrastructure plans and their stored state", data: dataInfra, page: "https://app.terraform.io/app/settings/tokens"},
	{name: "pulumi", label: "Pulumi", kind: "Pulumi access token", match: `^pul-[a-f0-9]{40}$`, base: "https://api.pulumi.com", path: "/api/user", auth: "token", account: "githubLogin|name", lists: []listCall{{path: "/api/user", items: "organizations", name: "githubLogin|name", kind: "organization"}}, gives: "Reads and changes infrastructure stacks and their secrets", data: dataInfra, page: "https://app.pulumi.com/account/tokens"},
	{name: "doppler", label: "Doppler", kind: "Doppler token", match: `^dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9_.\-]{40,}$`, base: "https://api.doppler.com", path: "/v3/me", account: "workplace.name", lists: []listCall{{path: "/v3/projects?per_page=100", items: "projects", name: "name", kind: "project"}}, gives: "Reads the secrets kept in Doppler", data: dataInfra, page: "https://dashboard.doppler.com"},
	{name: "buildkite", label: "Buildkite", kind: "Buildkite access token", match: `^bkua_[a-z0-9]{40}$`, base: "https://api.buildkite.com", path: "/v2/access-token", account: "uuid", scopes: "scopes", lists: []listCall{{path: "/v2/organizations", name: "name", kind: "organization"}}, gives: "Reads or changes build pipelines", data: dataCode, page: "https://buildkite.com/user/api-access-tokens", revoke: "DELETE /v2/access-token"},
	{name: "circleci", label: "CircleCI", kind: "CircleCI access token", match: `^CCI(?:PAT|PRJ)_[A-Za-z0-9_]{40,}$`, base: "https://circleci.com", path: "/api/v2/me", auth: "Circle-Token", account: "login", lists: []listCall{{path: "/api/v2/me/collaborations", name: "name", kind: "organization"}}, gives: "Runs pipelines and changes their settings", data: dataCode, page: "https://app.circleci.com/settings/user/tokens"},
	{name: "sentry", label: "Sentry", kind: "Sentry user token", match: `^sntryu_[a-f0-9]{64}$`, base: "https://sentry.io", path: "/api/0/organizations/", lists: []listCall{{path: "/api/0/organizations/", name: "slug", kind: "organization"}}, gives: "Reads error reports, which often hold customer data", data: dataPeople, page: "https://sentry.io/settings/account/api/auth-tokens/"},
	{name: "postman", label: "Postman", kind: "Postman API key", match: `^PMAK-[a-f0-9]{24}-[a-f0-9]{34}$`, base: "https://api.getpostman.com", path: "/me", auth: "X-Api-Key", account: "user.username|user.fullName", lists: []listCall{{path: "/workspaces", items: "workspaces", name: "name", kind: "workspace"}}, gives: "Reads collections and environments, which often hold other keys", data: dataCode, page: "https://go.postman.co/settings/me/api-keys"},
	{name: "discord", label: "Discord", kind: "Discord bot token", match: `^[MNO][A-Za-z0-9_\-]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}$`, base: "https://discord.com", path: "/api/v10/users/@me", auth: "bot", account: "username", lists: []listCall{{path: "/api/v10/users/@me/guilds", name: "name", kind: "server"}}, gives: "Acts as the bot in every server it has joined", data: dataMail, page: "https://discord.com/developers/applications"},
	{name: "sendgrid", label: "SendGrid", kind: "SendGrid API key", match: `^SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}$`, base: "https://api.sendgrid.com", path: "/v3/scopes", scopes: "scopes", gives: "Sends email in your name", data: dataMail, page: "https://app.sendgrid.com/settings/api_keys"},
	{name: "mailgun", label: "Mailgun", kind: "Mailgun API key", match: `^key-[a-f0-9]{32}$`, base: "https://api.mailgun.net", path: "/v4/domains?limit=100", auth: "user:api", lists: []listCall{{path: "/v4/domains?limit=100", items: "items", name: "name", kind: "mail domain"}}, gives: "Sends email in your name and reads the log of messages", data: dataMail, page: "https://app.mailgun.com/settings/api_security"},
	{name: "brevo", label: "Brevo", kind: "Brevo API key", match: `^xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}$`, base: "https://api.brevo.com", path: "/v3/account", auth: "api-key", account: "companyName|email", gives: "Sends email and reads contact lists", data: dataPeople, page: "https://app.brevo.com/settings/keys/api"},
	{name: "mailchimp", label: "Mailchimp", kind: "Mailchimp API key", match: `^[a-f0-9]{32}-us\d{1,2}$`, base: "https://{dc}.api.mailchimp.com", path: "/3.0/", auth: "user:kestiro", account: "account_name", lists: []listCall{{path: "/3.0/lists?count=100&fields=lists.name", items: "lists", name: "name", kind: "contact list"}}, gives: "Reads contact lists and sends campaigns", data: dataPeople, page: "https://admin.mailchimp.com/account/api/"},
	{name: "klaviyo", label: "Klaviyo", kind: "Klaviyo private key", match: `^pk_[a-f0-9]{34}$`, base: "https://a.klaviyo.com", path: "/api/accounts", auth: "klaviyo", headers: "revision: 2024-10-15", account: "data.0.attributes.contact_information.organization_name", gives: "Reads customer profiles and sends campaigns, as far as its scopes allow", data: dataPeople, page: "https://www.klaviyo.com/settings/account/api-keys"},
	{name: "notion", label: "Notion", kind: "Notion integration token", match: `^(?:ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43})$`, base: "https://api.notion.com", path: "/v1/users/me", headers: "Notion-Version: 2022-06-28", account: "bot.workspace_name|name", gives: "Reads, and usually changes, the pages shared with the integration", data: dataWork, page: "https://www.notion.so/my-integrations"},
	{name: "airtable", label: "Airtable", kind: "Airtable access token", match: `^pat[A-Za-z0-9]{14}\.[a-f0-9]{64}$`, base: "https://api.airtable.com", path: "/v0/meta/whoami", account: "email|id", scopes: "scopes", lists: []listCall{{path: "/v0/meta/bases", items: "bases", name: "name", level: "permissionLevel", kind: "database"}}, gives: "Reads or changes the tables it was given", data: dataPeople, page: "https://airtable.com/create/tokens"},
	{name: "figma", label: "Figma", kind: "Figma access token", match: `^fig[dorhu]+_[A-Za-z0-9_\-]{40,}$`, base: "https://api.figma.com", path: "/v1/me", auth: "X-Figma-Token", deadIf: "Invalid token", account: "handle|email", gives: "Reads design files", data: dataWork, page: "https://www.figma.com/settings"},
	{name: "linear", label: "Linear", kind: "Linear API key", match: `^lin_api_[A-Za-z0-9]{40}$`, base: "https://api.linear.app", path: "/graphql", auth: "plain", body: `{"query":"{ viewer { name organization { name } teams { nodes { name } } } }"}`, deadIf: "AUTHENTICATION_ERROR", account: "data.viewer.organization.name", lists: []listCall{{path: "", items: "data.viewer.teams.nodes", name: "name", kind: "team"}}, gives: "Reads and changes issues", data: dataWork, page: "https://linear.app/settings/account/security"},
	{name: "asana", label: "Asana", kind: "Asana access token", match: `^[12]/\d{10,20}(?:/\d{10,20})?:[a-f0-9]{32}$`, base: "https://app.asana.com", path: "/api/1.0/users/me", account: "data.name", lists: []listCall{{path: "/api/1.0/users/me", items: "data.workspaces", name: "name", kind: "workspace"}}, gives: "Reads and changes the tasks its owner can see", data: dataWork, page: "https://app.asana.com/0/my-apps"},
	{name: "hubspot", label: "HubSpot", kind: "HubSpot private app token", match: `^pat-(?:na|eu|ap)\d-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`, base: "https://api.hubapi.com", path: "/account-info/v3/details", account: "portalId", gives: "Reads or changes contacts, companies and deals, as far as its scopes allow", data: dataPeople, page: "https://app.hubspot.com/private-apps"},
	{name: "typeform", label: "Typeform", kind: "Typeform access token", match: `^tfp_[A-Za-z0-9_\-=.]{50,}$`, base: "https://api.typeform.com", path: "/me", account: "alias|email", lists: []listCall{{path: "/forms?page_size=100", items: "items", name: "title", kind: "form"}}, gives: "Reads forms and their answers", data: dataPeople, page: "https://admin.typeform.com/user/tokens"},
	{name: "contentful", label: "Contentful", kind: "Contentful management token", match: `^CFPAT-[A-Za-z0-9_\-]{43}$`, base: "https://api.contentful.com", path: "/users/me", account: "email", lists: []listCall{{path: "/spaces?limit=100", items: "items", name: "name", kind: "space"}}, gives: "Reads and changes published content", data: dataWork, page: "https://app.contentful.com/account/profile/cma_tokens"},
	{name: "newrelic", label: "New Relic", kind: "New Relic user key", match: `^NRAK-[A-Z0-9]{27}$`, base: "https://api.newrelic.com", path: "/graphql", auth: "API-Key", body: `{"query":"{ actor { user { name } accounts { name } } }"}`, account: "data.actor.user.name", lists: []listCall{{path: "", items: "data.actor.accounts", name: "name", kind: "account"}}, gives: "Reads and changes monitoring data and settings", data: dataInfra, page: "https://one.newrelic.com/api-keys"},
	{name: "square", label: "Square", kind: "Square access token", match: `^EAAA[A-Za-z0-9_\-]{60}$`, base: "https://connect.squareup.com", path: "/v2/merchants", account: "merchant.0.business_name", lists: []listCall{{path: "/v2/locations", items: "locations", name: "name", kind: "payment account"}}, gives: "Takes and refunds payments and reads customers", data: dataMoney, page: "https://developer.squareup.com/apps"},
	{name: "cloudflare", label: "Cloudflare", kind: "Cloudflare API token", match: `^cf(?:ut|at)_[A-Za-z0-9]{40,}$`, base: "https://api.cloudflare.com", path: "/client/v4/user/tokens/verify", deadIf: "Invalid", account: "result.id", lists: []listCall{{path: "/client/v4/accounts?per_page=50", items: "result", name: "name", kind: "account"}, {path: "/client/v4/zones?per_page=50", items: "result", name: "name", kind: "domain"}}, gives: "Changes domains, traffic rules and workers, as far as it was allowed", data: dataInfra, page: "https://dash.cloudflare.com/profile/api-tokens"},
	{name: "cerebras", label: "Cerebras", kind: "Cerebras API key", match: `^csk-[a-z0-9]{48}$`, base: "https://api.cerebras.ai", path: "/v1/models", gives: "Runs models on the account's bill", data: dataModels, page: "https://cloud.cerebras.ai"},
	{name: "fireworks", label: "Fireworks AI", kind: "Fireworks AI API key", match: `^fw_[A-Za-z0-9]{22,24}$`, base: "https://api.fireworks.ai", path: "/v1/accounts/fireworks/models?pageSize=1", gives: "Runs models on the account's bill", data: dataModels, page: "https://fireworks.ai/account/api-keys"},
	{name: "together", label: "Together AI", kind: "Together AI API key", match: `^tgp_v1_[A-Za-z0-9_\-]{43}$`, base: "https://api.together.ai", path: "/v1/models", gives: "Runs models on the account's bill", data: dataModels, page: "https://api.together.ai/settings/api-keys"},
	{name: "pinecone", label: "Pinecone", kind: "Pinecone API key", match: `^pcsk_[A-Za-z0-9]{5,7}_[A-Za-z0-9]{58,75}$`, base: "https://api.pinecone.io", path: "/indexes", auth: "Api-Key", headers: "X-Pinecone-Api-Version: 2026-04", lists: []listCall{{path: "/indexes", items: "indexes", name: "name", kind: "index"}}, gives: "Reads and changes the indexes of the project", data: dataPeople, page: "https://app.pinecone.io"},
	{name: "langsmith", label: "LangSmith", kind: "LangSmith API key", match: `^lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}$`, base: "https://api.smith.langchain.com", path: "/api/v1/workspaces", auth: "X-Api-Key", lists: []listCall{{path: "/api/v1/workspaces", name: "display_name", kind: "workspace"}}, gives: "Reads and changes traces, datasets and workspaces", data: dataWork, page: "https://smith.langchain.com/settings"},
	{name: "bitbucket", label: "Bitbucket", kind: "Bitbucket access token", match: `^ATCTT3xFfG[A-Za-z0-9_\-]{160,}$`, base: "https://api.bitbucket.org", path: "/2.0/user", account: "display_name|username", gives: "Reads and changes the repositories the token can open", data: dataCode, page: "https://bitbucket.org/account/settings/api-tokens/"},
	{name: "resend", label: "Resend", kind: "Resend API key", match: `^re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}$`, base: "https://api.resend.com", path: "/domains", lists: []listCall{{path: "/domains", items: "data", name: "name", kind: "mail domain"}}, gives: "Sends email in your name", data: dataMail, page: "https://resend.com/api-keys"},
	{name: "tailscale", label: "Tailscale", kind: "Tailscale API key", match: `^tskey-api-[A-Za-z0-9]{10,20}-[A-Za-z0-9]{20,40}$`, base: "https://api.tailscale.com", path: "/api/v2/tailnet/-/devices", lists: []listCall{{path: "/api/v2/tailnet/-/devices", items: "devices", name: "hostname|name", kind: "device"}}, gives: "Reads and changes the devices of the tailnet", data: dataInfra, page: "https://login.tailscale.com/admin/settings/keys"},
	{name: "crates", label: "crates.io", kind: "crates.io API token", match: `^cio[A-Za-z0-9]{32,}$`, base: "https://crates.io", path: "/api/v1/me", auth: "plain", account: "user.login|user.name", gives: "Publishes crates as its owner", data: dataCode, page: "https://crates.io/settings/tokens"},
	{name: "rubygems", label: "RubyGems", kind: "RubyGems API key", match: `^rubygems_[a-f0-9]{48}$`, base: "https://rubygems.org", path: "/api/v1/gems.json", auth: "plain", gives: "Publishes gems as its owner", data: dataCode, page: "https://rubygems.org/profile/api_keys"},
	{name: "sourcegraph", label: "Sourcegraph", kind: "Sourcegraph access token", match: `^sgp_[a-f0-9]{16}_[a-f0-9]{40}$`, base: "https://sourcegraph.com", path: "/.api/graphql", auth: "token", body: `{"query":"query { currentUser { username } }"}`, deadIf: "Invalid access token", account: "data.currentUser.username", gives: "Reads the code the token can search", data: dataCode, page: "https://sourcegraph.com/users"},
	{name: "planetscale", label: "PlanetScale", kind: "PlanetScale service token", match: `^pscale_(?:tkn|oauth)_[A-Za-z0-9_\-]{32,64}$`, base: "https://api.planetscale.com", path: "/v1/organizations", lists: []listCall{{path: "/v1/organizations", items: "data", name: "name", kind: "organization"}}, gives: "Reads and changes the databases the token can open", data: dataPeople, page: "https://app.planetscale.com"},
	{name: "azure-devops", label: "Azure DevOps", kind: "Azure DevOps personal access token", match: `^[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4}$`, base: "https://app.vssps.visualstudio.com", path: "/_apis/profile/profiles/me?api-version=7.1", auth: "user:", account: "displayName|emailAddress", gives: "Reads and changes the projects the token can open", data: dataCode, page: "https://dev.azure.com"},
	{name: "yandex", label: "Yandex Cloud", kind: "Yandex Cloud API key", match: `^AQVN[A-Za-z0-9_\-]{35,38}$`, base: "https://resource-manager.api.cloud.yandex.net", path: "/resource-manager/v1/clouds", auth: "api-key", lists: []listCall{{path: "/resource-manager/v1/clouds", items: "clouds", name: "name", kind: "cloud"}}, gives: "Reads and changes the clouds the key can open", data: dataInfra, page: "https://console.yandex.cloud"},
	{name: "linode", label: "Linode", kind: "Linode access token", match: `^[a-f0-9]{64}$`, named: true, base: "https://api.linode.com", path: "/v4/account", account: "email|username", lists: []listCall{{path: "/v4/linode/instances", items: "data", name: "label", kind: "server"}}, gives: "Controls the servers of the account", data: dataInfra, page: "https://cloud.linode.com/profile/tokens"},
	{name: "hetzner", label: "Hetzner Cloud", kind: "Hetzner Cloud API token", match: `^[A-Za-z0-9]{64}$`, named: true, base: "https://api.hetzner.cloud", path: "/v1/locations", lists: []listCall{{path: "/v1/servers", items: "servers", name: "name", kind: "server"}}, gives: "Controls the servers of the project", data: dataInfra, page: "https://console.hetzner.cloud"},
	{name: "vultr", label: "Vultr", kind: "Vultr API key", match: `^[A-Z0-9]{36}$`, named: true, base: "https://api.vultr.com", path: "/v2/account", account: "account.name|account.email", lists: []listCall{{path: "/v2/instances", items: "instances", name: "label", kind: "server"}}, gives: "Controls the servers of the account", data: dataInfra, page: "https://my.vultr.com/settings/#settingsapi"},
	{name: "fastly", label: "Fastly", kind: "Fastly API token", match: `^[A-Za-z0-9_\-]{32}$`, named: true, base: "https://api.fastly.com", path: "/current_user", auth: "Fastly-Key", account: "login|name", lists: []listCall{{path: "/service", name: "name", kind: "service"}}, gives: "Changes the services the token can open", data: dataInfra, page: "https://manage.fastly.com/account/personal/tokens"},
	{name: "railway", label: "Railway", kind: "Railway API token", match: `^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`, named: true, base: "https://backboard.railway.app", path: "/graphql/v2", body: `{"query":"{ me { name email } }"}`, deadIf: "Not Authorized", account: "data.me.email|data.me.name", gives: "Reads and changes the projects the token can open", data: dataInfra, page: "https://railway.app/account/tokens"},
	{name: "firecrawl", label: "Firecrawl", kind: "Firecrawl API key", match: `^fc-[a-f0-9]{32}$`, base: "https://api.firecrawl.dev", path: "/v2/team/credit-usage", gives: "Crawls pages on the team's credits", data: dataWork, page: "https://www.firecrawl.dev/app/api-keys"},
	{name: "mistral", label: "Mistral AI", kind: "Mistral AI API key", match: `^[A-Za-z0-9]{32}$`, named: true, base: "https://api.mistral.ai", path: "/v1/models", gives: "Runs models on the account's bill", data: dataModels, page: "https://console.mistral.ai/api-keys"},
	{name: "cohere", label: "Cohere", kind: "Cohere API key", match: `^[A-Za-z0-9]{40}$`, named: true, base: "https://api.cohere.com", path: "/v1/models", gives: "Runs models on the account's bill", data: dataModels, page: "https://dashboard.cohere.com/api-keys"},
	{name: "deepseek", label: "DeepSeek", kind: "DeepSeek API key", match: `^sk-[a-f0-9]{32}$`, named: true, base: "https://api.deepseek.com", path: "/models", gives: "Runs models on the account's bill", data: dataModels, page: "https://platform.deepseek.com/api_keys"},
	{name: "deepgram", label: "Deepgram", kind: "Deepgram API key", match: `^[a-f0-9]{40}$`, named: true, base: "https://api.deepgram.com", path: "/v1/projects", auth: "Token", lists: []listCall{{path: "/v1/projects", items: "projects", name: "name", kind: "project"}}, gives: "Transcribes audio on the account's bill and reads its projects", data: dataModels, page: "https://console.deepgram.com"},
	{name: "pagerduty", label: "PagerDuty", kind: "PagerDuty API key", match: `^[A-Za-z0-9_\-]{20}$`, named: true, base: "https://api.pagerduty.com", path: "/abilities", auth: "pagerduty", headers: "Accept: application/vnd.pagerduty+json;version=2", gives: "Reads and changes incidents and on-call schedules", data: dataInfra, page: "https://support.pagerduty.com/docs/api-access-keys"},
	{name: "tavily", label: "Tavily", kind: "Tavily API key", match: `^tvly-(?:dev-|prod-)?[A-Za-z0-9]{32}$`, base: "https://api.tavily.com", path: "/usage", gives: "Searches the web on the account's credits", data: dataWork, page: "https://app.tavily.com/home"},
	{name: "llamacloud", label: "LlamaCloud", kind: "LlamaCloud API key", match: `^llx-[A-Za-z0-9]{48}$`, base: "https://api.cloud.llamaindex.ai", path: "/api/v1/projects", lists: []listCall{{path: "/api/v1/projects", name: "name", kind: "project"}}, gives: "Parses documents and reads the projects of the account", data: dataWork, page: "https://cloud.llamaindex.ai"},
	{name: "runpod", label: "RunPod", kind: "RunPod API key", match: `^rpa_[A-Z0-9]{40,50}[a-z0-9]{2,8}$`, base: "https://api.runpod.io", path: "/v2/account", account: "email|id", gives: "Controls GPU pods and serverless endpoints of the account", data: dataInfra, page: "https://www.runpod.io/console/user/settings"},
	{name: "browserbase", label: "Browserbase", kind: "Browserbase API key", match: `^bb_live_[A-Za-z0-9_\-]{27}$`, base: "https://api.browserbase.com", path: "/v1/projects", auth: "X-BB-API-Key", lists: []listCall{{path: "/v1/projects", name: "name", kind: "project"}}, gives: "Runs browser sessions on the account's bill", data: dataWork, page: "https://www.browserbase.com/settings"},
	{name: "retell", label: "Retell AI", kind: "Retell AI API key", match: `^key_[a-f0-9]{32}$`, named: true, base: "https://api.retellai.com", path: "/v2/list-agents", body: `{}`, gives: "Reads and changes voice agents and places calls", data: dataPeople, page: "https://dashboard.retellai.com"},
	{name: "assemblyai", label: "AssemblyAI", kind: "AssemblyAI API key", match: `^[a-f0-9]{32}$`, named: true, base: "https://api.assemblyai.com", path: "/v2/transcript?limit=1", auth: "plain", gives: "Transcribes audio on the account's bill and reads past transcripts", data: dataPeople, page: "https://www.assemblyai.com/app/api-keys"},
	{name: "wandb", label: "Weights & Biases", kind: "Weights & Biases API key", match: `^[a-f0-9]{40}$`, named: true, base: "https://api.wandb.ai", path: "/graphql", auth: "user:api", body: `{"query":"{ viewer { id username email } }"}`, deadIf: `"viewer":null`, account: "data.viewer.email|data.viewer.username", gives: "Reads and changes experiment runs of the account", data: dataWork, page: "https://wandb.ai/settings"},
	{name: "vapi", label: "Vapi", kind: "Vapi private key", match: `^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`, named: true, base: "https://api.vapi.ai", path: "/assistant?limit=1", gives: "Reads and changes voice assistants and places calls", data: dataPeople, page: "https://dashboard.vapi.ai"},
	{name: "exa", label: "Exa", kind: "Exa API key", match: `^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`, named: true, base: "https://api.exa.ai", path: "/monitors", auth: "x-api-key", gives: "Searches the web on the account's credits", data: dataWork, page: "https://dashboard.exa.ai/api-keys"},
	{name: "together-old", label: "Together AI", kind: "Together AI API key", match: `^[a-f0-9]{64}$`, named: true, base: "https://api.together.ai", path: "/v1/models", gives: "Runs models on the account's bill", data: dataModels, page: "https://api.together.ai/settings/api-keys"},
	{name: "perplexity", label: "Perplexity", kind: "Perplexity API key", match: `^pplx-[A-Za-z0-9]{48}$`, base: "https://api.perplexity.ai", path: "/v1/models", gives: "Runs models on the account's bill", data: dataModels, page: "https://www.perplexity.ai/settings/api"},
	{name: "clickup", label: "ClickUp", kind: "ClickUp personal token", match: `^pk_\d{6,10}_[A-Z0-9]{32}$`, base: "https://api.clickup.com", path: "/api/v2/user", auth: "plain", account: "user.email|user.username", gives: "Reads and changes the workspaces the token can open", data: dataWork, page: "https://app.clickup.com/settings/apps"},
	{name: "calcom", label: "Cal.com", kind: "Cal.com API key", match: `^cal_live_[a-f0-9]{32}$`, base: "https://api.cal.com", path: "/v2/me", headers: "cal-api-version: 2024-08-13", account: "data.email|data.username", gives: "Reads and changes bookings of the account", data: dataPeople, page: "https://app.cal.com/settings/developer/api-keys"},
	{name: "duffel", label: "Duffel", kind: "Duffel live token", match: `^duffel_live_[A-Za-z0-9_\-]{43}$`, base: "https://api.duffel.com", path: "/air/airlines?limit=1", headers: "Duffel-Version: v2\nAccept: application/json", gives: "Searches and books flights on the account", data: dataMoney, page: "https://app.duffel.com"},
	{name: "mollie", label: "Mollie", kind: "Mollie live API key", match: `^live_[A-Za-z0-9]{30}$`, base: "https://api.mollie.com", path: "/v2/methods", gives: "Takes payments on the profile of the key", data: dataMoney, page: "https://my.mollie.com/dashboard/developers/api-keys"},
	{name: "dropbox", label: "Dropbox", kind: "Dropbox access token", match: `^sl\.[A-Za-z0-9_\-]{130,}$`, base: "https://api.dropboxapi.com", path: "/2/users/get_current_account", body: "null", account: "email|name.display_name", gives: "Reads and changes files of the account", data: dataWork, page: "https://www.dropbox.com/developers/apps"},
	{name: "easypost", label: "EasyPost", kind: "EasyPost API key", match: `^EZAK[A-Za-z0-9]{54}$`, base: "https://api.easypost.com", path: "/v2/users", auth: "basic", account: "email|name", gives: "Buys postage and reads shipments of the account", data: dataMoney, page: "https://www.easypost.com/account/api-keys"},
	{name: "mailersend", label: "MailerSend", kind: "MailerSend API token", match: `^mlsn\.[a-f0-9]{64}$`, base: "https://api.mailersend.com", path: "/v1/domains", lists: []listCall{{path: "/v1/domains", items: "data", name: "name", kind: "mail domain"}}, gives: "Sends email in your name", data: dataMail, page: "https://www.mailersend.com/help/managing-api-tokens"},
}

func init() {
	for _, a := range tokenAPIs {
		a.compile()
	}
}

var tokenAPIRe = map[string]*regexp.Regexp{}

// tokenInTextRe finds the same tokens inside a line.
var tokenInTextRe = map[string]*regexp.Regexp{}

func (a *tokenAPI) compile() {
	tokenAPIRe[a.name] = regexp.MustCompile(a.match)
	tokenInTextRe[a.name] = regexp.MustCompile(strings.TrimSuffix(strings.TrimPrefix(a.match, "^"), "$"))
}

func wordByte(b byte) bool {
	return b == '_' || b == '-' || b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}

func detectToken(v string) (*tokenAPI, bool) {
	for _, a := range tokenAPIs {
		if a.named {
			continue
		}
		if tokenAPIRe[a.name].MatchString(v) {
			return a, true
		}
	}
	return nil, false
}

// namedRule maps a scan rule to a service whose token has no mark of its own.
var namedRule = map[string]string{
	"secrets.linode-token":     "linode",
	"secrets.hetzner-token":    "hetzner",
	"secrets.vultr-key":        "vultr",
	"secrets.fastly-token":     "fastly",
	"secrets.railway-token":    "railway",
	"secrets.heroku-key":       "heroku",
	"secrets.vercel-token":     "vercel",
	"secrets.mistral-key":      "mistral",
	"secrets.cohere-key":       "cohere",
	"secrets.deepseek-key":     "deepseek",
	"secrets.deepgram-key":     "deepgram",
	"secrets.pagerduty-key":    "pagerduty",
	"secrets.retell-key":       "retell",
	"secrets.assemblyai-key":   "assemblyai",
	"secrets.wandb-key":        "wandb",
	"secrets.vapi-key":         "vapi",
	"secrets.exa-key":          "exa",
	"secrets.together-old-key": "together-old",
}

var (
	herokuUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	vercelOldRe  = regexp.MustCompile(`^[A-Za-z0-9]{24}$`)
)

// DetectRule names the provider for a value found by a scan rule. Distinctive
// tokens still use Detect. Named tokens are recognised only with the rule.
func DetectRule(rule, value string) (provider, kind string, ok bool) {
	if p, k, found := Detect(value); found {
		return p, k, true
	}
	rule = strings.ReplaceAll(strings.TrimSpace(rule), "/", ".")
	name := namedRule[rule]
	if name == "" {
		return "", "", false
	}
	v := strings.TrimSpace(value)
	switch name {
	case "heroku":
		if herokuUUIDRe.MatchString(v) {
			return "heroku", "Heroku API key", true
		}
	case "vercel":
		if vercelOldRe.MatchString(v) {
			return "vercel", "Vercel access token", true
		}
	default:
		a := tokenAPINamed(name)
		if a != nil && tokenAPIRe[a.name].MatchString(v) {
			return a.name, a.kind, true
		}
	}
	return "", "", false
}

func tokenAPINamed(name string) *tokenAPI {
	for _, a := range tokenAPIs {
		if a.name == name {
			return a
		}
	}
	return nil
}

// Token handles every service in tokenAPIs. A person makes the replacement;
// Kestiro checks both tokens, updates the places that use them, and removes
// the old one where the service lets a token remove itself.
type Token struct {
	api  *tokenAPI
	opts Options
}

func (t *Token) Name() string    { return t.api.name }
func (t *Token) Label() string   { return t.api.label }
func (t *Token) CanCreate() bool { return false }
func (t *Token) APIRevoke() bool { return t.api.revoke != "" || t.admin() != nil }

func (t *Token) base(c Credential) string {
	b := base(t.opts.Endpoints.API[t.api.name], t.api.base)
	if i := strings.LastIndexByte(c.Value, '-'); i >= 0 && strings.Contains(b, "{dc}") {
		b = strings.ReplaceAll(b, "{dc}", c.Value[i+1:]) // "us12"; the pattern allows nothing else
	}
	return b
}

func (a *tokenAPI) header(token string) map[string]string {
	h := map[string]string{}
	for _, l := range strings.Split(a.headers, "\n") {
		if k, v, ok := strings.Cut(l, ": "); ok {
			h[k] = v
		}
	}
	switch {
	case a.auth == "" || a.auth == "bearer":
		h["Authorization"] = "Bearer " + token
	case a.auth == "token":
		h["Authorization"] = "token " + token
	case a.auth == "Token":
		h["Authorization"] = "Token " + token
	case a.auth == "pagerduty":
		h["Authorization"] = "Token token=" + token
	case a.auth == "bot":
		h["Authorization"] = "Bot " + token
	case a.auth == "klaviyo":
		h["Authorization"] = "Klaviyo-API-Key " + token
	case a.auth == "plain":
		h["Authorization"] = token
	case a.auth == "api-key":
		h["Authorization"] = "Api-Key " + token
	case a.auth == "basic":
		h["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(token+":"))
	case strings.HasPrefix(a.auth, "user:"):
		h["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(a.auth[5:]+":"+token))
	default:
		h[a.auth] = token
	}
	return h
}

// who makes the "who am I" call.
func (t *Token) who(ctx context.Context, c Credential) (int, any, []byte, error) {
	method, body := http.MethodGet, []byte(nil)
	h := t.api.header(c.Value)
	if t.api.body != "" {
		method, body = http.MethodPost, []byte(t.api.body)
		h["Content-Type"] = "application/json"
	}
	code, b, err := httpJSON(ctx, t.opts.client(), method, t.base(c)+t.api.path, h, body)
	if err != nil {
		return 0, nil, nil, err
	}
	var v any
	_ = json.Unmarshal(b, &v)
	return code, v, b, nil
}

// Check asks the service who the token belongs to.
func (t *Token) Check(ctx context.Context, c Credential) (Status, error) {
	code, v, b, err := t.who(ctx, c)
	if err != nil {
		return Status{}, err
	}
	l := t.api.label
	switch {
	case t.api.deadIf != "" && strings.Contains(string(b), t.api.deadIf):
		return Status{Detail: fmt.Sprintf("%s rejected the token (%d)", l, code), HTTPStatus: code}, nil
	case code == http.StatusOK:
		return Status{Live: true, Account: jsonText(v, t.api.account), Detail: l + " accepted the token", HTTPStatus: code}, nil
	case code == http.StatusUnauthorized:
		return Status{Detail: l + " rejected the token (401)", HTTPStatus: code}, nil
	case code == http.StatusForbidden:
		return Status{Live: true, Detail: l + " knows the token but refused this request (403)", HTTPStatus: code}, nil
	}
	return Status{}, fmt.Errorf("%s answered %d", l, code)
}

func (t *Token) Create(context.Context, Credential) (Credential, error) {
	return Credential{}, fmt.Errorf("%s does not allow tokens to be created this way", t.api.label)
}

func (t *Token) CreateHelp(Credential) string {
	return "Create a replacement with the same or less access at " + t.api.page + ", then pass it with --new-from-env <VARIABLE> or --new-stdin"
}

// admin is the administrator key given for a service that lets only
// administrators switch keys off.
func (t *Token) admin() *Credential { return t.opts.Admin[t.api.name] }

// Revoke removes the old token through the API when the service allows it.
func (t *Token) Revoke(ctx context.Context, old Credential) error {
	if t.api.name == "anthropic" && t.admin() != nil {
		return t.anthropicOff(ctx, old)
	}
	if t.api.revoke == "" {
		return ErrManualRevoke
	}
	method, path, _ := strings.Cut(t.api.revoke, " ")
	code, _, err := httpJSON(ctx, t.opts.client(), method, t.base(old)+path, t.api.header(old.Value), nil)
	switch {
	case err != nil:
		return err
	case code >= 200 && code < 300, code == http.StatusUnauthorized:
		return nil
	case code == http.StatusForbidden:
		return ErrManualRevoke // the token may not remove itself
	}
	return fmt.Errorf("%s answered %d", t.api.label, code)
}

func (t *Token) RevokeHelp(old Credential) string {
	return "Delete the old token " + old.Masked() + " at " + t.api.page + "."
}

func (t *Token) Undo(context.Context, Credential) error { return nil }

// anthropicOff switches a key off with an admin key: Anthropic lists keys by
// a hint ("sk-ant-api03-R2D...igAA") and lets an admin key set them inactive.
func (t *Token) anthropicOff(ctx context.Context, old Credential) error {
	h := t.api.header(t.admin().Value)
	after := ""
	for page := 0; page < 50; page++ {
		code, b, err := httpJSON(ctx, t.opts.client(), http.MethodGet, t.base(old)+"/v1/organizations/api_keys?status=active&limit=100"+after, h, nil)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return fmt.Errorf("Anthropic refused the admin key (%d)", code)
		}
		var l struct {
			Data []struct {
				ID   string `json:"id"`
				Hint string `json:"partial_key_hint"`
			} `json:"data"`
			More bool   `json:"has_more"`
			Last string `json:"last_id"`
		}
		if err := json.Unmarshal(b, &l); err != nil {
			return fmt.Errorf("Anthropic sent an answer Kestiro could not read")
		}
		for _, k := range l.Data {
			if !fitsHint(old.Value, k.Hint) {
				continue
			}
			h["Content-Type"] = "application/json"
			code, _, err := httpJSON(ctx, t.opts.client(), http.MethodPost, t.base(old)+"/v1/organizations/api_keys/"+url.PathEscape(k.ID), h, []byte(`{"status":"inactive"}`))
			if err != nil {
				return err
			}
			if code != http.StatusOK {
				return fmt.Errorf("Anthropic answered %d", code)
			}
			return nil
		}
		if !l.More || l.Last == "" {
			break
		}
		after = "&after_id=" + url.QueryEscape(l.Last)
	}
	return ErrManualRevoke
}

// fitsHint: "sk-ant-api03-R2D...igAA" fits a key with that start and end.
func fitsHint(key, hint string) bool {
	head, tail, ok := strings.Cut(hint, "...")
	return ok && len(head)+len(tail) >= 6 && len(tail) >= 3 && len(key) > len(head)+len(tail) && strings.HasPrefix(key, head) && strings.HasSuffix(key, tail)
}

// jsonAt walks a decoded JSON value: "user.login|email", numbers index lists.
func jsonAt(v any, path string) any {
	for _, p := range strings.Split(path, "|") {
		cur, ok := v, true
		if p != "" {
			for _, k := range strings.Split(p, ".") {
				switch m := cur.(type) {
				case map[string]any:
					cur, ok = m[k]
				case []any:
					i, err := strconv.Atoi(k)
					if ok = err == nil && i < len(m); ok {
						cur = m[i]
					}
				default:
					ok = false
				}
				if !ok {
					break
				}
			}
		}
		if ok && cur != nil && cur != "" {
			return cur
		}
	}
	return nil
}

func jsonText(v any, path string) string {
	if path == "" {
		return ""
	}
	switch x := jsonAt(v, path).(type) {
	case string:
		return clip(x, 120)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

func jsonTexts(v any, path string) []string {
	if path == "" {
		return nil
	}
	switch x := jsonAt(v, path).(type) {
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, clip(s, 80))
			}
		}
		return out
	case string:
		return []string{clip(x, 80)}
	}
	return nil
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}
