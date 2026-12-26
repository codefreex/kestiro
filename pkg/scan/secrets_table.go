// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rotate"
)

// More provider key formats (DET-004), written as templates. One template
// gives both the pattern and a made-up sample in the same format, so the two
// cannot drift apart and no key-shaped text sits in the source.
//
//	{an24}     24 letters and digits       {hx32}  32 lower-case hex digits
//	{bu20,40}  20 to 40 of A-Z a-z 0-9 _ - {b688}  88 of A-Z a-z 0-9 + /
//	{AN16}     upper-case letters, digits  {al43}  lower-case letters, digits
//	{HX32}     upper-case hex digits       {d10}   digits
//	{uu}       a UUID                      (a|b)   one of these words
//
// A row with a name is a value without a mark of its own: it only counts next
// to a setting with that name, such as DEEPGRAM_API_KEY = "...".
type tableSecret struct {
	id      string
	service string // OpenRouter
	what    string // API key
	sev     core.Severity
	tmpl    string
	// name and field: the words of the setting. The first of each makes the
	// sample.
	name, field string
	check       func(string) bool
}

const fieldAny = "api_key|key|token|secret|password|passwd|auth|credential"

const (
	critical = core.SevCritical
	high     = core.SevHigh
	medium   = core.SevMedium
)

var tableSecrets = []tableSecret{
	// AI models and tools.
	{id: "openrouter-key", service: "OpenRouter", what: "API key", sev: high, tmpl: "sk-or-v1-{hx64}"},
	{id: "openai-admin-key", service: "OpenAI", what: "admin key", sev: critical, tmpl: "sk-admin-{bu40,}"},
	{id: "anthropic-admin-key", service: "Anthropic", what: "admin key", sev: critical, tmpl: "sk-ant-admin01-{bu80,}"},
	{id: "cerebras-key", service: "Cerebras", what: "API key", sev: high, tmpl: "csk-{al48}"},
	{id: "fireworks-key", service: "Fireworks AI", what: "API key", sev: high, tmpl: "fw_{an22,24}"},
	{id: "nvidia-key", service: "NVIDIA", what: "API key", sev: high, tmpl: "nvapi-{bu60,70}"},
	{id: "langsmith-key", service: "LangSmith", what: "API key", sev: high, tmpl: "lsv2_(pt|sk)_{hx32}_{hx10}"},
	{id: "langfuse-key", service: "Langfuse", what: "secret key", sev: high, tmpl: "sk-lf-{uu}"},
	{id: "elevenlabs-key", service: "ElevenLabs", what: "API key", sev: high, tmpl: "sk_{hx48}"},
	{id: "voyage-key", service: "Voyage AI", what: "API key", sev: high, tmpl: "pa-{bu43}", name: "voyage", field: "api_key|key"},
	{id: "pinecone-key", service: "Pinecone", what: "API key", sev: high, tmpl: "pcsk_{an5,7}_{an58,75}"},
	{id: "tavily-key", service: "Tavily", what: "API key", sev: medium, tmpl: "tvly-(dev-|prod-|){an32}"},
	{id: "firecrawl-key", service: "Firecrawl", what: "API key", sev: medium, tmpl: "fc-{hx32}"},
	{id: "jina-key", service: "Jina AI", what: "API key", sev: high, tmpl: "jina_{hx32}{bu28}"},
	{id: "mistral-key", service: "Mistral AI", what: "API key", sev: high, tmpl: "{an32}", name: "mistral", field: "api_key|key"},
	{id: "cohere-key", service: "Cohere", what: "API key", sev: high, tmpl: "{an40}", name: "cohere|co_api", field: "api_key|key"},
	{id: "deepseek-key", service: "DeepSeek", what: "API key", sev: high, tmpl: "sk-{hx32}", name: "deepseek", field: "api_key|key"},
	{id: "together-old-key", service: "Together AI", what: "API key", sev: high, tmpl: "{hx64}", name: "together", field: "api_key|key"},
	{id: "together-key", service: "Together AI", what: "API key", sev: high, tmpl: "tgp_v1_{bu43}"},
	{id: "e2b-key", service: "E2B", what: "API key", sev: high, tmpl: "e2b_{hx40}"},
	{id: "browserbase-key", service: "Browserbase", what: "API key", sev: high, tmpl: "bb_live_{bu27}"},
	{id: "llamacloud-key", service: "LlamaCloud", what: "API key", sev: high, tmpl: "llx-{an48}"},
	{id: "retell-key", service: "Retell AI", what: "API key", sev: high, tmpl: "key_{hx32}", name: "retell", field: "api_key|key"},
	{id: "helicone-key", service: "Helicone", what: "API key", sev: medium, tmpl: "sk-helicone-{al7}-{al7}-{al7}-{al7}"},
	{id: "vercel-ai-gateway-key", service: "Vercel", what: "AI gateway key", sev: high, tmpl: "vck_{an56}"},
	{id: "assemblyai-key", service: "AssemblyAI", what: "API key", sev: high, tmpl: "{hx32}", name: "assembly_?ai", field: fieldAny},
	{id: "deepgram-key", service: "Deepgram", what: "API key", sev: high, tmpl: "{hx40}", name: "deepgram", field: fieldAny},
	{id: "wandb-key", service: "Weights & Biases", what: "API key", sev: high, tmpl: "{hx40}", name: "wandb|wandb_api|weights_and_biases", field: fieldAny},
	{id: "exa-key", service: "Exa", what: "API key", sev: medium, tmpl: "{uu}", name: "exa_?api|exa", field: "key|token"},
	{id: "modal-token", service: "Modal", what: "token secret", sev: high, tmpl: "as-{an22}", name: "modal", field: "token_secret|secret|token"},
	{id: "vapi-key", service: "Vapi", what: "private key", sev: high, tmpl: "{uu}", name: "vapi", field: "private_key|key|token"},
	{id: "serpapi-key", service: "SerpApi", what: "API key", sev: medium, tmpl: "{hx64}", name: "serp_?api", field: fieldAny},
	{id: "runpod-key", service: "RunPod", what: "API key", sev: high, tmpl: "rpa_{AN40,50}{al2,8}"},
	{id: "logfire-token", service: "Pydantic Logfire", what: "token", sev: medium, tmpl: "pylf_v1_(us|eu)_{an43}"},

	// Clouds.
	{id: "aws-session-token", service: "AWS", what: "session token", sev: high, tmpl: "{b6100,}", name: "aws_?session", field: "token"},
	{id: "aws-bedrock-key", service: "Amazon Bedrock", what: "API key", sev: high, tmpl: "ABSK{b6100,}"},
	{id: "aws-mws-token", service: "Amazon Marketplace", what: "auth token", sev: high, tmpl: "amzn.mws.{uu}"},
	{id: "amazon-oauth-secret", service: "Login with Amazon", what: "client secret", sev: high, tmpl: "amzn1.oa2-cs.v1.{hx64}"},
	{id: "google-oauth-refresh-token", service: "Google", what: "OAuth refresh token", sev: critical, tmpl: "1//0{bu60,}"},
	{id: "google-oauth-access-token", service: "Google", what: "OAuth access token", sev: high, tmpl: "ya29.{bu60,}"},
	{id: "azure-devops-token", service: "Azure DevOps", what: "personal access token", sev: critical, tmpl: "{an76}AZDO{an4}"},
	{id: "azure-devops-old-token", service: "Azure DevOps", what: "personal access token", sev: critical, tmpl: "{al52}", name: "azure_?devops|azdo|vsts", field: "pat|token|ext_pat|password"},
	{id: "azure-ai-key", service: "Azure AI", what: "key", sev: high, tmpl: "{an52}JQQJ99{an26}"},
	{id: "azure-function-key", service: "Azure Functions", what: "key", sev: high, tmpl: "{bu44}AzFu{bu4,8}"},
	{id: "azure-search-key", service: "Azure AI Search", what: "admin key", sev: high, tmpl: "{an42}AzSe{an6}"},
	{id: "azure-container-registry-key", service: "Azure Container Registry", what: "password", sev: critical, tmpl: "{b642}+ACR{an6}"},
	{id: "azure-openai-key", service: "Azure OpenAI", what: "key", sev: high, tmpl: "{hx32}", name: "azure_?openai|azure_?ai|cognitive_?services", field: fieldAny},
	{id: "ibm-cloud-key", service: "IBM Cloud", what: "API key", sev: critical, tmpl: "{bu44}", name: "ibm_?cloud|ibmcloud|ibm", field: "api_key|apikey|key"},
	{id: "alibaba-secret-key", service: "Alibaba Cloud", what: "access key secret", sev: critical, tmpl: "{an30}", name: "alibaba|aliyun|alicloud", field: "access_key_secret|secret_key|secret"},
	{id: "tencent-key-id", service: "Tencent Cloud", what: "secret ID", sev: high, tmpl: "AKID{an32}"},
	{id: "yandex-cloud-key", service: "Yandex Cloud", what: "API key", sev: high, tmpl: "AQVN{bu35,38}"},
	{id: "linode-token", service: "Linode", what: "access token", sev: critical, tmpl: "{hx64}", name: "linode", field: fieldAny},
	{id: "vultr-key", service: "Vultr", what: "API key", sev: critical, tmpl: "{AN36}", name: "vultr", field: fieldAny},
	{id: "hetzner-token", service: "Hetzner Cloud", what: "API token", sev: critical, tmpl: "{an64}", name: "hetzner|hcloud", field: "token|api_token|key"},
	{id: "scaleway-secret-key", service: "Scaleway", what: "secret key", sev: critical, tmpl: "{uu}", name: "scaleway|scw", field: "secret_key|secret"},
	{id: "ovh-secret", service: "OVHcloud", what: "application secret", sev: critical, tmpl: "{an32}", name: "ovh", field: "application_secret|consumer_key|secret"},
	{id: "cloudflare-global-key", service: "Cloudflare", what: "global API key", sev: critical, tmpl: "{hx37}", name: "cloudflare|cf_api", field: "api_key|global_key|key"},
	{id: "cloudflare-token", service: "Cloudflare", what: "API token", sev: high, tmpl: "{bu40}", name: "cloudflare|cf_api", field: "api_token|token|api_key|key"},
	{id: "heroku-key", service: "Heroku", what: "API key", sev: high, tmpl: "{uu}", name: "heroku", field: "api_key|api_token|auth_token|key|token"},
	{id: "cloudflare-tunnel-token", service: "Cloudflare Tunnel", what: "token", sev: high, tmpl: "eyJhIjoi{b6100,}"},
	{id: "heroku-new-key", service: "Heroku", what: "API key", sev: critical, tmpl: "HRKU-AA{bu58}"},
	{id: "netlify-token", service: "Netlify", what: "access token", sev: high, tmpl: "nfp_{an36,40}"},
	{id: "vercel-token", service: "Vercel", what: "access token", sev: high, tmpl: "{an24}", name: "vercel", field: "token|api_token|access_token"},
	{id: "vercel-blob-token", service: "Vercel Blob", what: "read-write token", sev: high, tmpl: "vercel_blob_rw_{an16}_{an30}"},
	{id: "railway-token", service: "Railway", what: "API token", sev: high, tmpl: "{uu}", name: "railway", field: "token|api_token"},
	{id: "fastly-token", service: "Fastly", what: "API token", sev: high, tmpl: "{bu32}", name: "fastly", field: fieldAny},
	{id: "scalingo-token", service: "Scalingo", what: "API token", sev: high, tmpl: "tk-us-{bu48}"},

	// Databases and data platforms.
	{id: "planetscale-token", service: "PlanetScale", what: "service token", sev: critical, tmpl: "pscale_(tkn|oauth)_{bu32,64}"},
	{id: "planetscale-password", service: "PlanetScale", what: "database password", sev: critical, tmpl: "pscale_pw_{bu32,64}"},
	{id: "neon-key", service: "Neon", what: "API key", sev: critical, tmpl: "napi_{al64}"},
	{id: "supabase-secret-key", service: "Supabase", what: "secret key", sev: critical, tmpl: "sb_secret_{bu31,48}"},
	{id: "mongodb-atlas-secret", service: "MongoDB Atlas", what: "service account secret", sev: critical, tmpl: "mdb_sa_sk_{bu40}"},
	{id: "mongodb-atlas-key", service: "MongoDB Atlas", what: "private API key", sev: critical, tmpl: "{uu}", name: "atlas|mongodb_atlas", field: "private_key|api_key"},
	{id: "aiven-password", service: "Aiven", what: "service password", sev: critical, tmpl: "AVNS_{bu19}"},
	{id: "cockroach-key", service: "CockroachDB Cloud", what: "API key", sev: critical, tmpl: "CCDB1_{an22}_{an40}"},
	{id: "clickhouse-key", service: "ClickHouse Cloud", what: "API key", sev: high, tmpl: "4b1d{an38}"},
	{id: "databricks-oauth-secret", service: "Databricks", what: "OAuth secret", sev: high, tmpl: "dose{hx32}"},
	{id: "upstash-token", service: "Upstash", what: "REST token", sev: high, tmpl: "{an50,70}", name: "upstash|kv_rest_api|upstash_redis_rest", field: "token"},
	{id: "confluent-secret", service: "Confluent", what: "API secret", sev: high, tmpl: "{b664}", name: "confluent|kafka", field: "api_secret|secret|sasl_password"},
	{id: "xata-key", service: "Xata", what: "API key", sev: high, tmpl: "xau_{an36,44}"},
	{id: "tinybird-token", service: "Tinybird", what: "token", sev: high, tmpl: "p.eyJ{bu40,}.{bu22,60}"},
	{id: "convex-deploy-key", service: "Convex", what: "deploy key", sev: high, tmpl: "(prod|dev|preview):{al3,12}-{al3,12}-{d1,4}|{b660,}", name: "convex", field: "deploy_key|key"},
	{id: "snowflake-password", service: "Snowflake", what: "password", sev: critical, tmpl: "{an12,40}", name: "snowflake", field: "password|passwd|pwd"},

	// Source code, packages and builds.
	{id: "gitlab-routable-token", service: "GitLab", what: "access token", sev: critical, tmpl: "gl(pat|dt|rt|ptt|cbt|oas)-{bu27,}.{al2}{al7}"},
	{id: "bitbucket-access-token", service: "Bitbucket", what: "access token", sev: critical, tmpl: "ATCTT3xFfG{bu160,}"},
	{id: "bitbucket-app-password", service: "Bitbucket", what: "app password", sev: critical, tmpl: "ATBB{an32}"},
	{id: "github-client-secret", service: "GitHub", what: "OAuth client secret", sev: high, tmpl: "{hx40}", name: "github", field: "client_secret|oauth_secret|app_secret"},
	{id: "testpypi-token", service: "TestPyPI", what: "upload token", sev: medium, tmpl: "pypi-AgENdGVzdC5weXBpLm9yZw{bu50,}"},
	{id: "rubygems-key", service: "RubyGems", what: "API key", sev: critical, tmpl: "rubygems_{hx48}"},
	{id: "nuget-key", service: "NuGet", what: "API key", sev: critical, tmpl: "oy2{al43}"},
	{id: "crates-token", service: "crates.io", what: "API token", sev: critical, tmpl: "cio{an32}"},
	{id: "packagist-token", service: "Private Packagist", what: "token", sev: high, tmpl: "packagist_(ort|urt|oui)_{hx68}"},
	{id: "clojars-token", service: "Clojars", what: "deploy token", sev: critical, tmpl: "CLOJARS_{al60}"},
	{id: "jfrog-key", service: "JFrog Artifactory", what: "API key", sev: critical, tmpl: "AKCp{an69,73}"},
	{id: "jfrog-reference-token", service: "JFrog", what: "access token", sev: critical, tmpl: "cmVmdGtuO{an55}"},
	{id: "docker-org-token", service: "Docker", what: "organization access token", sev: critical, tmpl: "dckr_oat_{bu32,64}"},
	{id: "circleci-token", service: "CircleCI", what: "access token", sev: high, tmpl: "CCI(PAT|PRJ)_{an22}_{hx40}"},
	{id: "circleci-old-token", service: "CircleCI", what: "access token", sev: high, tmpl: "{hx40}", name: "circle_?ci|circle", field: "token|api_token"},
	{id: "buildkite-token", service: "Buildkite", what: "access token", sev: high, tmpl: "bk(ua|ct|aj)_{hx40}"},
	{id: "travis-token", service: "Travis CI", what: "access token", sev: high, tmpl: "{bu22}", name: "travis", field: "token|api_token"},
	{id: "jenkins-token", service: "Jenkins", what: "API token", sev: high, tmpl: "11{hx32}", name: "jenkins", field: "token|api_token|password"},
	{id: "teamcity-token", service: "TeamCity", what: "access token", sev: high, tmpl: "eyJ0eXAiOiAiVENWMiJ9.{bu36}.{bu48}"},
	{id: "octopus-key", service: "Octopus Deploy", what: "API key", sev: high, tmpl: "API-{AN26}"},
	{id: "harness-token", service: "Harness", what: "access token", sev: high, tmpl: "(pat|sat).{bu22}.{hx24}.{an20}"},
	{id: "sonarqube-token", service: "SonarQube", what: "token", sev: high, tmpl: "sq(p|u|a)_{hx40}"},
	{id: "snyk-token", service: "Snyk", what: "API token", sev: high, tmpl: "{uu}", name: "snyk", field: "token|api_token|key"},
	{id: "codecov-token", service: "Codecov", what: "upload token", sev: medium, tmpl: "{uu}", name: "codecov", field: "token"},
	{id: "sourcegraph-token", service: "Sourcegraph", what: "access token", sev: high, tmpl: "sgp_{hx16}_{hx40}"},
	{id: "cody-license", service: "Sourcegraph Cody", what: "gateway key", sev: medium, tmpl: "slk_{hx64}"},
	{id: "gitea-token", service: "Gitea", what: "access token", sev: high, tmpl: "{hx40}", name: "gitea|gogs|forgejo", field: "token|api_token"},
	{id: "infracost-key", service: "Infracost", what: "API key", sev: medium, tmpl: "ico-{an32}"},
	{id: "prefect-token", service: "Prefect", what: "API key", sev: high, tmpl: "pnu_{al36}"},
	{id: "postman-collection-key", service: "Postman", what: "collection key", sev: medium, tmpl: "PMAT-{an26}"},
	{id: "readme-token", service: "ReadMe", what: "API key", sev: medium, tmpl: "rdme_{al70}"},
	{id: "cypress-record-key", service: "Cypress", what: "record key", sev: medium, tmpl: "{uu}", name: "cypress_record|cypress", field: "key"},
	{id: "browserstack-key", service: "BrowserStack", what: "access key", sev: medium, tmpl: "{an20}", name: "browserstack", field: "access_key|key"},
	{id: "saucelabs-key", service: "Sauce Labs", what: "access key", sev: medium, tmpl: "{uu}", name: "sauce|saucelabs", field: "access_key|key"},

	// Secret stores, sign-in and networks.
	{id: "onepassword-service-token", service: "1Password", what: "service account token", sev: critical, tmpl: "ops_eyJ{b6200,}"},
	{id: "onepassword-secret-key", service: "1Password", what: "secret key", sev: critical, tmpl: "A3-{AN6}-{AN6}-{AN5}-{AN5}-{AN5}-{AN5}"},
	{id: "bitwarden-token", service: "Bitwarden Secrets Manager", what: "access token", sev: critical, tmpl: "0.{uu}.{an30}:{b622}=="},
	{id: "infisical-token", service: "Infisical", what: "service token", sev: critical, tmpl: "st.{hx24}.{hx32}.{hx32}"},
	{id: "vault-old-token", service: "HashiCorp Vault", what: "token", sev: critical, tmpl: "s.{an24}", name: "vault", field: "token|root_token"},
	{id: "consul-token", service: "HashiCorp Consul", what: "ACL token", sev: high, tmpl: "{uu}", name: "consul|consul_http", field: "token|acl_token"},
	{id: "nomad-token", service: "HashiCorp Nomad", what: "ACL token", sev: high, tmpl: "{uu}", name: "nomad", field: "token|acl_token"},
	{id: "tailscale-key", service: "Tailscale", what: "key", sev: critical, tmpl: "tskey-(auth|api|client|scim|webhook)-{an10,20}-{an20,40}"},
	{id: "defined-networking-key", service: "Defined Networking", what: "API key", sev: high, tmpl: "dnkey-{AN26}-{AN52}"},
	{id: "ngrok-token", service: "ngrok", what: "auth token", sev: high, tmpl: "{an27}_{an21}", name: "ngrok", field: "authtoken|auth_token|token|api_key"},
	{id: "auth0-client-secret", service: "Auth0", what: "client secret", sev: critical, tmpl: "{bu64}", name: "auth0", field: "client_secret|secret"},
	{id: "stytch-secret", service: "Stytch", what: "secret", sev: critical, tmpl: "secret-(live|test)-{bu36,50}"},
	{id: "onelogin-secret", service: "OneLogin", what: "client secret", sev: critical, tmpl: "{hx64}", name: "onelogin", field: "client_secret|secret"},
	{id: "jumpcloud-key", service: "JumpCloud", what: "API key", sev: critical, tmpl: "{hx40}", name: "jumpcloud", field: "api_key|key|token"},
	{id: "duo-secret", service: "Duo", what: "secret key", sev: critical, tmpl: "{an40}", name: "duo", field: "skey|secret_key|secret"},
	{id: "azure-ad-b2c-secret", service: "Microsoft Entra", what: "client secret", sev: critical, tmpl: "{bu34,44}", name: "azure_?ad|entra|aad", field: "client_secret|app_secret|secret"},
	{id: "openshift-token", service: "OpenShift", what: "sign-in token", sev: high, tmpl: "sha256~{bu43}"},
	{id: "adobe-secret", service: "Adobe", what: "client secret", sev: high, tmpl: "p8e-{hx32}"},

	// Messages and mail.
	{id: "slack-refresh-token", service: "Slack", what: "refresh token", sev: high, tmpl: "xoxe-{d1}-{an100,}"},
	{id: "slack-rotating-token", service: "Slack", what: "access token", sev: high, tmpl: "xoxe.xox(b|p)-{d1}-{an100,}"},
	{id: "slack-signing-secret", service: "Slack", what: "signing or client secret", sev: high, tmpl: "{hx32}", name: "slack", field: "signing_secret|client_secret|verification_token"},
	{id: "discord-client-secret", service: "Discord", what: "client secret", sev: high, tmpl: "{bu32}", name: "discord", field: "client_secret|secret"},
	{id: "teams-webhook", service: "Microsoft Teams", what: "incoming webhook", sev: medium, tmpl: "webhook.office.com/webhookb2/{uu}@{uu}/IncomingWebhook/{hx32}/{uu}"},
	{id: "google-chat-webhook", service: "Google Chat", what: "webhook", sev: medium, tmpl: "chat.googleapis.com/v1/spaces/{an8,14}/messages?key={bu39}&token={bu40,60}"},
	{id: "zapier-webhook", service: "Zapier", what: "webhook", sev: medium, tmpl: "hooks.zapier.com/hooks/catch/{d6,9}/{al6,10}"},
	{id: "make-webhook", service: "Make", what: "webhook", sev: medium, tmpl: "hook.(eu|us)(1|2).make.com/{al32}"},
	{id: "twilio-auth-token", service: "Twilio", what: "auth token", sev: critical, tmpl: "{hx32}", name: "twilio", field: "auth_token|token|secret"},
	{id: "vonage-secret", service: "Vonage", what: "API secret", sev: high, tmpl: "{an16}", name: "vonage|nexmo", field: "api_secret|secret"},
	{id: "messagebird-key", service: "Bird (MessageBird)", what: "access key", sev: high, tmpl: "{an25}", name: "messagebird", field: "access_key|key|token"},
	{id: "telnyx-key", service: "Telnyx", what: "API key", sev: high, tmpl: "KEY{HX32}_{an22}"},
	{id: "plivo-token", service: "Plivo", what: "auth token", sev: high, tmpl: "{an40}", name: "plivo", field: "auth_token|token"},
	{id: "infobip-key", service: "Infobip", what: "API key", sev: high, tmpl: "{hx32}-{uu}", name: "infobip", field: "api_key|key"},
	{id: "brevo-key", service: "Brevo", what: "API key", sev: high, tmpl: "x(keysib|smtpsib)-{hx64}-{an16}"},
	{id: "resend-key", service: "Resend", what: "API key", sev: high, tmpl: "re_{an8}_{an24}"},
	{id: "mailersend-token", service: "MailerSend", what: "API token", sev: high, tmpl: "mlsn.{hx64}"},
	{id: "mandrill-key", service: "Mailchimp Transactional", what: "API key", sev: high, tmpl: "md-{bu22}"},
	{id: "postmark-token", service: "Postmark", what: "server token", sev: high, tmpl: "{uu}", name: "postmark", field: "server_token|api_token|token|api_key|key"},
	{id: "mailjet-secret", service: "Mailjet", what: "secret key", sev: high, tmpl: "{hx32}", name: "mailjet", field: "secret_key|api_secret|secret|apikey_private"},
	{id: "sparkpost-key", service: "SparkPost", what: "API key", sev: high, tmpl: "{hx40}", name: "sparkpost", field: "api_key|key"},
	{id: "klaviyo-key", service: "Klaviyo", what: "private API key", sev: high, tmpl: "pk_{hx34}"},
	{id: "iterable-key", service: "Iterable", what: "API key", sev: high, tmpl: "{hx32}", name: "iterable", field: "api_key|key"},
	{id: "activecampaign-key", service: "ActiveCampaign", what: "API key", sev: high, tmpl: "{hx72}", name: "activecampaign|active_campaign", field: "api_key|key|token"},
	{id: "courier-key", service: "Courier", what: "API key", sev: high, tmpl: "pk_prod_{AN28}"},
	{id: "pusher-secret", service: "Pusher", what: "app secret", sev: high, tmpl: "{hx20}", name: "pusher", field: "app_secret|secret"},
	{id: "ably-key", service: "Ably", what: "API key", sev: high, tmpl: "{bu6}.{bu6}:{bu43}", name: "ably", field: "api_key|key"},
	{id: "pubnub-secret", service: "PubNub", what: "secret key", sev: high, tmpl: "sec-c-{b640,60}"},
	{id: "sendbird-token", service: "Sendbird", what: "API token", sev: high, tmpl: "{hx40}", name: "sendbird", field: "api_token|token"},
	{id: "agora-certificate", service: "Agora", what: "app certificate", sev: high, tmpl: "{hx32}", name: "agora", field: "app_certificate|certificate|customer_secret"},

	// Payments and money.
	{id: "paypal-secret", service: "PayPal", what: "client secret", sev: critical, tmpl: "E{bu79}", name: "paypal", field: "client_secret|secret"},
	{id: "paypal-access-token", service: "PayPal", what: "access token", sev: high, tmpl: "A21AA{bu60,}"},
	{id: "razorpay-secret", service: "Razorpay", what: "key secret", sev: critical, tmpl: "{an24}", name: "razorpay|rzp", field: "key_secret|secret"},
	{id: "mollie-key", service: "Mollie", what: "live API key", sev: critical, tmpl: "live_{an30}"},
	{id: "gocardless-token", service: "GoCardless", what: "access token", sev: critical, tmpl: "live_{bu40}"},
	{id: "checkout-com-key", service: "Checkout.com", what: "secret key", sev: critical, tmpl: "sk_{uu}"},
	{id: "paddle-key", service: "Paddle", what: "API key", sev: critical, tmpl: "pdl_(live|sdbx)_apikey_{al26}_{an22}_{an3}"},
	{id: "mercadopago-token", service: "Mercado Pago", what: "access token", sev: critical, tmpl: "APP_USR-{d16}-{d6}-{hx32}-{d8,10}"},
	{id: "xendit-key", service: "Xendit", what: "secret key", sev: critical, tmpl: "xnd_production_{an40,70}"},
	{id: "midtrans-key", service: "Midtrans", what: "server key", sev: critical, tmpl: "Mid-server-{bu24}"},
	{id: "pagarme-key", service: "Pagar.me", what: "API key", sev: critical, tmpl: "ak_live_{an30}"},
	{id: "easypost-key", service: "EasyPost", what: "API key", sev: high, tmpl: "EZAK{an54}"},
	{id: "lob-key", service: "Lob", what: "API key", sev: high, tmpl: "live_{hx35}"},
	{id: "plaid-secret", service: "Plaid", what: "secret", sev: critical, tmpl: "{hx30}", name: "plaid", field: "secret|client_secret"},
	{id: "wise-token", service: "Wise", what: "API token", sev: critical, tmpl: "{uu}", name: "wise|transferwise", field: "api_token|token|api_key"},
	{id: "recurly-key", service: "Recurly", what: "API key", sev: critical, tmpl: "{hx32}", name: "recurly", field: "api_key|key"},
	{id: "taxjar-token", service: "TaxJar", what: "API token", sev: medium, tmpl: "{hx32}", name: "taxjar", field: "api_token|api_key|token|key"},
	{id: "binance-secret", service: "Binance", what: "API secret", sev: critical, tmpl: "{an64}", name: "binance", field: "api_secret|secret_key|secret|api_key"},
	{id: "coinbase-secret", service: "Coinbase", what: "API secret", sev: critical, tmpl: "{an32}", name: "coinbase", field: "api_secret|secret"},
	{id: "kraken-secret", service: "Kraken", what: "private key", sev: critical, tmpl: "{b686}==", name: "kraken", field: "private_key|api_secret|secret"},
	{id: "alpaca-secret", service: "Alpaca", what: "API secret", sev: critical, tmpl: "{an40}", name: "alpaca|apca", field: "api_secret_key|secret_key|secret"},
	{id: "infura-secret", service: "Infura", what: "API secret", sev: high, tmpl: "{hx32}", name: "infura", field: "api_secret|project_secret|secret"},
	{id: "alchemy-key", service: "Alchemy", what: "API key", sev: medium, tmpl: "{bu32}", name: "alchemy", field: "api_key|key|auth_token"},
	{id: "etherscan-key", service: "Etherscan", what: "API key", sev: medium, tmpl: "{AN34}", name: "etherscan|bscscan|polygonscan", field: "api_key|key"},

	// Business software.
	{id: "hubspot-token", service: "HubSpot", what: "private app token", sev: high, tmpl: "pat-(na1|na2|eu1|ap1)-{uu}"},
	{id: "intercom-token", service: "Intercom", what: "access token", sev: high, tmpl: "dG9rOj{b650,58}"},
	{id: "zendesk-token", service: "Zendesk", what: "API token", sev: high, tmpl: "{an40}", name: "zendesk", field: "api_token|token|secret_key"},
	{id: "freshdesk-key", service: "Freshdesk", what: "API key", sev: high, tmpl: "{an20}", name: "freshdesk|freshworks", field: "api_key|key"},
	{id: "pipedrive-token", service: "Pipedrive", what: "API token", sev: high, tmpl: "{hx40}", name: "pipedrive", field: "api_token|token"},
	{id: "salesforce-token", service: "Salesforce", what: "access token", sev: critical, tmpl: "00D{an12,15}!{an80,}"},
	{id: "salesforce-refresh-token", service: "Salesforce", what: "refresh token", sev: critical, tmpl: "5Aep861{an60,}"},
	{id: "zoho-token", service: "Zoho", what: "OAuth token", sev: high, tmpl: "1000.{hx32}.{hx32}"},
	{id: "asana-token", service: "Asana", what: "personal access token", sev: high, tmpl: "(1|2)/{d15,17}/{d15,17}:{hx32}"},
	{id: "trello-token", service: "Trello", what: "token", sev: high, tmpl: "ATTA{an72}"},
	{id: "clickup-token", service: "ClickUp", what: "personal token", sev: high, tmpl: "pk_{d6,10}_{AN32}"},
	{id: "typeform-token", service: "Typeform", what: "access token", sev: high, tmpl: "tfp_{bu44,59}"},
	{id: "jotform-key", service: "Jotform", what: "API key", sev: medium, tmpl: "{hx32}", name: "jotform", field: "api_key|key"},
	{id: "webflow-token", service: "Webflow", what: "API token", sev: high, tmpl: "{hx64}", name: "webflow", field: "api_token|token|api_key"},
	{id: "dropbox-token", service: "Dropbox", what: "access token", sev: high, tmpl: "sl.{bu130,}"},
	{id: "box-secret", service: "Box", what: "client secret", sev: high, tmpl: "{an32}", name: "box", field: "client_secret|developer_token"},
	{id: "smartsheet-token", service: "Smartsheet", what: "access token", sev: high, tmpl: "{an37}", name: "smartsheet", field: "access_token|token|api_key"},
	{id: "airtable-old-key", service: "Airtable", what: "API key", sev: high, tmpl: "key{an14}", name: "airtable", field: "api_key|key"},
	{id: "cal-com-key", service: "Cal.com", what: "API key", sev: medium, tmpl: "cal_live_{hx32}"},
	{id: "duffel-token", service: "Duffel", what: "live token", sev: critical, tmpl: "duffel_live_{bu43}"},
	{id: "frameio-token", service: "Frame.io", what: "token", sev: high, tmpl: "fio-u-{bu64}"},
	{id: "onfido-token", service: "Onfido", what: "API token", sev: critical, tmpl: "api_live.{bu11}.{bu32}"},
	{id: "persona-key", service: "Persona", what: "API key", sev: critical, tmpl: "persona_production_{uu}"},
	{id: "clearbit-key", service: "Clearbit", what: "API key", sev: medium, tmpl: "sk_{hx32}"},
	{id: "transifex-token", service: "Transifex", what: "API token", sev: medium, tmpl: "1/{hx40}", name: "transifex", field: "token|api_token"},
	{id: "lokalise-token", service: "Lokalise", what: "API token", sev: medium, tmpl: "{hx40}", name: "lokalise", field: "api_token|token"},
	{id: "crowdin-token", service: "Crowdin", what: "access token", sev: medium, tmpl: "{hx80}", name: "crowdin", field: "personal_token|access_token|token"},
	{id: "deepl-key", service: "DeepL", what: "API key", sev: medium, tmpl: "{uu}(:fx|)", name: "deepl", field: "auth_key|api_key|key"},
	{id: "rapidapi-key", service: "RapidAPI", what: "key", sev: high, tmpl: "{hx10}msh{hx15}p1{hx5}jsn{hx12}"},

	// Monitoring, analytics and feature flags.
	{id: "sentry-user-token", service: "Sentry", what: "user auth token", sev: high, tmpl: "sntryu_{hx64}"},
	{id: "newrelic-license-key", service: "New Relic", what: "license key", sev: high, tmpl: "{hx36}NRAL"},
	{id: "newrelic-insert-key", service: "New Relic", what: "insert key", sev: medium, tmpl: "NRII-{bu32}"},
	{id: "dynatrace-platform-token", service: "Dynatrace", what: "platform token", sev: high, tmpl: "dt0s(01|02|16).{AN8}.{AN64}"},
	{id: "grafana-old-key", service: "Grafana", what: "API key", sev: high, tmpl: "eyJrIjoi{b670,}"},
	{id: "honeycomb-key", service: "Honeycomb", what: "ingest key", sev: medium, tmpl: "hc(a|b|c|d)ik_{al58}"},
	{id: "honeybadger-token", service: "Honeybadger", what: "token", sev: medium, tmpl: "hbp_{an36}"},
	{id: "rollbar-token", service: "Rollbar", what: "access token", sev: medium, tmpl: "{hx32}", name: "rollbar", field: "access_token|token|server_token"},
	{id: "loggly-token", service: "Loggly", what: "customer token", sev: medium, tmpl: "{uu}", name: "loggly", field: "token|customer_token"},
	{id: "splunk-hec-token", service: "Splunk", what: "event collector token", sev: high, tmpl: "{uu}", name: "splunk", field: "token|hec_token"},
	{id: "sumologic-key", service: "Sumo Logic", what: "access key", sev: high, tmpl: "{an64}", name: "sumologic|sumo_logic|sumo", field: "access_key|key"},
	{id: "pagerduty-key", service: "PagerDuty", what: "API key", sev: high, tmpl: "{bu20}", name: "pagerduty|pager_duty", field: "api_key|api_token|token"},
	{id: "opsgenie-key", service: "Opsgenie", what: "API key", sev: high, tmpl: "{uu}", name: "opsgenie", field: "api_key|key"},
	{id: "uptimerobot-key", service: "UptimeRobot", what: "API key", sev: medium, tmpl: "(u|m){d6,9}-{hx24}"},
	{id: "posthog-key", service: "PostHog", what: "personal API key", sev: high, tmpl: "phx_{an43,48}"},
	{id: "amplitude-secret", service: "Amplitude", what: "secret key", sev: high, tmpl: "{hx32}", name: "amplitude", field: "secret_key|secret"},
	{id: "mixpanel-secret", service: "Mixpanel", what: "API secret", sev: high, tmpl: "{hx32}", name: "mixpanel", field: "api_secret|secret"},
	{id: "segment-key", service: "Segment", what: "write key", sev: medium, tmpl: "{an32}", name: "segment", field: "write_key|access_token|token"},
	{id: "statsig-secret", service: "Statsig", what: "server secret", sev: high, tmpl: "secret-{an43}"},
	{id: "configcat-key", service: "ConfigCat", what: "SDK key", sev: medium, tmpl: "configcat-sdk-1/{bu22}/{bu22}"},
	{id: "checkly-key", service: "Checkly", what: "API key", sev: medium, tmpl: "cu_{hx32}"},
	{id: "axiom-token", service: "Axiom", what: "token", sev: medium, tmpl: "xa(at|pt)-{uu}"},
	{id: "uptrace-elastic-key", service: "Elastic Cloud", what: "API key", sev: high, tmpl: "essu_{b680,}"},
	{id: "elastic-password", service: "Elasticsearch", what: "password", sev: high, tmpl: "{an20,24}", name: "elastic|elasticsearch", field: "password|passwd"},
	{id: "logdna-key", service: "Mezmo (LogDNA)", what: "ingestion key", sev: medium, tmpl: "{hx32}", name: "logdna|mezmo", field: "ingestion_key|key"},
	{id: "bugsnag-key", service: "BugSnag", what: "API key", sev: medium, tmpl: "{hx32}", name: "bugsnag", field: "api_key|auth_token"},

	// Social networks and media.
	{id: "facebook-app-secret", service: "Meta (Facebook)", what: "app secret", sev: critical, tmpl: "{hx32}", name: "facebook|instagram", field: "app_secret|client_secret|secret"},
	{id: "instagram-token", service: "Instagram", what: "access token", sev: high, tmpl: "IGQV{bu100,}"},
	{id: "twitter-consumer-secret", service: "X (Twitter)", what: "API secret", sev: high, tmpl: "{an50}", name: "twitter", field: "consumer_secret|api_secret|api_key_secret|client_secret"},
	{id: "twitter-token-secret", service: "X (Twitter)", what: "access token secret", sev: high, tmpl: "{an45}", name: "twitter", field: "access_token_secret|token_secret|access_secret"},
	{id: "linkedin-secret", service: "LinkedIn", what: "client secret", sev: high, tmpl: "WPL_AP1.{an16}.{b66}=="},
	{id: "linkedin-old-secret", service: "LinkedIn", what: "client secret", sev: high, tmpl: "{an16}", name: "linkedin", field: "client_secret|secret"},
	{id: "reddit-secret", service: "Reddit", what: "client secret", sev: high, tmpl: "{bu27,30}", name: "reddit", field: "client_secret|secret"},
	{id: "twitch-secret", service: "Twitch", what: "client secret", sev: high, tmpl: "{al30}", name: "twitch", field: "client_secret|access_token|secret|token"},
	{id: "spotify-secret", service: "Spotify", what: "client secret", sev: high, tmpl: "{hx32}", name: "spotify", field: "client_secret|secret"},
	{id: "strava-secret", service: "Strava", what: "client secret", sev: medium, tmpl: "{hx40}", name: "strava", field: "client_secret|access_token|secret"},
	{id: "mux-secret", service: "Mux", what: "token secret", sev: high, tmpl: "{b675}", name: "mux", field: "token_secret|secret"},
	{id: "cloudinary-secret", service: "Cloudinary", what: "API secret", sev: high, tmpl: "{bu27}", name: "cloudinary", field: "api_secret|secret"},
	{id: "imagekit-key", service: "ImageKit", what: "private key", sev: high, tmpl: "private_{b627}=", name: "imagekit", field: "private_key|key"},

	// Shops and sites.
	{id: "shopify-partner-token", service: "Shopify", what: "partner API token", sev: high, tmpl: "prtapi_{hx32}"},
	{id: "shopify-user-token", service: "Shopify", what: "user access token", sev: high, tmpl: "shpua_{hx32}"},
	{id: "woocommerce-key", service: "WooCommerce", what: "REST API key", sev: high, tmpl: "c(s|k)_{hx40}"},
	{id: "ebay-secret", service: "eBay", what: "Cert ID", sev: high, tmpl: "PRD-{hx12}-{hx4}-{hx4}-{hx4}-{hx4}"},
	{id: "etsy-secret", service: "Etsy", what: "shared secret", sev: medium, tmpl: "{al10}", name: "etsy", field: "shared_secret|client_secret"},
	{id: "ghost-admin-key", service: "Ghost", what: "admin API key", sev: critical, tmpl: "{hx24}:{hx64}"},
	{id: "sanity-token", service: "Sanity", what: "API token", sev: high, tmpl: "sk{an80,}", name: "sanity", field: "api_token|write_token|read_token|token|auth_token"},
	{id: "storyblok-token", service: "Storyblok", what: "token", sev: medium, tmpl: "{an22}tt", name: "storyblok", field: "token|api_token|api_key"},
	{id: "wordpress-app-password", service: "WordPress", what: "application password", sev: critical, tmpl: "{an4} {an4} {an4} {an4} {an4} {an4}", name: "wordpress|wp_app", field: "app_password|application_password|password"},

	// Security services, maps and data.
	{id: "virustotal-key", service: "VirusTotal", what: "API key", sev: medium, tmpl: "{hx64}", name: "virustotal", field: "api_key|key"},
	{id: "shodan-key", service: "Shodan", what: "API key", sev: medium, tmpl: "{an32}", name: "shodan", field: "api_key|key"},
	{id: "abuseipdb-key", service: "AbuseIPDB", what: "API key", sev: medium, tmpl: "{hx80}", name: "abuseipdb", field: "api_key|key"},
	{id: "urlscan-key", service: "urlscan.io", what: "API key", sev: medium, tmpl: "{uu}", name: "urlscan", field: "api_key|key"},
	{id: "crowdstrike-secret", service: "CrowdStrike", what: "client secret", sev: critical, tmpl: "{an40}", name: "crowdstrike|falcon", field: "client_secret|secret"},
	{id: "maxmind-key", service: "MaxMind", what: "license key", sev: medium, tmpl: "{an6}_{an29}_mmk"},
	{id: "openweather-key", service: "OpenWeather", what: "API key", sev: medium, tmpl: "{hx32}", name: "openweather|openweathermap|owm", field: "api_key|key|appid"},
	{id: "here-key", service: "HERE", what: "API key", sev: medium, tmpl: "{bu43}", name: "here", field: "api_key|apikey|access_key_secret"},
	{id: "tomtom-key", service: "TomTom", what: "API key", sev: medium, tmpl: "{an32}", name: "tomtom", field: "api_key|key"},

	// Jobs and webhooks.
	{id: "trigger-dev-key", service: "Trigger.dev", what: "secret key", sev: high, tmpl: "tr_(prod|dev|stg)_{an20,24}"},
	{id: "inngest-signing-key", service: "Inngest", what: "signing key", sev: high, tmpl: "signkey-(prod|branch|test)-{hx64}"},
	{id: "dub-key", service: "Dub", what: "API key", sev: medium, tmpl: "dub_{an24}"},
}

// SecretType describes one kind of credential Kestiro knows.
type SecretType struct {
	Rule    string        // secrets.openrouter-key
	Service string        // OpenRouter
	What    string        // API key
	Sev     core.Severity // how bad a leak is
}

// SecretTypes lists every kind of credential the scanner looks for.
func SecretTypes() []SecretType {
	out := make([]SecretType, 0, len(providerPatterns)+len(redactKinds))
	for _, p := range providerPatterns {
		st := SecretType{Rule: "secrets." + p.id, Service: p.service, What: p.what, Sev: p.sev}
		if st.Service == "" {
			st.Service, st.What = splitProvider(p.provider)
		}
		out = append(out, st)
	}
	for _, k := range redactKinds {
		s, w := splitProvider(k.provider)
		out = append(out, SecretType{Rule: "secrets." + k.id, Service: s, What: w, Sev: k.sev})
	}
	return out
}

// splitProvider cuts "GitLab personal access token" into the service and
// what the credential is.
func splitProvider(s string) (service, what string) {
	low := strings.ToLower(s)
	for _, w := range []string{" personal access token", " secret access key", " access key id", " app-level token", " cloud messaging server key", " incoming webhook", " webhook signing secret",
		" oauth client secret", " production access token", " access token", " upload token", " integration token", " storage account key", " client secret", " user api key", " api key", " api token",
		" bot token", " secret token", " bearer token", " live token", " secret key", " encryption secret key", " auth token", " origin ca key", " sdk or api key", " private key", " admin key", " webhook", " token", " key"} {
		if i := strings.Index(low, w); i > 0 {
			return s[:i], s[i+1:]
		}
	}
	return "", s
}

var tmplPart = regexp.MustCompile(`\{(an|AN|al|hx|HX|bu|b6|d|uu)(\d+)?(,)?(\d+)?\}|\(([^()]*)\)|\|`)

var tmplClass = map[string]struct{ re, set string }{
	"an": {`[A-Za-z0-9]`, csAlnum},
	"AN": {`[A-Z0-9]`, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"},
	"al": {`[a-z0-9]`, "abcdefghijkmnopqrstuvwxyz23456789"},
	"hx": {`[a-f0-9]`, csHex},
	"HX": {`[A-F0-9]`, "0123456789ABCDEF"},
	"bu": {`[A-Za-z0-9_\-]`, csAlnum},
	"b6": {`[A-Za-z0-9+/]`, csAlnum},
	"d":  {`[0-9]`, "2345678918273645"},
}

// expandTemplate gives the pattern and a sample for a template.
func expandTemplate(tmpl string, seed int) (re, sample string) {
	var r, s strings.Builder
	pos := 0
	for _, l := range tmplPart.FindAllStringSubmatchIndex(tmpl, -1) {
		lit := tmpl[pos:l[0]]
		r.WriteString(regexp.QuoteMeta(lit))
		s.WriteString(lit)
		pos = l[1]
		seed++
		switch {
		case l[2] >= 0 && tmpl[l[2]:l[3]] == "uu":
			r.WriteString(`[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}`)
			h := hx(32, seed)
			fmt.Fprintf(&s, "%s-%s-%s-%s-%s", h[:8], h[8:12], h[12:16], h[16:20], h[20:])
		case l[2] >= 0:
			c, ok := tmplClass[tmpl[l[2]:l[3]]]
			if !ok || l[4] < 0 {
				panic("scan: bad secret template " + tmpl)
			}
			lo, _ := strconv.Atoi(tmpl[l[4]:l[5]])
			bounds := strconv.Itoa(lo)
			if l[6] >= 0 {
				bounds += ","
				if l[8] >= 0 {
					bounds += tmpl[l[8]:l[9]]
				}
			}
			r.WriteString(c.re + "{" + bounds + "}")
			s.WriteString(fill(c.set, lo, seed))
		case l[10] >= 0:
			alts := strings.Split(tmpl[l[10]:l[11]], "|")
			q := make([]string, len(alts))
			for i, a := range alts {
				q[i] = regexp.QuoteMeta(a)
			}
			r.WriteString("(?:" + strings.Join(q, "|") + ")")
			s.WriteString(alts[0])
		default: // a "|" of its own is a character
			r.WriteString(`\|`)
			s.WriteString("|")
		}
	}
	r.WriteString(regexp.QuoteMeta(tmpl[pos:]))
	s.WriteString(tmpl[pos:])
	return r.String(), s.String()
}

func (t tableSecret) pattern(seed int) secretPattern {
	re, sample := expandTemplate(t.tmpl, seed)
	for i := 1; i < 9 && t.check == nil && !random(sample); i++ { // one in a few hundred lacks a digit
		_, sample = expandTemplate(t.tmpl, seed+7919*i)
	}
	need, fold := t.needles()
	run := 0
	if len(need) == 0 && t.name == "" {
		run = len(sample)
	}
	p := secretPattern{need: need, needFold: fold, run: run, id: t.id, provider: t.service + " " + t.what, service: t.service, what: t.what, sev: t.sev, value: sample, edges: true, check: t.check}
	if t.name == "" {
		p.re = regexp.MustCompile(re)
		p.sample = sample
		return p
	}
	// The name of the setting, then what it holds, then the value.
	p.re = regexp.MustCompile(`(?i:(?:^|[^a-z0-9])(?:` + t.name + `)(?:[_.\- ]?[a-z0-9]{1,16}){0,3}?[_.\- ]?(?:` + strings.ReplaceAll(t.field, "_", `[_.\- ]?`) + `)s?)["'\x60\])]{0,2}[ \t]{0,8}(?::=|=>|=|:|,)[ \t]{0,8}["'\x60]?(` + re + `)`)
	p.group = 1
	first := func(s string) string {
		s, _, _ = strings.Cut(s, "|")
		return strings.ToUpper(strings.ReplaceAll(s, "_?", "_"))
	}
	p.sample = first(t.name) + "_" + first(t.field) + ` = "` + sample + `"`
	p.named = true
	return p
}

// needles are words a text must hold for the row to match: the service's
// name, or the fixed start of the key.
func (t tableSecret) needles() (need []string, fold bool) {
	if t.name != "" {
		for _, n := range strings.Split(t.name, "|") {
			best := ""
			for _, part := range strings.Split(n, "_?") {
				if len(part) > len(best) {
					best = part
				}
			}
			need = append(need, best)
		}
		return need, true
	}
	starts := []string{""}
	pos := 0
	for _, l := range tmplPart.FindAllStringSubmatchIndex(t.tmpl, -1) {
		if l[2] >= 0 || l[10] < 0 {
			break
		}
		var next []string
		for _, s := range starts {
			for _, a := range strings.Split(t.tmpl[l[10]:l[11]], "|") {
				next = append(next, s+t.tmpl[pos:l[0]]+a)
			}
		}
		starts, pos = next, l[1]
	}
	end := pos + len(t.tmpl[pos:])
	if l := tmplPart.FindStringIndex(t.tmpl[pos:]); l != nil {
		end = pos + l[0]
	}
	for i := range starts {
		starts[i] += t.tmpl[pos:end]
		if len(starts[i]) < 3 {
			return nil, false
		}
	}
	return starts, false
}

func init() {
	var tablePatterns []secretPattern
	for i, t := range tableSecrets {
		tablePatterns = append(tablePatterns, t.pattern(1000+16*i))
	}
	tablePatterns = append(tablePatterns, formSecrets...)
	for i := range tablePatterns {
		p := &tablePatterns[i]
		p.pf = p.prefilter()
		if p.provider == "" {
			p.provider = strings.TrimSpace(p.service + " " + p.what)
		}
		register(secretRule(p.id, p.provider, p.sev, true, p.sample, p.value))
	}
	// Table formats come first: they are the more exact ones, and the first
	// rule that takes a value names it.
	providerPatterns = append(tablePatterns, providerPatterns...)
	guides := map[string]string{}
	for _, t := range SecretTypes() {
		guides[t.Rule] = rotate.GuideFor(t.Service, t.What).Text()
	}
	for _, r := range Rules() {
		if g := guides[r.ID]; g != "" {
			r.Remediation = g
		}
	}
}
