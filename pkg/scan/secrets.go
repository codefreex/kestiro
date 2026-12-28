// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// secretPattern is one provider key format.
type secretPattern struct {
	id       string
	provider string
	re       *regexp.Regexp
	group    int
	sev      core.Severity
	// sample is a made-up value in the provider's format, assembled at run
	// time so no key-shaped literal sits in the source.
	sample     string
	minEntropy float64
	pf         *prefilter
	// service and what split provider in two: "GitLab", "access token".
	service, what string
	// value is the secret inside sample (empty: the longest run in it).
	value string
	// edges: the value must not go on before or after the match, and must
	// look random. named: the value only counts next to a setting's name.
	edges, named bool
	// check says whether a value with the right shape is really one: its
	// check digits add up, or it decodes to what it should.
	check func(string) bool
	// need are words of which a text must hold one (needFold: in any case),
	// and run the least length of its longest unbroken run; both only save
	// time.
	need     []string
	needFold bool
	run      int
	// label is LabelLikely when empty.
	label core.ProofLabel
	note  string
}

// deterministic filler for samples (not secret, not random).
func fill(charset string, n int, seed int) string {
	b := make([]byte, n)
	x := uint32(seed*2654435761 + 12345)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = charset[x%uint32(len(charset))]
	}
	return string(b)
}

const (
	csAlnum  = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	csUpper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	csHex    = "0123456789abcdef"
	csB64URL = csAlnum + "-_"
)

func al(n, seed int) string { return fill(csAlnum, n, seed) }
func hx(n, seed int) string { return fill(csHex, n, seed) }

// providerPatterns add formats that pkg/redact does not know.
var providerPatterns = []secretPattern{
	{id: "aws-secret-key", provider: "AWS secret access key", re: regexp.MustCompile(`(?i)aws_?secret_?(?:access_?)?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})`), group: 1, sev: core.SevCritical, sample: "aws_secret_access_key = \"" + fill(csAlnum+"/+", 40, 1) + "\"", minEntropy: 3.5},
	{id: "aws-access-key-id", provider: "AWS access key ID", re: regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b`), group: 1, sev: core.SevHigh, sample: "AKIA" + fill(csUpper, 16, 2)},
	{id: "gitlab-token", provider: "GitLab personal access token", re: regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`), sev: core.SevCritical, sample: "glpat-" + al(20, 3)},
	{id: "gitlab-other-token", provider: "GitLab deploy, runner or agent token", re: regexp.MustCompile(`\bgl(?:dt|rt|ptt|soat|imt|agent|oas|cbt|ffct)-[A-Za-z0-9_\-]{20,}\b`), need: []string{"gldt-", "glrt-", "glptt-", "glsoat-", "glimt-", "glagent-", "gloas-", "glcbt-", "glffct-"}, sev: core.SevHigh, sample: "glrt-" + al(24, 4)},
	{id: "slack-webhook", provider: "Slack incoming webhook", re: regexp.MustCompile(`https://hooks\.slack\.com/(?:services|workflows|triggers)/T[A-Z0-9]{6,}/[A-Z0-9]{6,}/[A-Za-z0-9]{20,}`), sev: core.SevHigh, sample: "https://hooks.slack.com/services/T" + fill(csUpper, 8, 5) + "/B" + fill(csUpper, 8, 6) + "/" + al(24, 7)},
	{id: "slack-app-token", provider: "Slack app-level token", re: regexp.MustCompile(`\bxapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{64}\b`), sev: core.SevHigh, sample: "xapp-1-A" + fill(csUpper, 9, 8) + "-2918374650192-" + hx(64, 9)},
	{id: "stripe-webhook-secret", provider: "Stripe webhook signing secret", re: regexp.MustCompile(`\bwhsec_[A-Za-z0-9]{32,}\b`), sev: core.SevHigh, sample: "whsec_" + al(32, 10)},
	{id: "google-oauth-secret", provider: "Google OAuth client secret", re: regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_\-]{28}\b`), sev: core.SevHigh, sample: "GOCSPX-" + al(28, 11)},
	{id: "firebase-server-key", provider: "Firebase Cloud Messaging server key", re: regexp.MustCompile(`\bAAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}\b`), sev: core.SevHigh, sample: "AAAA" + al(7, 12) + ":" + fill(csB64URL, 140, 13)},
	{id: "twilio-api-key", provider: "Twilio API key", re: regexp.MustCompile(`\bSK[0-9a-f]{32}\b`), need: []string{"SK"}, run: 34, sev: core.SevHigh, sample: "SK" + hx(32, 14), minEntropy: 3.0},
	{id: "sendgrid-key", provider: "SendGrid API key", re: regexp.MustCompile(`\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b`), sev: core.SevHigh, sample: "SG." + al(22, 15) + "." + al(43, 16)},
	{id: "mailgun-key", provider: "Mailgun API key", re: regexp.MustCompile(`\bkey-[0-9a-f]{32}\b`), sev: core.SevHigh, sample: "key-" + hx(32, 17), minEntropy: 3.0},
	{id: "mailchimp-key", provider: "Mailchimp API key", re: regexp.MustCompile(`\b[0-9a-f]{32}-us[0-9]{1,2}\b`), sev: core.SevHigh, sample: hx(32, 18) + "-us14", minEntropy: 3.0},
	{id: "npm-token", provider: "npm access token", re: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), sev: core.SevCritical, sample: "npm_" + al(36, 19)},
	{id: "pypi-token", provider: "PyPI upload token", re: regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}`), sev: core.SevCritical, sample: "pypi-AgEIcHlwaS5vcmc" + fill(csB64URL, 60, 20)},
	{id: "dockerhub-token", provider: "Docker Hub access token", re: regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9_\-]{27,}\b`), sev: core.SevHigh, sample: "dckr_pat_" + al(27, 21)},
	{id: "digitalocean-token", provider: "DigitalOcean token", re: regexp.MustCompile(`\bdo[por]_v1_[a-f0-9]{64}\b`), sev: core.SevCritical, sample: "dop_v1_" + hx(64, 22)},
	{id: "shopify-token", provider: "Shopify access token or shared secret", re: regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b`), sev: core.SevHigh, sample: "shpat_" + hx(32, 23)},
	{id: "square-token", provider: "Square access token", re: regexp.MustCompile(`\b(?:sq0(?:atp|csp)-[0-9A-Za-z_\-]{22,43}|EAAA[A-Za-z0-9_\-]{60})\b`), sev: core.SevHigh, sample: "sq0atp-" + al(22, 24)},
	{id: "braintree-token", provider: "Braintree production access token", re: regexp.MustCompile(`access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}`), sev: core.SevCritical, sample: "access_token$production$" + fill("0123456789abcdefghijklmnopqrstuvwxyz", 16, 25) + "$" + hx(32, 26)},
	{id: "discord-webhook", provider: "Discord webhook", re: regexp.MustCompile(`https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_\-]{60,68}`), sev: core.SevMedium, sample: "https://discord.com/api/webhooks/918273645019283746/" + fill(csB64URL, 64, 27)},
	{id: "telegram-bot-token", provider: "Telegram bot token", re: regexp.MustCompile(`\b\d{8,10}:AA[0-9A-Za-z_\-]{33}\b`), sev: core.SevHigh, sample: "7391846205:AA" + fill(csB64URL, 33, 28)},
	{id: "huggingface-token", provider: "Hugging Face access token", re: regexp.MustCompile(`\bhf_[A-Za-z]{34}\b`), sev: core.SevHigh, sample: "hf_" + fill("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", 34, 29)},
	{id: "replicate-token", provider: "Replicate API token", re: regexp.MustCompile(`\br8_[A-Za-z0-9]{37}\b`), sev: core.SevHigh, sample: "r8_" + al(37, 30)},
	{id: "groq-key", provider: "Groq API key", re: regexp.MustCompile(`\bgsk_[A-Za-z0-9]{52}\b`), sev: core.SevHigh, sample: "gsk_" + al(52, 31)},
	{id: "perplexity-key", provider: "Perplexity API key", re: regexp.MustCompile(`\bpplx-[A-Za-z0-9]{48}\b`), sev: core.SevHigh, sample: "pplx-" + al(48, 32)},
	{id: "xai-key", provider: "xAI API key", re: regexp.MustCompile(`\bxai-[A-Za-z0-9]{80}\b`), sev: core.SevHigh, sample: "xai-" + al(80, 33)},
	{id: "databricks-token", provider: "Databricks access token", re: regexp.MustCompile(`\bdapi[a-f0-9]{32}(?:-\d)?\b`), sev: core.SevHigh, sample: "dapi" + hx(32, 34), minEntropy: 3.0},
	{id: "atlassian-token", provider: "Atlassian API token", re: regexp.MustCompile(`\bATATT3[A-Za-z0-9_\-=]{180,}`), sev: core.SevHigh, sample: "ATATT3" + fill(csB64URL, 186, 35)},
	{id: "linear-key", provider: "Linear API key", re: regexp.MustCompile(`\blin_api_[A-Za-z0-9]{40}\b`), sev: core.SevHigh, sample: "lin_api_" + al(40, 36)},
	{id: "notion-token", provider: "Notion integration token", re: regexp.MustCompile(`\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{46})\b`), sev: core.SevHigh, sample: "ntn_" + al(46, 37)},
	{id: "airtable-token", provider: "Airtable personal access token", re: regexp.MustCompile(`\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b`), sev: core.SevHigh, sample: "pat" + al(14, 38) + "." + hx(64, 39)},
	{id: "figma-token", provider: "Figma access token", re: regexp.MustCompile(`\bfigd_[A-Za-z0-9_\-]{40}\b`), sev: core.SevHigh, sample: "figd_" + al(40, 40)},
	{id: "postman-key", provider: "Postman API key", re: regexp.MustCompile(`\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b`), sev: core.SevHigh, sample: "PMAK-" + hx(24, 41) + "-" + hx(34, 42)},
	{id: "supabase-token", provider: "Supabase access token", re: regexp.MustCompile(`\bsbp_[a-f0-9]{40}\b`), sev: core.SevHigh, sample: "sbp_" + hx(40, 43)},
	{id: "azure-storage-key", provider: "Azure storage account key", re: regexp.MustCompile(`DefaultEndpointsProtocol=https?;AccountName=[^;\s]+;AccountKey=([A-Za-z0-9+/=]{86,88})`), group: 1, sev: core.SevCritical, sample: "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=" + fill(csAlnum+"+/", 86, 44) + "==", minEntropy: 3.5},
	{id: "azure-client-secret", provider: "Microsoft Entra client secret", re: regexp.MustCompile(`\b[a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.\-]{31,34}\b`), need: []string{"Q~"}, sev: core.SevHigh, sample: al(3, 45) + "8Q~" + al(34, 46)},
	{id: "alibaba-key", provider: "Alibaba Cloud access key ID", re: regexp.MustCompile(`\bLTAI[A-Za-z0-9]{20}\b`), sev: core.SevHigh, sample: "LTAI" + al(20, 47)},
	{id: "vault-token", provider: "HashiCorp Vault token", re: regexp.MustCompile(`\bhv[sb]\.[A-Za-z0-9_\-]{90,}`), need: []string{"hvs.", "hvb."}, sev: core.SevCritical, sample: "hvs." + fill(csB64URL, 95, 48)},
	{id: "terraform-cloud-token", provider: "Terraform Cloud token", re: regexp.MustCompile(`\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,70}`), sev: core.SevHigh, sample: fill("abcdefghijklmnopqrstuvwxyz0123456789", 14, 49) + ".atlasv1." + fill("abcdefghijklmnopqrstuvwxyz0123456789", 67, 50)},
	{id: "pulumi-token", provider: "Pulumi access token", re: regexp.MustCompile(`\bpul-[a-f0-9]{40}\b`), sev: core.SevHigh, sample: "pul-" + hx(40, 51)},
	{id: "doppler-token", provider: "Doppler token", re: regexp.MustCompile(`\bdp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,44}\b`), sev: core.SevHigh, sample: "dp.st." + al(43, 52)},
	{id: "grafana-token", provider: "Grafana token", re: regexp.MustCompile(`\b(?:glc_[A-Za-z0-9+/]{32,400}={0,2}|glsa_[A-Za-z0-9]{32}_[a-f0-9]{8})`), need: []string{"glc_", "glsa_"}, sev: core.SevHigh, sample: "glsa_" + al(32, 53) + "_" + hx(8, 54)},
	{id: "newrelic-key", provider: "New Relic user API key", re: regexp.MustCompile(`\bNRAK-[A-Z0-9]{27}\b`), sev: core.SevHigh, sample: "NRAK-" + fill(csUpper, 27, 55)},
	{id: "dynatrace-token", provider: "Dynatrace API token", re: regexp.MustCompile(`\bdt0c01\.[A-Z0-9]{24}\.[A-Z0-9]{64}\b`), sev: core.SevHigh, sample: "dt0c01." + fill(csUpper, 24, 56) + "." + fill(csUpper, 64, 57)},
	{id: "mapbox-secret", provider: "Mapbox secret token", re: regexp.MustCompile(`\bsk\.eyJ[A-Za-z0-9_\-]{50,}\.[A-Za-z0-9_\-]{20,}`), sev: core.SevHigh, sample: "sk.eyJ" + al(60, 58) + "." + al(22, 59)},
	{id: "facebook-token", provider: "Meta (Facebook) access token", re: regexp.MustCompile(`\bEAA[MC][A-Za-z0-9]{100,}`), sev: core.SevHigh, sample: "EAAC" + al(120, 60)},
	{id: "twitter-bearer", provider: "X (Twitter) bearer token", re: regexp.MustCompile(`\bAAAAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{70,}`), sev: core.SevHigh, sample: "AAAAAAAAAAAAAAAAAAAAA" + al(24, 61) + "%3D" + al(50, 62),
		check: func(v string) bool { return strings.Contains(v, "%") }}, /* pictures and other encoded data start with many As too, but hold no % */
	{id: "shippo-token", provider: "Shippo live token", re: regexp.MustCompile(`\bshippo_live_[a-f0-9]{40}\b`), sev: core.SevHigh, sample: "shippo_live_" + hx(40, 62)},
	{id: "plaid-token", provider: "Plaid access token", re: regexp.MustCompile(`\baccess-(?:production|development)-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b`), sev: core.SevHigh, sample: "access-production-" + hx(8, 63) + "-" + hx(4, 64) + "-" + hx(4, 65) + "-" + hx(4, 66) + "-" + hx(12, 67)},
	{id: "flutterwave-key", provider: "Flutterwave secret key", re: regexp.MustCompile(`\bFLWSECK-[a-f0-9]{32}-X\b`), sev: core.SevCritical, sample: "FLWSECK-" + hx(32, 68) + "-X"},
	{id: "age-secret-key", provider: "age encryption secret key", re: regexp.MustCompile(`\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b`), sev: core.SevCritical, sample: "AGE-SECRET-KEY-1" + fill("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 58, 69)},
	{id: "sentry-token", provider: "Sentry auth token", re: regexp.MustCompile(`\bsntrys_[A-Za-z0-9+/=_]{60,}`), sev: core.SevHigh, sample: "sntrys_" + al(70, 70)},
	{id: "cloudflare-origin-ca", provider: "Cloudflare origin CA key", re: regexp.MustCompile(`\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b`), sev: core.SevHigh, sample: "v1.0-" + hx(24, 71) + "-" + hx(146, 72)},
	{id: "contentful-token", provider: "Contentful personal access token", re: regexp.MustCompile(`\bCFPAT-[A-Za-z0-9_\-]{43}\b`), sev: core.SevHigh, sample: "CFPAT-" + al(43, 73)},
	{id: "flyio-token", provider: "Fly.io token", re: regexp.MustCompile(`\bFlyV1 fm[12]_[A-Za-z0-9+/=_,\-]{100,}`), sev: core.SevHigh, sample: "FlyV1 fm2_" + al(120, 74)},
	{id: "render-key", provider: "Render API key", re: regexp.MustCompile(`\brnd_[A-Za-z0-9]{32}\b`), sev: core.SevHigh, sample: "rnd_" + al(32, 75)},
	{id: "launchdarkly-key", provider: "LaunchDarkly SDK or API key", re: regexp.MustCompile(`\b(?:sdk|api)-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b`), sev: core.SevMedium, sample: "sdk-" + hx(8, 76) + "-" + hx(4, 77) + "-" + hx(4, 78) + "-" + hx(4, 79) + "-" + hx(12, 80)},
	{id: "putty-key", provider: "PuTTY private key", re: regexp.MustCompile(`PuTTY-User-Key-File-[23]: [a-z0-9\-]+`), sev: core.SevCritical, sample: "PuTTY-User-" + "Key-File-3: ssh-ed25519"},
	{id: "algolia-admin-key", provider: "Algolia admin key", re: regexp.MustCompile(`(?i)algolia[_\-]?(?:(?:admin|write|secret)[\w\-]{0,12}key|api_?key)["']?\s*[:=]\s*["']?([a-f0-9]{32})\b`), group: 1, sev: core.SevHigh, sample: `ALGOLIA_ADMIN_KEY = "` + hx(32, 81) + `"`, minEntropy: 3.0},
	{id: "datadog-key", provider: "Datadog API key", re: regexp.MustCompile(`(?i)(?:datadog|dd)_?(?:api|app)_?key["']?\s*[:=]\s*["']?([a-f0-9]{32,40})\b`), need: []string{"datadog", "dd_a", "dda", "dd_key"}, needFold: true, group: 1, sev: core.SevHigh, sample: `DD_API_KEY=` + hx(32, 87), minEntropy: 3.0},
	{id: "okta-token", provider: "Okta API token", re: regexp.MustCompile(`(?i)okta[\w\-]{0,20}(?:token|key)["']?\s*[:=]\s*["']?(00[A-Za-z0-9_\-]{40})\b`), group: 1, sev: core.SevHigh, sample: `OKTA_API_TOKEN="00` + al(40, 89) + `"`},
}

// redactKinds maps pkg/redact detections to rules. Email, card and IP are
// personal data, not credentials, and are left to other checks.
var redactKinds = map[redact.Kind]struct {
	id, provider string
	sev          core.Severity
	precise      bool
	sample       string
}{
	redact.KindPrivateKey: {"private-key", "Private key", core.SevCritical, true, "-----BEGIN RSA PRIVATE KEY-----\n" + fill(csAlnum+"+/", 64, 91) + "\n-----END RSA PRIVATE KEY-----"},
	redact.KindGitHub:     {"github-token", "GitHub token", core.SevCritical, true, "ghp_" + al(36, 92)},
	redact.KindSlack:      {"slack-token", "Slack token", core.SevHigh, true, "xoxb-" + "2817364509-" + al(24, 93)},
	redact.KindStripe:     {"live-secret-key", "Secret key of a payment or sign-in service (sk_live_ and similar)", core.SevCritical, true, "sk_" + "live_" + al(42, 94)},
	redact.KindOpenAI:     {"openai-key", "OpenAI API key", core.SevHigh, true, "sk-proj-" + al(48, 95)},
	redact.KindAnthropic:  {"anthropic-key", "Anthropic API key", core.SevHigh, true, "sk-ant-api03-" + al(80, 96)},
	redact.KindGoogle:     {"google-api-key", "Google API key", core.SevMedium, true, "AIza" + fill(csB64URL, 35, 97)},
	redact.KindJWT:        {"jwt", "JSON Web Token", core.SevMedium, false, "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"`+al(12, 98)+`","role":"admin"}`)) + "." + al(43, 99)},
	redact.KindConnURL:    {"connection-url-password", "Password in a connection URL", core.SevHigh, true, "postgres://app:" + al(16, 100) + "@db.internal.example.org:5432/app"},
	redact.KindPassword:   {"generic-secret", "High-entropy secret", core.SevHigh, false, `api_key = "` + al(32, 101) + `"`},
	redact.KindBearer:     {"bearer-token", "Bearer token", core.SevHigh, false, `Authorization: Bearer ` + al(40, 102)},
}

func init() {
	for i, p := range providerPatterns {
		providerPatterns[i].pf = p.prefilter()
		register(secretRule(p.id, p.provider, p.sev, true, p.sample))
	}
	for _, k := range redactKinds {
		register(secretRule(k.id, k.provider, k.sev, k.precise, k.sample))
	}
	register(hardcodedPasswordRule)
	redact.AddFinder(serviceKeys)
}

// prefilter is what a text must hold for the pattern to match: the words
// given with the pattern, or else the ones the pattern itself needs.
func (p *secretPattern) prefilter() *prefilter {
	pf := newPrefilter(p.re)
	if len(p.need) > 0 {
		// These words can lie anywhere in the text, so the search goes by
		// the pattern's own words, if it has any.
		pf = &prefilter{needles: p.need, fold: p.needFold, near: pf, before: span{any: true}}
	}
	if pf == nil {
		pf = &prefilter{}
	}
	if p.run > 0 {
		pf.run = p.run
	}
	if pieces := redact.NewPieces(p.re); !pieces.Holds(' ') {
		pf.pieces = pieces
	}
	return pf.ready()
}

func secretRule(id, provider string, sev core.Severity, precise bool, sample string, value ...string) *Rule {
	pos := sample
	if form := len(value) > 0 && value[0] != "" && value[0] != sample; !form && !strings.Contains(sample, "=") && !strings.Contains(sample, ":") && !strings.HasPrefix(sample, "-----") {
		pos = `token = "` + sample + `"`
	}
	secret := firstRun(sample)
	if len(value) > 0 && value[0] != "" {
		secret = value[0]
	}
	neg := strings.Replace(pos, secret, "YOUR_KEY_HERE", 1)
	if id == "private-key" {
		neg = "-----BEGIN PUBLIC KEY-----\n" + fill(csAlnum, 64, 1) + "\n-----END PUBLIC KEY-----"
	}
	return &Rule{
		ID: "secrets." + id, Kind: KindSecrets, CWE: "CWE-798", Severity: sev, Precise: precise,
		Title:       provider + " in the code",
		Description: "A credential (" + provider + ") is stored in a file in the project. Anyone who can read the repository, a build log or a published package can use it.",
		Remediation: "Revoke the credential at the provider and issue a new one, then load it from an environment variable or a secrets manager. Remove it from git history if it was committed.",
		CVSS:        cvssSecret,
		Fixture:     &Fixture{Path: "src/settings.txt", Positive: pos + "\n", Negative: neg + "\n"},
	}
}

// firstRun picks the varying part of a sample to blank in the negative.
func firstRun(sample string) string {
	best := ""
	for _, part := range regexp.MustCompile(`[A-Za-z0-9+/_\-]{12,}`).FindAllString(sample, -1) {
		if len(part) > len(best) {
			best = part
		}
	}
	if best == "" {
		return sample
	}
	return best
}

var hardcodedPasswordRule = &Rule{
	ID: "code.hardcoded-password", Kind: KindCode, CWE: "CWE-798", Severity: core.SevHigh,
	Title:       "Hard-coded password",
	Description: "A password is written into the source code. It cannot be rotated without a code change and is visible to everyone with access to the code.",
	Remediation: "Read the password from configuration or a secrets manager at run time, and change the exposed password.",
	CVSS:        cvssSecret,
	Fixture: &Fixture{Path: "app/db.py",
		Positive: "DB_PASSWORD = \"Tr0ub4dor&3x\"\nconnect(user='app', password=DB_PASSWORD)\n",
		Negative: "DB_PASSWORD = os.environ[\"DB_PASSWORD\"]\nconnect(user='app', password=DB_PASSWORD)\n"},
}

var passwordAssignRe = regexp.MustCompile(`(?i)\b([\w.\-]*(?:password|passwd|pwd|pass_word))["']?\s*(?:[:=]|=>)\s*(?:["']([^"'\s]{6,128})["'])`)

// skipSecretFile is true for files whose content is hashes, not secrets.
func skipSecretFile(rel string) bool {
	name := strings.ToLower(path.Base(rel))
	switch name {
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "cargo.lock", "poetry.lock", "pipfile.lock",
		"composer.lock", "gemfile.lock", "uv.lock", "packages.lock.json", "gradle.lockfile", "npm-shrinkwrap.json", "bun.lock":
		return true
	}
	switch path.Ext(name) {
	case ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".pdf", ".lock", ".sum":
		return true
	}
	return false
}

// secretMatch is a detected credential in a text.
type secretMatch struct {
	rule       *Rule
	start, end int // the secret value
	label      core.ProofLabel
	severity   core.Severity
	note       string
	loose      bool // found by the name of its setting, not by the shape of the key
}

// serviceKeys finds every key that has the format of a service. It serves
// pkg/redact, which masks what goes to models, logs and screens.
func serviceKeys(text string) []redact.Match {
	if len(text) < 16 {
		return nil
	}
	var out []redact.Match
	idx := newTextIndex(text)
	for i := range providerPatterns {
		p := &providerPatterns[i]
		if !idx.may(p.pf) {
			continue
		}
		for _, loc := range idx.find(p.re, p.pf) {
			if a, b, ok := p.place(text, loc); ok {
				out = append(out, redact.Match{Kind: redact.KindGeneric, Start: a, End: b})
			}
		}
	}
	return out
}

// place is where the credential stands in a match, and whether it is one.
func (p *secretPattern) place(text string, loc []int) (a, b int, ok bool) {
	a, b = loc[0], loc[1]
	if p.group > 0 && len(loc) > 2*p.group+1 && loc[2*p.group] >= 0 {
		a, b = loc[2*p.group], loc[2*p.group+1]
	}
	v := text[a:b]
	switch {
	case isPlaceholder(v), p.minEntropy > 0 && entropy(v) < p.minEntropy,
		p.check != nil && sentence(text, a, b), strings.HasSuffix(p.id, "-credentials-url") && exampleURL(text, a, b),
		p.edges && (goesOn(text, a, b) || !random(v)), p.check != nil && !p.check(v):
		return a, b, false
	}
	return a, b, true
}

// findSecrets returns credentials in text. generic enables the entropy
// based rules, which are skipped in tests, minified code and bundles.
func findSecrets(text string, generic bool) []secretMatch {
	var out []secretMatch
	taken := func(a, b int) bool {
		for _, m := range out {
			if a < m.end && b > m.start {
				return true
			}
		}
		return false
	}
	idx := newTextIndex(text)
	for _, p := range providerPatterns {
		if !idx.may(p.pf) {
			continue
		}
		for _, loc := range idx.find(p.re, p.pf) {
			a, b, ok := p.place(text, loc)
			if !ok || taken(a, b) {
				continue
			}
			v := text[a:b]
			m := secretMatch{rule: RuleByID("secrets." + p.id), start: a, end: b, label: core.LabelLikely, severity: p.sev, note: p.note}
			if p.label != "" {
				m.label = p.label
			}
			m.checkDigits(v)
			m.loose = p.named || !p.edges && loc[0] < a
			if p.id == "azure-sas-token" {
				m.signedLink(text, a, b, time.Now())
			}
			out = append(out, m)
		}
	}
	for _, m := range redactCandidates(text, idx) {
		k, ok := redactKinds[m.Kind]
		if !ok || taken(m.Start, m.End) {
			continue
		}
		v := text[m.Start:m.End]
		sm := secretMatch{rule: RuleByID("secrets." + k.id), start: m.Start, end: m.End, severity: k.sev, label: core.LabelLead}
		if k.precise {
			sm.label = core.LabelLikely
		}
		switch m.Kind {
		case redact.KindPrivateKey:
			if strings.Contains(v, "PUBLIC KEY") || !realKeyBody(v) {
				continue
			}
			if docComment.MatchString(text[strings.LastIndexByte(text[:m.Start], '\n')+1 : m.Start]) {
				sm.label, sm.severity = core.LabelLead, lowerSeverity(sm.severity)
				sm.note = "It stands in a comment that describes the code, so it may be an example."
			}
			if serviceAccountKey(text, m.Start) {
				sm.rule = RuleByID("secrets.gcp-service-account")
			}
		case redact.KindOpenAI:
			if strings.HasPrefix(v, "sk-ant-") {
				sm.rule = RuleByID("secrets.anthropic-key")
			} else if entropy(v) < 3.5 || !strings.ContainsAny(v, "0123456789") || isPlaceholder(v) {
				continue
			}
		case redact.KindStripe:
			if isPlaceholder(v) {
				continue
			}
			if strings.Contains(v, "_test_") {
				sm.severity = core.SevLow
				sm.note = "This is a test-mode key; it cannot move real money but still gives access to the test account."
			}
		case redact.KindJWT:
			if !generic {
				continue
			}
			payload := jwtPayload(v)
			if at := jwtExpiry(payload); !at.IsZero() && at.Before(time.Now()) {
				sm.severity = core.SevLow
				sm.note = "It ran out on " + at.UTC().Format("2 January 2006") + ". The key that signed it can still make new ones."
			} else if strings.Contains(payload, `"service_role"`) {
				sm.severity = core.SevCritical
				sm.label = core.LabelLikely
				sm.note = "The token's role is service_role, which bypasses row-level security."
			}
		case redact.KindConnURL:
			if exampleURL(text, m.Start, m.End) || isPlaceholder(v) || strings.EqualFold(v, "password") || strings.EqualFold(v, "pass") || strings.HasPrefix(v, "$") || strings.HasPrefix(v, ":") {
				continue
			}
			line := text[strings.LastIndexByte(text[:m.Start], '\n')+1 : m.End+min(60, len(text)-m.End)]
			if strings.Contains(line, "@localhost") || strings.Contains(line, "@127.0.0.1") || strings.Contains(line, "@db:") || strings.Contains(line, "@postgres:") {
				sm.severity = core.SevLow
				sm.note = "The URL points at a local development database."
			}
		case redact.KindPassword, redact.KindBearer:
			if !generic || isPlaceholder(v) || len(v) < 16 || entropy(v) < 3.5 || !mixedClasses(v) || looksLikeCode(v) || camelName.MatchString(v) {
				continue
			}
		default:
			if isPlaceholder(v) {
				continue
			}
		}
		if sm.rule == nil {
			continue
		}
		sm.checkDigits(v)
		out = append(out, sm)
	}
	if generic {
		for _, loc := range passwordAssignments(text, idx) {
			a, b := loc[4], loc[5]
			if a < 0 || taken(a, b) {
				continue
			}
			v := text[a:b]
			if isPlaceholder(v) || strings.EqualFold(v, "password") || strings.ContainsAny(v, "$%{}()") || namesPassword.MatchString(v) {
				continue
			}
			out = append(out, secretMatch{rule: hardcodedPasswordRule, start: a, end: b, label: core.LabelLead, severity: core.SevHigh})
		}
		out = append(out, signingKeys(text, taken)...)
	}
	return out
}

// realKeyBody is false for PEM blocks whose body is empty or a placeholder.
var (
	// docComment matches what stands before text in a documentation comment.
	docComment = regexp.MustCompile(`^\s*(?:\*|///|//!)\s*$`)
	// camelName matches names such as epvTotalToday, the usual names of
	// fields and settings.
	camelName = regexp.MustCompile(`^[a-z]{2,}\d{0,2}(?:[A-Z][a-z]{2,}\d{0,2})+$`)
)

// sentence is true when the value is the first word of a longer quoted text,
// such as the name of a field on a screen.
func sentence(text string, a, b int) bool {
	return a > 0 && b < len(text) && (text[a-1] == '"' || text[a-1] == '\'') && text[b] == ' '
}

var (
	examplePassRe = regexp.MustCompile(`(?i)^(?:my|your|the|some|user)?[_-]?(?:pass(?:w(?:or)?d)?|pwd|secret|pw|token|credentials?|key)$`)
	exampleHostRe = regexp.MustCompile(`(?i)^(?:(?:my|your|the|some|db|database|remote|sql|proxy)?[_-]?(?:host(?:name)?|server|address|domain|proxy)\d*|[\w.\-]*\.?example(?:\.[a-z]{2,4})?|[\w.\-]+\.(?:example|invalid|test)|example\.[a-z.]+|foo|bar|baz|x|h)(?:[:/?#\s"'\x60)\]>,.]|$)`)
)

// exampleURL is true for addresses that only show the form: the password at
// [a,b) is a format mark or the word "password", or the host is an example.
func exampleURL(text string, a, b int) bool {
	v := text[a:b]
	if strings.ContainsAny(v, "\"'<>{}\\`|") || strings.HasPrefix(v, "%") && len(v) <= 3 || strings.HasPrefix(v, "$") || strings.HasPrefix(v, "*") {
		return true
	}
	if v == "" || examplePassRe.MatchString(v) || strings.Count(v, v[:1]) == len(v) {
		return true
	}
	return entropy(v) < 3 && b < len(text) && text[b] == '@' && exampleHostRe.MatchString(text[b+1:min(len(text), b+120)])
}

// docFile reports whether a file is documentation.
func docFile(rel string) bool {
	switch strings.ToLower(path.Ext(rel)) {
	case ".md", ".mdx", ".rst", ".adoc", ".asciidoc", ".markdown", ".rdoc":
		return true
	}
	return false
}

// docFileSecrets treats what looks like a credential in documentation as
// less certain. The severity stays when the form of the value is one that
// only a real service makes.
func docFileSecrets(hs []Hit) []Hit {
	for i := range hs {
		h := &hs[i]
		if h.Rule == nil {
			continue
		}
		h.finish()
		h.Label = core.LabelLead
		if docExamples[h.Rule.ID[strings.IndexByte(h.Rule.ID, '.')+1:]] {
			h.Severity = lowerSeverity(h.Severity)
		}
		h.Description += " It is in the documentation, so it may be an example; check it and make it invalid if it is real."
	}
	return hs
}

// docExamples are the kinds that documentation often shows with made-up
// values.
var docExamples = map[string]bool{"connection-url-password": true, "encoded-credentials-url": true, "netrc-password": true, "jwt": true, "smtp-password": true,
	"generic-secret": true, "hardcoded-password": true, "bearer-token": true, "basic-auth-header": true, "private-key": true, "database-connection-string": true, "jdbc-password": true, "hardcoded-key": true}

func realKeyBody(v string) bool {
	b := pemBody(v)
	return len(b) >= 40 && !isPlaceholder(b[:min(len(b), 80)])
}

var dottedIdent = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$`)

// looksLikeCode is true for values that are expressions or names rather
// than literal secrets: function calls, dotted names, plain words without
// digits, or text with non-ASCII characters (such as redaction markers).
func looksLikeCode(v string) bool {
	if strings.ContainsAny(v, "()[]{}<>,;") || dottedIdent.MatchString(v) {
		return true
	}
	hasDigit := false
	for _, c := range v {
		if c > 127 {
			return true
		}
		if c >= '0' && c <= '9' {
			hasDigit = true
		}
	}
	return !hasDigit
}

// redactIndicators are substrings at least one of which appears on any
// line pkg/redact can match (lower case).
var redactIndicators = []string{"sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xox", "sk_", "rk_", "aiza", "eyj", "://",
	"bearer", "pass", "pwd", "secret", "api_key", "api-key", "apikey", "access_token", "access-token", "accesstoken"}

var redactOpts = redact.Options{Own: true, Skip: map[redact.Kind]bool{redact.KindEmail: true, redact.KindCard: true, redact.KindAWSKey: true}}

// redactCandidates runs pkg/redact only on lines that could match, and on
// private key blocks, mapping offsets back to the whole text. Running its
// patterns over every byte of every file is the slowest part of a scan.
func redactCandidates(text string, idx *textIndex) []redact.Match {
	var out []redact.Match
	if strings.Contains(text, "PRIVATE KEY-----") {
		for off := 0; ; {
			i := strings.Index(text[off:], "-----BEGIN")
			if i < 0 {
				break
			}
			start := off + i
			end := strings.Index(text[start:], "-----END")
			if end < 0 {
				break
			}
			stop := start + end + 8
			if nl := strings.Index(text[stop:], "-----"); nl >= 0 {
				stop += nl + 5
			}
			for _, m := range redact.Find(text[start:stop], redactOpts) {
				if m.Kind == redact.KindPrivateKey {
					m.Start += start
					m.End += start
					out = append(out, m)
				}
			}
			off = stop
		}
	}
	if idx.lower == "" {
		idx.lower = asciiLower(text)
	}
	lower := idx.lower
	pos := 0
	for pos < len(text) {
		end := strings.IndexByte(text[pos:], '\n')
		if end < 0 {
			end = len(text)
		} else {
			end += pos
		}
		ll := lower[pos:end]
		hit := false
		for _, ind := range redactIndicators {
			if strings.Contains(ll, ind) {
				hit = true
				break
			}
		}
		if hit {
			for _, m := range redact.Find(text[pos:end], redactOpts) {
				if m.Kind == redact.KindPrivateKey {
					continue
				}
				m.Start += pos
				m.End += pos
				out = append(out, m)
			}
		}
		pos = end + 1
	}
	return out
}

// passwordAssignments finds password assignments line by line.
func passwordAssignments(text string, idx *textIndex) [][]int {
	if idx.lower == "" {
		idx.lower = asciiLower(text)
	}
	var out [][]int
	pos := 0
	for pos < len(text) {
		end := strings.IndexByte(text[pos:], '\n')
		if end < 0 {
			end = len(text)
		} else {
			end += pos
		}
		ll := idx.lower[pos:end]
		if strings.Contains(ll, "pass") || strings.Contains(ll, "pwd") {
			for _, loc := range passwordAssignRe.FindAllStringSubmatchIndex(text[pos:end], -1) {
				for k := range loc {
					if loc[k] >= 0 {
						loc[k] += pos
					}
				}
				out = append(out, loc)
			}
		}
		pos = end + 1
	}
	return out
}

func mixedClasses(v string) bool {
	var lower, upper, digit bool
	for _, c := range v {
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	n := 0
	for _, b := range []bool{lower, upper, digit} {
		if b {
			n++
		}
	}
	return n >= 2
}

var jwtExp = regexp.MustCompile(`"exp"\s*:\s*(\d{9,11})\b`)

// jwtExpiry is when a token stops to work, or zero.
func jwtExpiry(payload string) time.Time {
	if m := jwtExp.FindStringSubmatch(payload); m != nil {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		return time.Unix(n, 0)
	}
	return time.Time{}
}

func jwtPayload(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	return string(b)
}

// maskValue hides a secret in a line. Nothing of the value stays: the rule
// that found it already says which kind of secret it is, and even a few
// characters help somebody who guesses the rest.
func maskValue(line, value string) string {
	if value == "" {
		return line
	}
	return strings.ReplaceAll(line, value, "…[hidden]")
}

// secretHash identifies a secret value without storing it.
func secretHash(v string) string {
	s := sha256.Sum256([]byte(v))
	return hex.EncodeToString(s[:8])
}

// secretsAnalyzer scans project files (not build output, which the
// front-end checks cover).
func secretsAnalyzer(rc *runCtx) []Hit {
	return perFile(rc.files, func(f File) []Hit {
		if f.Built || skipSecretFile(f.Rel) || !rc.reports(f.Rel) {
			return nil
		}
		b, err := rc.src.text(f.Rel)
		if err != nil {
			return nil
		}
		hs := secretHits(rc, f.Rel, string(b), !f.Test && !isMinified(f.Rel, b), "")
		switch {
		case f.Test:
			hs = testFileSecrets(hs)
		case docFile(f.Rel):
			hs = docFileSecrets(hs)
		}
		return hs
	})
}

// testFileSecrets keeps credentials found in tests but treats them as
// unconfirmed and one level less severe: most are made-up fixtures, while a
// real key in a test is still a leak. Connection URLs in tests are almost
// always local fakes and are dropped.
func testFileSecrets(hs []Hit) []Hit {
	var out []Hit
	for _, h := range hs {
		if h.Rule != nil && (h.Rule.ID == "secrets.connection-url-password" || h.Rule.ID == "secrets.netrc-password" || h.Rule.ID == "secrets.encoded-credentials-url") {
			continue
		}
		h.finish()
		h.Label = core.LabelLead
		h.Severity = lowerSeverity(h.Severity)
		h.Description += " It is in a test file, so it may be a made-up value; check it and revoke it if it is real."
		out = append(out, h)
	}
	return out
}

// exampleField matches a field such as "example": in an API description.
var exampleField = regexp.MustCompile(`(?i)^\s*(?:(?://+|#+|\*)\s*)?["']?(?:x-)?examples?["']?\s*[:=]\s*["']?$`)

var rustTestModule = regexp.MustCompile(`(?m)^#\[cfg\((?:all\()?test\b[^\n]*\]\s*\n(?:\s*#\[[^\n]*\n)*\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{`)

// rustTestsAt is where the tests at the end of a Rust file start, or -1.
func rustTestsAt(rel, text string) int {
	if strings.HasSuffix(rel, ".rs") {
		if m := rustTestModule.FindStringIndex(text); m != nil {
			return m[0]
		}
	}
	return -1
}

// secretHits converts matches in one text into hits, recording each secret
// value's hash so git history does not report it twice.
func secretHits(rc *runCtx, rel, text string, generic bool, titlePrefix string) []Hit {
	ms := findSecrets(text, generic)
	ms = slices.DeleteFunc(ms, func(m secretMatch) bool { return onlyWords(m.rule, rel) })
	if len(ms) == 0 {
		return nil
	}
	li := newLineIndex(text)
	var hits []Hit
	first, more := map[string]int{}, map[int][]int{}
	inTests := rustTestsAt(rel, text)
	for _, m := range ms {
		v := text[m.start:m.end]
		if exampleField.MatchString(text[strings.LastIndexByte(text[:m.start], '\n')+1 : m.start]) {
			m.label, m.severity = core.LabelLead, lowerSeverity(m.severity)
			m.note = strings.TrimSpace(m.note + " It is given as an example of a value; check that it is not a real one.")
		}
		if m.loose && m.label != core.LabelLead && commentLine(text[strings.LastIndexByte(text[:m.start], '\n')+1:m.start]) {
			m.label, m.severity = core.LabelLead, lowerSeverity(m.severity)
			m.note = strings.TrimSpace(m.note + " It stands in a comment, so it may be an example; check that it is not a real one.")
		}
		if inTests >= 0 && m.start > inTests {
			m.label, m.severity = core.LabelLead, lowerSeverity(m.severity)
			m.note = strings.TrimSpace(m.note + " It is in the tests of this file, so it may be a made-up value; check it and revoke it if it is real.")
		}
		if rc != nil {
			m.localKey(rc, rel, v)
			rc.noteSecret(secretHash(v))
		}
		ln := li.line(m.start)
		// Hide every secret on the line, not only this one: two keys on
		// one line would otherwise each leak the other into the snippet.
		snip := lineText(text, li, ln)
		for _, o := range ms {
			if ov := text[o.start:o.end]; !strings.Contains(ov, "\n") {
				snip = maskValue(snip, ov)
			}
		}
		if strings.Contains(v, "\n") { // multi-line key: show only the header
			snip = strings.SplitN(v, "\n", 2)[0]
		}
		// The same value again in this file is the same leak.
		same := m.rule.ID + secretHash(strings.Join(strings.Fields(strings.ReplaceAll(v, `\n`, " ")), ""))
		if i, ok := first[same]; ok {
			more[i] = append(more[i], ln)
			if h := &hits[i]; m.severity.Rank() > h.Severity.Rank() {
				h.Severity, h.Label = m.severity, m.label
			}
			continue
		}
		first[same] = len(hits)
		h := Hit{Rule: m.rule, File: rel, Line: ln, Snippet: snip, Severity: m.severity, Label: m.label}
		if titlePrefix != "" {
			h.Title = titlePrefix + strings.TrimSuffix(m.rule.Title, " in the code")
		}
		if m.note != "" {
			h.Description = m.rule.Description + " " + m.note
		}
		hits = append(hits, h)
	}
	for i, at := range more {
		h, places := &hits[i], []string{}
		for _, n := range at[:min(len(at), 5)] {
			places = append(places, "line "+itoa(n))
		}
		if len(at) > 5 {
			places = append(places, plural(len(at)-5, "more place"))
		}
		if h.Description == "" {
			h.Description = h.Rule.Description
		}
		last := len(places) - 1
		list := places[last]
		if last > 0 {
			list = strings.Join(places[:last], ", ") + " and " + list
		}
		h.Description += " The same value is also at " + list + "."
	}
	return hits
}
