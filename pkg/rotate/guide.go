// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"strings"
)

// Guide says how to replace one kind of credential.
type Guide struct {
	// Service is who issued it; empty for a credential that nobody issued,
	// such as a signing key of the app itself.
	Service string `json:"service,omitempty"`
	What    string `json:"what"`
	// Automatic is what Kestiro does itself: "all" (it makes the
	// replacement and ends the old one), "revoke" (it ends the old one after
	// a person made the replacement), "check" (it checks both), or "none".
	Automatic string `json:"automatic"`
	// Page is where a person does the rest, when it is known for certain.
	Page  string   `json:"page,omitempty"`
	Steps []string `json:"steps"`
}

// Text is the guide as one paragraph.
func (g Guide) Text() string { return strings.Join(g.Steps, " ") }

// auto lists what the adapters do, by the service name used in findings.
var auto = map[string][2]string{
	"AWS":          {"all", "https://console.aws.amazon.com/iam/home#/users"},
	"Google Cloud": {"all", "https://console.cloud.google.com/iam-admin/serviceaccounts"},
	"Azure":        {"all", "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade"},
	"Twilio":       {"all", "https://console.twilio.com/us1/account/keys-credentials/api-keys"},
	"SendGrid":     {"all", "https://app.sendgrid.com/settings/api_keys"},
	"OpenAI":       {"all", "https://platform.openai.com/api-keys"},
	"GitHub":       {"revoke", "https://github.com/settings/tokens"},
	"Slack":        {"revoke", "https://api.slack.com/apps"},
	"Stripe":       {"check", "https://dashboard.stripe.com/apikeys"},
	"Anthropic":    {"revoke", "https://console.anthropic.com/settings/keys"},
	"Telegram":     {"none", "https://t.me/BotFather"},
	"PyPI":         {"none", "https://pypi.org/manage/account/token/"},
	"RubyGems":     {"none", "https://rubygems.org/profile/api_keys"},
	"Docker Hub":   {"none", "https://app.docker.com/settings/personal-access-tokens"},
	"Atlassian":    {"none", "https://id.atlassian.com/manage-profile/security/api-tokens"},
}

// GuideFor writes the steps for a kind of credential, for example
// ("GitLab", "access token"). It covers every kind the scan finds.
func GuideFor(service, what string) Guide {
	g := Guide{Service: service, What: strings.TrimSpace(what), Automatic: "none"}
	if a, ok := auto[service]; ok {
		g.Automatic, g.Page = a[0], a[1]
	}
	for _, a := range tokenAPIs {
		if a.label == service && g.Page == "" {
			g.Page, g.Automatic = a.page, "check"
			if a.revoke != "" {
				g.Automatic = "revoke"
			}
		}
	}
	w := strings.ToLower(what)
	has := func(ws ...string) bool {
		for _, x := range ws {
			if strings.Contains(w, x) {
				return true
			}
		}
		return false
	}
	at := "in the settings of " + orElse(service, "the service that issued it")
	if g.Page != "" {
		at = "at " + g.Page
	}
	const (
		keep  = "Put the new value where the app reads its secrets, never in the code, and restart or deploy the app."
		clean = "Remove the old value from the code. It stays in the Git history, which is why it has to stop working."
	)
	switch {
	case service == "Bitcoin" || strings.Contains(service, "allet") || has("wallet", "recovery phrase", "extended private key"):
		g.Automatic = "none"
		g.Steps = []string{"A wallet key cannot be changed: whoever has it owns what is in the wallet.",
			"Make a new wallet on a device that never touched this code.", "Move everything from the old wallet to the new one now.",
			"If the key deploys or owns contracts, hand their ownership to the new wallet.", "Never use the old wallet again. Remove the key from the code."}
	case has("webhook"):
		g.Automatic = "none"
		g.Steps = []string{"Make a new webhook address " + at + ".", keep, "Delete the old webhook, so that nobody can post through it.", clean}
	case has("machine key", "application key", "application secret", "secret key base", "secret keys", "hash salt", "signing", "jwt", "encryption key", "session", "cookie", "secret or database"):
		g.Automatic = "none"
		g.Steps = []string{"Anyone with this key can make values the app trusts, such as sign-in cookies.",
			"Make a new random key of the same length on your own computer.",
			"If the app can hold two keys, add the new one first and keep the old one only for reading until old sessions have ended. If it holds data that was encrypted with the old key, encrypt that data again before you drop the key.",
			keep, "People may have to sign in again. " + clean}
	case has("private key", "client key", "service account key", "certificate", "pem"):
		if g.Automatic != "all" {
			g.Automatic = "none"
		}
		g.Steps = []string{"Make a new key pair " + map[bool]string{true: "on the machine that uses it", false: at}[service == "" || service == "OpenPGP" || service == "WireGuard" || service == "Kubernetes"] + ".",
			"Add the new public key wherever the old one is trusted: servers, repositories, certificates.", keep,
			"Remove the old public key from all of those places, and revoke its certificate if it has one.", clean}
	case has("password", "connection string", "connection url", "database url", "database address", "bind", "login", "sign-in"):
		if g.Automatic == "check" || g.Automatic == "revoke" {
			g.Automatic = "none"
		}
		g.Steps = []string{"Make a new password for the same user, or better, a second user with only the rights the app needs.", keep,
			"Check that the app works, then make the old password invalid.", "Look at the sign-in log for uses you do not know, and limit from where the server can be reached.", clean}
	default:
		first := "Make a replacement with the same or less access " + at + "."
		g.Steps = []string{first, keep, "Check that the app works with it.", "Delete the old one " + at + ".",
			"Look at the usage or audit log for calls you do not know, back to the day the value was committed.", clean}
	}
	switch g.Automatic {
	case "all":
		g.Steps = append(g.Steps, "Or let kestiro rotate do it after your approval: it makes the replacement, puts it in place, ends the old one and checks that it is rejected.")
	case "revoke":
		g.Steps = append(g.Steps, "Or make only the replacement, which this service leaves to a person, and let kestiro rotate do the rest.")
	case "check":
		g.Steps = append(g.Steps, "Or make and delete the keys yourself, and let kestiro rotate check the new one, put it in place and wait until the old one is rejected.")
	}
	return g
}

func orElse(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
