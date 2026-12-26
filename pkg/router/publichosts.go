// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"regexp"
	"strings"
)

// webHostRule hides the host name of every web address (scheme://host) that
// does not belong to a public service: the customer's own sites, their
// partners and their targets. A bare dotted word is not a host name in
// source code, so only addresses count. A password in the address is already
// a placeholder by then, so the text goes on with "@host" right after it.
var webHostRule = &maskRule{label: "HOST", group: 1, keep: publicHost, re: regexp.MustCompile(
	`(?i)(?:\b[a-z][a-z0-9+.\-]{1,20}://(?:[^\s/@"'<>]{1,200}@)?|^@)((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9\-]{1,62})\b`)}

// publicHost reports whether a host belongs to a service that says nothing
// about the customer: package registries, vendors, standards and reserved
// example names. The model needs these to understand the code.
func publicHost(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if publicSites["="+h] {
		return true
	}
	for full := h; ; {
		if publicSites[h] {
			return true
		}
		if h != full && publicSites["!"+h] {
			return false
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			return false
		}
		h = h[i+1:]
	}
}

// publicSites are matched with their subdomains. "=" lists one exact name of a
// service that gives every customer an own subdomain (acme.slack.com), and "!"
// a part of a site where customers have theirs. Shared hosting suffixes such
// as amazonaws.com, herokuapp.com and vercel.app are left out for that reason.
var publicSites = func() map[string]bool {
	out := map[string]bool{}
	for _, s := range strings.Fields(`
localhost test example invalid example.com example.org example.net example.edu
w3.org ietf.org rfc-editor.org iana.org schema.org json-schema.org xmlsoap.org openxmlformats.org oasis-open.org iso.org unicode.org whatwg.org ecma-international.org
xml.org purl.org opengis.net opentelemetry.io cyclonedx.org spdx.org slsa.dev openid.net oauth.net jwt.io
github.com githubusercontent.com gitlab.com bitbucket.org sourceforge.net codeberg.org gnu.org
npmjs.org npmjs.com yarnpkg.com pypi.org pythonhosted.org python.org rubygems.org ruby-lang.org crates.io rust-lang.org docs.rs golang.org go.dev
packagist.org getcomposer.org php.net maven.org apache.org sonatype.org gradle.org nuget.org hex.pm hackage.haskell.org cpan.org cocoapods.org swift.org kotlinlang.org java.com openjdk.org
nodejs.org deno.land deno.com jsr.io bun.sh unpkg.com jsdelivr.net esm.sh bootstrapcdn.com jquery.com
docker.io docker.com quay.io gcr.io ghcr.io k8s.io kubernetes.io helm.sh terraform.io hashicorp.com ansible.com pulumi.com
debian.org ubuntu.com canonical.com alpinelinux.org redhat.com fedoraproject.org centos.org rockylinux.org almalinux.org suse.com opensuse.org archlinux.org kernel.org freebsd.org
google.com googleapis.com !storage.googleapis.com gstatic.com googletagmanager.com google-analytics.com android.com chromium.org youtube.com withgoogle.com
microsoft.com login.microsoftonline.com login.windows.net visualstudio.com aka.ms msdn.com live.com office.com
aws.amazon.com docs.aws.amazon.com sts.amazonaws.com iam.amazonaws.com cloudflare.com fastly.com akamai.com digitalocean.com heroku.com vercel.com netlify.com fly.io render.com
apple.com mozilla.org opera.com webkit.org caniuse.com
openai.com anthropic.com openrouter.ai mistral.ai cohere.com cohere.ai huggingface.co groq.com deepseek.com perplexity.ai x.ai ollama.com
stripe.com paypal.com braintreegateway.com adyen.com squareup.com plaid.com dodopayments.com razorpay.com
=slack.com =www.slack.com =api.slack.com =hooks.slack.com =files.slack.com discord.com discordapp.com telegram.org twilio.com sendgrid.com sendgrid.net mailgun.net mailgun.com postmarkapp.com mailchimp.com resend.com
facebook.com instagram.com twitter.com x.com t.co linkedin.com reddit.com =medium.com wikipedia.org wikimedia.org stackoverflow.com stackexchange.com gravatar.com
=sentry.io =docs.sentry.io datadoghq.com newrelic.com =grafana.com elastic.co mongodb.com redis.io postgresql.org mysql.com mariadb.org sqlite.org
wordpress.org =wordpress.com w.org woocommerce.com drupal.org joomla.org shopify.dev =shopify.com =cdn.shopify.com =www.shopify.com
nist.gov mitre.org cve.org first.org cisa.gov owasp.org osv.dev snyk.io exploit-db.com kb.cert.org
letsencrypt.org digicert.com sectigo.com verisign.com
atlassian.com =notion.com =www.notion.so =api.notion.com =linear.app =api.linear.app asana.com trello.com figma.com =okta.com =auth0.com
creativecommons.org opensource.org choosealicense.com shields.io codecov.io coveralls.io travis-ci.org travis-ci.com circleci.com readthedocs.io readthedocs.org
kestiro.io
`) {
		out[s] = true
	}
	return out
}()
