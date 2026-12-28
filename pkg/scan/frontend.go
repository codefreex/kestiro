// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"path"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

var (
	rBundleSecret = &Rule{
		ID: "frontend.secret-in-bundle", Kind: KindFrontend, CWE: "CWE-200", Severity: core.SevHigh, Precise: true,
		Title:       "Secret shipped in the front-end bundle",
		Description: "Built JavaScript that is served to browsers contains a secret key. Every visitor can read it from the page source.",
		Remediation: "Revoke the key now. Move the call that needs it to your server (an API route or serverless function) and keep only publishable keys in browser code.",
		CVSS:        cvssSecret,
		Fixture: &Fixture{Path: "dist/assets/index-3f2a9c.js",
			Positive: `const s={key:"sk_` + `live_` + al(24, 301) + `"};fetch("/api",{headers:{a:s.key}});`,
			Negative: `const s={key:"pk_` + `live_` + al(24, 302) + `"};fetch("/api",{headers:{a:s.key}});`},
	}
	rPublicEnvSecret = &Rule{
		ID: "frontend.secret-in-public-env", Kind: KindFrontend, CWE: "CWE-200", Severity: core.SevHigh, Precise: true,
		Title:       "Secret in a browser-visible environment variable",
		Description: "Variables starting with NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_ or similar are compiled into the JavaScript sent to browsers. This one is named like a secret.",
		Remediation: "Rename the variable without the public prefix and use it only in server code. Revoke the value if it was ever deployed.",
		CVSS:        cvssSecret,
		Fixture: &Fixture{Path: ".env.production",
			Positive: "NEXT_PUBLIC_STRIPE_SECRET_KEY=placeholder-set-in-ci\n",
			Negative: "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=placeholder-set-in-ci\n"},
	}
)

func init() { register(rBundleSecret, rPublicEnvSecret) }

var (
	publicEnvRe = regexp.MustCompile(`\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|NUXT_ENV|GATSBY|PUBLIC|STORYBOOK)_[A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|ADMIN_KEY|SERVER_KEY|WEBHOOK_KEY)[A-Z0-9_]*\b`)
	jwtRe       = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`)
)

// bundleAnalyzer looks for secrets in built browser code.
func bundleAnalyzer(rc *runCtx) []Hit {
	var hits []Hit
	for _, f := range rc.files {
		ext := strings.ToLower(path.Ext(f.Rel))
		if !f.Built || !rc.reports(f.Rel) || (ext != ".js" && ext != ".mjs" && ext != ".cjs" && ext != ".html") {
			continue
		}
		b, err := rc.src.text(f.Rel)
		if err != nil {
			continue
		}
		text := string(b)
		li := newLineIndex(text)
		for _, m := range findSecrets(text, false) {
			v := text[m.start:m.end]
			rc.noteSecret(secretHash(v))
			sev := m.severity
			provider := strings.TrimSuffix(m.rule.Title, " in the code")
			desc := rBundleSecret.Description + " Type: " + provider + "."
			if m.rule.ID == "secrets.google-api-key" {
				sev = core.SevLow
				desc += " Google API keys are often meant for browsers; make sure this one is restricted to your sites and to the APIs it needs."
			}
			ln := li.line(m.start)
			hits = append(hits, Hit{Rule: rBundleSecret, File: f.Rel, Line: ln, Snippet: maskValue(clipAround(lineText(text, li, ln), v), v),
				Title: provider + " shipped in the front-end bundle", Severity: sev, Description: desc})
		}
		for _, loc := range jwtRe.FindAllStringIndex(text, -1) {
			v := text[loc[0]:loc[1]]
			if strings.Contains(jwtPayload(v), `"service_role"`) {
				ln := li.line(loc[0])
				hits = append(hits, Hit{Rule: rBundleSecret, File: f.Rel, Line: ln, Snippet: maskValue(clipAround(lineText(text, li, ln), v), v),
					Title: "Database service key shipped in the front-end bundle", Severity: core.SevCritical,
					Description: rBundleSecret.Description + " The token has the service_role role, which bypasses row-level security."})
			}
		}
	}
	return hits
}

// clipAround keeps the part of a long (minified) line around value.
func clipAround(line, value string) string {
	if len(line) <= 200 {
		return line
	}
	i := strings.Index(line, value)
	if i < 0 {
		return line[:200]
	}
	start := max(0, i-60)
	end := min(len(line), i+len(value)+60)
	return line[start:end]
}

// fileRuleAnalyzer runs checks that look at whole configuration files.
func fileRuleAnalyzer(rc *runCtx) []Hit {
	var hits []Hit
	for _, f := range rc.files {
		name := strings.ToLower(f.Name())
		ext := path.Ext(name)
		candidate := strings.HasPrefix(name, ".env") || f.Lang == LangJS || strings.HasPrefix(name, "next.config") || strings.HasPrefix(name, "vite.config") ||
			ext == ".yml" || ext == ".yaml" || ext == ".toml"
		if !candidate || f.Built || f.Test || !rc.reports(f.Rel) {
			continue
		}
		b, err := rc.src.text(f.Rel)
		if err != nil {
			continue
		}
		text := string(b)
		if !publicEnvRe.MatchString(text) {
			continue
		}
		li := newLineIndex(text)
		seen := map[string]bool{}
		for _, loc := range publicEnvRe.FindAllStringIndex(text, -1) {
			name := text[loc[0]:loc[1]]
			if seen[name] {
				continue
			}
			seen[name] = true
			ln := li.line(loc[0])
			line := lineText(text, li, ln)
			if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == name {
				line = maskValue(line, strings.Trim(strings.TrimSpace(v), `"'`))
			}
			hits = append(hits, Hit{Rule: rPublicEnvSecret, File: f.Rel, Line: ln, Snippet: line, Title: name + " is exposed to browsers"})
		}
	}
	return hits
}
