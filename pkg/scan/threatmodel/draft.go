// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package threatmodel

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/router"
)

func has(list []Evidence, substr string) bool {
	for _, e := range list {
		if strings.Contains(strings.ToLower(e.Name), strings.ToLower(substr)) {
			return true
		}
	}
	return false
}

func names(list []Evidence) string {
	var out []string
	for _, e := range list {
		out = append(out, e.Name)
	}
	if len(out) == 0 {
		return "none found"
	}
	return strings.Join(out, ", ")
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "`", "'").Replace(s)
}

// Outline writes the deterministic draft (used without a model).
func Outline(m *Map, now time.Time) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	title := m.Project
	if title == "" {
		title = "this project"
	}
	w("# Threat model draft: %s\n\n", title)
	w("Drafted by Kestiro v%s on %s from the code alone. It is a starting point for a human review, not a finished assessment: check every statement, add what the code cannot show (deployment, people, processes), and delete what does not apply.\n\n", core.Version, now.Format("2 Jan 2006"))

	unauth := 0
	for _, r := range m.Routes {
		if !r.AuthSeen {
			unauth++
		}
	}

	w("## 1. What the system is\n\n")
	w("- Languages: %s\n", joinOr(m.Languages, "not detected"))
	w("- Web frameworks: %s\n", joinOr(m.Frameworks, "none detected"))
	w("- HTTP routes found: %d (%d without an authentication check on the same line)\n", len(m.Routes), unauth)
	w("- Data stores: %s\n", names(m.DataStores))
	w("- Third-party services: %s\n", names(m.Services))
	if len(m.AI) > 0 {
		w("- AI features: %s\n", names(m.AI))
	}
	if len(m.CI) > 0 {
		w("- CI pipelines: %s\n", strings.Join(m.CI, ", "))
	}
	w("\n## 2. Assets (what an attacker wants)\n\n")
	if len(m.DataStores) > 0 {
		w("- Data held in %s: user records, business data, anything personal.\n", names(m.DataStores))
	}
	if len(m.Auth) > 0 {
		w("- User accounts and sessions (%s).\n", names(m.Auth))
	}
	if has(m.Services, "payments") {
		w("- Payments and refunds through the payment provider.\n")
	}
	if len(m.SecretsEnv) > 0 {
		w("- Secrets read from settings: %s.\n", strings.Join(capList(m.SecretsEnv, 15), ", "))
	}
	if len(m.AI) > 0 {
		w("- Model provider keys and the model's ability to act (tools, data it can read).\n")
	}
	if len(m.CI) > 0 {
		w("- The CI pipeline and its deployment credentials.\n")
	}
	w("- Availability of the service.\n")

	w("\n## 3. Entry points\n\n")
	if len(m.Routes) == 0 {
		w("No HTTP routes were recognised. If this is a web service, list its routes here.\n")
	} else {
		w("| Method | Path | Where | Authentication seen |\n| --- | --- | --- | --- |\n")
		for _, r := range capRoutes(m.Routes, 60) {
			auth := "no"
			if r.AuthSeen {
				auth = "yes"
			}
			w("| %s | `%s` | %s:%d | %s |\n", r.Method, mdEscape(r.Path), r.File, r.Line, auth)
		}
		if len(m.Routes) > 60 {
			w("\n%d more routes are listed in the inventory at the end.\n", len(m.Routes)-60)
		}
	}
	for _, e := range m.Entries {
		w("- %s (%s)\n", e.Name, e.Where)
	}
	for _, e := range m.Uploads {
		w("- %s (%s)\n", e.Name, e.Where)
	}

	w("\n## 4. Trust boundaries\n\n")
	tb := 0
	boundary := func(format string, a ...any) { tb++; w("%d. "+format+"\n", append([]any{tb}, a...)...) }
	boundary("Internet to the application: every route above receives untrusted input.")
	if len(m.DataStores) > 0 {
		boundary("Application to data stores (%s): queries must not be built from input; credentials must be least-privilege.", names(m.DataStores))
	}
	if len(m.Services) > 0 {
		boundary("Application to third-party services (%s): their responses and webhooks are untrusted until checked.", names(m.Services))
	}
	if len(m.AI) > 0 {
		boundary("Application to language models: model output is untrusted, and anything the model reads can carry prompt injection.")
	}
	if len(m.CI) > 0 {
		boundary("Code contributors to CI and production: pull requests and workflow inputs are untrusted.")
	}

	w("\n## 5. STRIDE review\n\n")
	w("| Threat | What to check here |\n| --- | --- |\n")
	spoof := "Confirm every route that changes data requires login."
	if unauth > 0 {
		spoof = fmt.Sprintf("%s no authentication check on the same line. Confirm each is meant to be public or is protected by middleware.", plural(unauth, "route shows", "routes show"))
	}
	w("| Spoofing | %s Check session and token handling (%s). |\n", spoof, names(m.Auth))
	tamper := "Check that queries use parameters and that request data is validated."
	if has(m.Services, "payments") {
		tamper += " Prices, amounts and discounts must come from the server, never from the request."
	}
	w("| Tampering | %s |\n", tamper)
	w("| Repudiation | Check that sign-ins, payments, permission changes and admin actions are logged with who and when, and that logs cannot be edited by the app. |\n")
	info := "Check that responses do not leak other users' records (IDOR), stack traces or secrets."
	if len(m.SecretsEnv) > 0 {
		info += fmt.Sprintf(" %d secret settings are read from the environment; make sure none reach the browser or logs.", len(m.SecretsEnv))
	}
	w("| Information disclosure | %s |\n", info)
	w("| Denial of service | Check rate limits on sign-in, search, uploads and any route that calls a paid API or a model. |\n")
	eop := "Check role checks on admin and account routes, and that users can only act on their own objects."
	if has(m.Entries, "tool") || has(m.AI, "agent") {
		eop += " Agent tools must be limited to what the requesting user may do."
	}
	w("| Elevation of privilege | %s |\n", eop)

	w("\n## 6. Abuse cases to test\n\n")
	n := 0
	ab := func(s string) { n++; w("%d. %s\n", n, s) }
	ab("An unauthenticated visitor calls each route that changes data.")
	ab("A signed-in user changes an ID in the URL or body to reach another user's data.")
	if has(m.Services, "payments") {
		ab("A buyer changes the price, quantity or currency in the checkout request, or replays a payment webhook.")
	}
	for _, r := range m.Routes {
		if strings.Contains(strings.ToLower(r.Path), "webhook") {
			ab("Someone sends a forged webhook to " + r.Path + " without the provider's signature.")
			break
		}
	}
	if len(m.Uploads) > 0 {
		ab("An attacker uploads a script, an oversized file or a file with a ../ name.")
	}
	if len(m.AI) > 0 {
		ab("A document, web page or message the model reads contains instructions that make it leak data or misuse a tool (prompt injection).")
	}
	if has(m.Entries, "MCP") || has(m.Entries, "agent") {
		ab("An agent tool is called with arguments that reach the shell, the file system or other users' data.")
	}
	if len(m.CI) > 0 {
		ab("A pull request from a fork tries to read CI secrets or run code in a privileged workflow.")
	}
	ab("Sign-in is brute-forced or credentials from other breaches are tried (credential stuffing).")

	w("\n## 7. Questions for the team\n\n")
	w("- Which routes are meant to be public?\n- Where does the app run, and who can reach the data stores directly?\n- Which secrets would hurt most if leaked, and how are they rotated?\n- What would an incident look like, and who would notice?\n")
	b.WriteString(Inventory(m))
	return b.String()
}

// Inventory lists every route and data store found (appended to any draft
// so none is missed).
func Inventory(m *Map) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("\n## Appendix: inventory found in the code\n\n")
	w("### Routes (%d)\n\n", len(m.Routes))
	if len(m.Routes) == 0 {
		w("None recognised.\n")
	} else {
		for _, r := range m.Routes {
			w("- %s `%s` (%s, %s:%d)\n", r.Method, mdEscape(r.Path), r.Framework, r.File, r.Line)
		}
		if m.Truncated {
			w("- The list stopped at %d routes.\n", MaxRoutes)
		}
	}
	w("\n### Data stores (%d)\n\n", len(m.DataStores))
	if len(m.DataStores) == 0 {
		w("None recognised.\n")
	}
	for _, d := range m.DataStores {
		w("- %s (%s)\n", d.Name, d.Where)
	}
	w("\n### Third-party services (%d)\n\n", len(m.Services))
	if len(m.Services) == 0 {
		w("None recognised.\n")
	}
	for _, d := range m.Services {
		w("- %s (%s)\n", d.Name, d.Where)
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func joinOr(list []string, empty string) string {
	if len(list) == 0 {
		return empty
	}
	return strings.Join(list, ", ")
}

func capList(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return append(append([]string(nil), list[:n]...), fmt.Sprintf("and %d more", len(list)-n))
}

func capRoutes(rs []Route, n int) []Route {
	if len(rs) <= n {
		return rs
	}
	return rs[:n]
}

// Completer is the part of the model router the draft uses.
type Completer interface {
	Complete(ctx context.Context, req router.Request) (*router.Result, error)
	Plan(ctx context.Context, req router.Request, calls int) (*budget.CostPlan, error)
}

const draftSystem = `You are a senior application security engineer writing a threat model draft for the team that owns this code. Use the STRIDE method. Write clear Markdown for developers, in plain words, without marketing language. Base every statement on the repository facts given; when something is an assumption, say so. Do not invent routes, data stores or services that are not in the facts.`

// Request builds the model request for a draft.
func Request(m *Map, model string, scope budget.Scope, background string) router.Request {
	facts := *m
	if len(facts.Routes) > 300 {
		facts.Routes = facts.Routes[:300]
	}
	js, _ := json.MarshalIndent(facts, "", " ")
	var u strings.Builder
	if strings.TrimSpace(background) != "" {
		u.WriteString("Background from the team:\n" + strings.TrimSpace(background) + "\n\n")
	}
	u.WriteString("Repository facts found by static analysis (JSON):\n")
	u.Write(js)
	u.WriteString("\n\nWrite the threat model with these sections: 1. What the system is; 2. Assets; 3. Entry points; 4. Trust boundaries; 5. STRIDE review (a table with one row per STRIDE category and concrete checks for this system); 6. Abuse cases to test (numbered); 7. Questions for the team. Start with a level-1 heading 'Threat model draft: <project>'. Do not add an inventory appendix; it is added automatically.")
	return router.Request{Task: "threat-model", Model: model, System: draftSystem,
		Messages: []router.Message{{Role: router.RoleUser, Content: u.String()}}, MaxTokens: 4000, Scope: scope}
}

// ModelDraft asks the model for the draft and appends the inventory.
func ModelDraft(ctx context.Context, c Completer, m *Map, model string, scope budget.Scope, background string, now time.Time) (string, *router.Result, error) {
	res, err := c.Complete(ctx, Request(m, model, scope, background))
	if err != nil {
		return "", nil, err
	}
	text := strings.TrimSpace(res.Text)
	if strings.HasPrefix(text, "```") {
		text = strings.TrimPrefix(strings.TrimPrefix(text, "```markdown"), "```")
		text = strings.TrimSuffix(strings.TrimSpace(text), "```")
	}
	note := fmt.Sprintf("\n\n_Drafted by Kestiro v%s with %s:%s on %s. Review every statement before relying on it._\n", core.Version, res.Provider, res.Model, now.Format("2 Jan 2006"))
	return strings.TrimSpace(text) + note + Inventory(m), res, nil
}
