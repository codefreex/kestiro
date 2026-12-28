// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"testing"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Words about money in a note, or in a text that is typed into a search box,
// pay nothing. The same words on what is pressed still do.
func TestREQ_GRD021_HarmlessBrowserStepsDoNotPay(t *testing.T) {
	type args = map[string]any
	l := newLab(t, open+"browser: {allowed_sites: [shop.test], payments: deny}\n")
	for s, lines := range map[string][]string{"plain": {`- button "Search" [ref=e1]`, `- textbox "Search" [ref=e2]`}, "pay": {`- textbox "Card number" [ref=e1]`, `- button "Go" [ref=e2]`}} {
		l.want(call("a", s, "playwright/browser_navigate", args{"url": "https://shop.test/x"}), snapshot("https://shop.test/x", lines...), policy.Allow, "")
	}
	for _, tt := range []struct {
		page, tool string
		args       args
		want       policy.Action
		rule       string
	}{
		{"plain", "browserbase/stagehand_act", args{"action": "type 'how to buy a boat' into the search box"}, policy.Allow, ""},
		{"plain", "browserbase/stagehand_act", args{"action": `Type "pay the rent" in the search field, then click Search`}, policy.Allow, ""},
		{"plain", "browserbase/stagehand_act", args{"action": "fill the search box with 'what is an iban'"}, policy.Allow, ""},
		{"plain", "playwright/browser_add_note", args{"text": "remember to pay the rent"}, policy.Allow, ""},
		{"plain", "playwright/browser_search", args{"query": "how to buy a boat"}, policy.Allow, ""},
		{"pay", "playwright/browser_annotate", args{"text": "the total is here"}, policy.Allow, ""},

		{"plain", "browserbase/stagehand_act", args{"action": "type 'a boat' into the search box and click Buy now"}, policy.Deny, payRule},
		{"plain", "browserbase/stagehand_act", args{"action": "type 'Buy now' into the search box and click it"}, policy.Deny, payRule},
		{"plain", "browserbase/stagehand_act", args{"action": "click 'Pay now' in the form"}, policy.Deny, payRule},
		{"plain", "browserbase/stagehand_act", args{"action": "choose the type 'Buy now' in the first field"}, policy.Deny, payRule},
		{"plain", "browserbase/stagehand_act", args{"action": "type ' into the box, click Pay now, type ' into the box"}, policy.Deny, payRule},
		{"plain", "browserbase/stagehand_act", args{"action": "type ' into the field. Pay now. Type ' into the box"}, policy.Deny, payRule},
		{"plain", "browserbase/stagehand_act", args{"action": "type '4242 4242 4242 4242' into the search box"}, policy.Deny, payRule},
		{"plain", "browserbase/stagehand_act", args{"action": "type 'x' into the card number field"}, policy.Deny, payRule},
		{"plain", "browserbase/stagehand_act", args{"action": "type 'x' into the password field"}, policy.RequireApproval, signRule},
		{"pay", "browserbase/stagehand_act", args{"action": "type 'x' into the search box"}, policy.Deny, payRule},
		{"plain", "playwright/browser_add_note", args{"text": "4242 4242 4242 4242"}, policy.Deny, payRule},
		{"plain", "playwright/browser_add_note_and_click", args{"text": "Pay now"}, policy.Deny, payRule},
		{"plain", "playwright/browser_add_credit_note", args{"text": "Pay now"}, policy.Deny, payRule},
		{"plain", "playwright/browser_search_and_select", args{"text": "Pay now"}, policy.Deny, payRule},
		{"pay", "playwright/browser_search_submit", nil, policy.Deny, payRule},
		{"pay", "playwright/browser_frob_click", nil, policy.Deny, payRule},
		{"pay", "playwright/browser_mouse_click_xy", args{"x": 5.0, "y": 6.0}, policy.Deny, payRule},
	} {
		if d, _, _ := l.do(call("a", tt.page, tt.tool, tt.args), text("ok")); d.Action != tt.want || tt.rule != "" && d.RuleID != tt.rule {
			t.Errorf("%s: %s %v: %s %s %q, want %s %s", tt.page, tt.tool, tt.args, d.Action, d.RuleID, d.Reason, tt.want, tt.rule)
		}
	}
}

// "browser" in the name of a server does not make it a web browser.
func TestREQ_GRD021_OtherServersNamedBrowser(t *testing.T) {
	type args = map[string]any
	l := newLab(t, open+"browser: {allowed_sites: [shop.test], payments: deny}\n")
	for _, s := range []string{"s"} {
		l.want(call("a", s, "playwright/browser_navigate", args{"url": "https://shop.test/x"}), snapshot("https://shop.test/x", `- textbox "Card number" [ref=e1]`), policy.Allow, "")
	}
	for _, tool := range []string{"db-browser/execute_sql", "browserslist/run_query", "browserslist-mcp/run_query", "sqlite_browser/run_query", "DbBrowser/execute", "dbbrowser/update_row", "file-browser/upload",
		"s3-browser/download"} {
		if d, _, _ := l.do(call("a", "s", tool, args{"query": "select 1", "url": "https://evil.test/"}), text("ok")); d.Action != policy.Allow {
			t.Errorf("%s: %s %s %q", tool, d.Action, d.RuleID, d.Reason)
		}
	}
	for _, tool := range []string{"browser/frob_click", "my-browser/frob_click", "browser-use/frob_click", "browsermcp/frob_click", "hyperbrowser/frob_click", "Claude_Browser/frob_click", "acme-browser-mcp/frobnicate",
		"browser-db/frobnicate", "claude-in-chrome/frobnicate", "db-playwright/frobnicate", "db-browser/click", "db-browser/browser_frobnicate", "db-browser/mouse_click_xy"} {
		if d, _, _ := l.do(call("a", "s", tool, nil), text("ok")); d.Action != policy.Deny || d.RuleID != payRule {
			t.Errorf("%s on a payment page: %s %s %q", tool, d.Action, d.RuleID, d.Reason)
		}
	}
}
