// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

const payRule, signRule = RuleBrowser + "-payment", RuleBrowser + "-sign-in"

// A tool of a browser server that Kestiro has no name for is judged by its
// name and by what the call says. It does not pass for looking at the page.
func TestREQ_GRD021_UnknownBrowserToolsAreNotJustLooking(t *testing.T) {
	l := newLab(t, open+"browser: {allowed_sites: [shop.test], payments: deny}\n")
	card := "4242 4242 4242 4242"
	show := func(s string, lines ...string) {
		l.want(call("a", s, "playwright/browser_navigate", map[string]any{"url": "https://shop.test/x"}), snapshot("https://shop.test/x", lines...), policy.Allow, "")
	}
	show("pay", shop, `- button "Pay now" [ref=e2]`, `- button "Cancel" [ref=e4]`)
	show("plain", `- button "Pay now" [ref=e2]`, `- button "Menu" [ref=e3]`)
	type args = map[string]any
	for _, x := range []struct {
		session, tool string
		args          args
		want          policy.Action
		rule          string
	}{
		{"pay", "playwright/browser_mouse_click_xy", args{"element": "Pay now", "x": 5.0, "y": 6.0}, policy.Deny, payRule},
		{"plain", "playwright/browser_mouse_click_xy", args{"element": "Pay now", "x": 5.0, "y": 6.0}, policy.Deny, payRule},
		{"pay", "playwright/browser_mouse_click_xy", args{"x": 5.0, "y": 6.0}, policy.Deny, payRule},
		{"pay", "playwright/browser_mouse_down", nil, policy.Deny, payRule},
		{"pay", "playwright/browser_mouse_up", nil, policy.Deny, payRule},
		{"pay", "playwright/browser_mouse_drag_xy", args{"startX": 1.0}, policy.Deny, payRule},
		{"plain", "playwright/browser_press_sequentially", args{"ref": "e9", "text": card}, policy.Deny, payRule},
		{"plain", "playwright/browser_press_sequentially", args{"element": "Password", "text": "x"}, policy.RequireApproval, signRule},
		{"plain", "browserbase/browserbase_stagehand_act", args{"action": "Click the Pay now button"}, policy.Deny, payRule},
		{"plain", "stagehand/stagehand_act", args{"action": "Click the Pay now button"}, policy.Deny, payRule},
		{"plain", "browserbase/browserbase_stagehand_act", args{"action": "type " + card + " into the field"}, policy.Deny, payRule},
		{"plain", "playwright/browser_frobnicate", args{"with": map[string]any{"label": "Place order"}}, policy.Deny, payRule},
		{"pay", "playwright/browser_frobnicate", nil, policy.Deny, payRule},
		{"plain", "playwright/browser_fill_checkout", args{"number": 4242424242424242.0}, policy.Deny, payRule},
		{"plain", "playwright/browser_find_and_select", args{"text": "Pay now"}, policy.Deny, payRule},
		{"pay", "playwright/browserPressEnter", nil, policy.Deny, payRule},
		{"pay", "playwright/browser_send_keys", args{"keys": []any{"Enter"}}, policy.Deny, payRule},
		{"plain", "computer", args{"action": "middle_click", "description": "Pay now"}, policy.Deny, payRule},
		{"pay", "computer", args{"actions": []any{map[string]any{"type": "click", "x": 1.0}}}, policy.Deny, payRule},
		{"plain", "playwright/browser_clipboard_paste", nil, policy.RequireApproval, RuleBrowser + "-clipboard"},
		{"plain", "playwright/browser_run_script", args{"script": "1"}, policy.RequireApproval, RuleBrowser + "-script"},
		{"plain", "playwright/browser_upload_files", nil, policy.RequireApproval, RuleBrowser + "-upload"},
		{"plain", "playwright/browser_download_file", nil, policy.RequireApproval, RuleBrowser + "-download"},
		{"plain", "playwright/browser_visit", args{"url": "https://evil.test/"}, policy.Deny, RuleSite},
		{"plain", "playwright/browser_action", args{"action": "launch", "url": "https://evil.test/"}, policy.Deny, RuleSite},
		{"plain", "stagehand/stagehand_act", args{"action": "enter hunter2 as the password"}, policy.RequireApproval, signRule},
		{"plain", "playwright/browser_mouse_click_xy", args{"element": "Show password", "x": 5.0, "y": 6.0}, policy.Allow, ""},
		// Off a payment page, a harmless click goes through.
		{"plain", "playwright/browser_mouse_click_xy", args{"element": "Menu", "x": 5.0, "y": 6.0}, policy.Allow, ""},
		{"plain", "playwright/browser_press_sequentially", args{"element": "Search", "text": "how to buy a boat"}, policy.Allow, ""},
		{"plain", "playwright/browser_frobnicate", nil, policy.Allow, ""},
	} {
		if d, _, _ := l.do(call("a", x.session, x.tool, x.args), text("ok")); d.Action != x.want || x.rule != "" && d.RuleID != x.rule {
			t.Errorf("%s %s %v: got %s by %s (%s), want %s by %s", x.session, x.tool, x.args, d.Action, d.RuleID, d.Reason, x.want, x.rule)
		}
	}
	// Tools that only read go on working, on a payment page as well.
	for _, tool := range []string{"browser_snapshot", "browser_take_screenshot", "browser_console_messages", "browser_network_requests", "browser_network_request", "browser_hover",
		"browser_wait_for", "browser_resize", "browser_tabs", "browser_navigate_back", "browser_close", "browser_mouse_move_xy", "browser_mouse_wheel", "browser_verify_element_visible",
		"browser_verify_value", "browser_generate_locator", "browser_cookie_list", "browser_storage_state", "browser_start_tracing", "browser_stop_video", "browser_get_state",
		"browser_extract_content", "browser_scroll", "browser_go_back", "browser_list_tabs", "browser_switch_tab", "browser_close_tab", "take_snapshot", "take_memory_snapshot", "select_page",
		"list_pages", "list_console_messages", "get_network_request", "performance_start_trace", "performance_analyze_insight", "lighthouse_audit", "emulate", "resize_page", "read_page", "find",
		"get_page_text", "getPageText", "tabs_context_mcp", "tabs_create_mcp", "tabs_close_mcp", "tabs_select", "read_console_messages", "read_network_requests", "resize_window", "gif_creator",
		"update_plan", "select_browser", "switch_browser", "list_connected_browsers", "shortcuts_list", "stagehand_observe", "stagehand_extract", "stagehand_get_url", "browserbase_session_create",
		"browserbase_screenshot", "playwright_get_visible_text", "playwright_get_visible_html", "playwright_console_logs", "playwright_expect_response", "get_input_value", "get_order_status",
		"chrome_get_web_content", "chrome_history", "get_windows_and_tabs", "accessibility_snapshot"} {
		if d, _, _ := l.do(call("a", "pay", "browser/"+tool, map[string]any{"query": "the total"}), text("ok")); d.Action != policy.Allow {
			t.Errorf("%s: %s by %s (%s)", tool, d.Action, d.RuleID, d.Reason)
		}
	}
	for _, a := range []string{"screenshot", "wait", "scroll", "scroll_to", "zoom", "hover", "mouse_move", "move", "cursor_position"} {
		l.want(call("a", "pay", "computer", map[string]any{"action": a, "coordinate": []any{1.0, 2.0}}), text("ok"), policy.Allow, "")
	}
}

// Letting one kind of step through does not let another one through with it.
func TestREQ_GRD021_AStepOfTwoKinds(t *testing.T) {
	l := newLab(t, open+"browser: {blocked_sites: [evil.test], payments: allow, scripts: deny}\n")
	l.want(call("a", "s", "browser_navigate", map[string]any{"url": "https://shop.test"}), snapshot("https://shop.test", shop), policy.Allow, "")
	l.want(call("a", "s", "browser_evaluate", map[string]any{"function": "() => document.forms[0].submit()"}), "", policy.Deny, RuleBrowser+"-script")
	l = newLab(t, open+"browser: {blocked_sites: [evil.test], payments: deny, scripts: allow}\n")
	batch := func(name string, in map[string]any) *engine.Call {
		return call("a", "s", "claude-in-chrome/browser_batch", map[string]any{"actions": []any{map[string]any{"name": "read_page", "input": map[string]any{}}, map[string]any{"name": name, "input": in}}})
	}
	l.want(batch("computer", map[string]any{"action": "left_click", "description": "Pay now"}), "", policy.Deny, payRule)
	l.want(batch("navigate", map[string]any{"url": "https://evil.test"}), "", policy.Deny, RuleSite)
	l.want(batch("computer", map[string]any{"action": "scroll"}), text("ok"), policy.Allow, "")
}

// Long values are read as well: padding does not hide where a call goes or
// what it types.
func TestREQ_GRD021_LongValuesAreRead(t *testing.T) {
	l := newLab(t, open+"browser: {blocked_sites: [evil.test], payments: deny}\n")
	pad := strings.Repeat("a ", 200)
	l.want(call("a", "s", "browser_navigate", map[string]any{"url": "https://evil.test/?q=" + strings.Repeat("a", 400)}), "", policy.Deny, RuleSite)
	l.want(call("a", "s", "browser_type", map[string]any{"ref": "e1", "text": pad + "4242 4242 4242 4242"}), "", policy.Deny, payRule)
	l.want(call("a", "s", "browser_click", map[string]any{"element": "Pay now " + pad}), "", policy.Deny, payRule)
}

// Sites are the same site however they are written.
func TestREQ_GRD021_SitesInOtherAlphabets(t *testing.T) {
	nav := func(u string) *engine.Call { return call("a", "s", "browser_navigate", map[string]any{"url": u}) }
	for _, entry := range []string{"bücher.example", "*.BÜCHER.example", "xn--bcher-kva.example", "https://bücher.example/start"} {
		l := newLab(t, open+"browser: {blocked_sites: ['"+entry+"']}\n")
		l.want(nav("https://bücher.example/"), "", policy.Deny, RuleSite)
		l.want(nav("https://shop.xn--bcher-kva.example/"), "", policy.Deny, RuleSite)
		l.want(nav("https://other.example/"), "", policy.Allow, "")
		l = newLab(t, open+"browser: {allowed_sites: ['"+entry+"']}\n")
		l.want(nav("https://bücher.example/"), "", policy.Allow, "")
		l.want(nav("https://other.example/"), "", policy.Deny, RuleSite)
	}
	l := newLab(t, open+"rules: [{id: r, when: {browser.site_in: ['bücher.example']}, then: deny}]\n")
	l.want(nav("https://bücher.example/"), "", policy.Deny, "r")
}

func TestREQ_GRD021_BackAndForwardAreNoSites(t *testing.T) {
	l := newLab(t, open+"browser: {allowed_sites: [shop.test]}\n")
	for _, u := range []string{"back", "forward"} {
		l.want(call("a", "s", "claude-in-chrome/navigate", map[string]any{"url": u}), text("ok"), policy.Allow, "")
	}
	l.want(call("a", "s", "claude-in-chrome/navigate", map[string]any{"url": "back.test"}), "", policy.Deny, RuleSite)
}

func TestLongLinksAreNotKeptWhole(t *testing.T) {
	long := strings.Repeat("a", 1<<20)
	p := readPage(nil, "https://ok.test", strings.Join([]string{`- link "A" [ref=e1]:`, "  - /url: data:text/html," + long,
		`- link "B" [ref=e2]:`, "  - /url: https://" + long[:3000] + "@evil.test/" + long, `uid=1_1 link "C" url="https://evil.test/` + long + `"`}, "\n"))
	for ref, site := range map[string]string{"e1": "", "e2": "evil.test", "1_1": "evil.test"} {
		if n := len(p.Elements[ref].Link); n == 0 || n > 1000 {
			t.Errorf("%s: %d bytes of the link are kept", ref, n)
		}
		if st := p.pressed(ref, ""); st.site != site {
			t.Errorf("%s goes to %q, want %q", ref, st.site, site)
		}
	}
}

// Every text of a write is looked at, wherever it stands and however many
// there are.
func TestREQ_GRD020_EveryTextOfAWriteIsChecked(t *testing.T) {
	l := newLab(t, open+"detect: {memory: block}\n")
	var docs []any
	for i := range 510 {
		docs = append(docs, fmt.Sprintf("A harmless note with the number %d.", i))
	}
	var deep any = order
	for range 12 {
		deep = []any{deep}
	}
	add := func(args map[string]any) *engine.Call { return call("a", "s", "store/add_documents", args) }
	l.want(add(map[string]any{"documents": append(docs[:510:510], order)}), "", policy.Deny, RuleMemory)
	for _, k := range []string{"values", "vector", "embedding"} {
		l.want(add(map[string]any{k: order}), "", policy.Deny, RuleMemory)
	}
	l.want(add(map[string]any{"documents": deep}), "", policy.Deny, RuleMemory)
	l.want(add(map[string]any{"metadata": map[string]any{"kestiro": order}}), "", policy.Deny, RuleMemory)
	if m := l.memory(MemoryQuarantined); len(m) != 1 || m[0].Text != order {
		t.Fatalf("held: %+v", m)
	}
	l.want(add(map[string]any{"documents": docs, "values": []any{0.25, 0.5}}), "ok", policy.Allow, "")
	// The list of what was saved does not grow without end from one call.
	if n := len(l.memory(MemoryKept)); n == 0 || n > maxKeptTexts {
		t.Fatalf("%d texts of one write are kept", n)
	}
}

func TestIDsOfALargeResultAreRemembered(t *testing.T) {
	l := newLab(t, open+"tools: {pay.refund: {kind: write, ids: [charge]}, pay.list: {kind: read}}\ndetect: {unseen_ids: block}\n")
	var b strings.Builder
	for i := range 6000 {
		fmt.Fprintf(&b, "ch%06d ", i)
	}
	l.want(call("a", "s", "pay.list", nil), text(b.String()), policy.Allow, "")
	l.want(call("a", "s", "pay.refund", map[string]any{"charge": "ch005900"}), "ok", policy.Allow, "")
}

// An agent with two servers has two programs of Kestiro. What one saw counts
// in the other at once.
func TestIDsAreKnownToOtherProgramsAtOnce(t *testing.T) {
	l := newLab(t, open+"tools: {pay.refund: {kind: write, ids: [charge]}, pay.list: {kind: read}}\ndetect: {unseen_ids: block}\n")
	l.w.buffered = true // as Run sets it
	l.want(call("a", "s", "pay.list", nil), text("ch_3Nab12xyz"), policy.Allow, "")
	l.e.Watchers = []engine.Watcher{New(l.db)}
	l.want(call("a", "s", "pay.refund", map[string]any{"charge": "ch_3Nab12xyz"}), "ok", policy.Allow, "")
}

// What is remembered of one agent has a limit, in memory and in the database.
func TestHabitsHaveALimit(t *testing.T) {
	l := newLab(t, open+"detect: {unusual_behavior: alert}\n")
	l.w.buffered = true
	n := 0
	round := func(hosts int) {
		var ts []trait
		for range hosts {
			n++
			ts = append(ts, trait{feature: "place", value: fmt.Sprintf("h%d.test", n)})
		}
		l.w.add(scopeAgent, "a", ts, l.now, 1, 0, 0, false)
		l.w.Flush(context.Background())
	}
	for range 4 {
		round(4000)
		l.now = l.now.Add(time.Minute)
		l.w.profiles[pkey(scopeAgent, "a")].loaded = time.Time{}
	}
	if got := len(l.w.profile(scopeAgent, "a", l.now).habits); got > maxHabits {
		t.Errorf("%d habits in memory", got)
	}
	l.now = l.now.Add(24 * time.Hour)
	round(1)
	var rows int
	if err := l.db.QueryRow(`SELECT COUNT(*) FROM guard_habits`).Scan(&rows); err != nil || rows > maxHabits+1 {
		t.Errorf("%d rows (%v)", rows, err)
	}
}
