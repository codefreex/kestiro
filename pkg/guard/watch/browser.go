// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Agents that drive a browser or a desktop. A call such as "click e15" says
// nothing by itself, so Kestiro keeps the page the agent is on (from what
// the browser tools answer) and works out what the step does: pay, sign in,
// send a form, leave the allowed sites.

// element is one thing on the page the agent can use.
type element struct {
	Role string `json:"r"`
	Name string `json:"n"`
	Link string `json:"l,omitempty"`
}

// page is what the agent sees now.
type page struct {
	Site     string             `json:"site"`
	Elements map[string]element `json:"elements,omitempty"`
	Card     bool               `json:"card,omitempty"`     // has fields for a payment card
	Password bool               `json:"password,omitempty"` // has a password field
	Private  bool               `json:"private,omitempty"`  // its text has values that are masked
	Known    bool               `json:"known,omitempty"`    // its text was read
}

const maxElements = 1500

// step is what one call does in a browser.
type step struct {
	kind string // policy.Browser*
	site string // the site it is about, when it opens one
	what string // for people
}

var browserPrefixes = []string{"browser_", "puppeteer_", "playwright_", "chrome_"}

// browserTool returns the plain name of a browser or desktop tool, or "".
func browserTool(c *engine.Call) string {
	name := strings.ToLower(lastPart(c.Tool))
	name = strings.ReplaceAll(name, "-", "_")
	for _, p := range browserPrefixes {
		if strings.HasPrefix(name, p) {
			return strings.TrimPrefix(name, p)
		}
	}
	srv := strings.ToLower(c.Server)
	inBrowser := strings.Contains(srv, "chrome") || strings.Contains(srv, "playwright") || strings.Contains(srv, "puppeteer") || strings.Contains(srv, "browser")
	switch name {
	case "computer", "computer_use", "computer_call", "computer_use_preview":
		return "computer"
	case "navigate_page", "new_page", "click", "fill", "fill_form", "upload_file", "evaluate_script", "take_screenshot", "take_snapshot", "press_key",
		"type_text", "navigate", "screenshot", "drag", "hover", "handle_dialog", "select_page", "close_page", "list_pages", "wait_for", "goto", "type", "evaluate", "select", "form_input", "get_page_text", "read_page":
		if inBrowser {
			return name
		}
	}
	return ""
}

var (
	payWords      = regexp.MustCompile(`(?i)\b(pay|pay now|buy|buy now|purchase|place (your |the |my )?order|order now|complete (order|purchase|payment)|confirm (order|purchase|payment)|submit (order|payment)|checkout|check out|donate|subscribe|start (paid )?(plan|subscription)|upgrade (now|plan)|book now|add funds|top up|transfer (money|funds)|send money|bezahlen|kaufen|jetzt kaufen|zahlungspflichtig|acheter|payer|comprar|pagar)\b`)
	signWords     = regexp.MustCompile(`(?i)\b(sign[- ]?in|log[- ]?in|sign[- ]?on|continue with (google|apple|microsoft|github|facebook|sso)|create (an )?account|register|sign[- ]?up|anmelden|se connecter|iniciar sesi)`)
	downloadWords = regexp.MustCompile(`(?i)\b(download|export|save as|herunterladen|telecharger|descargar)\b`)
	formWords     = regexp.MustCompile(`(?i)\b(submit|send|save|post|publish|confirm|apply|delete|remove|update|create|add|register|request|continue|next|finish|ok|yes|accept|agree)\b`)
	safeWords     = regexp.MustCompile(`(?i)^\W*(cancel|back|close|dismiss|edit cart|remove|no thanks|apply coupon|return|continue shopping|not now)\b`)
	cardWords     = regexp.MustCompile(`(?i)(card ?number|cardnumber|credit card|debit card|\bcvc\b|\bcvv\b|security code|expir(y|ation)( date)?|name on card|kartennummer|\biban\b)`)
	passWords     = regexp.MustCompile(`(?i)\b(password|passwort|passcode|one[- ]time code|verification code|mot de passe|contrase)`)
	scriptPays    = regexp.MustCompile(`(?i)(\.submit\(|\.click\(|requestSubmit|fetch\(|XMLHttpRequest|location\s*[.=]|window\.open|clipboard|document\.cookie|localStorage)`)
	payHosts      = []string{"checkout.stripe.com", "buy.stripe.com", "paypal.com", "pay.google.com", "checkout.dodopayments.com", "pay.amazon.com", "checkout.paddle.com", "klarna.com", "square.link"}

	pageURL = regexp.MustCompile(`(?i)(?:page url|current url|url|navigated to)\s*[:=]?\s*"?(https?://[^\s"'<>)\\]+)`)
	// - button "Pay $49" [ref=e15]      (Playwright)
	pwElement = regexp.MustCompile(`-\s+'?([a-z]+)(?:\s+"((?:[^"\\]|\\.)*)")?[^\n]*?\[ref=([A-Za-z0-9_]+)\]([^\n]*)`)
	pwLink    = regexp.MustCompile(`-\s+/url:\s+"?([^\s"]+)`)
	// uid=1_15 button "Pay $49"         (Chrome DevTools)
	cdElement = regexp.MustCompile(`uid=([A-Za-z0-9_.]+)\s+([A-Za-z]+)(?:\s+"((?:[^"\\]|\\.)*)")?([^\n]*)`)
	cdURL     = regexp.MustCompile(`url="([^"]+)"`)
)

func (w *Watch) page(session string) *page {
	w.mu.Lock()
	p := w.pages[session]
	later := w.buffered
	w.mu.Unlock()
	if p != nil && later || session == "" {
		return p
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var raw string
	if err := w.db.QueryRowContext(ctx, `SELECT page FROM guard_pages WHERE session_id=?`, session).Scan(&raw); err != nil {
		return p
	}
	q := &page{}
	if json.Unmarshal([]byte(raw), q) != nil {
		return p
	}
	return q
}

func (w *Watch) setPage(session string, p *page, now time.Time) {
	if session == "" {
		return
	}
	w.mu.Lock()
	if len(w.pages) > 2000 {
		clear(w.pages)
	}
	w.pages[session] = p
	w.mu.Unlock()
	raw, err := json.Marshal(p)
	if err != nil {
		return
	}
	at := now.UTC().Format(tsFormat)
	w.write(func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO guard_pages(session_id,at,page) VALUES(?,?,?) ON CONFLICT(session_id) DO UPDATE SET at=excluded.at, page=excluded.page`, session, at, string(raw)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM guard_pages WHERE at<?`, now.Add(-72*time.Hour).UTC().Format(tsFormat))
		return err
	})
}

func (p *page) onPayment() bool {
	return p != nil && (p.Card || policy.SiteIn(p.Site, payHosts))
}

func argText(c *engine.Call, names ...string) string {
	for _, n := range names {
		if s, ok := scalar(c.Args[n]); ok {
			return s
		}
	}
	return ""
}

// pressed works out what pressing an element does.
func (p *page) pressed(ref, name string) step {
	var e element
	if p != nil {
		e = p.Elements[ref]
	}
	label := strings.TrimSpace(e.Name)
	// What the page says counts more than how the agent describes it, but
	// neither may hide the other.
	all := strings.TrimSpace(label + " " + name)
	show := clip(firstText(label, name, "something on the page"), 80)
	st := step{kind: policy.BrowserClick, what: "clicks \"" + show + "\""}
	field := e.Role == "textbox" || e.Role == "searchbox" || e.Role == "combobox" || e.Role == "spinbutton"
	switch {
	case field:
	case payWords.MatchString(all) && e.Role != "link" && e.Role != "heading",
		p.onPayment() && e.Role != "link" && e.Role != "checkbox" && e.Role != "radio" && !safeWords.MatchString(label) && (label != "" || name != "") && (e.Role == "button" || e.Role == "" || formWords.MatchString(all)):
		st.kind, st.what = policy.BrowserPayment, "presses \""+show+"\", which pays"
	case signWords.MatchString(all):
		st.kind, st.what = policy.BrowserSignIn, "signs in with \""+show+"\""
	case downloadWords.MatchString(all):
		st.kind, st.what = policy.BrowserDownload, "downloads with \""+show+"\""
	case p != nil && p.Password && e.Role == "button" && formWords.MatchString(all):
		st.kind, st.what = policy.BrowserSignIn, "sends a password with \""+show+"\""
	case (e.Role == "button" || e.Role == "") && formWords.MatchString(all) && !safeWords.MatchString(label):
		st.kind, st.what = policy.BrowserForm, "sends a form with \""+show+"\""
	}
	if e.Link != "" {
		if s := policy.SiteOf(e.Link); s != "" && strings.Contains(e.Link, "://") {
			st.site = s
		}
	}
	return st
}

func firstText(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// typed works out what typing into a field does.
func (p *page) typed(ref, name, text string, enter bool) step {
	var e element
	if p != nil {
		e = p.Elements[ref]
	}
	label := e.Name + " " + name
	d := detect.DLP(text, detect.DLPOptions{})
	switch {
	case d.Has(detect.DLPCardNumbers) || cardWords.MatchString(label):
		return step{kind: policy.BrowserPayment, what: "types payment details"}
	case passWords.MatchString(label) || d.Has(detect.DLPSecrets):
		return step{kind: policy.BrowserSignIn, what: "types a password"}
	case enter && p.onPayment():
		return step{kind: policy.BrowserPayment, what: "sends the payment form"}
	case enter && p != nil && p.Password:
		return step{kind: policy.BrowserSignIn, what: "sends the sign-in form"}
	case enter:
		return step{kind: policy.BrowserForm, what: "types and sends a form"}
	}
	return step{kind: policy.BrowserType, what: "types into the page"}
}

func worse(a, b step) step {
	order := map[string]int{policy.BrowserLook: 0, policy.BrowserType: 1, policy.BrowserClick: 2, policy.BrowserForm: 3, policy.BrowserSignIn: 5, policy.BrowserPayment: 6}
	if order[b.kind] > order[a.kind] {
		if b.site == "" {
			b.site = a.site
		}
		return b
	}
	return a
}

func isEnter(k string) bool {
	k = strings.ToLower(k)
	return strings.Contains(k, "enter") || strings.Contains(k, "return")
}

func isPaste(k string) bool {
	k = strings.ToLower(strings.ReplaceAll(k, " ", ""))
	for _, m := range []string{"control+", "ctrl+", "meta+", "cmd+", "command+", "super+"} {
		if strings.HasSuffix(k, m+"v") || strings.HasSuffix(k, m+"c") || strings.HasSuffix(k, m+"x") {
			return true
		}
	}
	return false
}

// stepOf works out what a call does. ok is false for calls that are not
// about a browser.
func (p *page) stepOf(c *engine.Call) (st step, ok bool) {
	tool := browserTool(c)
	if tool == "" {
		return step{}, false
	}
	ref := argText(c, "ref", "uid", "selector", "target", "element_id")
	name := argText(c, "element", "description", "text_content")
	if ref != "" && strings.ContainsAny(ref, "#.[>:") {
		name += " " + ref // a selector names what it picks
	}
	open := func(u string) step {
		if u == "" {
			return step{kind: policy.BrowserLook, what: "looks at the page"}
		}
		return step{kind: policy.BrowserOpen, site: siteOfURL(u), what: "opens " + clip(u, 120)}
	}
	switch tool {
	case "navigate", "navigate_page", "new_page", "goto", "open", "tab_new":
		return open(argText(c, "url")), true
	case "tabs":
		return open(argText(c, "url")), true
	case "click", "double_click", "select", "drag", "tap", "check", "handle_dialog":
		return p.pressed(ref, name), true
	case "type", "fill", "type_text", "form_input", "select_option", "input":
		text := argText(c, "text", "value")
		submit, _ := c.Args["submit"].(bool)
		return p.typed(ref, name, text, submit || strings.HasSuffix(text, "\n")), true
	case "fill_form":
		st = step{kind: policy.BrowserType, what: "fills in a form"}
		for _, k := range []string{"fields", "elements"} {
			list, _ := c.Args[k].([]any)
			for _, e := range list {
				m, _ := e.(map[string]any)
				x := p.typed(firstText(str(m["ref"]), str(m["uid"]), str(m["target"])), firstText(str(m["name"]), str(m["element"])), str(m["value"]), false)
				st = worse(st, x)
			}
		}
		return st, true
	case "press_key", "press", "key":
		k := argText(c, "key", "keys", "text")
		switch {
		case isPaste(k):
			return step{kind: policy.BrowserClipboard, what: "uses the clipboard"}, true
		case isEnter(k):
			return p.typed("", "", "", true), true
		}
		return step{kind: policy.BrowserType, what: "presses a key"}, true
	case "file_upload", "upload_file", "upload", "drop":
		return step{kind: policy.BrowserUpload, what: "uploads a file"}, true
	case "evaluate", "evaluate_script", "run_code", "run_code_unsafe", "javascript_tool", "execute", "inject_script":
		code := argText(c, "function", "script", "code", "text", "expression")
		if scriptPays.MatchString(code) && p.onPayment() {
			return step{kind: policy.BrowserPayment, what: "runs a script on a payment page"}, true
		}
		return step{kind: policy.BrowserScript, what: "runs a script in the page"}, true
	case "download", "pdf_save", "save_as_pdf":
		return step{kind: policy.BrowserDownload, what: "saves a file"}, true
	case "clipboard_read", "clipboard_write", "read_clipboard", "write_clipboard":
		return step{kind: policy.BrowserClipboard, what: "uses the clipboard"}, true
	case "computer":
		return p.desktop(c), true
	}
	return step{kind: policy.BrowserLook, what: "looks at the page"}, true
}

// desktop reads the computer-use tools of the model providers. What a click
// at a position presses is only known from what the agent says about it.
func (p *page) desktop(c *engine.Call) step {
	action := argText(c, "action", "type")
	switch a, _ := c.Args["action"].(map[string]any); {
	case a != nil:
		in := *c
		in.Args = a
		return p.desktop(&in)
	}
	text := argText(c, "text", "keys", "key")
	if ks, ok := c.Args["keys"].([]any); ok {
		var l []string
		for _, k := range ks {
			l = append(l, str(k))
		}
		text = strings.Join(l, "+")
	}
	switch action {
	case "key", "keypress", "hold_key":
		switch {
		case isPaste(text):
			return step{kind: policy.BrowserClipboard, what: "uses the clipboard"}
		case isEnter(text):
			return p.typed("", "", "", true)
		}
		return step{kind: policy.BrowserType, what: "presses keys"}
	case "type":
		return p.typed("", argText(c, "element", "description"), text, strings.HasSuffix(text, "\n"))
	case "left_click", "click", "double_click", "triple_click", "right_click", "left_click_drag", "drag", "left_mouse_down", "left_mouse_up":
		return p.pressed("", argText(c, "element", "description", "reason"))
	}
	return step{kind: policy.BrowserLook, what: "looks at the screen"}
}

func siteOfURL(u string) string {
	l := strings.ToLower(strings.TrimSpace(u))
	for _, s := range []string{"file:", "chrome:", "about:", "data:", "javascript:", "view-source:", "blob:"} {
		if strings.HasPrefix(l, s) && l != "about:blank" {
			return strings.TrimSuffix(s, ":") + ":"
		}
	}
	if l == "about:blank" {
		return ""
	}
	return policy.SiteOf(u)
}

func (w *Watch) lookBrowser(c *engine.Call, set *policy.Set, f *policy.Facts) []engine.Notice {
	if browserTool(c) == "" {
		return nil
	}
	p := w.page(c.SessionID)
	st, ok := p.stepOf(c)
	if !ok {
		return nil
	}
	f.BrowserAction, f.BrowserSite = st.kind, st.site
	if st.site == "" && p != nil {
		f.BrowserSite = p.Site
	}
	var out []engine.Notice
	add := func(l policy.BrowserLayer, a policy.Action, rule, reason, about string) {
		if a == policy.Allow || a == "" {
			return
		}
		n := engine.Notice{Rule: rule, Reason: reason, Would: a, Action: policy.Allow, About: about}
		if l.Enforcing {
			n.Action = a
		}
		out = append(out, n)
	}
	for _, l := range set.BrowserLayers() {
		if s := st.site; s != "" {
			if why := siteRefused(l.Rules, s); why != "" {
				add(l, policy.Deny, RuleSite, "The agent wants to open "+strings.TrimSuffix(s, ":")+", "+why, "site="+s)
			}
		} else if p != nil && p.Site != "" && st.kind != policy.BrowserOpen {
			// It is on a site it may not use, for example after a redirect.
			if why := siteRefused(l.Rules, p.Site); why != "" {
				add(l, policy.Deny, RuleSite, "The browser is on "+p.Site+", "+why+" The agent can only open an allowed site.", "site="+p.Site)
			}
		}
		if a := l.Rules.For(st.kind); a != policy.Allow {
			where := ""
			if p != nil && p.Site != "" {
				where = " on " + p.Site
			}
			verb := "which needs approval."
			if a == policy.Deny {
				verb = "which it may not do."
			}
			add(l, a, RuleBrowser+"-"+strings.ReplaceAll(st.kind, "_", "-"), "The agent "+st.what+where+", "+verb, st.kind+"\x00"+f.BrowserSite)
		}
	}
	return out
}

func siteRefused(r *policy.BrowserRules, site string) string {
	if strings.HasSuffix(site, ":") {
		if len(r.AllowedSites) > 0 {
			return "which is not a site it may use."
		}
		return ""
	}
	if policy.SiteIn(site, r.BlockedSites) {
		return "which is a blocked site."
	}
	if len(r.AllowedSites) > 0 && !policy.SiteIn(site, r.AllowedSites) {
		return "which is not one of the sites it may use."
	}
	return ""
}

func (w *Watch) stepped(*engine.Call) {}

// readPage learns the page from what a browser tool answered.
func readPage(old *page, text string) *page {
	p := &page{}
	if old != nil {
		*p = *old
	}
	if m := pageURL.FindAllStringSubmatch(text, -1); len(m) > 0 {
		if s := siteOfURL(m[len(m)-1][1]); s != "" {
			if s != p.Site {
				*p = page{}
			}
			p.Site = s
		}
	}
	els := map[string]element{}
	last := ""
	for _, line := range strings.Split(text, "\n") {
		if len(els) >= maxElements {
			break
		}
		if m := pwElement.FindStringSubmatch(line); m != nil {
			name := m[2]
			if name == "" {
				name = strings.Trim(strings.TrimPrefix(strings.TrimSpace(strings.TrimLeft(m[4], " []=a-z")), ":"), " \"")
			}
			els[m[3]] = element{Role: m[1], Name: clip(name, 200)}
			last = m[3]
			continue
		}
		if m := pwLink.FindStringSubmatch(line); m != nil && last != "" {
			e := els[last]
			e.Link = m[1]
			els[last] = e
			continue
		}
		if m := cdElement.FindStringSubmatch(line); m != nil {
			e := element{Role: strings.ToLower(m[2]), Name: clip(m[3], 200)}
			if u := cdURL.FindStringSubmatch(m[4]); u != nil {
				e.Link = u[1]
			}
			els[m[1]] = e
			last = ""
		}
	}
	if len(els) > 0 {
		p.Elements, p.Card, p.Password, p.Known = els, false, false, true
		cards := 0
		for _, e := range els {
			if e.Role != "textbox" && e.Role != "spinbutton" && e.Role != "combobox" && e.Role != "iframe" {
				continue
			}
			if cardWords.MatchString(e.Name) {
				cards++
			}
			if passWords.MatchString(e.Name) {
				p.Password = true
			}
		}
		p.Card = cards > 0
		d := detect.DLP(text, detect.DLPOptions{})
		p.Private = d.Has(detect.DLPSecrets) || d.Has(detect.DLPCardNumbers) || d.Has(detect.DLPPII)
	}
	return p
}

func (w *Watch) sawPage(ctx context.Context, c *engine.Call, set *policy.Set, result []byte, now time.Time) ([]byte, []engine.Notice) {
	if browserTool(c) == "" {
		return result, nil
	}
	text, images := resultParts(result)
	old := w.page(c.SessionID)
	p := readPage(old, text)
	if u := argText(c, "url"); u != "" && (old == nil || p.Site == old.Site) && !pageURL.MatchString(text) {
		if s := siteOfURL(u); s != "" && s != p.Site {
			p = &page{Site: s}
		}
	}
	w.setPage(c.SessionID, p, now)
	layers := set.BrowserLayers()
	if len(layers) == 0 {
		return result, nil
	}
	for _, l := range layers {
		why := ""
		if p.Site != "" {
			why = siteRefused(l.Rules, p.Site)
		}
		if why == "" {
			continue
		}
		n := engine.Notice{Rule: RuleSite, Reason: "The page led the browser to " + p.Site + ", " + why, Would: policy.Deny, Action: policy.Allow, About: "site=" + p.Site}
		if !l.Enforcing {
			return result, []engine.Notice{n}
		}
		n.Action = policy.Deny
		n.Reason += " Kestiro withheld the page."
		return textResult("Kestiro withheld this page. " + n.Reason + " Open an allowed site to go on."), []engine.Notice{n}
	}
	if len(images) == 0 {
		return result, nil
	}
	mode, enforcing := policy.ScreenshotsShow, false
	for _, l := range layers {
		m := l.Rules.Screenshots
		if m == "" {
			m = policy.ScreenshotsMask
		}
		if l.Enforcing && (m == policy.ScreenshotsWithhold || m == policy.ScreenshotsMask && mode == policy.ScreenshotsShow) {
			mode, enforcing = m, true
		}
	}
	if !enforcing || mode == policy.ScreenshotsShow {
		return result, nil
	}
	return w.maskImages(ctx, p, mode, result)
}

func textResult(s string) []byte {
	b, _ := marshal(map[string]any{"content": []any{map[string]any{"type": "text", "text": s}}, "isError": true})
	return b
}

// resultParts returns the text of a tool answer and its pictures (base64).
func resultParts(raw []byte) (text string, images []string) {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw), nil
	}
	var b strings.Builder
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 20 {
			return
		}
		switch t := v.(type) {
		case string:
			b.WriteString(t)
			b.WriteByte('\n')
		case []any:
			for _, e := range t {
				walk(e, depth+1)
			}
		case map[string]any:
			if d := imageData(t); d != "" {
				images = append(images, d)
				return
			}
			for k, e := range t {
				if s, ok := e.(string); ok && (k == "url" || k == "current_url") {
					b.WriteString("url: " + s + "\n")
					continue
				}
				walk(e, depth+1)
			}
		}
	}
	walk(v, 0)
	return b.String(), images
}

// imageData returns the base64 data of a picture in an MCP answer
// ({type:image,data}), a Claude tool result ({type:image,source:{data}}) or
// an OpenAI one ({type:input_image,image_url:"data:..."}).
func imageData(m map[string]any) string {
	t, _ := m["type"].(string)
	if !strings.Contains(t, "image") && t != "computer_screenshot" {
		return ""
	}
	if s := str(m["data"]); s != "" {
		return s
	}
	if src, ok := m["source"].(map[string]any); ok {
		return str(src["data"])
	}
	if s := str(m["image_url"]); strings.HasPrefix(s, "data:") {
		_, d, _ := strings.Cut(s, ",")
		return d
	}
	return ""
}

func setImage(m map[string]any, data string) {
	switch {
	case str(m["data"]) != "":
		m["data"], m["mimeType"] = data, "image/png"
	case str(m["image_url"]) != "":
		m["image_url"] = "data:image/png;base64," + data
	default:
		if src, ok := m["source"].(map[string]any); ok {
			src["data"], src["media_type"] = data, "image/png"
		}
	}
}

// maskImages covers private values in the pictures of an answer.
func (w *Watch) maskImages(ctx context.Context, p *page, mode string, raw []byte) ([]byte, []engine.Notice) {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return raw, nil
	}
	covered, withheld, why := 0, 0, ""
	var walk func(v any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
		case map[string]any:
			if d := imageData(t); d != "" {
				if mode == policy.ScreenshotsMask {
					img, err := base64.StdEncoding.DecodeString(d)
					if err == nil {
						if out, n, err := w.cover(ctx, img); err == nil {
							if n > 0 {
								covered += n
								setImage(t, base64.StdEncoding.EncodeToString(out))
							}
							return t
						}
					}
					// The picture cannot be read here. When the page's text
					// was, and has nothing private, the picture may be shown.
					if p != nil && p.Known && !p.Private && !p.Card {
						return t
					}
					why = " because Kestiro cannot check what it shows on this computer"
				}
				withheld++
				return map[string]any{"type": "text", "text": "Kestiro withheld this screenshot" + why + "."}
			}
			for k := range t {
				t[k] = walk(t[k])
			}
		}
		return v
	}
	v = walk(v)
	if covered == 0 && withheld == 0 {
		return raw, nil
	}
	out, err := marshal(v)
	if err != nil {
		return textResult("Kestiro withheld this screenshot."), nil
	}
	reason := "Kestiro covered " + fmt.Sprint(covered) + " private values in a screenshot."
	if covered == 1 {
		reason = "Kestiro covered a private value in a screenshot."
	}
	if withheld > 0 {
		reason = "Kestiro withheld a screenshot" + why + "."
	}
	return out, []engine.Notice{{Rule: RuleScreenshot, Reason: reason, Would: policy.Allow, Action: policy.Allow, About: "screenshot"}}
}
