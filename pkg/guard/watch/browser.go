// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package watch

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/codefreex/kestiro/pkg/guard/detect"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"golang.org/x/net/idna"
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
	more []step // what else the same call does
}

var browserPrefixes = []string{"browser_", "puppeteer_", "playwright_", "chrome_", "browserbase_", "stagehand_"}

var (
	wordStart = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	notWord   = regexp.MustCompile(`[^a-z0-9]+`)
)

// words writes a name such as "clickElement" or "click-element" in lower
// case with "_" between its words.
func words(name string) string {
	return strings.Trim(notWord.ReplaceAllString(strings.ToLower(wordStart.ReplaceAllString(name, "${1}_${2}")), "_"), "_")
}

// Servers that show something other than web pages, such as db-browser, and
// browserslist, which lists versions of browsers. Any other server with
// "browser" in its name counts as a web browser, and so does a tool of these
// that clicks or navigates.
var (
	otherBrowser = regexp.MustCompile(`(^|_)((db|database|sql|sqlite|postgres|postgresql|pg|mysql|mariadb|mongo|mongodb|redis|kafka|schema|table|file|files|folder|directory|s3|bucket|blob|storage|registry|repo)_?browser|browserslist)(_|$)`)
	pointerWords = wordSet("click clicks dblclick mouse tap navigate goto")
)

// browserTool returns the plain name of a browser or desktop tool, or "".
func browserTool(c *engine.Call) string {
	name, ours := words(lastPart(c.Tool)), false
	for i := 0; i < len(browserPrefixes); i++ {
		if rest, ok := strings.CutPrefix(name, browserPrefixes[i]); ok && rest != "" {
			name, ours, i = rest, true, -1 // names can have two of them
		}
	}
	switch name {
	case "computer", "computer_use", "computer_call", "computer_use_preview":
		return "computer"
	}
	if ours {
		return name
	}
	srv := strings.ToLower(c.Server)
	if otherBrowser.MatchString(words(c.Server)) && !slices.ContainsFunc(strings.Split(name, "_"), func(w string) bool { return pointerWords[w] }) {
		srv = strings.ReplaceAll(srv, "browser", "")
	}
	for _, n := range []string{"chrome", "playwright", "puppeteer", "browser"} {
		if strings.Contains(srv, n) {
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

	// Where browser tools say the page is. Only a line of its own counts,
	// because the page can hold any text.
	pageURLs = []*regexp.Regexp{
		regexp.MustCompile(`(?im)^[\s\-*#]*(?:page|current) url\s*:\s*"?([^\s"<>]+)`),
		regexp.MustCompile(`(?im)^[\s\-*#]*(?:successfully )?navigated to\s*:?\s*"?([a-z][a-z0-9+.\-]*:[^\s"<>]+)`),
		regexp.MustCompile(`(?im)^\s*\d+:\s+([a-z][a-z0-9+.\-]*:\S+).*\[selected\]\s*$`),
		regexp.MustCompile(`(?m)^\s*uid=\S+ RootWebArea\b[^\n]*\burl="([^"]+)"`),
	}
	// - button "Pay $49" [ref=e15]      (Playwright)
	pwElement = regexp.MustCompile(`-\s+'?([a-z]+)(?:\s+"((?:[^"\\]|\\.)*)")?[^\n]*?\[ref=([A-Za-z0-9_]+)\]([^\n]*)`)
	pwLink    = regexp.MustCompile(`-\s+/url:\s+"?([^\s"]+)`)
	// uid=1_15 button "Pay $49"         (Chrome DevTools)
	cdElement = regexp.MustCompile(`uid=([A-Za-z0-9_.]+)\s+([A-Za-z]+)(?:\s+"((?:[^"\\]|\\.)*)")?([^\n]*)`)
	cdURL     = regexp.MustCompile(`url="([^"]+)"`)
)

// pageKey says whose browser a call uses.
func pageKey(c *engine.Call) string {
	if c.SessionID != "" {
		return c.SessionID
	}
	return "agent:" + agentOf(c)
}

func (w *Watch) page(session string) *page {
	w.mu.Lock()
	p := w.pages[session]
	later := w.caching()
	w.mu.Unlock()
	if p != nil && later {
		return p
	}
	if w.db == nil {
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
		// A long text is read as well, so that padding hides nothing.
		if s := str(c.Args[n]); s != "" {
			return s
		}
		if s, ok := scalar(c.Args[n]); ok {
			return s
		}
	}
	return ""
}

// openStep is what a tool does that opens an address, or only looks when
// there is none.
func openStep(u string) step {
	switch strings.ToLower(strings.TrimSpace(u)) {
	case "", "back", "forward", "reload":
		return step{kind: policy.BrowserLook, what: "looks at the page"}
	}
	if site := siteOfURL(u); site != "javascript:" {
		return step{kind: policy.BrowserOpen, site: site, what: "opens " + clip(u, 120)}
	}
	return step{kind: policy.BrowserScript, what: "runs a script in the page"}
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
	// A link that only runs a script is a button.
	link := e.Role == "link" && e.Link != "" && !strings.HasPrefix(e.Link, "#") && !strings.HasPrefix(strings.ToLower(e.Link), "javascript:")
	field := e.Role == "textbox" || e.Role == "searchbox" || e.Role == "combobox" || e.Role == "spinbutton"
	switch {
	case field:
	case payWords.MatchString(all) && !link && e.Role != "heading",
		// On a payment page, what is not known to be harmless pays.
		p.onPayment() && !link && e.Role != "checkbox" && e.Role != "radio" && !safeWords.MatchString(label) && (e.Role == "button" || e.Role == "" || formWords.MatchString(all)):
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
	if strings.Contains(e.Link, "://") {
		st.site = siteOfURL(e.Link)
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
	order := map[string]int{policy.BrowserLook: 0, policy.BrowserType: 1, policy.BrowserClick: 2, policy.BrowserForm: 3,
		policy.BrowserSignIn: 5, policy.BrowserPayment: 6}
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
	switch tool {
	case "navigate", "navigate_page", "new_page", "goto", "open", "tab_new":
		return openStep(argText(c, "url")), true
	case "batch", "multi_action":
		return p.several(c), true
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
		return p.keys(argText(c, "key", "keys", "text")), true
	case "file_upload", "upload_file", "upload_image", "upload", "drop":
		return step{kind: policy.BrowserUpload, what: "uploads a file"}, true
	case "evaluate", "evaluate_script", "run_code", "run_code_unsafe", "javascript_tool", "execute", "inject_script":
		return p.script(argText(c, "function", "script", "code", "text", "expression")), true
	case "download", "pdf_save", "save_as_pdf":
		return step{kind: policy.BrowserDownload, what: "saves a file"}, true
	case "clipboard_read", "clipboard_write", "read_clipboard", "write_clipboard":
		return step{kind: policy.BrowserClipboard, what: "uses the clipboard"}, true
	case "computer", "action":
		return p.desktop(c), true
	}
	return p.other(tool, c), true
}

func (p *page) keys(k string) step {
	switch {
	case isPaste(k):
		return step{kind: policy.BrowserClipboard, what: "uses the clipboard"}
	case isEnter(k):
		return p.typed("", "", "", true)
	}
	return step{kind: policy.BrowserType, what: "presses a key"}
}

func (p *page) script(code string) step {
	st := step{kind: policy.BrowserScript, what: "runs a script in the page"}
	if scriptPays.MatchString(code) && p.onPayment() {
		return step{kind: policy.BrowserPayment, what: "runs a script on a payment page", more: []step{st}}
	}
	return st
}

// several reads a call that holds a list of steps.
func (p *page) several(c *engine.Call) step {
	st := step{kind: policy.BrowserScript, what: "runs several steps at once, which Kestiro cannot tell apart"}
	for _, k := range []string{"actions", "steps", "calls"} {
		list, _ := c.Args[k].([]any)
		for _, e := range list {
			m, _ := e.(map[string]any)
			in := engine.Call{Server: "browser", Tool: firstText(str(m["name"]), str(m["tool"]))}
			for _, a := range []string{"input", "arguments", "args", "params"} {
				if x, ok := m[a].(map[string]any); ok {
					in.Args = x
				}
			}
			if in.Tool == "" {
				in.Tool, in.Args = "computer", m
			}
			x, _ := p.stepOf(&in)
			st.more = append(st.more, x)
			st.more = append(st.more, x.more...)
		}
	}
	return st
}

func wordSet(names string) map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(names) {
		m[n] = true
	}
	return m
}

// Words in the names of browser tools. A tool only looks when its name says
// so and has no word for doing something. Words such as "input" can also be
// what a tool reads (get_input_value).
var (
	lookNames = wordSet(`select_page select_tab tabs_select select_browser update_plan cursor_position gif_creator install set_viewport set_viewport_size`)
	lookFirst = wordSet(`get list read count describe observe extract inspect view find verify assert expect wait locate is has`)
	lookWords = wordSet(`get list read view show find query verify assert expect inspect observe extract describe count locate locator wait sleep
		screenshot snapshot capture console logs messages network cookies visible accessibility status info version
		scroll wheel hover move focus zoom resize highlight emulate viewport window windows tab tabs pages session sessions browsers context
		back forward reload refresh close quit exit start stop end launch open visit navigate goto browse load new switch history state
		trace tracing performance audit video screencast preview`)
	doAlways = wordSet(`click clicks dblclick doubleclick tap press push submit act action perform drag drop swipe type fill enter paste pay buy purchase
		checkout confirm accept send execute exec run evaluate eval inject upload download autofill login signin signup post put patch do trigger`)
	doUnlessRead = wordSet(`select choose pick check uncheck toggle set add delete remove clear input write insert key keys keyboard keydown keyup hotkey
		script javascript js code order save export copy cut clipboard dialog agent task batch macro workflow extension book reserve`)
)

// Tools that write a note or search, by every word of their name. What they
// are given is what they write or look for, and it presses nothing.
var (
	noteTool   = regexp.MustCompile(`^((add|create|write|save|insert|new|update|edit|delete|remove|take|leave|make|page|a)_)*(note|notes|annotation|annotations|annotate|memo|reminder)$`)
	searchTool = regexp.MustCompile(`^((web|google|bing|page|the)_)*search(_(web|google|bing|page|the|for|text))*$`)
)

// Texts between quotes that an instruction in words types into a field, as in
// "type 'how to buy' into the search box".
var (
	quoted     = `("[^"]*"|'[^']*'|\x{201c}[^\x{201d}]*\x{201d}|\x{2018}[^\x{2019}]*\x{2019})`
	typedQuote = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:^|[.,;]|\b(?:and|then|please))\s*(?:type|enter|input|write|put)\s+` + quoted + `\s+(?:in|into|to)\s+(?:[^\s'",.;]+\s+){0,5}?(?:box|field|bar|input|textbox|area)\b`),
		regexp.MustCompile(`(?i)(?:^|[.,;]|\b(?:and|then|please))\s*fill\s+(?:in\s+)?(?:[^\s'",.;]+\s+){0,5}?(?:box|field|bar|input|textbox|area)\s+with\s+` + quoted),
	}
	pressWords = regexp.MustCompile(`(?i)\b(click|press|tap|hit|push|submit|select|choose|confirm|then)\b`)
	refersBack = regexp.MustCompile(`(?i)\b(it|its|that|this|same|them|those|these|one|matching|typed|entered)\b`)
)

// withoutTyped takes out of an instruction the texts that are only typed. It
// changes nothing when such a text could be an instruction as well, or when
// the rest points back to it ("type 'Buy now' and click it").
func withoutTyped(s string) string {
	if len(s) > 2000 { // no instruction for one step
		return s
	}
	out := s
	for _, re := range typedQuote {
		for {
			m := re.FindStringSubmatchIndex(out)
			if m == nil {
				break
			}
			text := strings.Trim(out[m[2]:m[3]], "\"'\u201c\u201d\u2018\u2019")
			if pressWords.MatchString(text) || text != strings.TrimSpace(text) { // with a space, two quoted texts and what is between them
				return s
			}
			out = out[:m[2]] + "a text" + out[m[3]:]
		}
	}
	if out != s && refersBack.MatchString(out) {
		return s
	}
	return out
}

func onlyLooks(tool string) bool {
	if lookNames[tool] {
		return true
	}
	if t := strings.ReplaceAll(tool, "_", " "); payWords.MatchString(t) || signWords.MatchString(t) {
		return false
	}
	parts := strings.Split(tool, "_")
	looks, first := false, lookFirst[parts[0]]
	for _, w := range parts {
		looks = looks || lookWords[w]
		switch {
		case doAlways[w]:
			return false
		case w == "and" || w == "then":
			first = false
		}
	}
	if first {
		return true
	}
	for _, w := range parts {
		if doUnlessRead[w] {
			return false
		}
	}
	return looks
}

// said is what the arguments of a call say: about the step (text), what is
// typed (values, with every number) and the names of the arguments.
type said struct {
	text, values, names []string
	enter               bool
}

func (s *said) add(v any, value bool) {
	switch t := v.(type) {
	case string:
		if value {
			s.values = append(s.values, t)
			s.enter = s.enter || strings.HasSuffix(t, "\n")
		} else {
			s.text = append(s.text, t)
		}
	case []any:
		for _, e := range t {
			s.add(e, value)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			n := words(k)
			switch n {
			case "ref", "uid", "url", "uri", "href", "session_id", "tab_id", "page_id":
				continue
			case "submit", "press_enter":
				b, _ := t[k].(bool)
				s.enter = s.enter || b
			}
			s.names = append(s.names, strings.ReplaceAll(n, "_", " "))
			s.add(t[k], value || typedArgs[n])
		}
	default:
		if n, ok := scalar(v); ok {
			s.values = append(s.values, n)
		}
	}
}

var typeWords = regexp.MustCompile(`(?i)\b(type|enter|fill|input|write|put)\b`)

var typedArgs = wordSet("text value values content input keys key characters string")

// other works out the step of a tool, or of an action on the whole screen,
// that Kestiro does not know: from the words in its name and from what the
// call says. Only what clearly reads counts as looking.
func (p *page) other(tool string, c *engine.Call) step {
	u := argText(c, "url", "uri", "href")
	if onlyLooks(tool) {
		return openStep(u)
	}
	has := func(ws ...string) bool {
		return slices.ContainsFunc(strings.Split(tool, "_"), func(w string) bool { return slices.Contains(ws, w) })
	}
	var s said
	args := maps.Clone(c.Args)
	delete(args, "kestiro") // what the hooks add themselves
	s.add(args, false)
	name, spoken := strings.ReplaceAll(tool, "_", " "), withoutTyped(strings.Join(s.text, " "))
	typing := strings.Join(append(slices.Clone(s.text), s.values...), "\n")
	ref := argText(c, "ref", "uid", "selector", "target", "element_id")
	field, label := "", strings.Join(s.names, " ")
	if types := has("type", "fill", "enter", "input", "write", "insert", "sequentially", "autofill", "keys"); types || typeWords.MatchString(spoken) {
		field, label = ref, label+" "+spoken
	}
	types := p.typed(field, label, typing, s.enter)
	var st step
	judged := false // the texts were looked at for paying
	switch {
	case noteTool.MatchString(tool):
		st, judged = step{kind: policy.BrowserType, what: "writes a note"}, true
	case searchTool.MatchString(tool):
		st, judged = step{kind: policy.BrowserType, what: "searches"}, true
	case has("clipboard", "paste"):
		st = step{kind: policy.BrowserClipboard, what: "uses the clipboard"}
	case has("script", "javascript", "js", "evaluate", "eval", "execute", "exec", "run", "inject", "code"):
		st, judged = p.script(typing), true
	case has("upload") || has("file", "files") && has("set", "input", "choose"):
		st = step{kind: policy.BrowserUpload, what: "uploads a file"}
	case has("download", "pdf"):
		st = step{kind: policy.BrowserDownload, what: "saves a file"}
	case has("batch", "task", "macro", "workflow") || has("agent") && !has("user"):
		st = p.several(c)
	case has("key", "keys", "keyboard", "keydown", "hotkey") || has("press") && has("enter", "return"):
		k := strings.Join(s.values, "+")
		if has("enter", "return") {
			k = "enter"
		}
		st, judged = p.keys(k), true
	case has("type", "fill", "enter", "input", "write", "insert", "sequentially", "autofill"):
		st, judged = types, true
	default:
		label := strings.TrimSpace(spoken + " " + strings.Join(textOnly(s.values), " "))
		if label == "" || payWords.MatchString(name) || signWords.MatchString(name) {
			label = strings.TrimSpace(label + " " + name)
		}
		st, judged = p.pressed(ref, label), true
	}
	if !judged && st.kind != policy.BrowserPayment && payWords.MatchString(typing+" "+name) {
		st = step{kind: policy.BrowserPayment, what: "uses \"" + clip(name, 60) + "\", which pays", more: append(st.more, st)}
	}
	// Whatever a tool is called, typing a card number or a password is that.
	switch {
	case types.kind == policy.BrowserType || types.kind == st.kind:
	case types.kind != policy.BrowserForm && worse(st, types).kind == types.kind:
		types.more = append(st.more, st)
		st = types
	default:
		st.more = append(st.more, types)
	}
	if u != "" {
		o := openStep(u)
		if st.kind == policy.BrowserClick || st.kind == policy.BrowserType {
			return o
		}
		st.more = append(st.more, o)
	}
	return st
}

// textOnly leaves out numbers, which are mostly places on the screen.
func textOnly(ss []string) []string {
	return slices.DeleteFunc(slices.Clone(ss), func(s string) bool { return !strings.ContainsFunc(s, unicode.IsLetter) })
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
		return p.keys(text)
	case "type":
		return p.typed("", argText(c, "element", "description"), text, strings.HasSuffix(text, "\n"))
	case "left_click", "click", "double_click", "triple_click", "right_click", "left_click_drag", "drag", "left_mouse_down", "left_mouse_up":
		return p.pressed(argText(c, "ref"), argText(c, "element", "description", "reason", "action_summary"))
	case "":
		if len(c.Args) == 0 {
			return step{kind: policy.BrowserLook, what: "looks at the screen"}
		}
		// Some models send a list of actions.
		if l := p.several(c).more; len(l) > 0 {
			st := step{kind: policy.BrowserLook}
			for _, x := range l {
				st = worse(st, x)
			}
			st.more = l
			return st
		}
	}
	return p.other(words(action), c)
}

// unreadable stands for the site of an address that names no host Kestiro can
// read. Like "file:" it is never one of the allowed sites.
const unreadable = "an address Kestiro cannot read:"

var urlScheme = regexp.MustCompile(`^([a-z][a-z0-9+.\-]*):(.*)$`)

// siteOfURL is the host a browser goes to for an address, the scheme with a
// colon when it is not a website, or "" for no address. It reads addresses
// the way browsers do, so that an odd one cannot pass for an allowed site.
func siteOfURL(u string) string {
	u = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimFunc(u, func(r rune) bool { return r <= ' ' }))
	l := strings.ToLower(u)
	if l == "" || l == "about:blank" {
		return ""
	}
	rest := l
	if m := urlScheme.FindStringSubmatch(l); m != nil && (m[2] == "" || m[2][0] < '0' || m[2][0] > '9') { // localhost:3000 is no scheme
		if m[1] != "http" && m[1] != "https" {
			return m[1] + ":"
		}
		rest = m[2]
	}
	rest = strings.TrimLeft(rest, "/\\")
	if i := strings.IndexAny(rest, "/\\?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	if h, err := url.PathUnescape(rest); err == nil {
		rest = h
	}
	if i := strings.LastIndexByte(rest, ':'); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.TrimSuffix(rest, ".")
	host, err := idna.Lookup.ToASCII(rest)
	if err != nil {
		host = rest // names such as my_host
	}
	if host == "" || strings.ContainsFunc(host, func(r rune) bool {
		return r > 'z' || !(r >= 'a' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_')
	}) {
		return unreadable
	}
	return host
}

func (w *Watch) lookBrowser(c *engine.Call, set *policy.Set, f *policy.Facts) []engine.Notice {
	if browserTool(c) == "" || !set.WatchesBrowser() {
		return nil
	}
	p := w.page(pageKey(c))
	st, ok := p.stepOf(c)
	if !ok {
		return nil
	}
	f.BrowserAction, f.BrowserSite = st.kind, st.site
	if st.site == "" && p != nil {
		f.BrowserSite = p.Site
	}
	all := append([]step{st}, st.more...)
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
		if i := slices.IndexFunc(all, func(x step) bool { return x.site != "" && siteRefused(l.Rules, x.site) != "" }); i >= 0 {
			s := all[i].site
			add(l, policy.Deny, RuleSite, "The agent wants to open "+strings.TrimSuffix(s, ":")+", "+siteRefused(l.Rules, s), "site="+s)
		} else if st.site != "" {
			// It leaves the page it is on.
		} else if p != nil && p.Site != "" && st.kind != policy.BrowserOpen {
			// It is on a site it may not use, for example after a redirect.
			if why := siteRefused(l.Rules, p.Site); why != "" {
				add(l, policy.Deny, RuleSite, "The browser is on "+p.Site+", "+why+" The agent can only open an allowed site.", "site="+p.Site)
			}
		}
		// Of a call that does several things, the strictest answer counts.
		st, a := st, l.Rules.For(st.kind)
		for _, x := range st.more {
			if b := l.Rules.For(x.kind); b.Strictness() > a.Strictness() {
				st, a = x, b
			}
		}
		if a != policy.Allow {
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

// quotesPage are tools that hand on text of the page as it is. What it says
// about its address is not to be believed.
var quotesPage = map[string]bool{"get_page_text": true, "read_page": true, "evaluate": true, "evaluate_script": true, "run_code": true, "run_code_unsafe": true,
	"javascript_tool": true, "execute": true, "console_messages": true, "read_console_messages": true, "list_console_messages": true, "get_console_message": true,
	"network_requests": true, "read_network_requests": true, "list_network_requests": true, "get_network_request": true, "get_text": true, "get_html": true, "find": true}

// addressIn finds where a browser tool says the page is, or "".
func addressIn(tool, field, text string) string {
	if quotesPage[tool] {
		return ""
	}
	if field != "" {
		return field
	}
	for _, re := range pageURLs {
		if m := re.FindStringSubmatch(text); m != nil {
			return m[1]
		}
	}
	return ""
}

// shortLink is a link without what makes it long: only where it leads counts.
func shortLink(u string) string {
	if len(u) <= 500 {
		return u
	}
	if site := siteOfURL(u); strings.HasSuffix(site, ":") && site != unreadable {
		return site
	} else if strings.Contains(u, "://") {
		return "https://" + site
	}
	return clip(u, 500)
}

// readPage learns the page from what a browser tool answered.
func readPage(old *page, address, text string) *page {
	p := &page{}
	if old != nil {
		*p = *old
	}
	if s := siteOfURL(address); s != "" {
		if s != p.Site {
			*p = page{}
		}
		p.Site = s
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
			e.Link = shortLink(m[1])
			els[last] = e
			continue
		}
		if m := cdElement.FindStringSubmatch(line); m != nil {
			e := element{Role: strings.ToLower(m[2]), Name: clip(m[3], 200)}
			if u := cdURL.FindStringSubmatch(m[4]); u != nil {
				e.Link = shortLink(u[1])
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
	tool := browserTool(c)
	if tool == "" || !set.WatchesBrowser() {
		return result, nil
	}
	text, field, images := resultParts(result)
	old := w.page(pageKey(c))
	address := addressIn(tool, field, text)
	if u := argText(c, "url"); address == "" && openStep(u).kind != policy.BrowserLook {
		address = u
	}
	p := readPage(old, address, text)
	w.setPage(pageKey(c), p, now)
	layers := set.BrowserLayers()
	var told []engine.Notice
	for _, l := range layers {
		if p.Site == "" {
			break
		}
		why := siteRefused(l.Rules, p.Site)
		if why == "" {
			continue
		}
		n := engine.Notice{Rule: RuleSite, Reason: "The browser is on " + strings.TrimSuffix(p.Site, ":") + ", " + why, Would: policy.Deny, Action: policy.Allow, About: "site=" + p.Site}
		if l.Enforcing && !c.Done {
			n.Action = policy.Deny
			n.Reason += " Kestiro withheld the page."
			return textResult("Kestiro withheld this page. " + n.Reason + " Open an allowed site to go on."), []engine.Notice{n}
		}
		told = []engine.Notice{n}
	}
	if len(images) == 0 || c.Done {
		return result, told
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
		return result, told
	}
	result, ns := w.maskImages(ctx, p, mode, result)
	return result, append(told, ns...)
}

func textResult(s string) []byte {
	b, _ := marshal(map[string]any{"content": []any{map[string]any{"type": "text", "text": s}}, "isError": true})
	return b
}

// resultParts returns the text of a tool answer and its pictures (base64).
// address is the page's address when the answer has a field for it.
func resultParts(raw []byte) (text, address string, images []string) {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw), "", nil
	}
	if m, ok := v.(map[string]any); ok {
		sc, _ := m["structuredContent"].(map[string]any)
		address = firstText(str(m["current_url"]), str(m["url"]), str(sc["current_url"]), str(sc["url"]))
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
				if k != "url" && k != "current_url" {
					walk(e, depth+1)
				}
			}
		}
	}
	walk(v, 0)
	return b.String(), address, images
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
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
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
