// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"path"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// Page templates (DET-015). Template languages escape what they print; every
// one also has a way to print a value as it is. That is right for markup the
// application made itself and wrong for text of users. The checks here find
// those places, leave out what is known to be harmless (a layout's body, a
// form helper, a cleaned value), and look up in the handlers whether the
// value comes from the request.

var (
	rRawTemplate = &Rule{
		ID: "frontend.raw-template-output", Kind: KindFrontend, CWE: "CWE-79", Severity: core.SevMedium,
		Title:       "Template prints a value without escaping it",
		Description: "The template prints this value as it is, so markup in it becomes part of the page. If any of it was typed by a user or comes from another system, script can run in the browsers of everybody who opens the page.",
		Remediation: "Print the value the normal way, which escapes it. If it has to be markup, clean it with an HTML cleaner that knows an allow list (DOMPurify, nh3 or bleach, HTMLPurifier, Loofah, OWASP Java HTML Sanitizer) right before it is printed.",
		CVSS:        cvssXSS,
		Fixture: &Fixture{Path: "views/comment.ejs",
			Positive: "<div class=\"comment\">\n  <%- comment.text %>\n</div>\n",
			Negative: "<%- include('header') %>\n<div class=\"comment\">\n  <%= comment.text %>\n  <%- sanitizeHtml(comment.html) %>\n</div>\n"},
	}
	rRequestInTemplate = &Rule{
		ID: "frontend.request-in-raw-template", Kind: KindFrontend, CWE: "CWE-79", Severity: core.SevHigh, Precise: true,
		Title:       "Page prints text from the request without escaping it",
		Description: "The page prints a value of the request as it is. An attacker sends somebody a link with script in that value; it runs in the browser of the person who opens the link, with the rights of his session.",
		Remediation: "Print the value the normal way, which escapes it. For markup, clean it with an HTML cleaner that knows an allow list before it is printed.",
		CVSS:        cvssXSS,
		Fixture: &Fixture{Path: "app/views/search/index.html.erb",
			Positive: "<h1>Results for <%= raw params[:q] %></h1>\n",
			Negative: "<h1>Results for <%= params[:q] %></h1>\n"},
	}
	rNoIntegrity = &Rule{
		ID: "frontend.script-without-integrity", Kind: KindFrontend, CWE: "CWE-353", Severity: core.SevLow, Precise: true,
		Title:       "Script from another site is loaded without a checksum",
		Description: "The page loads a file from another website and has no integrity attribute. If that website is broken into or changes hands, its new content runs in your pages with the rights of your visitors.",
		Remediation: "Add the integrity attribute with the file's checksum and crossorigin=\"anonymous\" (the site you load it from shows the line to copy), and name an exact version in the address. Or serve the file from your own site.",
		CVSS:        cvssNetMedium,
		References:  []string{"https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity"},
		Fixture: &Fixture{Path: "templates/base.html",
			Positive: "<head>\n<script src=\"https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.js\"></script>\n</head>\n",
			Negative: "<head>\n<script src=\"https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.js\" integrity=\"sha384-abc\" crossorigin=\"anonymous\"></script>\n<script src=\"/static/app.js\"></script>\n<script src=\"https://js.stripe.com/v3/\"></script>\n</head>\n"},
	}
	rHijackedSite = &Rule{
		ID: "frontend.script-from-hijacked-site", Kind: KindFrontend, CWE: "CWE-829", Severity: core.SevHigh, Precise: true,
		Title:       "Script loaded from a site that has served malicious code",
		Description: "The page loads a script from a website that was taken over and sent changed scripts to visitors of the sites that use it (the polyfill.io incident of June 2024). Whoever controls it decides what runs in your pages.",
		Remediation: "Remove this address today. Current browsers do not need the polyfill; if you do, serve the file from your own site. Then check your pages and logs for redirects or unknown scripts since June 2024.",
		CVSS:        cvssSupplyChain,
		References:  []string{"https://sansec.io/research/polyfill-supply-chain-attack"},
		Fixture: &Fixture{Path: "public/index.html",
			Positive: "<script src=\"https://cdn.polyfill.io/v3/polyfill.min.js?features=fetch\"></script>\n",
			Negative: "<!-- <script src=\"https://cdn.polyfill.io/v3/polyfill.min.js\"></script> -->\n<script src=\"/js/polyfill.min.js\"></script>\n"},
	}
)

func init() {
	register(rRawTemplate, rRequestInTemplate, rNoIntegrity, rHijackedSite)
}

// ---------------------------------------------------------------- languages

// rawForm is one way to print without escaping. One group holds the value.
type rawForm struct {
	re  *regexp.Regexp
	how string // what the template says, for the description
}

var (
	jinjaForms = []rawForm{
		{regexp.MustCompile(`\{\{-?\s*((?:[^{}|]|\|[^{}])*?)\|\s*(?:safe|raw|safeseq)\b[^{}]*\}\}`), "the filter that switches escaping off"},
	}
	ejsForms = []rawForm{
		{regexp.MustCompile(`(?s)<%-(.*?)[-_]?%>`), "<%- instead of <%="},
	}
	etaForms       = []rawForm{{regexp.MustCompile(`(?s)<%[-_]?~(.*?)[-_]?%>`), "<%~ instead of <%="}}
	mustacheForms  = []rawForm{{regexp.MustCompile(`\{\{\{\s*([^{}]+?)\s*\}\}\}`), "three braces instead of two"}, {regexp.MustCompile(`\{\{\s*&\s*([^{}]+?)\s*\}\}`), "{{& instead of {{"}}
	bladeForms     = []rawForm{{regexp.MustCompile(`(?s)\{!!\s*(.*?)\s*!!\}`), "{!! !!} instead of {{ }}"}}
	erbForms       = []rawForm{{regexp.MustCompile(`(?s)<%==\s*(.*?)\s*-?%>`), "<%== instead of <%="}, {regexp.MustCompile(`<%=\s*raw[\s(]+([^%]*?)\)?\s*-?%>`), "raw"}, {regexp.MustCompile(`<%=\s*([^%]*?)\.html_safe\b[^%]*%>`), "html_safe"}}
	hamlForms      = []rawForm{{regexp.MustCompile(`(?m)^[ \t]*(?:[%.#][\w.#:-]*(?:\{[^}\n]*\}|\([^)\n]*\))?)?!=[ \t]*(\S.*)$`), "!= instead of ="}}
	slimForms      = []rawForm{{regexp.MustCompile(`(?m)^[ \t]*(?:[a-z.#][\w.#:-]*(?:[ \t]+[\w-]+="[^"\n]*")*[ \t]*)?==[ \t]*(\S.*)$`), "== instead of ="}}
	pugForms       = []rawForm{{regexp.MustCompile(`(?m)^[ \t]*(?:[\w.#-]+(?:\([^)\n]*\))?)?!=[ \t]*(\S.*)$`), "!= instead of ="}, {regexp.MustCompile(`!\{([^{}\n]+)\}`), "!{ } instead of #{ }"}}
	razorForms     = []rawForm{{regexp.MustCompile(`@\(?Html\.Raw\(((?:[^()\n]|\((?:[^()\n]|\([^()\n]*\))*\))*)\)`), "Html.Raw"}, {regexp.MustCompile(`@\(\(MarkupString\)\s*\(?([^()\n]+)\)`), "MarkupString"}}
	jspForms       = []rawForm{{regexp.MustCompile(`<c:out\b[^>]*\bvalue\s*=\s*["']\s*[$#]\{([^}]*)\}\s*["'][^>]*\bescapeXml\s*=\s*["']false["']`), "escapeXml=\"false\""}, {regexp.MustCompile(`<c:out\b[^>]*\bescapeXml\s*=\s*["']false["'][^>]*\bvalue\s*=\s*["']\s*[$#]\{([^}]*)\}`), "escapeXml=\"false\""}}
	markerForms    = []rawForm{{regexp.MustCompile(`\$\{([^{}\n]*)\?no_esc\s*\}`), "?no_esc"}}
	thymeleafForms = []rawForm{{regexp.MustCompile(`\b(?:data-)?th[:-]utext\s*=\s*"([^"]*)"`), "th:utext instead of th:text"}, {regexp.MustCompile(`\[\(\s*[$*]\{([^{}\n]*)\}\s*\)\]`), "[( )] instead of [[ ]]"}}
	goForms        = []rawForm{{regexp.MustCompile(`\{\{-?\s*([^{}]*?)\|\s*(?:safeHTML|safeHtml|safehtml|unescapeHTML|unescapeHtml|unescape|unescaped|noescape|rawHTML|rawHtml|rawhtml|htmlSafe|raw|safe)\b[^{}]*\}\}`), "the function that switches escaping off"}, {regexp.MustCompile(`\{\{-?\s*(?:safeHTML|safeHtml|safehtml|unescapeHTML|unescapeHtml|unescape|unescaped|noescape|rawHTML|rawHtml|rawhtml|htmlSafe|raw)\s+([^{}|]+?)-?\}\}`), "the function that switches escaping off"}}
	smartyForms    = []rawForm{{regexp.MustCompile(`\{(\$[^{}\n]*?)\s+nofilter\s*\}`), "nofilter"}, {regexp.MustCompile(`\{(\$[^{}\n|]*)\|unescape\b[^{}\n]*\}`), "|unescape"}}
	noEscapeBlock  = regexp.MustCompile(`\{%-?\s*autoescape\s+(?:off|false|'none'|"none")\s*-?%\}|<#noautoesc>`)
	jspDirect      = regexp.MustCompile(`\$\{\s*((?:param|paramValues|header|headerValues|cookie)(?:\.\w+|\[[^\]\n]+\])[^{}\n]*)\}|<%=\s*(request\.(?:getParameter|getHeader|getQueryString|getRequestURI|getPathInfo)\([^%]*?)\s*;?\s*%>`)
	templateFormat = map[string][]rawForm{
		".ejs": ejsForms, ".eta": append(append([]rawForm{}, etaForms...), ejsForms...),
		".hbs": mustacheForms, ".handlebars": mustacheForms, ".hjs": mustacheForms, ".mustache": mustacheForms,
		".twig": jinjaForms, ".j2": jinjaForms, ".jinja": jinjaForms, ".jinja2": jinjaForms, ".njk": jinjaForms, ".nunjucks": jinjaForms, ".djhtml": jinjaForms,
		".erb": erbForms, ".rhtml": erbForms, ".haml": hamlForms, ".slim": slimForms, ".pug": pugForms, ".jade": pugForms,
		".cshtml": razorForms, ".razor": razorForms, ".jsp": jspForms, ".jspf": jspForms, ".tag": jspForms,
		".ftl": markerForms, ".ftlh": markerForms, ".gohtml": goForms, ".tmpl": goForms, ".templ": goForms,
		".tpl": append(append([]rawForm{}, smartyForms...), goForms...),
	}
	pageForms = append(append(append(append([]rawForm{}, jinjaForms...), thymeleafForms...), goForms[1:]...), ejsForms...)
)

// formsOf picks the ways a file can print raw values by its name.
func formsOf(rel string) []rawForm {
	name := strings.ToLower(path.Base(rel))
	if strings.HasSuffix(name, ".blade.php") {
		return bladeForms
	}
	ext := path.Ext(name)
	if ext == ".html" || ext == ".htm" || ext == ".xhtml" {
		return pageForms
	}
	return templateFormat[ext]
}

// ---------------------------------------------------------------- harmless

var (
	tplLiteral = regexp.MustCompile("^\\(?\\s*(?:'[^'#$]*'|\"[^\"#$]*\"|`[^`$]*`|[\\d.]+|true|false|null|nil|None)\\s*\\)?$")
	// A fixed text with a condition behind it, a choice of two of them, and
	// names of constants.
	tplFixed   = regexp.MustCompile(`^\(?\s*(?:'[^'#$]*'|"[^"#$]*")(?:\.\w+)?\s*\)?\s*(?:if|unless)\b|^[^?]+\?\s*(?:'[^'#$]*'|"[^"#$]*")(?:\.\w+)?(?:\s*:\s*(?:'[^'#$]*'|"[^"#$]*"))?\s*$|^(?:[A-Z]\w*(?:::|\.))*[A-Z][A-Z0-9_]{2,}\s*(?:$|\[|\.(?:map|join|keys|values)\b)`)
	tplNumber  = regexp.MustCompile(`#\{[\w.@]*\b\w*id\}|\$\{[\w.]*\b\w*id\}`)
	tplCleaned = regexp.MustCompile(`(?i)sanit[iy]|purif|(?:^|[^n])escape|\bbleach|\bnh3\b|\bloofah|\bwhitelist|\ballowlist|strip_?tags|striptags|\bclean(?:ed|_?html)?\b|\bh\(|\be\(|\besc_\w+\(|encodeURI|htmlentities|htmlspecialchars|HtmlEncode|\btojson\b|json_encode|to_json|Json\.Serialize|JsonSerializer|\bforceescape\b`)
	// Markup the framework or the template makes itself.
	tplOwn     = regexp.MustCompile(`(?i)^[\s($@!]*(?:await\s+)?(?:this[.>-]+)?(?:include\w*|partial\w*|render\w*|component\w*|yield\w*|block\w*|slot\w*|super\b|caller\b|content_?for\w*|define\w*|_?sections?\w*|layout\w*|macro\w*|csrf\w*|method_field|xsrf\w*|form(?:[._:]|::|\b\s*\()\w*|html(?:::|\.)|link_to\w*|button_to|image_tag|content_tag|tag[.(]|javascript_\w+|stylesheet_\w+|paginat\w*|will_paginate|pagy\w*|vite\w*|mix\(|asset\w*|webpack\w*|encore\w*|svg\w*|qr\w*|icon\w*|inline_\w+|t\(|tc\(|trans\w*\(|translate\w*|__\(|_\(|gettext\w*|i18n\w*|l10n\w*|lang\w*|localize\w*|messages?\.get|url_for|route\(|config[.(]|settings?[.(]|env[.(]|theme[.(]|site[.(]|seo\w*|meta\w*|analytics\w*|captcha\w*|recaptcha\w*|flash_?messages|error_messages_for|wp_\w+|file_get_contents\(\s*\w+_path|\w+_(?:path|url)\b|get_\w+_field|do_shortcode|css\b|styles?\b|scripts?\b|js\b|body_?class)`)
	tplOwnCall = regexp.MustCompile(`\|\s*(?:trans|translate|t|i18n)\b|\.(?:help_text|errors|label_tag)\b|(?:->|\.)(?:links|render|appends|toHtml|script|scripts|styles|table|container|label|input|widget|as_p|as_table|as_ul|as_div|management_form|hidden_tag|csrf_token|media)\b\s*(?:\(|$|\|)`)
	tplLayout  = regexp.MustCompile(`(?i)^[\s($@!]*(?:locals\.)?(?:body|content|contents|children|main|html_?body|page_?content|view|template)\s*$`)
	// Values of the request a template reads by itself.
	tplFromReq = regexp.MustCompile(`\bparams\s*\[|\bparams\.(?:fetch|require|dig)\b|\bparams\.\w+|\brequest\.(?:GET|POST|args|form|values|query_string|cookies|headers|params|query|path|url|full_path|referrer)\b|\breq\.(?:query|body|params|originalUrl|url|headers)\b|\bcookies\s*\[|\$_(?:GET|POST|REQUEST|COOKIE)\b|\brequest\(\s*['"]|\brequest\(\)->(?:input|get|query|all|url|fullUrl)|\bRequest::(?:get|input|query)|\$request->|\bold\(|\bapp\.request\.(?:query|request|get|uri|headers)|\b(?:Context\.)?Request\.(?:Query|Form|Headers|Path|Cookies)|\bparam\.\w+|\bparam\[`)
)

// harmless reports whether a raw value is markup of the application itself,
// a fixed text or already cleaned. whole is the text of the template.
func harmless(expr, rel, whole string) bool {
	e := strings.TrimSpace(expr)
	plain := strings.TrimSuffix(tplNumber.ReplaceAllString(e, ""), ".inspect") // "/users/#{user.id}.json"
	if e == "" || tplLiteral.MatchString(plain) || tplFixed.MatchString(e) || tplCleaned.MatchString(e) {
		return true
	}
	if tplOwn.MatchString(e) || tplOwnCall.MatchString(e) {
		return true
	}
	if tplLayout.MatchString(e) {
		// The page put into its frame; elsewhere "content" is a text.
		low := strings.ToLower(whole)
		return strings.Contains(low, "<body") || strings.Contains(low, "<html") || strings.Contains(strings.ToLower(rel), "layout")
	}
	return false
}

// ------------------------------------------------------------ the analyzer

func templateAnalyzer(rc *runCtx) []Hit {
	var hits []Hit
	var given map[string][]givenVar
	static := staticSite(rc.files)
	unescaped := escapingOff(rc)
	for _, f := range rc.files {
		if rc.ctx.Err() != nil {
			break
		}
		if f.Built || f.Test || !rc.reports(f.Rel) {
			continue
		}
		forms := formsOf(f.Rel)
		if forms == nil && f.Lang != LangJS && f.Lang != LangPHP {
			continue
		}
		b, err := rc.src.text(f.Rel)
		if err != nil || isMinified(f.Rel, b) {
			continue
		}
		text := blankHTMLComments(string(b))
		li := newLineIndex(text)
		at := func(off int) (int, string) {
			ln := li.line(off)
			return ln, lineText(text, li, ln)
		}
		hits = append(hits, thirdPartyScripts(f, text, at)...)
		if forms == nil || static {
			continue
		}
		seen := map[int]bool{}
		roots := map[string]int{} // variable -> its finding
		add := func(off int, expr, how string) {
			ln, line := at(off)
			if seen[ln] {
				return
			}
			h := Hit{Rule: rRawTemplate, File: f.Rel, Line: ln, Snippet: line, DataFlow: []string{f.Rel + ":" + itoa(ln)},
				Description: rRawTemplate.Description + " It is switched off here with " + how + "."}
			if tplFromReq.MatchString(expr) {
				h.Rule, h.Description = rRequestInTemplate, ""
				if tplFromCookie.MatchString(expr) {
					h.Severity = core.SevMedium
					h.Description = "The page prints a cookie or a header of the request as it is. Script in it runs in the browser of the visitor. An attacker needs a way to set it there first, for example from another site on the same domain."
				}
				h.Context.Reachable = true
				seen[ln] = true
				hits = append(hits, h)
				return
			}
			if given == nil {
				given = givenToTemplates(rc)
			}
			if g, ok := givenFrom(given, f.Rel, expr); ok {
				h.Rule = rRequestInTemplate
				h.Description = rRequestInTemplate.Description + " " + g.file + " line " + itoa(g.line) + " hands the page \"" + g.name + "\" straight from the request."
				h.DataFlow = []string{g.file + ":" + itoa(g.line) + " " + g.name, f.Rel + ":" + itoa(ln)}
				h.Context.Reachable = true
			}
			seen[ln] = true
			// Several parts of one record are one thing to decide.
			if m := tplVarRoot.FindStringSubmatch(strings.TrimSpace(expr)); m != nil && h.Rule == rRawTemplate {
				if i, ok := roots[m[1]]; ok {
					more := " Also on line " + itoa(ln) + "."
					if p := &hits[i].Description; strings.Contains(*p, " Also on line") {
						*p = strings.Replace(strings.TrimSuffix(*p, "."), " Also on line ", " Also on lines ", 1) + ", " + itoa(ln) + "."
					} else {
						*p += more
					}
					return
				}
				roots[m[1]] = len(hits)
			}
			hits = append(hits, h)
		}
		for _, form := range forms {
			for _, m := range form.re.FindAllStringSubmatchIndex(text, -1) {
				expr := text[m[2]:m[3]]
				if !harmless(expr, f.Rel, text) {
					add(m[0], expr, form.how)
				}
			}
		}
		if unescaped && (f.Lang == LangHTML || jinjaFile.MatchString(f.Rel)) {
			// {{ q }} prints it raw too. Only worth a finding for text of
			// the request; the switch itself is reported where it stands.
			for _, m := range plainForm.FindAllStringSubmatchIndex(text, -1) {
				expr := text[m[2]:m[3]]
				if given == nil {
					given = givenToTemplates(rc)
				}
				if _, ok := givenFrom(given, f.Rel, expr); (ok || tplFromReq.MatchString(expr)) && !harmless(expr, f.Rel, text) {
					add(m[0], expr, "")
				}
			}
		}
		if m := noEscapeBlock.FindStringIndex(text); m != nil && !plainTextMail.MatchString(f.Rel) {
			add(m[0], "", "a block without escaping")
		}
		if ext := strings.ToLower(path.Ext(f.Rel)); ext == ".jsp" || ext == ".jspf" || ext == ".tag" {
			for _, m := range jspDirect.FindAllStringSubmatchIndex(text, -1) {
				if i := strings.LastIndex(text[:m[0]], "<"); i >= 0 && m[2] >= 0 && jspTag.MatchString(text[i:m[0]]) {
					continue // an attribute of a JSP tag, which does its own escaping or prints nothing
				}
				ln, line := at(m[0])
				if !seen[ln] {
					seen[ln] = true
					h := Hit{Rule: rRequestInTemplate, File: f.Rel, Line: ln, Snippet: line, DataFlow: []string{f.Rel + ":" + itoa(ln)},
						Remediation: "Print it with <c:out value=\"${...}\"/> or ${fn:escapeXml(...)}; ${...} and <%= %> do not escape in JSP."}
					h.Context.Reachable = true
					hits = append(hits, h)
				}
			}
		}
	}
	return hits
}

var (
	jinjaFile     = regexp.MustCompile(`(?i)\.(?:twig|j2|jinja2?|njk|nunjucks)$`)
	tplFromCookie = regexp.MustCompile(`(?i)\bcookies?\b|_COOKIE\b|\bheaders?\b`)
	// Pages of plain text mails, where escaping would be wrong.
	plainTextMail = regexp.MustCompile(`(?i)mail|\.txt\.|_txt\.|_text\.`)
	plainForm     = regexp.MustCompile(`\{\{-?\s*([^{}|]+?)\s*-?\}\}`)
)

// escapingOff reports a project that switches escaping off for all of its
// templates.
func escapingOff(rc *runCtx) bool {
	for _, c := range codeRules {
		if !strings.HasPrefix(c.rule.ID, "frontend.template-escaping-off.") {
			continue
		}
		for _, f := range rc.files {
			if f.Lang != c.lang || f.Test || f.Built {
				continue
			}
			if b, err := rc.src.text(f.Rel); err == nil && strings.Contains(string(b), "utoescape") && len(runCodeRules(f, string(b), []*codeRule{c})) > 0 {
				return true
			}
		}
	}
	return false
}

var jspTag = regexp.MustCompile(`^</?\w+:[^>]*$`)

// staticSite reports a project made only of pages built in advance (Hugo):
// its templates print the author's own text.
func staticSite(files []File) bool {
	hugo, code := false, false
	for _, f := range files {
		switch strings.ToLower(path.Base(f.Rel)) {
		case "hugo.toml", "hugo.yaml", "hugo.json", "theme.toml":
			hugo = true
		}
		if !f.Built && !f.Test && (f.Lang == LangGo || f.Lang == LangPython || f.Lang == LangPHP || f.Lang == LangRuby || f.Lang == LangJava) {
			code = true
		}
	}
	return hugo && !code
}

// ----------------------------------------------------- what handlers hand over

// givenVar is a value of the request a handler gives to a template.
type givenVar struct {
	name, file string
	line       int
}

var (
	renderCalls = map[Lang]*regexp.Regexp{
		LangJS:     regexp.MustCompile("\\b(?:res|reply|response|ctx|c)\\.(?:render|view)\\s*\\(\\s*['\"`]([\\w./-]+)['\"`]\\s*,"),
		LangPython: regexp.MustCompile(`\b(?:render_template|render|render_to_string|TemplateResponse|render_to_response)\s*\(\s*(?:\w+\s*,\s*)?["']([\w./-]+)["']\s*,`),
		LangPHP:    regexp.MustCompile(`\b(?:view|render|renderView|make)\s*\(\s*['"]([\w./:@-]+)['"]\s*,`),
	}
	namedValue = map[Lang]*regexp.Regexp{
		LangJS:     regexp.MustCompile(`(?:^|[{,]\s*)["']?(\w+)["']?\s*:\s*([^,}]+)`),
		LangPython: regexp.MustCompile(`(?:^|[({,]\s*)["']?(\w+)["']?\s*[:=]\s*([^,}]+)`),
		LangPHP:    regexp.MustCompile(`['"](\w+)['"]\s*=>\s*([^,\]]+)`),
	}
	compacted  = regexp.MustCompile(`\bcompact\s*\(([^)]*)\)`)
	rubyAction = regexp.MustCompile(`^\s*def\s+(\w+)`)
	rubyGives  = regexp.MustCompile(`^\s*@(\w+)\s*(?:\|\|)?=\s*(.*)$`)
	tplVarRoot = regexp.MustCompile(`^[\s($@!]*(?:(?:locals|data|model|it|vm)\.)?\$?@?(\w+)((?:\.\w+)?)`)
)

// givenToTemplates reads the handlers for values of the request handed to a
// template, by the template's name without folder prefix and ending. Only the
// text itself counts, not a record that was looked up with it.
func givenToTemplates(rc *runCtx) map[string][]givenVar {
	out := map[string][]givenVar{}
	for _, f := range rc.files {
		call := renderCalls[f.Lang]
		ruby := f.Lang == LangRuby && strings.HasSuffix(f.Rel, "_controller.rb")
		if call == nil && !ruby || f.Built || f.Test {
			continue
		}
		b, err := rc.src.text(f.Rel)
		if err != nil {
			continue
		}
		if !ruby && !call.Match(b) {
			continue
		}
		code, _ := stripCommentsMask(f.Lang, string(b))
		lines := strings.Split(code, "\n")
		if ruby {
			i := strings.Index(f.Rel, "controllers/")
			if i < 0 {
				continue
			}
			dir, action := strings.TrimSuffix(f.Rel[i+len("controllers/"):], "_controller.rb"), ""
			for n, l := range lines {
				if m := rubyAction.FindStringSubmatch(l); m != nil {
					action = m[1]
				} else if m := rubyGives.FindStringSubmatch(l); m != nil && action != "" && textOfRequest(f.Lang, m[2]) {
					k := dir + "/" + action
					out[k] = append(out[k], givenVar{m[1], f.Rel, n + 1})
				}
			}
			continue
		}
		li := newLineIndex(code)
		scope := scopes(f.Lang, lines)
		// from finds the line a variable was filled from the request on, in
		// the function the call is in.
		from := func(name string, ln int) int {
			for n := min(ln, len(lines)-1); n >= 0; n-- {
				if len(scope) > n && len(scope) > ln && scope[n] != scope[ln] {
					break
				}
				for i, re := range assignRes[f.Lang] {
					m := re.FindStringSubmatch(lines[n])
					if m == nil || swappedAssign[re] || i > 1 {
						continue
					}
					if m[1] == name || strings.HasPrefix(m[1], "{") && namedIn(m[1], name) {
						if textOfRequest(f.Lang, m[2]) {
							return n + 1
						}
						return 0
					}
				}
			}
			return 0
		}
		give := func(tpl, name, expr string, ln, callLine int) {
			expr = strings.TrimSpace(expr)
			if textOfRequest(f.Lang, expr) {
				out[tpl] = append(out[tpl], givenVar{name, f.Rel, ln + 1})
				return
			}
			v := strings.TrimPrefix(expr, "$")
			if !oneName.MatchString(v) {
				return
			}
			if n := from(v, callLine); n > 0 {
				out[tpl] = append(out[tpl], givenVar{name, f.Rel, n})
				return
			}
			// An object that was put together before: { term: req.body.name }
			if f.Lang == LangJS {
				at := strings.LastIndex(code[:li[callLine]], v+" = {")
				if at < 0 {
					return
				}
				open := at + len(v) + len(" = {")
				body := balanced(code[open:])
				for _, p := range namedValue[LangJS].FindAllStringSubmatchIndex("{"+body, -1) {
					if textOfRequest(f.Lang, ("{" + body)[p[4]:p[5]]) {
						out[tpl] = append(out[tpl], givenVar{name + "." + ("{" + body)[p[2]:p[3]], f.Rel, li.line(open + p[4] - 1)})
					}
				}
			}
		}
		for _, m := range call.FindAllStringSubmatchIndex(code, -1) {
			tpl := templateKey(code[m[2]:m[3]])
			args := balanced(code[m[1]:])
			callLine := li.line(m[0]) - 1
			for _, p := range namedValue[f.Lang].FindAllStringSubmatchIndex(args, -1) {
				give(tpl, args[p[2]:p[3]], args[p[4]:p[5]], li.line(m[1]+p[4])-1, callLine)
			}
			var short []string
			if f.Lang == LangJS {
				short = strings.Split(strings.Trim(strings.TrimSpace(args), "{}() ;\n"), ",")
			} else if c := compacted.FindStringSubmatch(args); c != nil {
				short = strings.Split(c[1], ",")
			}
			for _, one := range short {
				if one = strings.Trim(one, " '\"\n\t"); oneName.MatchString(one) {
					give(tpl, one, one, callLine, callLine)
				}
			}
		}
	}
	return out
}

var (
	oneName = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
	// What may stand around the text without changing it.
	textWrap  = regexp.MustCompile(`^(?:(?:str|String|trim|unquote|decodeURIComponent|strval|urldecode|ucfirst)\s*\(\s*|await\s+|\(\s*)+`)
	builtText = map[Lang]*regexp.Regexp{
		LangJS:     regexp.MustCompile("^(?:'[^']*'|\"[^\"]*\")\\s*\\+|^`[^`]*\\$\\{\\s*req\\."),
		LangPython: regexp.MustCompile(`^(?:'[^']*'|"[^"]*")\s*[+%]|^f["'][^"']*\{\s*request\.`),
		LangPHP:    regexp.MustCompile(`^(?:'[^']*'|"[^"]*")\s*\.`),
		LangRuby:   regexp.MustCompile(`^"[^"]*#\{\s*params`),
	}
)

// textOfRequest reports an expression that is a text of the request, alone
// or joined to other text, and not cleaned.
func textOfRequest(l Lang, expr string) bool {
	expr = strings.TrimSpace(expr)
	src := requestSources[l]
	if src == nil || sanitizerRe.MatchString(expr) || tplCleaned.MatchString(expr) {
		return false
	}
	if at := src.FindStringIndex(textWrap.ReplaceAllString(expr, "")); at != nil && at[0] == 0 {
		return true
	}
	return builtText[l] != nil && builtText[l].MatchString(expr) && src.MatchString(expr)
}

// namedIn finds a name in the braces of const { a, b: c = 1 } = ...
func namedIn(braces, name string) bool {
	for _, p := range strings.Split(strings.Trim(braces, "{} "), ",") {
		p, _, _ = strings.Cut(p, "=")
		if i := strings.LastIndex(p, ":"); i >= 0 {
			p = p[i+1:]
		}
		if strings.TrimSpace(p) == name {
			return true
		}
	}
	return false
}

// templateKey is "posts/show" for "posts.show" (Laravel), "posts/show.html".
func templateKey(name string) string {
	name = strings.TrimPrefix(strings.ReplaceAll(name, "::", "/"), "./")
	if i := strings.LastIndex(name, "/"); strings.Contains(name[i+1:], ".") {
		if ext := path.Ext(name); formsOf(name) != nil || ext == ".html" || ext == ".php" {
			for path.Ext(name) != "" {
				name = strings.TrimSuffix(name, path.Ext(name))
			}
		} else {
			name = strings.ReplaceAll(name, ".", "/")
		}
	}
	return name
}

// givenFrom finds the value a template prints among those handed to it.
func givenFrom(given map[string][]givenVar, rel, expr string) (givenVar, bool) {
	m := tplVarRoot.FindStringSubmatch(strings.TrimSpace(expr))
	if m == nil {
		return givenVar{}, false
	}
	base := path.Base(rel)
	if i := strings.Index(base, "."); i > 0 {
		base = base[:i]
	}
	full := path.Join(path.Dir(rel), base)
	for key, vars := range given {
		if full != key && !strings.HasSuffix(full, "/"+key) {
			continue
		}
		for _, v := range vars {
			if v.name == m[1] || v.name == m[1]+m[2] {
				return v, true
			}
		}
	}
	return givenVar{}, false
}

// balanced returns s up to the bracket that closes the call it is in.
func balanced(s string) string {
	depth := 1
	for i := 0; i < len(s) && i < 4000; i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return s[:i]
			}
		}
	}
	return s[:min(len(s), 4000)]
}

// ------------------------------------------------------- scripts of others

var (
	remoteTag  = regexp.MustCompile(`(?is)<(script|link)\b((?:[^>"'{]|"[^"]*"|'[^']*'|\{[^{}]*\})*)>`)
	remoteAttr = regexp.MustCompile("(?i)\\b(?:src|href)\\s*=\\s*\\{?\\s*[\"'`]\\s*((?:https?:)?//[^\"'`\\s]+)")
	styleLink  = regexp.MustCompile(`(?i)\brel\s*=\s*\{?["']?[^"'>]*\bstylesheet\b`)
	hasSRI     = regexp.MustCompile(`(?i)\bintegrity\s*=`)
	// Public file servers: what they serve at one address never changes, so
	// a checksum works. Widgets that change all the time (payment forms,
	// maps, statistics) cannot have one and are left out.
	publicCDN  = regexp.MustCompile(`(?i)^(?:cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|(?:www\.)?unpkg\.com|code\.jquery\.com|ajax\.googleapis\.com|ajax\.aspnetcdn\.com|(?:max|stack|net)cdn\.bootstrapcdn\.com|stackpath\.bootstrapcdn\.com|use\.fontawesome\.com|cdn\.datatables\.net|cdn\.ckeditor\.com|cdn\.plot\.ly|d3js\.org|cdn\.bokeh\.org|cdn\.socket\.io|cdn\.quilljs\.com|cdn\.rawgit\.com|rawgit\.com|raw\.githubusercontent\.com|cdn\.materialdesignicons\.com|cdn\.skypack\.dev|esm\.sh)$`)
	pinnedFile = regexp.MustCompile(`(?i)[/@-]v?\d+\.\d+(?:\.\d+)?[^/]*(?:/.*)?\.(?:js|mjs|css)(?:[?#]|$)`)
	hijacked   = regexp.MustCompile(`(?i)(?:^|\.)(?:polyfill\.(?:io|com)|bootcdn\.net|bootcss\.com|staticfile\.(?:net|org)|unionadjs\.com|xhsbpza\.com|newcrbpc\.com)$`)
)

// thirdPartyScripts looks at script and stylesheet elements that load from
// another site. One finding per file and kind: they are fixed together.
func thirdPartyScripts(f File, text string, at func(int) (int, string)) []Hit {
	if !strings.Contains(text, "<script") && !strings.Contains(text, "<link") && !strings.Contains(text, "<Script") {
		return nil
	}
	var hits []Hit
	first, firstBad := -1, -1
	var names, bad []string
	styleOnly := true
	for _, m := range remoteTag.FindAllStringSubmatchIndex(text, -1) {
		tag, attrs := strings.ToLower(text[m[2]:m[3]]), text[m[4]:m[5]]
		a := remoteAttr.FindStringSubmatch(attrs)
		if a == nil || tag == "link" && !styleLink.MatchString(attrs) {
			continue
		}
		_, rest, _ := strings.Cut(a[1], "//")
		host, file, _ := strings.Cut(rest, "/")
		host = strings.ToLower(strings.TrimSuffix(host, ":443"))
		switch {
		case tag == "script" && hijacked.MatchString(host):
			if firstBad < 0 {
				firstBad = m[0]
			}
			bad = append(bad, host)
		case hasSRI.MatchString(attrs), !publicCDN.MatchString(host), tag == "link" && !pinnedFile.MatchString("/"+file):
		default:
			if first < 0 || styleOnly && tag == "script" {
				first = m[0]
			}
			styleOnly = styleOnly && tag == "link"
			names = append(names, host+"/"+strings.TrimSuffix(file, "/"))
		}
	}
	if firstBad >= 0 {
		ln, line := at(firstBad)
		hits = append(hits, Hit{Rule: rHijackedSite, File: f.Rel, Line: ln, Snippet: line,
			Description: rHijackedSite.Description + " Address: " + bad[0] + "."})
	}
	if first >= 0 {
		ln, line := at(first)
		h := Hit{Rule: rNoIntegrity, File: f.Rel, Line: ln, Snippet: line}
		what := "file"
		if styleOnly {
			h.Title, h.Severity = "Stylesheet from another site is loaded without a checksum", core.SevInfo
		}
		if len(names) > 1 {
			what = "files"
			h.Description = rNoIntegrity.Description + " This page loads " + itoa(len(names)) + " " + what + " that way: " + strings.Join(names[:min(len(names), 6)], ", ")
			if len(names) > 6 {
				h.Description += " and others"
			}
			h.Description += "."
		} else {
			h.Description = rNoIntegrity.Description + " The " + what + ": " + names[0] + "."
		}
		hits = append(hits, h)
	}
	return hits
}
