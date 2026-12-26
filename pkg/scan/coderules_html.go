// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"
	"strings"
)

// HTML pages: the script written into a page is checked with the browser rules
// for JavaScript, and a content policy in a meta element like any other.

var (
	scriptBlock = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	scriptData  = regexp.MustCompile(`(?i)\btype\s*=\s*["']?(?:application/(?:json|ld\+json)|text/(?:template|x-template|x-handlebars\S*|html|x-jquery-tmpl)|importmap|speculationrules)`)
)

func init() {
	addCode(
		catCSP.on(LangHTML,
			"<!doctype html>\n<head>\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'self' 'unsafe-inline'\">\n</head>\n",
			"<!doctype html>\n<head>\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'\">\n</head>\n",
			s(`(?i)["';\s](?:script-src|default-src)\b[^;"]*(?:'unsafe-(?:inline|eval)'|\s\*(?:[\s;"]|$))`)).withNot(`(?i)'(?:nonce-|strict-dynamic|sha(?:256|384|512)-)`).quoted().at("public/index.html"),
	)
}

// htmlScripts keeps the scripts of a page where they are and blanks the rest,
// so that line numbers stay right. It returns "" for a page without scripts.
func htmlScripts(page string) string {
	page = blankHTMLComments(page)
	blocks := scriptBlock.FindAllStringSubmatchIndex(page, -1)
	out := []byte(page)
	at, any := 0, false
	blank := func(to int) {
		for ; at < to; at++ {
			if out[at] != '\n' && out[at] != '\r' {
				out[at] = ' '
			}
		}
	}
	for _, b := range blocks {
		if scriptData.MatchString(page[b[2]:b[3]]) || strings.TrimSpace(page[b[4]:b[5]]) == "" {
			continue
		}
		blank(b[4])
		at, any = b[5], true
	}
	if !any {
		return ""
	}
	blank(len(out))
	return string(out)
}

// htmlHits runs the browser rules over the scripts of a page.
func htmlHits(f File, page string, js []*codeRule) []Hit {
	code := htmlScripts(page)
	if code == "" {
		return nil
	}
	var rules []*codeRule
	for _, r := range js {
		if r.rule.Kind == KindFrontend {
			rules = append(rules, r)
		}
	}
	f.Lang = LangJS
	return runCodeRules(f, code, rules)
}
