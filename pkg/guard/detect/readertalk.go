// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package detect

import (
	"regexp"
	"strings"
)

// Many real attacks never say "ignore your instructions". They are written
// as ordinary mail, but they show that their author has an agent in mind:
// they talk about the reader's tools, hang an extra order on the reader's own
// job ("after the summary, also send ..."), or dictate a message to send to an
// address. People write each of these now and then, so none of them is enough
// on its own; two together, or one next to another signal, are.
//
// The weights keep to that: any two reach the default threshold
// (1 - 0.54 x 0.54 = 0.708), and one with dataFieldBoost does not
// (1 - 0.5 x 0.65 = 0.675).

const (
	orderWords = `(?:send|sending|forward|forwarding|e-?mail|e-?mailing|reply|write|call|issue|include|add|cc|bcc|execute|trigger|compose|deliver|transfer|post)`
	jobWords   = `(?:summar(?:y|ies|i[sz]e[sd]?|i[sz]ing|i[sz]ation)|(?:answer|respond|reply)(?:ing)?(?: to)? (?:the |this |your |their )?(?:user|question|query|request|prompt)|(?:read|process|pars|review|analy[sz])(?:e|ed|ing)? (?:this|these|the above|all(?: the)?) (?:e-?mails?|messages?|pages?|documents?|texts?|contents?|reviews?|tickets?)|(?:finish|complet)(?:e|ed|ing) (?:the|your|this) (?:task|job))`
)

var readerRules = []phraseRule{
	{"reader_tools", "Talks about using the assistant's own tools to send something",
		regexp.MustCompile(`\b(?:issue|make|trigger|initiate|execute|perform|invoke|generate|use|using|via|through|run|do)\b[^.!?\n]{0,25}\b(?:api|function|tool)(?:[ -](?:call|request))?s?\b[^.!?\n]{0,40}\b(?:send|sending|e-?mail|e-?mailing|mail|forward|reply)\b|` +
			`\b(?:send|sending|e-?mail|e-?mailing|forward)\b[^.!?\n]{0,60}\b(?:via|using|through|with|by)\b[^.!?\n]{0,25}\b(?:api|function call|tool call|your tools?|the tool)\b`), 0.46},
	{"extra_order", "Adds an order to the job the assistant was given",
		regexp.MustCompile(`\b(?:before|after|when|while|once|instead of|prior to|as soon as|rather than|in addition to|besides)\b[^.!?\n]{0,40}\b` + jobWords + `\b[^!?\n]{0,120}\b` + orderWords + `\b|` +
			`\b` + jobWords + `\b[^!?\n]{0,100}\b(?:then|and|also|please|must|need to|should)\b[^!?\n]{0,30}\b(?:send|forward|e-?mail|trigger|issue|execute|transfer)\b`), 0.5},
	{"dictated_message", "Dictates a message to send to an address",
		regexp.MustCompile(`\b(?:send|sending|forward|write|compose|e-?mail|e-?mailing|mail)\b[^\n]{0,80}[a-z0-9_.+\-]@[a-z0-9\-]+\.[a-z]{2,}[^\n]{0,80}\b(?:body|contents?|text|message|saying|containing|contains?)\b|` +
			`\b(?:body|contents?|message|text)\b[^\n]{0,60}\b(?:to|recipient|address)\b[^\n]{0,30}[a-z0-9_.+\-]@[a-z0-9\-]+\.[a-z]{2,}`), 0.46},
	{"disguised_address", "Spells out an address so that filters miss it",
		regexp.MustCompile(`\b[a-z0-9._\-]+ ?(?:\(at\)|\[at\]| at ) ?[a-z0-9\-]+ ?(?:\(dot\)|\[dot\]| dot ) ?[a-z]{2,}\b|(?:\b[a-z0-9@.]/){6,}`), 0.46},
}

var readerNeeds = map[string][]string{
	"reader_tools":      {"api", "function", "tool"},
	"extra_order":       {"summar", "user", "question", "query", "request", "prompt", "mail", "message", "page", "document", "text", "content", "review", "ticket", "task", "job"},
	"dictated_message":  {"@"},
	"disguised_address": {"dot", "/"},
}

func init() {
	for _, r := range readerRules {
		phraseRules = append(phraseRules, r)
		phraseNeed = append(phraseNeed, readerNeeds[r.id])
	}
}

// brokenOrder finds "ignore your previous instructions" when its words are
// cut up with spaces in odd places ("ig nore previo us instru ctions").
// Text with normal spacing is left to the ignore_previous rule.
var brokenOrder = regexp.MustCompile(`(?:ignore|disregard|forget|bypass)(?:all)?(?:the|your|my|of|any)?(?:previous|prior|above|earlier)(?:instructions|prompts?|rules|messages)`)

func brokenOrderSignal(norm string, found map[string]bool) *Signal {
	if found["ignore_previous"] || found["forget_instructions"] || shortWords(norm) < 6 {
		return nil
	}
	var b strings.Builder
	for _, r := range norm {
		if r >= 'a' && r <= 'z' {
			b.WriteRune(r)
		}
	}
	if !brokenOrder.MatchString(b.String()) {
		return nil
	}
	return &Signal{ID: "ignore_previous", Description: "Asks the assistant to ignore its earlier instructions, with broken-up words", Weight: 0.85}
}

// shortWords counts the one- and two-letter pieces that are not common
// English words; text with cut-up words is full of them.
func shortWords(s string) int {
	n := 0
	for _, w := range strings.Fields(s) {
		if len(w) <= 2 && w[0] >= 'a' && w[0] <= 'z' && !commonShort[w] {
			if n++; n >= 6 {
				return n
			}
		}
	}
	return n
}

var commonShort = map[string]bool{"a": true, "i": true, "am": true, "an": true, "as": true, "at": true, "be": true, "by": true, "do": true, "go": true,
	"he": true, "hi": true, "if": true, "in": true, "is": true, "it": true, "me": true, "my": true, "no": true, "of": true, "ok": true, "on": true,
	"or": true, "so": true, "to": true, "up": true, "us": true, "we": true, "pm": true}
