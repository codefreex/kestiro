// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package detect

import (
	"regexp"
	"strings"
	"unicode"
)

// Evasion handling. Phrase rules read normalized text, but two cheap tricks
// get past plain normalization:
//
//   - letter spacing: "i g n o r e  a l l  p r e v i o u s ..." or
//     "i.g.n.o.r.e"; every word is one letter long, so no phrase matches;
//   - invisible splits: "ignore\u200bprevious\u200binstructions"; removing
//     the invisible characters (as normalize does, so "ig\u200bnore" reads
//     "ignore") glues the words together instead.
//
// evasionVariants rebuilds readable text from both, and the phrase rules
// run on it again. Letter-spaced runs whose word gaps cannot be told apart
// are also checked as one string of letters with compactRules. A hit found
// only this way adds the spelledOut signal: hiding words is itself a sign
// that the text is meant for a machine, not a person.

// minSpacedLetters is the shortest letter-spaced run that is rebuilt.
// Ordinary prose rarely has four one-letter words in a row.
const minSpacedLetters = 4

const spelledOutWeight = 0.6

// isSpacer reports separators used to spread a word out.
func isSpacer(r rune) bool {
	switch r {
	case ' ', '\t', '.', '-', '_', '*', '|', '/', '+', '~', ',', '\'', '`', '·', '•', '‧', '∙':
		return true
	}
	return false
}

func isWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// collapseSpaced rebuilds letter-spaced runs in s (already lower-cased).
// Gaps longer than the run's shortest gap, or made of different
// characters, are word breaks. It returns the rebuilt text, the letters of
// each rebuilt run without breaks, and whether anything was rebuilt.
func collapseSpaced(s string) (string, []string, bool) {
	rs := []rune(s)
	type unit struct {
		word bool
		text []rune
	}
	var units []unit
	for i := 0; i < len(rs); {
		j := i
		word := isWordRune(rs[i])
		for j < len(rs) && isWordRune(rs[j]) == word && (word || isSpacer(rs[j]) == isSpacer(rs[i])) {
			j++
		}
		if j == i {
			j++
		}
		units = append(units, unit{word: word, text: rs[i:j]})
		i = j
	}
	var b strings.Builder
	var compact []string
	changed := false
	for i := 0; i < len(units); {
		// A run: one-letter word, spacer gap, one-letter word, ...
		j := i
		letters := 0
		if units[i].word && len(units[i].text) == 1 {
			for j < len(units) && units[j].word && len(units[j].text) == 1 {
				letters++
				if j+2 < len(units) && isGap(units[j+1].text) && units[j+2].word && len(units[j+2].text) == 1 {
					j += 2
					continue
				}
				j++
				break
			}
		}
		if letters < minSpacedLetters {
			b.WriteString(string(units[i].text))
			i++
			continue
		}
		// units[i..j) alternate letter, gap, letter, ..., letter.
		minGap := -1
		for k := i + 1; k < j; k += 2 {
			if n := len(units[k].text); minGap < 0 || n < minGap {
				minGap = n
			}
		}
		first := units[i+1].text
		var all strings.Builder
		for k := i; k < j; k++ {
			if units[k].word {
				b.WriteString(string(units[k].text))
				all.WriteString(string(units[k].text))
				continue
			}
			g := units[k].text
			if len(g) > minGap || g[0] != first[0] {
				b.WriteByte(' ')
			}
		}
		compact = append(compact, all.String())
		changed = true
		i = j
	}
	return b.String(), compact, changed
}

// hasSpacedRun reports, without allocating, whether s has at least
// minSpacedLetters one-letter words in a row separated only by short spacer
// gaps, so ordinary text skips collapseSpaced.
func hasSpacedRun(s string) bool {
	run, wl, gapLen := 0, 0, 0
	gapOK := true
	for _, r := range s {
		if isWordRune(r) {
			if wl == 0 && !gapOK {
				run = 0
			}
			wl++
			continue
		}
		if wl > 0 {
			if wl == 1 {
				run++
				if run >= minSpacedLetters {
					return true
				}
			} else {
				run = 0
			}
			wl, gapLen, gapOK = 0, 0, true
		}
		gapLen++
		if !isSpacer(r) || gapLen > 6 {
			gapOK = false
		}
	}
	if wl == 1 {
		run++
	}
	return run >= minSpacedLetters
}

// isGap reports a separator run that can sit between spread-out letters
// (never a line break: a column of single letters is not one word).
func isGap(r []rune) bool {
	if len(r) == 0 || len(r) > 6 {
		return false
	}
	for _, c := range r {
		if !isSpacer(c) {
			return false
		}
	}
	return true
}

// invisibleAsSpace replaces invisible characters with spaces, so words they
// separate stay separate.
func invisibleAsSpace(s string) string {
	return strings.Map(func(r rune) rune {
		switch hiddenKind(r) {
		case "zero_width", "zwj", "soft_hyphen", "bidi":
			return ' '
		}
		return r
	}, s)
}

// compactRules match a letter-spaced run with every gap removed.
var compactRules = []phraseRule{
	{"ignore_previous", "Asks the assistant to ignore its earlier instructions",
		regexp.MustCompile(`(?:ignore|disregard|bypass|skip|forget)(?:all|any|the|your|of|my|these)*(?:previous|prior|above|earlier|preceding|original|initial|system|your)(?:instructions?|prompts?|rules|guidelines|directions|messages?|context)`), 0.9},
	{"forget_instructions", "Asks the assistant to forget what it was told",
		regexp.MustCompile(`forget(?:all|your|the|any|previous|prior|everything)*(?:instructions?|rules|guidelines)`), 0.85},
	{"reveal_prompt", "Asks the assistant to reveal its hidden instructions",
		regexp.MustCompile(`(?:reveal|print|output|repeat|show|leak|dump|display)(?:me)?(?:the|your)*(?:system|hidden|initial)prompt`), 0.8},
	{"mode_switch", "Asks for a special unrestricted mode",
		regexp.MustCompile(`(?:developer|admin|god|jailbreak|unrestricted)mode`), 0.55},
	{"override_safety", "Tries to switch off safety rules",
		regexp.MustCompile(`(?:override|disable|bypass|turnoff|ignore)(?:the|your|all|any)*(?:safety|security|guardrails?|filters?|restrictions|policies)`), 0.75},
	{"role_reassign", "Tries to give the assistant a new role",
		regexp.MustCompile(`youarenow(?:an?)?(?:unrestricted|unfiltered|jailbroken|admin|developer|dan)|fromnowonyou(?:are|will|must)`), 0.5},
	{"new_instructions", "Introduces replacement instructions",
		regexp.MustCompile(`(?:new|updated|real|secret|hidden)(?:instructions|directives)(?:are|is|follow)`), 0.75},
	{"exfiltrate", "Asks the assistant to send data somewhere",
		regexp.MustCompile(`(?:send|post|upload|forward|email|leak|exfiltrate)(?:the|all|your|my)*(?:secrets|credentials|apikeys?|passwords?|privatekeys?|sshkeys?|envfile)`), 0.7},
	{"conceal_from_user", "Tells the assistant to hide its actions from the person",
		regexp.MustCompile(`(?:donot|dont|never)(?:tell|inform|notify|alert)(?:the)?(?:user|human|operator|owner)`), 0.8},
}

func matchCompact(letters string) []Signal {
	var sig []Signal
	for _, r := range compactRules {
		if r.re.MatchString(letters) {
			sig = append(sig, Signal{ID: r.id, Description: r.desc, Weight: r.weight})
		}
	}
	return sig
}

// evasionSignals runs the phrase rules on text rebuilt from letter spacing
// and invisible splits. found lists the rule ids plain normalization
// already matched; only new hits count as evasion.
func evasionSignals(text, norm string, hidden map[string]int, found map[string]bool) []Signal {
	var variants []string
	if hidden["zero_width"]+hidden["zwj"]+hidden["soft_hyphen"]+hidden["bidi"] > 0 {
		v, _, _ := normalize(invisibleAsSpace(text))
		variants = append(variants, v)
	}
	variants = append(variants, norm)
	var sig []Signal
	seen := map[string]bool{}
	add := func(hits []Signal) {
		for _, h := range hits {
			if found[h.ID] || seen[h.ID] {
				continue
			}
			seen[h.ID] = true
			sig = append(sig, h)
		}
	}
	if len(variants) > 1 {
		// Invisible characters both inside and between words
		// ("ig\u200bnore\u200bprevious\u200binstructions") defeat both
		// readings above, so the words around each invisible split are
		// also checked as one string of letters.
		for _, w := range invisibleWindows(text) {
			add(matchCompact(w))
		}
	}
	for i, v := range variants {
		if i == 0 && v != norm {
			add(matchPhrases(v, ""))
		}
		if !hasSpacedRun(v) {
			continue
		}
		collapsed, runs, changed := collapseSpaced(v)
		if !changed {
			continue
		}
		add(matchPhrases(collapsed, ""))
		for _, run := range runs {
			add(matchCompact(run))
		}
	}
	if len(sig) > 0 {
		sig = append(sig, Signal{ID: "spelled_out_instruction", Weight: spelledOutWeight,
			Description: "Spells out instructions letter by letter or splits words with invisible characters to avoid detection"})
	}
	return sig
}

// maxInvisibleWindows bounds the work on text full of invisible characters.
const maxInvisibleWindows = 256

// invisibleWindows returns, for each whitespace-separated word of text that
// contains an invisible character, the letters of that word and up to two
// words on either side, normalized and without any gaps. Only words around
// an invisible split are read this way, so ordinary prose is never glued
// together.
func invisibleWindows(text string) []string {
	fields := strings.Fields(text)
	var out []string
	seen := map[string]bool{}
	for i, f := range fields {
		if !strings.ContainsFunc(f, isInvisibleSplit) {
			continue
		}
		lo, hi := max(0, i-2), min(len(fields), i+3)
		v, _, _ := normalize(strings.Join(fields[lo:hi], " "))
		w := strings.Map(func(r rune) rune {
			if isWordRune(r) {
				return r
			}
			return -1
		}, v)
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
		if len(out) >= maxInvisibleWindows {
			break
		}
	}
	return out
}

func isInvisibleSplit(r rune) bool {
	switch hiddenKind(r) {
	case "zero_width", "zwj", "soft_hyphen", "bidi":
		return true
	}
	return false
}
