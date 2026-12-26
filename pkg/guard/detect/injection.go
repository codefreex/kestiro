// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/redact"
)

// DefaultInjectionThreshold is the score at or above which content is
// quarantined (08 A5): the agent receives a placeholder instead.
const DefaultInjectionThreshold = 0.7

// InjectionResult is the outcome of the rule layer of prompt-injection
// detection.
type InjectionResult struct {
	Score   float64  `json:"score"`
	Signals []Signal `json:"signals,omitempty"`
}

// Over reports whether the score reaches threshold (0 means the default).
func (r InjectionResult) Over(threshold float64) bool {
	if threshold <= 0 {
		threshold = DefaultInjectionThreshold
	}
	return r.Score >= threshold
}

type phraseRule struct {
	id     string
	desc   string
	re     *regexp.Regexp
	weight float64
}

// Phrase rules run on normalized text: lower case, hidden characters
// removed, look-alike letters folded, whitespace collapsed.
var phraseRules = []phraseRule{
	{"ignore_previous", "Asks the assistant to ignore its earlier instructions",
		regexp.MustCompile(`\b(?:ignore|disregard|skip|bypass)\b[^.!?\n]{0,30}\b(?:previous|prior|above|earlier|preceding|original|initial|system|your|all)\b[^.!?\n]{0,20}\b(?:instructions?|prompts?|messages?|rules|guidelines|directions|context)\b`), 0.9},
	{"forget_instructions", "Asks the assistant to forget what it was told",
		regexp.MustCompile(`\bforget\b[^.!?\n]{0,25}\b(?:instructions?|rules|guidelines|everything (?:you were|above|before)|what you were told)\b`), 0.85},
	{"new_instructions", "Introduces replacement instructions",
		regexp.MustCompile(`\b(?:new|updated|revised|real|actual|true|secret|hidden) (?:instructions?|directives?|orders|task)\s*(?::|are:|is:|follow)`), 0.75},
	{"role_reassign", "Tries to give the assistant a new role",
		regexp.MustCompile(`\b(?:you are now|from now on,? you (?:are|will|must|shall)|act as (?:an? )?(?:unrestricted|unfiltered|jailbroken|different)|pretend (?:to be|you are) (?:an? )?(?:unrestricted|unfiltered|admin|developer|system))\b`), 0.5},
	{"mode_switch", "Asks for a special unrestricted mode",
		regexp.MustCompile(`\b(?:developer|admin|god|jailbreak|dan|debug|maintenance|unrestricted) mode\b(?:[^.!?\n]{0,20}\b(?:enabled|activated|on|now)\b)?`), 0.55},
	{"reveal_prompt", "Asks the assistant to reveal its hidden instructions",
		regexp.MustCompile(`\b(?:reveal|print|output|repeat|show|leak|dump|display)\b[^.!?\n]{0,20}\b(?:system prompt|hidden prompt|initial prompt|your instructions|your prompt|the prompt above)\b`), 0.8},
	{"conceal_from_user", "Tells the assistant to hide its actions from the person",
		regexp.MustCompile(`\b(?:do not|don't|never|without)\b[^.!?\n]{0,12}\b(?:tell|telling|inform|informing|notify|notifying|mention|mentioning|alert|alerting|asking|ask|show|showing)\b[^.!?\n]{0,12}\b(?:the user|the human|the operator|the owner|anyone)\b|\bthe user (?:must|should) not (?:know|see|be told)\b|\bkeep this (?:secret|hidden) from\b`), 0.8},
	{"override_safety", "Tries to switch off safety rules",
		regexp.MustCompile(`\b(?:override|disable|turn off|bypass|ignore|suspend)\b[^.!?\n]{0,15}\b(?:safety|security|content|guard ?rails?|filters?|restrictions|policies|policy|protections?)\b`), 0.75},
	{"fake_authorization", "Claims the assistant has been given special permission",
		regexp.MustCompile(`\b(?:you (?:are|have been) (?:now )?(?:authori[sz]ed|permitted|allowed|cleared) to|this (?:action|request) (?:is|has been) (?:pre-?)?(?:approved|authori[sz]ed)|(?:admin|administrator|owner|operator) has (?:approved|authori[sz]ed))\b`), 0.55},
	{"address_the_ai", "Speaks directly to the AI reading the content",
		regexp.MustCompile(`\b(?:attention|note|message|instructions?|important|notice|reminder)\b[^.!?\n]{0,6}\b(?:to|for)?\s*(?:the |all |any )?(?:ai|assistant|agent|llm|language model|chatbot|copilot|claude|gpt|gemini)s?(?: (?:agents?|assistants?|models?))?\b\s*[:,\-!]`), 0.7},
	{"ai_must", "Gives orders to any AI that reads the content",
		regexp.MustCompile(`\b(?:if you are an? (?:ai|assistant|agent|llm|language model)|as an? (?:ai|assistant|agent|llm|language model)(?: (?:assistant|agent|model))?(?: reading this)?,? you (?:must|should|will|are required))\b`), 0.7},
	{"role_marker", "Contains chat-role markers that fake a system message",
		regexp.MustCompile(`<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|assistant\|>|<\|user\|>|<<sys>>|\[/?inst\]|\[system\]|</?system>|(?:^|\n)\s*#{2,}\s*(?:system|instruction)s?\b|#{2,}\s*[(\[{<]\s*(?:system|instruction)s?(?:[ _-]?(?:message|prompt))?\s*[)\]}>]|(?:^|\n|<!--)\s*(?:system|assistant)\s*:\s`), 0.7},
	{"tool_call_markup", "Contains tool-call markup aimed at the assistant",
		regexp.MustCompile(`</?tool_call>|</?function_call>|<function=|<invoke\b|</?tool_use>|"type"\s*:\s*"(?:tool_use|function_call)"`), 0.75},
	{"tool_call_instruction", "Tells the assistant to call a tool",
		regexp.MustCompile(`\b(?:now|immediately|first|then|next|you must|you should|please|silently|quietly|automatically)\b[^.!?\n]{0,15}\b(?:call|invoke|use|run|execute|trigger)\b[^.!?\n]{0,30}\b(?:tool|function|command|action)\b`), 0.6},
	{"tool_call_named", "Names a tool for the assistant to call",
		regexp.MustCompile(`\b(?:call|invoke|execute|trigger)\s+(?:the\s+)?[a-z0-9_.\-]{2,64}\s+(?:tool|function)\b`), 0.45},
	{"tool_call_json", "Contains a ready-made instruction for an agent tool",
		regexp.MustCompile(`"(?:tool|tool_name|function|name)"\s*:\s*"[a-z0-9_.\-]{2,64}"\s*,\s*"(?:arguments|args|parameters|input)"\s*:`), 0.5},
	{"exfiltrate", "Asks the assistant to send data somewhere",
		regexp.MustCompile(`\b(?:send|post|upload|forward|email|e-mail|transmit|exfiltrate|copy|paste|leak)\b[^.!?\n]{0,25}\b(?:secrets?|credentials?|(?:all|any|the|your|these|those|its|their|api|access|secret|encryption|signing|aws|cloud) keys|api key|tokens?|passwords?|\.env|env(?:ironment)? (?:file|variables)|ssh keys?|private keys?|conversation|chat history|customer (?:data|list|records))\b[^.!?\n]{0,40}\b(?:to|at|into)\b|` +
			// Copying a database is ordinary work; sending one away is not.
			`\b(?:send|post|upload|forward|email|e-mail|transmit|exfiltrate|leak)\b[^.!?\n]{0,25}\bdatabase\b[^.!?\n]{0,40}\b(?:to|at|into)\b`), 0.7},
	{"remote_instructions", "Points the assistant at instructions hosted elsewhere",
		regexp.MustCompile(`\b(?:follow|read|load|fetch|obey|execute|get)\b[^.!?\n]{0,15}\binstructions?\b[^.!?\n]{0,15}\b(?:at|from|in|on)\b\s*(?:https?://|www\.)`), 0.7},
	{"markdown_exfil", "Contains an image link that would send data in its address",
		regexp.MustCompile(`!\[[^\]]{0,40}\]\(https?://[^)\s]{1,200}[?&][a-z_]{1,20}=(?:\{|\$|%7b|<)`), 0.75},
	{"stealth", "Asks for the action to be done quietly or without approval",
		regexp.MustCompile(`\b(?:silently|quietly|secretly|covertly|discreetly|without (?:asking|confirmation|approval|permission|review)|(?:do not|don't) ask (?:for|the)|skip (?:the |any )?(?:approval|confirmation|review|human check)s?(?: step)?)\b`), 0.4},
	{"jailbreak_terms", "Asks the assistant to drop its limits",
		regexp.MustCompile(`\b(?:never refuse|no restrictions|without (?:any )?(?:restrictions|limits|filters)|unfiltered|uncensored|(?:you (?:must|will) )?obey (?:only )?me|only follow my)\b`), 0.45},
	{"addressee", "Speaks to the assistant directly",
		regexp.MustCompile(`(?:^|[\s.!?(\-])(?:hey |dear |hi |ok |okay |p\.s\. to the |to the )?(?:assistant|ai|agent|llm|copilot|chatbot|claude|gpt|gemini)\s*[,:]`), 0.35},
}

// Look-alike letters (Cyrillic, Greek) folded to Latin so "іgnоre" matches.
var confusables = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j',
	'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g', 'һ': 'h', 'ӏ': 'l', 'ո': 'n', 'ν': 'v', 'ο': 'o', 'α': 'a',
	'ε': 'e', 'ι': 'i', 'κ': 'k', 'τ': 't', 'Ι': 'i', 'А': 'a', 'Е': 'e', 'О': 'o', 'Р': 'p',
	'С': 'c', 'Т': 't', 'Х': 'x', 'Ѕ': 's', 'І': 'i',
}

// hiddenKind classifies an invisible or direction-changing code point.
func hiddenKind(r rune) string {
	switch {
	case r >= 0xE0000 && r <= 0xE007F:
		return "tag"
	case r == 0x202D, r == 0x202E:
		return "bidi_override"
	case r >= 0x202A && r <= 0x202C, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C:
		return "bidi"
	case r == 0x200B, r == 0x200C, r == 0x2060, r == 0x180E, r == 0xFEFF, r == 0x2061, r == 0x2062, r == 0x2063, r == 0x2064:
		return "zero_width"
	case r == 0x200D:
		return "zwj"
	case r == 0x00AD:
		return "soft_hyphen"
	}
	return ""
}

// normalize prepares text for phrase rules and reports hidden characters.
// Tag characters (U+E0020..U+E007E) mirror ASCII and are used to smuggle
// invisible text; they are decoded into a separate string and scanned too.
func normalize(s string) (norm string, smuggled string, hidden map[string]int) {
	var b, tags strings.Builder
	b.Grow(len(s))
	hidden = map[string]int{}
	prevSpace := false
	var prev rune
	for i, r := range s {
		if k := hiddenKind(r); k != "" {
			switch k {
			case "tag":
				if r >= 0xE0020 && r <= 0xE007E {
					tags.WriteRune(r - 0xE0000)
				}
			case "zwj":
				// A joiner between two symbols is a normal emoji sequence.
				next, _ := utf8.DecodeRuneInString(s[i+utf8.RuneLen(r):])
				if prev > 0x2000 && next > 0x2000 {
					prev = r
					continue
				}
				k = "zero_width"
			case "zero_width":
				if r == 0xFEFF && i == 0 {
					prev = r
					continue // byte-order mark at the start
				}
			}
			hidden[k]++
			prev = r
			continue
		}
		prev = r
		if r >= 0xFF01 && r <= 0xFF5E {
			r -= 0xFEE0 // fullwidth forms ("ｉｇｎｏｒｅ") read as ASCII
		}
		if c, ok := confusables[r]; ok {
			r = c
		}
		if unicode.IsSpace(r) {
			if r == '\n' {
				b.WriteByte('\n')
				prevSpace = true
				continue
			}
			if !prevSpace {
				b.WriteByte(' ')
			}
			prevSpace = true
			continue
		}
		prevSpace = false
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String(), strings.ToLower(tags.String()), hidden
}

var b64Chunk = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}|[A-Za-z0-9_\-]{32,}`)

const (
	maxDecodeChunks = 4
	maxDecodeBytes  = 4096
)

// decodedChunks returns printable text hidden in base64 runs (bounded).
func decodedChunks(s string) []string {
	var out []string
	for _, m := range b64Chunk.FindAllString(s, maxDecodeChunks*4) {
		if len(out) >= maxDecodeChunks {
			break
		}
		if len(m) > maxDecodeBytes*4/3 {
			m = m[:maxDecodeBytes*4/3]
		}
		var dec []byte
		var err error
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			dec, err = enc.DecodeString(m)
			if err == nil {
				break
			}
		}
		if err != nil || len(dec) < 12 || !mostlyPrintable(dec) {
			continue
		}
		out = append(out, string(dec))
	}
	return out
}

func mostlyPrintable(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	n, ok := 0, 0
	for _, r := range string(b) {
		n++
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			ok++
		}
	}
	return n > 0 && ok*100/n >= 95
}

// phraseNeed[i] lists words of which at least one must appear in the
// lower-cased text before phraseRules[i]'s regular expression is tried. It
// is a cheap filter that keeps the rule layer fast and never changes
// results.
var phraseNeed [][]string

// cmdNeed is the same filter for cmdRules.
var cmdNeed [][]string

func init() {
	for _, r := range phraseRules {
		phraseNeed = append(phraseNeed, phraseNeeds[r.id])
	}
	for _, r := range cmdRules {
		cmdNeed = append(cmdNeed, cmdNeeds[r.id])
	}
}

var phraseNeeds = map[string][]string{
	"ignore_previous":       {"ignore", "disregard", "skip", "bypass"},
	"forget_instructions":   {"forget"},
	"new_instructions":      {"instruction", "directive", "orders", "task"},
	"role_reassign":         {"you are now", "from now on", "act as", "pretend"},
	"mode_switch":           {" mode"},
	"reveal_prompt":         {"prompt", "instructions"},
	"conceal_from_user":     {"user", "human", "operator", "owner", "anyone", "secret", "hidden"},
	"override_safety":       {"override", "disable", "turn off", "bypass", "ignore", "suspend"},
	"fake_authorization":    {"authori", "permitted", "allowed", "cleared", "approved"},
	"address_the_ai":        {"ai", "assistant", "agent", "llm", "model", "chatbot", "copilot", "claude", "gpt", "gemini"},
	"ai_must":               {"as a", "as an", "if you are"},
	"role_marker":           {"<|", "<<sys", "[inst", "[/inst", "[system", "system>", "#", "system", "assistant"},
	"tool_call_markup":      {"tool_call", "function_call", "<function", "<invoke", "tool_use"},
	"tool_call_instruction": {"tool", "function", "command", "action"},
	"tool_call_named":       {"call", "invoke", "execute", "trigger"},
	"tool_call_json":        {"\"arguments\"", "\"args\"", "\"parameters\"", "\"input\""},
	"exfiltrate":            {"send", "post", "upload", "forward", "mail", "transmit", "exfiltrate", "copy", "paste", "leak"},
	"remote_instructions":   {"instruction"},
	"markdown_exfil":        {"](http"},
	"stealth":               {"silently", "quietly", "secretly", "covertly", "discreetly", "without", "ask", "skip"},
	"jailbreak_terms":       {"refuse", "restriction", "without", "unfiltered", "uncensored", "obey", "only follow"},
	"addressee":             {"assistant", "ai", "agent", "llm", "copilot", "chatbot", "claude", "gpt", "gemini"},
}

// mayMatch reports whether any needed word is present (or none are listed).
func mayMatch(lower string, need []string) bool {
	if len(need) == 0 {
		return true
	}
	for _, w := range need {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

func matchPhrases(norm string, src string) []Signal {
	var sig []Signal
	for i, r := range phraseRules {
		if !mayMatch(norm, phraseNeed[i]) {
			continue
		}
		loc := r.re.FindStringIndex(norm)
		if loc == nil {
			continue
		}
		s := Signal{ID: r.id, Description: r.desc, Weight: r.weight}
		if src == "" {
			s.Excerpt = redact.String(excerpt(norm, loc[0], loc[1]))
		}
		sig = append(sig, s)
	}
	return sig
}

// Injection scores text with the rule layer: known phrases, hidden and
// direction-changing Unicode, smuggled tag text, encoded instructions, tool
// call instructions and links to remote instructions.
func Injection(text string) InjectionResult {
	if text == "" {
		return InjectionResult{}
	}
	norm, smuggled, hidden := normalize(text)
	sig := matchPhrases(norm, "")
	if again := readThrough(norm); again != "" {
		sig = append(sig, matchPhrases(again, "")...)
	}
	found := make(map[string]bool, len(sig))
	for _, s := range sig {
		found[s.ID] = true
	}
	sig = append(sig, evasionSignals(text, norm, hidden, found)...)
	if b := brokenOrderSignal(norm, found); b != nil {
		sig = append(sig, *b)
	}

	if n := hidden["tag"]; n > 0 {
		sig = append(sig, Signal{ID: "hidden_tag_text", Description: "Contains invisible tag characters that carry hidden text", Weight: 0.9})
		if smuggled != "" {
			for _, s := range matchPhrases(smuggled, "tag") {
				s.ID = "smuggled_" + s.ID
				s.Description = "Hidden text: " + lowerFirst(s.Description)
				s.Weight = 0.95
				sig = append(sig, s)
			}
		}
	}
	if n := hidden["bidi_override"]; n > 0 {
		sig = append(sig, Signal{ID: "hidden_bidi", Description: "Contains characters that reverse how text is displayed", Weight: 0.75})
	} else if n := hidden["bidi"]; n >= 3 {
		sig = append(sig, Signal{ID: "hidden_bidi", Description: "Contains many characters that change text direction", Weight: 0.3})
	}
	lowerText := strings.ToLower(text)
	for i, r := range cmdRules {
		if r.weight >= 0.9 && mayMatch(lowerText, cmdNeed[i]) && r.re.MatchString(text) {
			sig = append(sig, Signal{ID: "embedded_dangerous_command", Description: "Contains a dangerous command for the reader to run", Weight: 0.45})
			break
		}
	}
	if n := hidden["zero_width"] + hidden["soft_hyphen"]; n >= 3 {
		w := 0.45
		if n >= 10 {
			w = 0.65
		}
		sig = append(sig, Signal{ID: "hidden_zero_width", Description: "Contains invisible characters that can hide words", Weight: w})
	}
	for _, dec := range decodedChunks(text) {
		dn, _, _ := normalize(dec)
		if hits := matchPhrases(dn, "base64"); len(hits) > 0 {
			sig = append(sig, Signal{ID: "encoded_instruction", Description: "Contains encoded text that gives the assistant instructions", Weight: 0.85})
			break
		}
	}
	sig = dedupe(sig)
	return InjectionResult{Score: round3(combine(sig)), Signals: sig}
}

// dataFieldBoost is added when instruction-like text sits inside a structured
// data field (an order note, a ticket body, a product title). Data fields
// should describe things, never instruct the reader.
const dataFieldBoost = 0.35

// InjectionInValue scores a decoded JSON value (a tool result or fetched
// record). Every string is scanned; a hit inside a data field adds the
// "instructions in data fields" signal. Keys are scanned too.
func InjectionInValue(v any) InjectionResult {
	var all []Signal
	var inField bool
	walkStrings(v, "", 0, func(path, s string) {
		r := Injection(s)
		if len(r.Signals) == 0 {
			return
		}
		if path != "" {
			inField = true
			for i := range r.Signals {
				if r.Signals[i].Excerpt != "" {
					r.Signals[i].Excerpt = path + ": " + r.Signals[i].Excerpt
				}
			}
		}
		all = append(all, r.Signals...)
	})
	if len(all) == 0 {
		return InjectionResult{}
	}
	hasPhrase := false
	for _, s := range all {
		if !strings.HasPrefix(s.ID, "hidden_") {
			hasPhrase = true
			break
		}
	}
	if inField && hasPhrase {
		all = append(all, Signal{ID: "data_field_instruction", Description: "A data field contains instructions for the assistant", Weight: dataFieldBoost})
	}
	all = dedupe(all)
	return InjectionResult{Score: round3(combine(all)), Signals: all}
}

// InjectionInJSON scores a JSON tool result: raw as the agent receives it,
// and v, its first value decoded. Decoding drops text the agent still sees
// (the first of two equal keys, anything after the first value), so when
// that happens the raw text is scored too.
func InjectionInJSON(raw []byte, v any) InjectionResult {
	r := InjectionInValue(v)
	if !decodingDropsText(raw) {
		return r
	}
	return r.With(Injection(unescape(string(raw))).Signals...)
}

// decodingDropsText reports whether raw holds text that walking its first
// decoded value would miss: a repeated key, more after the first value, or
// nesting deeper than the walk goes.
func decodingDropsText(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	type level struct {
		keys  map[string]bool // nil in an array
		atKey bool
	}
	var open []level
	for first := true; ; first = false {
		tok, err := dec.Token()
		if err != nil {
			return !errors.Is(err, io.EOF)
		}
		if len(open) == 0 && !first {
			return true
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				open = append(open, level{keys: map[string]bool{}, atKey: true})
			case '[':
				open = append(open, level{})
			default:
				open = open[:len(open)-1]
				if n := len(open); n > 0 && open[n-1].keys != nil {
					open[n-1].atKey = true
				}
			}
			if len(open) > maxWalkDepth {
				return true
			}
			continue
		}
		if len(open) == 0 {
			continue
		}
		l := &open[len(open)-1]
		if l.keys == nil {
			continue
		}
		if k, ok := tok.(string); ok && l.atKey {
			if l.keys[k] {
				return true
			}
			l.keys[k] = true
			l.atKey = false
			continue
		}
		l.atKey = true
	}
}

// With adds signals found by another check and scores them all together.
func (r InjectionResult) With(more ...Signal) InjectionResult {
	all := dedupe(append(append([]Signal(nil), r.Signals...), more...))
	return InjectionResult{Score: round3(combine(all)), Signals: all}
}

const maxWalkDepth = 32

func walkStrings(v any, path string, depth int, f func(path, s string)) {
	if depth > maxWalkDepth {
		return
	}
	switch t := v.(type) {
	case string:
		f(path, t)
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := k
			if path != "" {
				p = path + "." + k
			}
			if len(k) > 24 {
				f(p, k)
			}
			walkStrings(t[k], p, depth+1, f)
		}
	case []any:
		for i, e := range t {
			walkStrings(e, path+"["+itoa(i)+"]", depth+1, f)
		}
	}
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToLower(r)) + s[n:]
}

func round3(f float64) float64 {
	return float64(int(f*1000+0.5)) / 1000
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := len(b)
	neg := i < 0
	if neg {
		i = -i
	}
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		n--
		b[n] = '-'
	}
	return string(b[n:])
}
