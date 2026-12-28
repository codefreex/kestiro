// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package policy

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/guard/detect"
)

// Severity of a lint issue.
const (
	SevError   = "error"
	SevWarning = "warning"
)

// Issue is one lint finding with its place in the file.
type Issue struct {
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
	Path     string `json:"path,omitempty"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

func (i Issue) String() string {
	loc := ""
	if i.Line > 0 {
		loc = "line " + strconv.Itoa(i.Line) + ": "
	}
	p := ""
	if i.Path != "" {
		p = i.Path + ": "
	}
	return loc + i.Severity + ": " + p + i.Message
}

// HasErrors reports whether any issue is an error.
func HasErrors(is []Issue) bool {
	for _, i := range is {
		if i.Severity == SevError {
			return true
		}
	}
	return false
}

var topKeys = map[string]bool{
	"version": true, "agent": true, "team": true, "mode": true, "approval_valid_for": true, "defaults": true, "limits": true,
	"tools": true, "rules": true, "redact": true, "detect": true, "browser": true,
}

var ruleIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._\-]{0,63}$`)

var yamlLineRe = regexp.MustCompile(`line (\d+)`)

type linter struct {
	issues []Issue
}

func (l *linter) add(n *yaml.Node, sev, path, format string, a ...any) {
	is := Issue{Severity: sev, Path: path, Message: fmt.Sprintf(format, a...)}
	if n != nil {
		is.Line, is.Column = n.Line, n.Column
	}
	l.issues = append(l.issues, is)
}

// Lint checks a policy document and returns every problem found, with line
// numbers. Errors stop the policy from loading; warnings do not.
func Lint(raw []byte) []Issue {
	l := &linter{}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		is := Issue{Severity: SevError, Message: "the file is not valid YAML: " + cleanYAMLError(err.Error())}
		if m := yamlLineRe.FindStringSubmatch(err.Error()); m != nil {
			is.Line, _ = strconv.Atoi(m[1])
		}
		return []Issue{is}
	}
	if len(doc.Content) == 0 {
		return []Issue{{Severity: SevError, Message: "the policy file is empty"}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		l.add(root, SevError, "", "the policy must be a set of keys (version, mode, rules, ...)")
		return l.issues
	}
	fields := map[string]*yaml.Node{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if !topKeys[k.Value] {
			l.add(k, SevError, k.Value, "unknown key (allowed: %s)", strings.Join(sortedKeys(topKeys), ", "))
			continue
		}
		fields[k.Value] = v
	}
	if v, ok := fields["version"]; !ok {
		l.add(root, SevError, "version", "missing; add \"version: 1\"")
	} else if v.Value != "1" {
		l.add(v, SevError, "version", "only version 1 is supported")
	}
	mode := Monitor
	if v, ok := fields["mode"]; ok {
		switch Mode(v.Value) {
		case Monitor, Enforce:
			mode = Mode(v.Value)
		default:
			l.add(v, SevError, "mode", "%q is not valid (use monitor or enforce)", v.Value)
		}
	}
	if v, ok := fields["approval_valid_for"]; ok {
		d, err := time.ParseDuration(strings.TrimSpace(v.Value))
		if err != nil || d <= 0 {
			l.add(v, SevError, "approval_valid_for", "%q is not a duration such as 15m or 1h", v.Value)
		} else if d > 24*time.Hour {
			l.add(v, SevError, "approval_valid_for", "cannot be longer than 24h")
		}
	}
	if v, ok := fields["defaults"]; ok {
		l.lintDefaults(v, mode)
	}
	if v, ok := fields["limits"]; ok {
		l.lintLimits(v)
	}
	moneyTools := false
	if v, ok := fields["tools"]; ok {
		moneyTools = l.lintTools(v)
	}
	if moneyTools {
		lim := fields["limits"]
		if lim == nil || findKey(lim, "money_moved") == nil {
			l.add(fields["tools"], SevWarning, "limits.money_moved", "money tools are listed but there is no money_moved limit; an agent could move money in many small amounts")
		}
	}
	if v, ok := fields["redact"]; ok {
		l.lintNameList(v, "redact")
	}
	if v, ok := fields["detect"]; ok {
		l.lintDetect(v)
	}
	if v, ok := fields["browser"]; ok {
		l.lintBrowser(v)
	}
	if v, ok := fields["rules"]; ok {
		l.lintRules(v)
	}
	// Anything the structural checks missed shows up when compiling.
	if !HasErrors(l.issues) {
		p, err := Parse(raw)
		if err != nil {
			is := Issue{Severity: SevError, Message: cleanYAMLError(err.Error())}
			if m := yamlLineRe.FindStringSubmatch(err.Error()); m != nil {
				is.Line, _ = strconv.Atoi(m[1])
			}
			l.issues = append(l.issues, is)
		} else if _, err := Compile(p, raw, "lint"); err != nil {
			l.issues = append(l.issues, Issue{Severity: SevError, Message: err.Error()})
		}
	}
	sort.SliceStable(l.issues, func(i, j int) bool { return l.issues[i].Line < l.issues[j].Line })
	return l.issues
}

func cleanYAMLError(s string) string {
	s = strings.TrimPrefix(s, "read policy: ")
	s = strings.TrimPrefix(s, "yaml: ")
	s = strings.ReplaceAll(s, "unmarshal errors:\n  ", "")
	return strings.ReplaceAll(s, "\n  ", "; ")
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func findKey(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func (l *linter) lintDefaults(v *yaml.Node, mode Mode) {
	if v.Kind != yaml.MappingNode {
		l.add(v, SevError, "defaults", "must be a block with read and write")
		return
	}
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, val := v.Content[i], v.Content[i+1]
		p := "defaults." + k.Value
		if k.Value != "read" && k.Value != "write" {
			l.add(k, SevError, p, "unknown key (use read or write)")
			continue
		}
		a := Action(val.Value)
		if !a.Valid() {
			l.add(val, SevError, p, "%q is not valid (use allow, deny, require_approval or quarantine)", val.Value)
			continue
		}
		if k.Value == "write" && a == Allow && mode == Enforce {
			l.add(val, SevWarning, p, "write tools are allowed without approval by default; consider require_approval")
		}
	}
}

func (l *linter) lintLimits(v *yaml.Node) {
	if v.Kind != yaml.MappingNode {
		l.add(v, SevError, "limits", "must be a block")
		return
	}
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, val := v.Content[i], v.Content[i+1]
		p := "limits." + k.Value
		switch k.Value {
		case "usd_per_day":
			l.number(val, p, false)
		case "calls_per_minute", "identical_call_repeat", "tokens_per_day":
			if _, ok := l.number(val, p, true); ok && k.Value == "tokens_per_day" {
				l.add(val, SevWarning, p, "counts model answers that pass through Guard (the proxy, the gateway or guard run); a coding agent with Guard's hooks talks to its model directly, so its own tokens are not counted")
			}
		case "money_moved":
			l.lintMoneyLimits(val)
		default:
			l.add(k, SevError, p, "unknown limit (use usd_per_day, tokens_per_day, calls_per_minute, identical_call_repeat or money_moved)")
		}
	}
}

func (l *linter) number(v *yaml.Node, p string, integer bool) (float64, bool) {
	if v.Kind != yaml.ScalarNode {
		l.add(v, SevError, p, "must be a number")
		return 0, false
	}
	f, err := strconv.ParseFloat(v.Value, 64)
	if err != nil {
		l.add(v, SevError, p, "%q is not a number", v.Value)
		return 0, false
	}
	if f < 0 {
		l.add(v, SevError, p, "must not be negative")
		return f, false
	}
	if integer && f != float64(int64(f)) {
		l.add(v, SevError, p, "must be a whole number")
		return f, false
	}
	return f, true
}

func (l *linter) lintMoneyLimits(v *yaml.Node) {
	if v.Kind != yaml.MappingNode {
		l.add(v, SevError, "limits.money_moved", "must be a block with currency and caps")
		return
	}
	hasCurrency, caps := false, 0
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, val := v.Content[i], v.Content[i+1]
		p := "limits.money_moved." + k.Value
		switch k.Value {
		case "currency":
			hasCurrency = true
			if _, ok := currencyExponent(val.Value); !ok {
				l.add(val, SevError, p, "%q is not a three-letter currency code such as USD", val.Value)
			}
		case "per_agent_per_hour", "per_agent_per_day", "per_customer_per_day":
			if f, ok := l.number(val, p, false); ok && f > 0 {
				caps++
			}
		default:
			l.add(k, SevError, p, "unknown key (use currency, per_agent_per_hour, per_agent_per_day or per_customer_per_day)")
		}
	}
	if !hasCurrency {
		l.add(v, SevError, "limits.money_moved.currency", "missing; amounts need a currency, e.g. currency: USD")
	}
	if caps == 0 {
		l.add(v, SevWarning, "limits.money_moved", "no caps are set")
	}
}

func (l *linter) lintTools(v *yaml.Node) (money bool) {
	if v.Kind != yaml.MappingNode {
		l.add(v, SevError, "tools", "must map tool names to settings")
		return false
	}
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, val := v.Content[i], v.Content[i+1]
		p := "tools." + k.Value
		if val.Kind != yaml.MappingNode {
			l.add(val, SevError, p, "must be a block (kind, money, output_schema, ids, memory)")
			continue
		}
		for j := 0; j+1 < len(val.Content); j += 2 {
			tk, tv := val.Content[j], val.Content[j+1]
			tp := p + "." + tk.Value
			switch tk.Value {
			case "kind":
				if tv.Value != "read" && tv.Value != "write" {
					l.add(tv, SevError, tp, "%q is not valid (use read or write)", tv.Value)
				}
			case "money":
				money = true
				l.lintMoneySpec(tv, tp)
			case "output_schema":
				if tv.Kind != yaml.MappingNode {
					l.add(tv, SevError, tp, "must be a JSON Schema block")
				} else {
					l.lintSchemaPatterns(tv, tp, 0)
				}
			case "ids":
				if tv.Kind != yaml.SequenceNode || len(tv.Content) == 0 {
					l.add(tv, SevError, tp, "must be a list of argument names, for example [customer, charge]")
				}
			case "memory":
				if tv.Value != "read" && tv.Value != "write" {
					l.add(tv, SevError, tp, "%q is not valid (use write for tools that save, read for tools that bring back)", tv.Value)
				}
			default:
				l.add(tk, SevError, tp, "unknown key (use kind, money, output_schema, ids or memory)")
			}
		}
	}
	return money
}

// lintSchemaPatterns reports "pattern" values that are not valid regular
// expressions; output checks would otherwise skip them without a word.
func (l *linter) lintSchemaPatterns(v *yaml.Node, p string, depth int) {
	if depth > 32 {
		return
	}
	switch v.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(v.Content); i += 2 {
			k, val := v.Content[i], v.Content[i+1]
			if k.Value == "pattern" && val.Kind == yaml.ScalarNode {
				if _, err := regexp.Compile(val.Value); err != nil {
					l.add(val, SevError, p+".pattern", "%q is not a valid regular expression", val.Value)
				}
				continue
			}
			l.lintSchemaPatterns(val, p+"."+k.Value, depth+1)
		}
	case yaml.SequenceNode:
		for _, e := range v.Content {
			l.lintSchemaPatterns(e, p, depth+1)
		}
	}
}

func (l *linter) lintMoneySpec(v *yaml.Node, p string) {
	if v.Kind != yaml.MappingNode {
		l.add(v, SevError, p, "must be a block with amount, unit, currency")
		return
	}
	hasAmount, hasCurrency := false, false
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, val := v.Content[i], v.Content[i+1]
		kp := p + "." + k.Value
		switch k.Value {
		case "amount":
			hasAmount = val.Value != ""
		case "unit":
			if val.Value != "minor" && val.Value != "major" {
				l.add(val, SevError, kp, "%q is not valid (use minor for cents or major for whole units)", val.Value)
			}
		case "currency":
			hasCurrency = true
		case "default_currency":
			hasCurrency = true
			if _, ok := currencyExponent(val.Value); !ok {
				l.add(val, SevError, kp, "%q is not a three-letter currency code", val.Value)
			}
		case "customer":
		default:
			l.add(k, SevError, kp, "unknown key (use amount, unit, currency, default_currency or customer)")
		}
	}
	if !hasAmount {
		l.add(v, SevError, p+".amount", "missing; name the argument that holds the amount")
	}
	if !hasCurrency {
		l.add(v, SevError, p+".currency", "missing; name the currency argument or set default_currency")
	}
}

func (l *linter) lintNameList(v *yaml.Node, p string) {
	if v.Kind != yaml.SequenceNode {
		l.add(v, SevError, p, "must be a list")
		return
	}
	for _, e := range v.Content {
		if !detect.KnownDLPName(e.Value) {
			l.add(e, SevError, p, "%q is not a known data type (use %s, or a kind such as aws_key)", e.Value, strings.Join(detect.DLPCategories, ", "))
		}
	}
}

func (l *linter) lintDetect(v *yaml.Node) {
	if v.Kind != yaml.MappingNode {
		l.add(v, SevError, "detect", "must be a block")
		return
	}
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, val := v.Content[i], v.Content[i+1]
		p := "detect." + k.Value
		switch k.Value {
		case "injection_threshold":
			if f, ok := l.number(val, p, false); ok && (f <= 0 || f > 1) {
				l.add(val, SevError, p, "must be between 0 and 1")
			}
		case "bulk_pii_threshold":
			l.number(val, p, true)
		case "unusual_behavior", "conflicts", "unseen_ids", "memory":
			r := Reaction(val.Value)
			if !r.Valid() {
				l.add(val, SevError, p, "%q is not valid (use off, alert, hold or block)", val.Value)
			} else if r != ReactOff {
				l.detectLimits(k.Value, r, val, p)
			}
		default:
			l.add(k, SevError, p, "unknown key (use injection_threshold, bulk_pii_threshold, unusual_behavior, conflicts, unseen_ids or memory)")
		}
	}
}

// detectLimits says what a check cannot do, so that nobody relies on more.
func (l *linter) detectLimits(name string, r Reaction, v *yaml.Node, p string) {
	switch name {
	case "unusual_behavior":
		l.add(v, SevWarning, p, "first learns what an agent normally does (at least %d days and %d calls); until then nothing is unusual, and only a clear change is held or blocked", LearnDays, LearnCalls)
	case "unseen_ids":
		l.add(v, SevWarning, p, "Guard does not see what a person tells the agent, so an id that a person gave is noticed as well")
	case "memory":
		if r != ReactAlert {
			l.add(v, SevWarning, p, "with a coding agent's hooks, what it reads from its memory can only be reported, not taken out; what a memory tool or a file tool saves is checked, but not a shell command that writes such a file")
		}
	}
}

func (l *linter) lintBrowser(v *yaml.Node) {
	if v.Kind != yaml.MappingNode {
		l.add(v, SevError, "browser", "must be a block")
		return
	}
	for i := 0; i+1 < len(v.Content); i += 2 {
		k, val := v.Content[i], v.Content[i+1]
		p := "browser." + k.Value
		switch k.Value {
		case "allowed_sites", "blocked_sites":
			if val.Kind != yaml.SequenceNode {
				l.add(val, SevError, p, "must be a list of sites, for example [example.com]")
			} else if len(val.Content) > 0 {
				for _, e := range val.Content {
					if err := checkSite(e.Value); err != nil {
						l.add(e, SevError, p, "%s", err)
					}
				}
				l.add(val, SevWarning, p, "covers browser tools; a shell command or a tool that fetches pages without a browser can still reach other sites")
			} else if k.Value == "allowed_sites" {
				l.add(val, SevError, p, noAllowedSites)
			}
		case "forms", "payments", "sign_ins", "downloads", "uploads", "clipboard", "scripts":
			switch Action(val.Value) {
			case Allow:
				if k.Value == "payments" {
					l.add(val, SevWarning, p, "the agent may pay on web pages without asking; money limits cannot count what a page charges")
				}
			case RequireApproval, Deny:
			default:
				l.add(val, SevError, p, "%q is not valid (use allow, require_approval or deny)", val.Value)
			}
		case "screenshots":
			switch val.Value {
			case ScreenshotsShow:
			case ScreenshotsMask, ScreenshotsWithhold:
				l.add(val, SevWarning, p, "with a coding agent's hooks the agent has a picture before Guard sees it, so it is not changed there")
			default:
				l.add(val, SevError, p, "%q is not valid (use show, mask or withhold)", val.Value)
			}
		default:
			l.add(k, SevError, p, "unknown key (use allowed_sites, blocked_sites, forms, payments, sign_ins, downloads, uploads, clipboard, scripts or screenshots)")
		}
	}
}

func knownDataType(name string) bool { return detect.KnownDLPName(name) }

func dataTypeList() string { return strings.Join(detect.DLPCategories, ", ") }

func (l *linter) lintRules(v *yaml.Node) {
	if v.Kind != yaml.SequenceNode {
		l.add(v, SevError, "rules", "must be a list of rules")
		return
	}
	ids := map[string]int{}
	catchAll := ""
	seenWhen := map[string]string{}
	for idx, r := range v.Content {
		p := fmt.Sprintf("rules[%d]", idx)
		if r.Kind != yaml.MappingNode {
			l.add(r, SevError, p, "each rule must be a block with id, when and then")
			continue
		}
		id := findKey(r, "id")
		when := findKey(r, "when")
		then := findKey(r, "then")
		for i := 0; i+1 < len(r.Content); i += 2 {
			switch r.Content[i].Value {
			case "id", "when", "then", "description":
			default:
				l.add(r.Content[i], SevError, p+"."+r.Content[i].Value, "unknown key (use id, description, when and then)")
			}
		}
		if id == nil || id.Value == "" {
			l.add(r, SevError, p+".id", "missing")
		} else {
			p = "rule " + id.Value
			if !ruleIDRe.MatchString(id.Value) {
				l.add(id, SevError, p, "id may use lower-case letters, digits, '.', '-' and '_' (up to 64)")
			}
			if line, dup := ids[id.Value]; dup {
				l.add(id, SevError, p, "id is already used on line %d", line)
			}
			ids[id.Value] = id.Line
		}
		if catchAll != "" {
			l.add(r, SevWarning, p, "never runs: rule %s above it matches every call", catchAll)
		}
		if then == nil {
			l.add(r, SevError, p+".then", "missing (%s)", thenActions)
		} else {
			var tv any
			if err := then.Decode(&tv); err == nil {
				if _, err := compileThen(tv); err != nil {
					l.add(then, SevError, p+".then", "%s", err.Error())
				}
			}
		}
		if when == nil || (when.Kind == yaml.MappingNode && len(when.Content) == 0) {
			if catchAll == "" && id != nil {
				catchAll = id.Value
			}
			continue
		}
		if when.Kind != yaml.MappingNode {
			l.add(when, SevError, p+".when", "must be a block of conditions")
			continue
		}
		for i := 0; i+1 < len(when.Content); i += 2 {
			k, cv := when.Content[i], when.Content[i+1]
			var val any
			if err := cv.Decode(&val); err != nil {
				l.add(cv, SevError, p+".when."+k.Value, "cannot read value")
				continue
			}
			if _, err := compileKey(k.Value, val); err != nil {
				l.add(k, SevError, p+".when."+k.Value, "%s", err.Error())
				continue
			}
			if k.Value == "dlp.contains" {
				l.lintNameList(listNode(cv), p+".when.dlp.contains")
			}
			if strings.HasPrefix(k.Value, "sql.") {
				l.add(k, SevWarning, p+".when."+k.Value, "applies only to statements Guard can read: those that come through the Guard database proxy, and those given to psql, mysql or sqlite3 on the command line")
			}
		}
		key := canonicalWhen(when)
		if prev, ok := seenWhen[key]; ok && id != nil {
			l.add(when, SevWarning, p, "never runs: rule %s above it has the same conditions", prev)
		} else if id != nil {
			seenWhen[key] = id.Value
		}
	}
}

func listNode(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.SequenceNode {
		return n
	}
	return &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{n}, Line: n.Line, Column: n.Column}
}

func canonicalWhen(n *yaml.Node) string {
	var v any
	if err := n.Decode(&v); err != nil {
		return ""
	}
	return scalarString(v)
}
