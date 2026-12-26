// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The example from 08 A3, with the money and recipient conditions.
const specPolicy = `version: 1
agent: billing-bot
mode: enforce
defaults:
  read: allow
  write: require_approval
limits:
  usd_per_day: 20
  calls_per_minute: 60
  identical_call_repeat: 5
  money_moved: { currency: USD, per_agent_per_hour: 200, per_agent_per_day: 1000 }
tools:
  stripe.create_refund:
    kind: write
    money: { amount: amount, unit: minor, currency: currency, default_currency: usd, customer: customer }
  crm.*:
    kind: read
rules:
  - id: refunds-small
    when: { tool: stripe.create_refund, args.amount_lte: 5000 }
    then: allow
  - id: refunds-large
    when: { tool: stripe.create_refund }
    then: { require_approval: { approvers: [role:finance], timeout: 15m, on_timeout: deny } }
  - id: no-bulk-delete
    when: { sql.op: delete, sql.rows_estimate_gt: 100 }
    then: deny
  - id: no-external-email-with-pii
    when: { tool: email.send, dlp.contains: [pii], recipient.domain_not_in: [example.com] }
    then: deny
redact: [secrets, card_numbers, emails]
`

func mustCompile(t *testing.T, src string) *Compiled {
	t.Helper()
	p, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	c, err := Compile(p, []byte(src), "test")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return c
}

func dlpSet(names ...string) func(string) bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return func(n string) bool { return m[n] }
}

func TestREQ_GRD003_FirstMatchWins(t *testing.T) {
	c := mustCompile(t, specPolicy)
	tests := []struct {
		name   string
		facts  Facts
		rule   string
		action Action
	}{
		{"small refund allowed by the first rule", Facts{Tool: "stripe.create_refund", Kind: KindWrite, Args: map[string]any{"amount": 4999}}, "refunds-small", Allow},
		{"boundary amount matches lte", Facts{Tool: "stripe.create_refund", Kind: KindWrite, Args: map[string]any{"amount": 5000}}, "refunds-small", Allow},
		{"large refund falls to the second rule", Facts{Tool: "stripe.create_refund", Kind: KindWrite, Args: map[string]any{"amount": 5001}}, "refunds-large", RequireApproval},
		{"missing amount falls to the second rule", Facts{Tool: "stripe.create_refund", Kind: KindWrite, Args: map[string]any{}}, "refunds-large", RequireApproval},
		{"bulk delete denied", Facts{Tool: "db.query", Kind: KindWrite, HasSQL: true, SQLOp: "DELETE", SQLRows: 101}, "no-bulk-delete", Deny},
		{"small delete falls to default", Facts{Tool: "db.query", Kind: KindWrite, HasSQL: true, SQLOp: "delete", SQLRows: 100}, "default-write", RequireApproval},
		{"pii email to outside domain denied", Facts{Tool: "email.send", Kind: KindWrite, DLP: dlpSet("pii"), Recipients: []string{"x@gmail.com"}}, "no-external-email-with-pii", Deny},
		{"pii email to own domain needs approval", Facts{Tool: "email.send", Kind: KindWrite, DLP: dlpSet("pii"), Recipients: []string{"x@sales.example.com"}}, "default-write", RequireApproval},
		{"email without pii needs approval", Facts{Tool: "email.send", Kind: KindWrite, DLP: dlpSet(), Recipients: []string{"x@gmail.com"}}, "default-write", RequireApproval},
		{"read tool allowed by default", Facts{Tool: "crm.get_customer", Kind: KindRead}, "default-read", Allow},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := c.Evaluate(&tc.facts)
			if m.RuleID != tc.rule || m.Then.Action != tc.action {
				t.Fatalf("got %s/%s want %s/%s", m.RuleID, m.Then.Action, tc.rule, tc.action)
			}
		})
	}
	// The large refund rule carries its approval settings.
	m := c.Evaluate(&Facts{Tool: "stripe.create_refund", Args: map[string]any{"amount": 9000}})
	if m.Then.Approval == nil || m.Then.Approval.Timeout != 15*time.Minute || m.Then.Approval.OnTimeout != Deny || m.Then.Approval.Approvers[0] != "role:finance" {
		t.Fatalf("approval settings lost: %+v", m.Then.Approval)
	}
	if c.KindOf("crm.list_contacts") != KindRead || c.KindOf("unknown.thing") != KindWrite {
		t.Fatal("tool kinds wrong")
	}
}

func TestREQ_GRD003_Operators(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 30, 0, 0, time.UTC) // a Monday
	args := map[string]any{
		"amount": 42.5, "currency": "usd", "to": "Ops@Example.com", "tags": []any{"urgent", "vip"},
		"customer": map[string]any{"id": "cus_123", "country": "DE"}, "items": []any{map[string]any{"sku": "A-1"}},
		"dry_run": true, "note": nil, "count": "17",
	}
	f := Facts{Tool: "shop.refund", Server: "shop", Agent: "bot-1", Team: "billing", Kind: KindWrite, Env: "production",
		Args: args, HasMoney: true, AmountMinor: 4250, Currency: "USD", InjectionScore: 0.4,
		CommandSignals: []string{"pipe_to_shell"}, CommandScore: 0.95, SensitivePath: true, Time: now,
		DLP: dlpSet("secrets", "aws_key"), Recipients: []string{"a@corp.example", "b@evil.example"},
		HasSQL: true, SQLOp: "UPDATE", SQLRows: 50}
	tests := []struct {
		when string
		want bool
	}{
		{`tool: shop.refund`, true},
		{`tool: shop.*`, true},
		{`tool: [other, shop.refund]`, true},
		{`tool: other`, false},
		{`tool_in: [a, b, shop.refund]`, true},
		{`server: shop`, true},
		{`agent: bot-*`, true},
		{`agent: [bot-2]`, false},
		{`team: billing`, true},
		{`env: [staging, production]`, true},
		{`kind: write`, true},
		{`kind: read`, false},
		{`args.amount: 42.5`, true},
		{`args.amount_eq: 42.5`, true},
		{`args.amount_ne: 1`, true},
		{`args.amount_lt: 42.5`, false},
		{`args.amount_lte: 42.5`, true},
		{`args.amount_gt: 42`, true},
		{`args.amount_gte: 43`, false},
		{`args.count_gt: 10`, true},
		{`args.currency_in: [usd, eur]`, true},
		{`args.currency_in: [eur]`, false},
		{`args.currency_not_in: [eur, gbp]`, true},
		{`args.missing_not_in: [x]`, true},
		{`args.to_regex: "(?i)@example\\.com$"`, true},
		{`args.to_regex: "^admin@"`, false},
		{`args.to_contains: example.com`, true},
		{`args.tags_contains: VIP`, true},
		{`args.tags_contains: low`, false},
		{`args.customer.id: cus_123`, true},
		{`args.customer.country_in: [FR, DE]`, true},
		{`"args.items[0].sku": A-1`, true},
		{`args.items.0.sku_eq: A-1`, true},
		{`"args.items[1].sku_exists": true`, false},
		{`args.dry_run: true`, true},
		{`args.dry_run_eq: false`, false},
		{`args.note_exists: true`, true},
		{`args.nothing_exists: false`, true},
		{`args.amount: {gte: 40, lte: 50}`, true},
		{`args.amount: {gte: 43}`, false},
		{`args.missing_lte: 5`, false},
		{`sql.op: update`, true},
		{`sql.op: [delete, drop]`, false},
		{`sql.rows_estimate_gt: 49`, true},
		{`sql.rows_estimate_gt: 50`, false},
		{`sql.rows_estimate_lte: 50`, true},
		{`dlp.contains: [pii]`, false},
		{`dlp.contains: [pii, secrets]`, true},
		{`dlp.contains: [aws_key]`, true},
		{`recipient.domain_not_in: [corp.example]`, true},
		{`recipient.domain_in: [evil.example]`, true},
		{`recipient.domain_in: [nowhere.example]`, false},
		{`money: true`, true},
		{`money.currency: usd`, true},
		{`money.currency: [EUR]`, false},
		{`money.amount_gt: 40`, true},
		{`money.amount_lte: 42.5`, true},
		{`money.amount_lt: 42.5`, false},
		{`injection.score_gte: 0.4`, true},
		{`injection.score_gte: 0.7`, false},
		{`command.dangerous: true`, true},
		{`command.signal: [delete_root, pipe_to_shell]`, true},
		{`command.signal: delete_root`, false},
		{`path.sensitive: true`, true},
		{`time.between: "09:00-17:00"`, true},
		{`time.outside: "09:00-17:00"`, false},
		{`time.between: "22:00-06:00"`, false},
		{`time.days: [mon, tue]`, true},
		{`time.days: [sat, sun]`, false},
		{`any: [{tool: nope}, {agent: bot-1}]`, true},
		{`any: [{tool: nope}, {agent: nope}]`, false},
		{`not: {tool: nope}`, true},
		{`not: {tool: shop.refund}`, false},
		{`{tool: shop.refund, args.amount_gt: 100}`, false},
	}
	for _, tc := range tests {
		t.Run(tc.when, func(t *testing.T) {
			when := tc.when
			if !strings.HasPrefix(when, "{") {
				when = "{" + when + "}"
			}
			src := "version: 1\nrules:\n  - id: r\n    when: " + when + "\n    then: deny\n"
			if is := Lint([]byte(src)); HasErrors(is) {
				t.Fatalf("lint: %v", is)
			}
			c := mustCompile(t, src)
			got := c.Evaluate(&f).RuleID == "r"
			if got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestREQ_GRD003_DefaultsPerMode(t *testing.T) {
	monitor := mustCompile(t, "version: 1\n")
	if monitor.Mode != Monitor {
		t.Fatalf("missing mode should be monitor, got %s", monitor.Mode)
	}
	set := NewSet(monitor)
	r := set.Evaluate(&Facts{Tool: "fs.write_file", Kind: KindWrite})
	if r.Action != Allow || r.WouldBe != RequireApproval || r.Enforced {
		t.Fatalf("monitor mode must allow and record the would-be decision: %+v", r)
	}
	enforce := mustCompile(t, "version: 1\nmode: enforce\n")
	enforce.Signature = SignatureStatus{Valid: true}
	set = NewSet(enforce)
	r = set.Evaluate(&Facts{Tool: "fs.write_file", Kind: KindWrite})
	if r.Action != RequireApproval || !r.Enforced || r.Deciding.RuleID != "default-write" {
		t.Fatalf("enforce mode write default: %+v", r)
	}
	r = set.Evaluate(&Facts{Tool: "fs.read_file", Kind: KindRead})
	if r.Action != Allow || r.Deciding.RuleID != "default-read" {
		t.Fatalf("enforce mode read default: %+v", r)
	}
	if r := NewSet().Evaluate(&Facts{Kind: KindWrite}); r.Action != Allow || r.WouldBe != RequireApproval {
		t.Fatalf("no policy should watch only: %+v", r)
	}
}

func TestGuessKind(t *testing.T) {
	tests := map[string]ToolKind{
		"get_user": KindRead, "listFiles": KindRead, "fs.read_file": KindRead, "search": KindRead,
		"github.search_issues": KindRead, "stripe.create_refund": KindWrite, "send_email": KindWrite,
		"get_and_delete": KindWrite, "frobnicate": KindWrite, "checkout": KindWrite, "db.query": KindRead,
		"shell.exec": KindWrite, "settings": KindWrite,
	}
	for tool, want := range tests {
		if got := GuessKind(tool); got != want {
			t.Errorf("%s: got %s want %s", tool, got, want)
		}
	}
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestREQ_GRD003_UnsignedEditsRunInMonitorMode(t *testing.T) {
	pub, priv := newKey(t)
	raw := []byte(specPolicy)
	sig, err := Sign(raw, priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(raw, sig, TrustedKeys{pub}, "local")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Signature.Valid || c.Mode != Enforce || c.ForcedMonitor {
		t.Fatalf("signed policy should enforce: %+v mode=%s", c.Signature, c.Mode)
	}
	edited := []byte(strings.Replace(specPolicy, "args.amount_lte: 5000", "args.amount_lte: 500000", 1))
	c, err = Load(edited, sig, TrustedKeys{pub}, "local")
	if err != nil {
		t.Fatal(err)
	}
	if c.Signature.Valid || c.Mode != Monitor || !c.ForcedMonitor || !strings.Contains(c.Signature.Reason, "edited") {
		t.Fatalf("edited policy must fall back to monitor: %+v mode=%s", c.Signature, c.Mode)
	}
	r := NewSet(c).Evaluate(&Facts{Tool: "stripe.create_refund", Kind: KindWrite, Args: map[string]any{"amount": 9_000_000}})
	if r.Action != Allow || r.Enforced {
		t.Fatalf("edited policy must not block: %+v", r)
	}
	// Unsigned, untrusted key, damaged signature.
	other, _ := newKey(t)
	for name, tc := range map[string]struct {
		sig     []byte
		trusted TrustedKeys
		reason  string
	}{
		"no signature":  {nil, TrustedKeys{pub}, "no signature"},
		"untrusted key": {sig, TrustedKeys{other}, "does not trust"},
		"damaged":       {[]byte("{oops"), TrustedKeys{pub}, "damaged"},
	} {
		st := Verify(raw, tc.sig, tc.trusted)
		if st.Valid || !strings.Contains(st.Reason, tc.reason) {
			t.Errorf("%s: %+v", name, st)
		}
	}
	// A signature cannot be moved to a different policy.
	var s Signature
	_ = json.Unmarshal(sig, &s)
	s.SHA256 = strings.Repeat("0", 64)
	moved, _ := json.Marshal(s)
	if Verify([]byte("version: 1\n"), moved, TrustedKeys{pub}).Valid {
		t.Fatal("signature accepted for different content")
	}
}

func TestREQ_GRD003_LocalCanOnlyTighten(t *testing.T) {
	central := mustCompile(t, `version: 1
mode: enforce
limits: { calls_per_minute: 60, identical_call_repeat: 5, money_moved: { currency: USD, per_agent_per_day: 1000 } }
rules:
  - id: refunds-small
    when: { tool: stripe.create_refund, args.amount_lte: 5000 }
    then: allow
  - id: no-drop
    when: { sql.op: drop }
    then: deny
`)
	central.Source = "central"
	local := mustCompile(t, `version: 1
mode: enforce
limits: { calls_per_minute: 600, identical_call_repeat: 3, money_moved: { currency: usd, per_agent_per_day: 200 } }
rules:
  - id: allow-drop
    when: { sql.op: drop }
    then: allow
  - id: hold-refunds
    when: { tool: stripe.create_refund }
    then: require_approval
`)
	local.Source = "local"
	set := NewSet(central, local)
	r := set.Evaluate(&Facts{Tool: "db.exec", Kind: KindWrite, HasSQL: true, SQLOp: "drop"})
	if r.Action != Deny || r.Deciding.Source != "central" || r.Deciding.RuleID != "no-drop" {
		t.Fatalf("local allow must not loosen a central deny: %+v", r)
	}
	r = set.Evaluate(&Facts{Tool: "stripe.create_refund", Kind: KindWrite, Args: map[string]any{"amount": 100}})
	if r.Action != RequireApproval || r.Deciding.Source != "local" {
		t.Fatalf("local rule must be able to tighten: %+v", r)
	}
	lim := set.EffectiveLimits(true)
	if lim.CallsPerMinute != 60 || lim.IdenticalCallRepeat != 3 || lim.MoneyMoved.PerAgentPerDay != 200 {
		t.Fatalf("limits must take the smallest value: %+v %+v", lim, lim.MoneyMoved)
	}
	// An unsigned local layer runs in monitor mode: it only changes WouldBe.
	local.Mode = Monitor
	r = set.Evaluate(&Facts{Tool: "stripe.create_refund", Kind: KindWrite, Args: map[string]any{"amount": 100}})
	if r.Action != Allow || r.WouldBe != RequireApproval {
		t.Fatalf("monitor layer must not enforce: %+v", r)
	}
	if lim := set.EffectiveLimits(true); lim.CallsPerMinute != 60 || lim.IdenticalCallRepeat != 5 {
		t.Fatalf("monitor layer limits must not be enforced: %+v", lim)
	}
}

func TestREQ_GRD003_Lint(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		errText string // substring of an error; "" means no errors
		warn    string // substring of a warning
		line    int
	}{
		{"spec example is clean", specPolicy, "", "Guard database proxy", 0},
		{"starter is clean", string(Starter(StarterOptions{Agent: "bot", Servers: []StarterServer{{Name: "fs", Tools: []string{"read_file", "write_file"}}}})), "", "", 0},
		{"not yaml", "version: 1\nrules: [\n", "not valid YAML", "", 0},
		{"missing version", "mode: monitor\n", "add \"version: 1\"", "", 0},
		{"bad version", "version: 2\n", "only version 1", "", 1},
		{"unknown top key", "version: 1\nrulez: []\n", "unknown key", "", 2},
		{"bad mode", "version: 1\nmode: strict\n", "not valid", "", 2},
		{"bad default", "version: 1\ndefaults: { write: maybe }\n", "not valid", "", 2},
		{"negative limit", "version: 1\nlimits: { calls_per_minute: -1 }\n", "must not be negative", "", 2},
		{"bad currency", "version: 1\nlimits: { money_moved: { currency: dollars, per_agent_per_day: 5 } }\n", "three-letter", "", 2},
		{"missing currency", "version: 1\nlimits: { money_moved: { per_agent_per_day: 5 } }\n", "amounts need a currency", "", 2},
		{"money tool without cap", "version: 1\ntools: { pay: { money: { amount: amount, currency: cur } } }\n", "", "no money_moved limit", 0},
		{"rule without id", "version: 1\nrules:\n  - when: { tool: x }\n    then: deny\n", "missing", "", 3},
		{"duplicate id", "version: 1\nrules:\n  - id: a\n    then: deny\n  - id: a\n    when: { tool: x }\n    then: deny\n", "already used", "", 5},
		{"bad id", "version: 1\nrules:\n  - id: Bad Id\n    then: deny\n", "lower-case", "", 3},
		{"unknown condition", "version: 1\nrules:\n  - id: a\n    when: { toool: x }\n    then: deny\n", "unknown condition", "", 4},
		{"bad regex", "version: 1\nrules:\n  - id: a\n    when: { args.x_regex: \"(\" }\n    then: deny\n", "does not compile", "", 4},
		{"in needs list", "version: 1\nrules:\n  - id: a\n    when: { args.x_in: 3 }\n    then: deny\n", "must be a list", "", 4},
		{"unknown dlp", "version: 1\nrules:\n  - id: a\n    when: { dlp.contains: [ssn] }\n    then: deny\n", "not a known data type", "", 4},
		{"on_timeout allow refused", "version: 1\nrules:\n  - id: a\n    then: { require_approval: { on_timeout: allow } }\n", "never allows", "", 4},
		{"timeout too long", "version: 1\nrules:\n  - id: a\n    then: { require_approval: { timeout: 48h } }\n", "24h maximum", "", 4},
		{"bad action", "version: 1\nrules:\n  - id: a\n    then: block\n", "not valid", "", 4},
		{"unreachable after catch-all", "version: 1\nrules:\n  - id: all\n    then: deny\n  - id: later\n    when: { tool: x }\n    then: allow\n", "", "never runs", 0},
		{"duplicate conditions", "version: 1\nrules:\n  - id: a\n    when: { tool: x }\n    then: deny\n  - id: b\n    when: { tool: x }\n    then: allow\n", "", "same conditions", 0},
		{"unknown redact", "version: 1\nredact: [secrets, dna]\n", "not a known data type", "", 2},
		{"bad threshold", "version: 1\ndetect: { injection_threshold: 2 }\n", "between 0 and 1", "", 2},
		{"write allowed in enforce", "version: 1\nmode: enforce\ndefaults: { write: allow }\n", "", "consider require_approval", 0},
		{"empty", "", "empty", "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			is := Lint([]byte(tc.src))
			if tc.errText == "" && HasErrors(is) {
				t.Fatalf("unexpected errors: %v", is)
			}
			if tc.errText != "" {
				found := false
				for _, i := range is {
					if i.Severity == SevError && strings.Contains(i.Message, tc.errText) {
						found = true
						if tc.line > 0 && i.Line != tc.line {
							t.Errorf("error on line %d, want %d: %v", i.Line, tc.line, i)
						}
					}
				}
				if !found {
					t.Fatalf("no error containing %q: %v", tc.errText, is)
				}
			}
			if tc.warn != "" {
				found := false
				for _, i := range is {
					if i.Severity == SevWarning && strings.Contains(i.Message, tc.warn) {
						found = true
					}
				}
				if !found {
					t.Fatalf("no warning containing %q: %v", tc.warn, is)
				}
			}
		})
	}
}

func TestJSONSchemaIsValidAndCoversTopLevelKeys(t *testing.T) {
	var s map[string]any
	if err := json.Unmarshal(JSONSchema, &s); err != nil {
		t.Fatalf("schema is not JSON: %v", err)
	}
	props := s["properties"].(map[string]any)
	for k := range topKeys {
		if _, ok := props[k]; !ok {
			t.Errorf("schema misses top-level key %s", k)
		}
	}
	when := s["$defs"].(map[string]any)["when"].(map[string]any)["properties"].(map[string]any)
	for _, k := range conditionKeys {
		if strings.HasPrefix(k, "args.") {
			continue
		}
		if _, ok := when[k]; !ok {
			t.Errorf("schema misses condition %s", k)
		}
	}
}

func TestMoney(t *testing.T) {
	tests := []struct {
		amount   float64
		unit     string
		currency string
		want     int64
		err      bool
	}{
		{4900, "minor", "usd", 4900, false},
		{49, "major", "USD", 4900, false},
		{49.995, "major", "USD", 5000, false},
		{1000, "major", "JPY", 1000, false},
		{1.5, "major", "KWD", 1500, false},
		{49.5, "minor", "USD", 0, true},
		{-1, "minor", "USD", 0, true},
		{1, "minor", "dollars", 0, true},
		{1, "weird", "USD", 0, true},
	}
	for _, tc := range tests {
		got, err := ToMinor(tc.amount, tc.unit, tc.currency)
		if (err != nil) != tc.err || got != tc.want {
			t.Errorf("ToMinor(%v,%s,%s) = %d,%v", tc.amount, tc.unit, tc.currency, got, err)
		}
	}
	if FormatMinor(4900, "usd") != "USD 49.00" || FormatMinor(1000, "JPY") != "JPY 1000" {
		t.Fatal("FormatMinor")
	}
}

func TestApprovalValidForFromPolicy(t *testing.T) {
	src := "version: 1\nmode: monitor\napproval_valid_for: 15m\n"
	c := mustCompile(t, src)
	if c.Policy.ApprovalValidFor != "15m" {
		t.Fatalf("%+v", c.Policy)
	}
	if issues := Lint([]byte("version: 1\napproval_valid_for: soon\n")); !HasErrors(issues) {
		t.Fatal("bad duration accepted")
	}
	if issues := Lint([]byte("version: 1\napproval_valid_for: 48h\n")); !HasErrors(issues) {
		t.Fatal("duration over 24h accepted")
	}
}
