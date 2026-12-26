// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package redact

import (
	"strings"
	"testing"
)

// Seeded secrets used by acceptance tests. They are fake and only shaped like real ones.
var seeded = map[Kind]string{
	KindAWSKey:    "AKIAIOSFODNN7EXAMPLE",
	KindGitHub:    "ghp_" + strings.Repeat("a1B2", 9),
	KindStripe:    "sk_test_" + strings.Repeat("Z9y8", 6),
	KindOpenAI:    "sk-proj-" + strings.Repeat("Qw3r", 8),
	KindAnthropic: "sk-ant-api03-" + strings.Repeat("Xy7z", 8),
	KindSlack:     "xoxb-1234567890-abcdefghijkl",
	KindJWT:       "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk_LMNOP",
	KindEmail:     "jane.doe@example.org",
	KindCard:      "4242 4242 4242 4242",
}

func TestREQ_INT004_NoSeededSecretInModelTraffic(t *testing.T) {
	var b strings.Builder
	for k, v := range seeded {
		b.WriteString(string(k) + " value: " + v + "\n")
	}
	b.WriteString("db: postgres://app:Sup3rS3cret!@db.internal:5432/shop\n")
	b.WriteString(`config: password = "hunter22hunter"` + "\n")
	in := b.String()

	s := NewSession(Options{})
	out := s.Redact(in)
	for k, v := range seeded {
		if strings.Contains(out, v) {
			t.Errorf("%s leaked into redacted payload", k)
		}
	}
	for _, leak := range []string{"Sup3rS3cret!", "hunter22hunter"} {
		if strings.Contains(out, leak) {
			t.Errorf("%q leaked", leak)
		}
	}
	if got := s.Restore(out); got != in {
		t.Fatalf("restore mismatch:\n got %q\nwant %q", got, in)
	}
}

func TestREQ_ENT009_LogMaskingOneWay(t *testing.T) {
	line := "user jane.doe@example.org used key AKIAIOSFODNN7EXAMPLE"
	got := String(line)
	if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(got, "jane.doe@example.org") {
		t.Fatalf("not masked: %s", got)
	}
	if !strings.Contains(got, "[REDACTED:aws_key]") || !strings.Contains(got, "[REDACTED:email]") {
		t.Fatalf("missing markers: %s", got)
	}
}

func TestSamePlaceholderForSameValue(t *testing.T) {
	s := NewSession(Options{})
	out := s.Redact("a@b.io and again a@b.io")
	if strings.Count(out, "«KST_EMAIL_1»") != 2 || s.Count() != 1 {
		t.Fatalf("got %q", out)
	}
}

func TestNoFalseCardOnRandomDigits(t *testing.T) {
	if Contains("order 1234567890123 shipped") {
		t.Fatal("non-Luhn number treated as card")
	}
}

func TestIPsOnlyWhenAsked(t *testing.T) {
	if len(Find("host 10.1.2.3", Options{})) != 0 {
		t.Fatal("ip redacted without IncludeIPs")
	}
	if len(Find("host 10.1.2.3", Options{IncludeIPs: true})) != 1 {
		t.Fatal("ip not found with IncludeIPs")
	}
}

func TestWordsThatEndInSkAreNoKeys(t *testing.T) {
	key := "sk-" + "proj-" + strings.Repeat("Qw3r", 12)
	uuidKey := "sk-" + "lf-0f3b2c1d-9a8b-4c7d-8e6f-1a2b3c4d5e6f"
	for _, s := range []string{
		"/assets/schibsted-grotesk-latin-wght-normal-BbzFLZTg.woff2",
		"class=task-management-dashboard-component",
		"id: task-0f3b2c1d9a8b4c7d8e6f1a2b3c4d5e6f",
		"helpdesk-integration-settings-page and risk-assessment-summary-table",
		`"\ntask-management-dashboard-component"`,
	} {
		if f := Find(s, Options{}); len(f) != 0 {
			t.Errorf("%q taken for a key: %+v", s, f)
		}
	}
	for _, s := range []string{key, "KEY=" + key, `"line\n` + key + `"`, "x" + key, "OPENAI_API_KEY_" + key, `"\n` + uuidKey + `"`, "key " + uuidKey, "/" + uuidKey, "task-" + key, "task-list-of-the-desk-" + key} {
		if len(Find(s, Options{})) == 0 {
			t.Errorf("the key in %q was missed", s)
		}
	}
}
