// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package detect

import (
	"sort"

	"github.com/codefreex/kestiro/pkg/redact"
)

// DLP categories used in policy conditions (dlp.contains) and the policy
// redact list. Every redact.Kind name (aws_key, email, ...) is accepted too.
const (
	DLPSecrets     = "secrets"
	DLPPII         = "pii"
	DLPCardNumbers = "card_numbers"
	DLPEmails      = "emails"
	DLPBulkPII     = "bulk_pii"
)

// DLPCategories lists the category names a policy may use.
var DLPCategories = []string{DLPSecrets, DLPPII, DLPCardNumbers, DLPEmails, DLPBulkPII}

// DefaultBulkThreshold is how many personal values (email addresses, card
// numbers) in one payload count as "customer records over a volume
// threshold" (GRD-005).
const DefaultBulkThreshold = 20

var secretKinds = map[redact.Kind]bool{
	redact.KindAWSKey: true, redact.KindGitHub: true, redact.KindSlack: true, redact.KindStripe: true,
	redact.KindOpenAI: true, redact.KindAnthropic: true, redact.KindGoogle: true, redact.KindPrivateKey: true,
	redact.KindJWT: true, redact.KindPassword: true, redact.KindBearer: true, redact.KindConnURL: true,
	redact.KindGeneric: true,
}

// KnownDLPName reports whether name is a category or a redact kind.
func KnownDLPName(name string) bool {
	for _, c := range DLPCategories {
		if c == name {
			return true
		}
	}
	switch redact.Kind(name) {
	case redact.KindEmail, redact.KindCard, redact.KindIPv4:
		return true
	}
	return secretKinds[redact.Kind(name)]
}

// DLPResult lists what sensitive data a payload holds. It never holds the
// values themselves.
type DLPResult struct {
	// Categories that matched, sorted: secrets, pii, card_numbers, emails,
	// bulk_pii.
	Categories []string `json:"categories,omitempty"`
	// Kinds counts matches per redact kind (aws_key, email, ...).
	Kinds map[string]int `json:"kinds,omitempty"`
}

// Has reports whether name (a category or a redact kind) matched.
func (r DLPResult) Has(name string) bool {
	for _, c := range r.Categories {
		if c == name {
			return true
		}
	}
	return r.Kinds[name] > 0
}

// Empty reports whether nothing sensitive was found.
func (r DLPResult) Empty() bool { return len(r.Categories) == 0 }

// DLPOptions tunes DLP.
type DLPOptions struct {
	// BulkThreshold overrides DefaultBulkThreshold when > 0.
	BulkThreshold int
	// IncludeIPs also reports IPv4 addresses as personal data.
	IncludeIPs bool
}

// DLP scans text (often a JSON payload) for secrets and personal data using
// the shared redact rules, so what Guard blocks is exactly what Kestiro
// would mask.
func DLP(text string, o DLPOptions) DLPResult {
	if text == "" {
		return DLPResult{}
	}
	ms := redact.Find(text, redact.Options{IncludeIPs: o.IncludeIPs})
	if len(ms) == 0 {
		return DLPResult{}
	}
	kinds := make(map[string]int, 4)
	cats := map[string]bool{}
	personal := 0
	for _, m := range ms {
		kinds[string(m.Kind)]++
		switch {
		case secretKinds[m.Kind]:
			cats[DLPSecrets] = true
		case m.Kind == redact.KindEmail:
			cats[DLPEmails] = true
			cats[DLPPII] = true
			personal++
		case m.Kind == redact.KindCard:
			cats[DLPCardNumbers] = true
			cats[DLPPII] = true
			personal++
		case m.Kind == redact.KindIPv4:
			cats[DLPPII] = true
		}
	}
	bulk := o.BulkThreshold
	if bulk <= 0 {
		bulk = DefaultBulkThreshold
	}
	if personal >= bulk {
		cats[DLPBulkPII] = true
	}
	out := DLPResult{Kinds: kinds}
	for c := range cats {
		out.Categories = append(out.Categories, c)
	}
	sort.Strings(out.Categories)
	return out
}

// Mask replaces every sensitive value whose category or kind is in names
// with "[REDACTED:<kind>]". Values of other kinds are left alone. It is
// used to clean tool results before the agent sees them (policy redact).
func Mask(text string, names []string) string {
	if text == "" || len(names) == 0 {
		return text
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	ms := redact.Find(text, redact.Options{IncludeIPs: want[string(redact.KindIPv4)]})
	var b []byte
	prev := 0
	for _, m := range ms {
		if !maskWanted(m.Kind, want) {
			continue
		}
		b = append(b, text[prev:m.Start]...)
		b = append(b, "[REDACTED:"+string(m.Kind)+"]"...)
		prev = m.End
	}
	if prev == 0 && b == nil {
		return text
	}
	b = append(b, text[prev:]...)
	return string(b)
}

func maskWanted(k redact.Kind, want map[string]bool) bool {
	if want[string(k)] {
		return true
	}
	switch {
	case secretKinds[k]:
		return want[DLPSecrets]
	case k == redact.KindEmail:
		return want[DLPEmails] || want[DLPPII]
	case k == redact.KindCard:
		return want[DLPCardNumbers] || want[DLPPII]
	case k == redact.KindIPv4:
		return want[DLPPII]
	}
	return false
}
