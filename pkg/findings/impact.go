// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

// The business impact a person has not written yet is filled in from what
// the checks know about the finding, and from nothing else: whether the code
// is reached, who can reach it, what it handles, and money at risk with the
// way it was worked out. It says "Kestiro" as its author and goes away as
// soon as a person writes or clears the text.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// ImpactFrom puts the known facts of a finding into words; "" when nothing
// is known.
func ImpactFrom(kind string, c ContextFactors, confirmed bool) string {
	var out []string
	switch {
	case c.InternetExposed && c.Reachable:
		out = append(out, "The app runs this code, and it can be reached from the internet.")
	case c.InternetExposed:
		out = append(out, "It can be reached from the internet.")
	case c.Reachable:
		out = append(out, "The app runs this code.")
	}
	if c.HandlesMoneyOrPII {
		out = append(out, "It handles money or personal data.")
	}
	if c.Money > 0 {
		t := "Up to " + Amount(c.Money, c.Currency) + " is at risk"
		if how := strings.TrimRight(strings.TrimSpace(c.MoneyHow), "."); how != "" {
			t += " (" + how + ")"
		}
		out = append(out, t+".")
	}
	if len(out) == 0 {
		return "" // that a flaw is there says nothing about the business
	}
	if confirmed {
		out = append(out, "Kestiro reproduced the flaw.")
	}
	return strings.Join(out, " ")
}

// fillImpact keeps the text Kestiro wrote in step with what is known now. A
// text from a person or another tool is left alone, and so is an empty one a
// person cleared.
func fillImpact(ctx context.Context, tx dbtx, uid, now string) error {
	var kind, cj, label, text, by string
	var touched int
	if err := tx.QueryRowContext(ctx, `SELECT kind, context_json, label, business_impact, business_impact_by,
		(SELECT COUNT(*) FROM finding_events e WHERE e.finding_uid=findings.uid AND e.kind='impact') FROM findings WHERE uid=?`, uid).
		Scan(&kind, &cj, &label, &text, &by, &touched); err != nil {
		return fmt.Errorf("read finding: %w", err)
	}
	if touched > 0 || (text != "" && by != SystemActor) {
		return nil
	}
	var c ContextFactors
	_ = json.Unmarshal([]byte(cj), &c)
	want := ImpactFrom(kind, c, core.ProofLabel(label) == core.LabelVerified)
	if want == text {
		return nil
	}
	author, at := SystemActor, any(now)
	if want == "" {
		author, at = "", nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET business_impact=?, business_impact_by=?, business_impact_at=? WHERE uid=?`, want, author, at, uid); err != nil {
		return fmt.Errorf("update finding: %w", err)
	}
	return nil
}
