// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package engine

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// UnmarshalJSON reads an amount as {"amount_minor": 4900, "currency": "EUR"}
// or as the helper libraries send it: {"amount": "49.00", "currency": "EUR"}.
// Money without an amount is refused: taken as 0, it would pass every limit.
func (m *Money) UnmarshalJSON(b []byte) error {
	var v struct {
		AmountMinor *int64          `json:"amount_minor"`
		Amount      json.RawMessage `json:"amount"`
		Currency    string          `json:"currency"`
		Customer    string          `json:"customer"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return fmt.Errorf("read money: %w", err)
	}
	*m = Money{Currency: strings.ToUpper(strings.TrimSpace(v.Currency)), Customer: v.Customer}
	if v.AmountMinor != nil {
		m.AmountMinor = *v.AmountMinor
		return nil
	}
	s := strings.Trim(string(v.Amount), `"`)
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("read money: say how much, as amount_minor or as amount")
	}
	if m.AmountMinor, err = policy.ToMinor(f, "major", m.Currency); err != nil {
		return fmt.Errorf("read money: %w", err)
	}
	return nil
}
