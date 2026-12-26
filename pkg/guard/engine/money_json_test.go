// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package engine

import (
	"encoding/json"
	"testing"
)

// The helper libraries send whole units. They used to be read as nothing, so
// no money limit ever applied to them.
func TestREQ_GAP052_MoneyFromHelpersCounts(t *testing.T) {
	for in, want := range map[string]Money{
		`{"amount":"900.00","currency":"eur"}`:                    {AmountMinor: 90000, Currency: "EUR"},
		`{"amount":19.99,"currency":"USD","customer":"c1"}`:       {AmountMinor: 1999, Currency: "USD", Customer: "c1"},
		`{"amount":"5000","currency":"JPY"}`:                      {AmountMinor: 5000, Currency: "JPY"},
		`{"amount_minor":4900,"currency":"USD"}`:                  {AmountMinor: 4900, Currency: "USD"},
		`{"amount_minor":0,"currency":"USD"}`:                     {Currency: "USD"},
		`{"amount_minor":100,"amount":"900.00","currency":"USD"}`: {AmountMinor: 100, Currency: "USD"},
	} {
		var m Money
		if err := json.Unmarshal([]byte(in), &m); err != nil || m != want {
			t.Errorf("%s: %+v, %v", in, m, err)
		}
	}
	for _, in := range []string{`{"currency":"USD"}`, `{"amount":"a lot","currency":"USD"}`, `{"amount":-5,"currency":"USD"}`, `{"amount":5}`} {
		var m Money
		if err := json.Unmarshal([]byte(in), &m); err == nil {
			t.Errorf("%s was read as %+v", in, m)
		}
	}
	b, _ := json.Marshal(Money{AmountMinor: 1, Currency: "USD"})
	var back Money
	if err := json.Unmarshal(b, &back); err != nil || back.AmountMinor != 1 {
		t.Fatalf("%s: %+v, %v", b, back, err)
	}
}
