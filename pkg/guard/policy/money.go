// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package policy

import (
	"fmt"
	"math"
	"strings"
)

// Currencies whose minor unit is not 1/100 (ISO 4217). Every other valid
// three-letter code uses two decimals.
var currencyExp = map[string]int{
	"BIF": 0, "CLP": 0, "DJF": 0, "GNF": 0, "ISK": 0, "JPY": 0, "KMF": 0, "KRW": 0, "PYG": 0,
	"RWF": 0, "UGX": 0, "UYI": 0, "VND": 0, "VUV": 0, "XAF": 0, "XOF": 0, "XPF": 0,
	"BHD": 3, "IQD": 3, "JOD": 3, "KWD": 3, "LYD": 3, "OMR": 3, "TND": 3,
}

// currencyExponent returns the number of minor-unit digits for an ISO 4217
// code (case-insensitive). Codes must be three ASCII letters.
func currencyExponent(code string) (int, bool) {
	c := strings.ToUpper(strings.TrimSpace(code))
	if len(c) != 3 {
		return 0, false
	}
	for _, r := range c {
		if r < 'A' || r > 'Z' {
			return 0, false
		}
	}
	if e, ok := currencyExp[c]; ok {
		return e, true
	}
	return 2, true
}

// CurrencyExponent is the exported form of currencyExponent.
func CurrencyExponent(code string) (int, bool) { return currencyExponent(code) }

// ToMinor converts an amount to minor units. unit is "minor" (the value is
// already in cents and must be a whole number) or "major" (dollars).
func ToMinor(amount float64, unit, currency string) (int64, error) {
	exp, ok := currencyExponent(currency)
	if !ok {
		return 0, fmt.Errorf("currency %q is not a three-letter code", currency)
	}
	if math.IsNaN(amount) || math.IsInf(amount, 0) || amount < 0 {
		return 0, fmt.Errorf("amount %v is not a valid amount", amount)
	}
	switch unit {
	case "", "minor":
		if amount != math.Trunc(amount) {
			return 0, fmt.Errorf("amount %v in minor units must be a whole number", amount)
		}
		if amount > math.MaxInt64/2 {
			return 0, fmt.Errorf("amount %v is too large", amount)
		}
		return int64(amount), nil
	case "major":
		v := math.Round(amount * math.Pow10(exp))
		if v > math.MaxInt64/2 {
			return 0, fmt.Errorf("amount %v is too large", amount)
		}
		return int64(v), nil
	}
	return 0, fmt.Errorf("unit %q is not valid (use minor or major)", unit)
}

// MajorToMinor converts a limit written in major units.
func MajorToMinor(amount float64, currency string) int64 {
	exp, _ := currencyExponent(currency)
	return int64(math.Round(amount * math.Pow10(exp)))
}

// FormatMinor renders minor units as "USD 49.00".
func FormatMinor(minor int64, currency string) string {
	exp, _ := currencyExponent(currency)
	c := strings.ToUpper(currency)
	if exp == 0 {
		return fmt.Sprintf("%s %d", c, minor)
	}
	return fmt.Sprintf("%s %.*f", c, exp, float64(minor)/math.Pow10(exp))
}
