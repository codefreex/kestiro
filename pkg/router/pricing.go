// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/router/config"
)

// Prices resolve what a model costs. Prices are configuration (prices: in
// config.yaml), because provider price lists change. Kestiro ships no list
// prices of its own: a cloud model with no price set is costed at the
// deliberately high budget.unknown_price, so budgets still hold, and the user
// is told to set the real price.
type Prices struct {
	table   map[string]config.Price
	unknown config.Price
}

// NewPrices builds the price table from config.
func NewPrices(cfg *config.Config) Prices {
	return Prices{table: cfg.Prices, unknown: cfg.Budget.UnknownPrice}
}

// Lookup returns the price for provider:model. Exact entries win over
// provider:* entries. Models served on this machine or network with no
// price set cost nothing.
func (p Prices) Lookup(spec Spec, model string) budget.Price {
	// gemini is another name for google: a price set under either applies.
	names := []string{spec.Name}
	switch spec.Name {
	case "gemini":
		names = append(names, "google")
	case "google":
		names = append(names, "gemini")
	}
	for _, suffix := range []string{model, "*"} {
		for _, n := range names {
			if pr, ok := p.table[n+":"+suffix]; ok {
				return budget.Price{InputPerMTok: pr.InputPerMTok, OutputPerMTok: pr.OutputPerMTok, Known: true}
			}
		}
	}
	if spec.Local {
		return budget.Price{Known: true}
	}
	return budget.Price{InputPerMTok: p.unknown.InputPerMTok, OutputPerMTok: p.unknown.OutputPerMTok, Known: false}
}
