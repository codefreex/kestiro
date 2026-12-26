// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package storeproxy

import (
	"fmt"
	"strings"
	"sync"

	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// RuleStoreSettings is the built-in rule's id (shown in decisions and
// session records).
const RuleStoreSettings = "store-settings-change-needs-approval"

// setupArg marks requests that change how the store itself works.
const setupArg = "changes_store_settings"

// builtinRules hold changes of the store itself for a person: its payment
// methods, taxes, shipping, discounts and other settings. Recovery does not
// record those, so nobody could take them back. They are a policy layer of
// their own: a local policy can be stricter, never looser.
const builtinRules = `version: 1
mode: enforce
defaults:
  read: allow
  write: allow
rules:
  - id: ` + RuleStoreSettings + `
    description: Agents change the store itself only with a person's approval.
    when:
      args.` + setupArg + `_eq: true
    then:
      require_approval: This changes the store itself, for example its payment methods, taxes, shipping, discounts or other settings, and Kestiro cannot undo it. A person must approve it first.
`

var compiled = sync.OnceValues(func() (*policy.Compiled, error) {
	p, err := policy.Parse([]byte(builtinRules))
	if err != nil {
		return nil, fmt.Errorf("built-in store rules: %w", err)
	}
	return policy.Compile(p, []byte(builtinRules), "built-in store rules")
})

// Layer adds the built-in store rules to a policy set, for
// gateway.Gateway.Derive. They follow the mode of the person's policy:
// while that only watches, they only record what they would have done.
func Layer(base *policy.Set) *policy.Set {
	b, err := compiled()
	if err != nil || base == nil {
		return base
	}
	l := *b
	l.Mode = base.Mode()
	if len(base.Layers) == 0 {
		l.Mode = policy.Monitor
	}
	out := &policy.Set{Layers: make([]*policy.Compiled, 0, len(base.Layers)+1)}
	out.Layers = append(append(out.Layers, base.Layers...), &l)
	return out
}

// shopifyCatalog are the parts of Shopify outside orders, products and
// customers that only sort or describe those. Everything else is the store
// itself: discounts, themes, scripts, payments, shipping, policies.
var shopifyCatalog = []string{"product", "order", "customer", "draftorder", "collect", "customcollection", "smartcollection", "tags", "metafield", "metaobject",
	"translation", "file", "staged", "inventory", "fulfillment", "return", "refund", "publishable", "segment"}

func shopifySetup(name string) bool {
	name = strings.ReplaceAll(strings.ToLower(name), "_", "")
	for _, p := range shopifyCatalog {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}
