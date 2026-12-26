// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

// The scan engine has two more families of code checks than the API contract
// (ScanKind and FindingKind: code, secrets, deps, config, ci, ai, mcp):
// frontend (XSS in React/Vue/DOM code) and cms (WordPress). The contract
// counts both as "code". Everything the API sends is mapped into the
// contract's values, and a request for "code" runs both families too, so a
// console scan finds what `kestiro scan` finds.
var codeSubKinds = []string{"frontend", "cms"}

// contractKind maps an engine kind to the contract's value; ok is false for a
// kind the contract has no place for.
func contractKind(k string) (string, bool) {
	if validKind[k] {
		return k, true
	}
	for _, sub := range codeSubKinds {
		if k == sub {
			return "code", true
		}
	}
	return "", false
}

// contractKinds maps a stored scan's kinds into the contract's values, in
// order, without repeats. It never returns nil.
func contractKinds(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, k := range in {
		c, ok := contractKind(k)
		if !ok || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

// engineKinds expands the contract's kinds into the engine's: "code" adds the
// frontend and cms families.
func engineKinds(in []string) []string {
	out := make([]string, 0, len(in)+len(codeSubKinds))
	for _, k := range in {
		out = append(out, k)
		if k == "code" {
			out = append(out, codeSubKinds...)
		}
	}
	return out
}
