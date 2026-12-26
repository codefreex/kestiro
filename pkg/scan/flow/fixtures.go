// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

// RuleFixture is a short file in which the engine must find one kind of
// weakness (Pos) and a near twin in which it must not (Neg). The scan
// package registers a rule from it for languages whose rules come only
// from data flow, and the rule tests run both through the whole scanner.
type RuleFixture struct {
	Lang     string // the scan package's language name
	Slug     string // the rule's weakness name ("sql-injection")
	Sink     Sink
	Pos, Neg string
}

var ruleFixtures []RuleFixture

func addFixtures(lang string, fs []RuleFixture) {
	for _, f := range fs {
		f.Lang = lang
		ruleFixtures = append(ruleFixtures, f)
	}
}

// RuleFixtures lists the fixtures of every language that has them.
func RuleFixtures() []RuleFixture { return append([]RuleFixture(nil), ruleFixtures...) }
