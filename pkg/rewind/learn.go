// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// RuleProposal is a Guard rule Kestiro suggests after a recovery so the
// same action needs approval next time (REC-013, 08 B2 step 12). It is a
// complete policy document so it can be checked with `kestiro guard
// policy lint` and merged into a policy by a person.
type RuleProposal struct {
	ID         string `json:"id"`
	RecoveryID string `json:"recovery_id"`
	Agent      string `json:"agent,omitempty"`
	Reason     string `json:"reason"`
	YAML       string `json:"yaml"`
}

// Propose builds the rule proposal for a plan. It is pure.
func Propose(p *Plan, agent, recoveryID string) *RuleProposal {
	ops := map[string]bool{}
	maxRows := 0
	var tables []string
	for _, a := range p.Activity {
		tables = append(tables, a.Table)
		if a.Inserts > 0 {
			ops["insert"] = true
		}
		if a.Updates > 0 {
			ops["update"] = true
		}
		if a.Deletes > 0 {
			ops["delete"] = true
		}
		if a.MaxRowsOneWrite > maxRows {
			maxRows = a.MaxRowsOneWrite
		}
	}
	for _, c := range p.SchemaChanges {
		for _, tag := range []string{"TRUNCATE", "DROP", "ALTER"} {
			if strings.HasPrefix(c, tag) {
				ops[strings.ToLower(tag)] = true
			}
		}
	}
	for _, x := range p.Schema {
		if !slices.Contains(tables, x.Ref) {
			tables = append(tables, x.Ref)
		}
	}
	var opList []string
	for o := range ops {
		opList = append(opList, o)
	}
	sort.Strings(opList)
	sort.Strings(tables)

	short := recoveryID
	if i := strings.IndexByte(short, '_'); i >= 0 && len(short) > i+9 {
		short = short[:i+9]
	}
	id := "learned-" + strings.ReplaceAll(short, "_", "-")
	who := "an agent"
	if agent != "" {
		who = agent
	}
	desc := fmt.Sprintf("Learned from recovery %s: ask a person before %s writes to %s again.", recoveryID, who, strings.Join(tables, ", "))
	// The planner estimates rows for UPDATE and DELETE only. Any other
	// operation under a limit on rows would never match, so it gets a rule
	// of its own without one.
	threshold := 0
	var counted, others []string
	for _, o := range opList {
		if maxRows > 10 && (o == "update" || o == "delete") {
			counted, threshold = append(counted, o), 10
		} else {
			others = append(others, o)
		}
	}
	msg := fmt.Sprintf("This kind of change by %s had to be recovered before (recovery %s), so a person must approve it.", who, recoveryID)
	type rule struct {
		ID          string         `yaml:"id"`
		Description string         `yaml:"description"`
		When        map[string]any `yaml:"when"`
		Then        map[string]any `yaml:"then"`
	}
	doc := struct {
		Version int    `yaml:"version"`
		Rules   []rule `yaml:"rules"`
	}{Version: 1}
	add := func(ruleID string, ops []string, rows int) {
		when := map[string]any{"sql.op": ops}
		if agent != "" {
			when["agent"] = agent
		}
		if rows > 0 {
			when["sql.rows_estimate_gt"] = rows
		}
		doc.Rules = append(doc.Rules, rule{ID: ruleID, Description: desc, When: when,
			Then: map[string]any{"require_approval": map[string]any{"message": msg}}})
	}
	if len(counted) > 0 {
		add(id, counted, threshold)
	}
	if len(others) > 0 {
		other := id
		if len(counted) > 0 {
			other += "-other"
		}
		add(other, others, 0)
	}
	b, _ := yaml.Marshal(doc)
	subject := "An agent"
	if agent != "" {
		subject = "Agent " + agent
	}
	reason := fmt.Sprintf("%s changed %s (%s) and the changes had to be recovered.", subject, strings.Join(tables, ", "), strings.Join(opList, ", "))
	if threshold > 0 {
		reason += fmt.Sprintf(" The rule asks for approval when one %s would change more than %d rows", strings.Join(counted, " or "), threshold)
		if len(others) > 0 {
			reason += ", and for every " + strings.Join(others, ", ")
		}
		reason += "."

	}
	return &RuleProposal{ID: id, RecoveryID: recoveryID, Agent: agent, Reason: reason,
		YAML: "# Suggested by Kestiro after a recovery. Review it, then add it to your Guard policy.\n" + string(b)}
}
