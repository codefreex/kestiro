// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/agenttools"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/shield"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// Connector tools for threads (WP-2). routes_missions.go asks
// threadExtensionTools for them; a thread is offered only the connectors a
// person attached to it ("connector:github"). Calls go through the thread's
// gate and then through Guard; tokens stay on this computer.
func init() {
	threadExtensionTools = func(s *Server) []agenttools.Tool {
		st := &connectors.Store{DB: s.o.DB, Keys: lazyKeys{s}, Now: s.o.Now}
		var (
			once sync.Once
			gw   *gateway.Gateway
			gerr error
		)
		g := func(ctx context.Context) (gateway.Backend, error) {
			once.Do(func() {
				gp := s.gpaths
				check, err := s.guardResultCheck(ctx)
				if err != nil {
					gerr = err
					return
				}
				rt, err := guard.Open(ctx, s.o.DB, guard.Options{Paths: &gp, ApprovalWait: -1, ResultCheck: check})
				if err != nil {
					gerr = err
					return
				}
				s.watchGuardRuntime(rt)
				gw = gateway.New(rt, gateway.Options{ApprovalWait: -1, NoCloud: true, Logf: s.logf})
				go func() { <-s.runCtx.Done(); gw.Close() }()
			})
			if gerr != nil {
				return nil, gerr
			}
			return gw, nil
		}
		// A scheduled job's notes reach its threads through a read tool,
		// fenced as data (see package watchers).
		jobs := &watchers.Store{DB: s.o.DB, Now: s.o.Now}
		return append(append(connectors.Tools(st, g), watchers.Tools(jobs, s.o.Runners.Upgrade)...), watchers.RuleTool(jobs, s.jobBlockRule))
	}
}

// jobRuleLife is how long a block rule that a scheduled job adds works when
// nobody fixes the finding or removes the rule.
const jobRuleLife = 14 * 24 * time.Hour

// JobBlockRules adds the temporary block rule of a confirmed finding for a
// scheduled job, the same rule as kestiro runtime rules add --finding.
func JobBlockRules(fnd *findings.Store, rules *shield.RuleStore, now func() time.Time) watchers.RuleFunc {
	return func(ctx context.Context, r watchers.RuleRequest) (watchers.Rule, error) {
		f, err := fnd.Get(ctx, r.ProjectID, r.Finding)
		if err != nil {
			return watchers.Rule{}, fmt.Errorf("there is no finding %s in this project", r.Finding)
		}
		active, err := rules.Active(ctx)
		if err != nil {
			return watchers.Rule{}, err
		}
		say := func(x shield.TempRule) string {
			return fmt.Sprintf("Rule %s for %s: %s on %s, %s.", x.ID, f.ID, x.AttackLabel(), x.Path, x.Mode.Label())
		}
		for _, x := range active {
			if x.FindingUID == f.UID {
				return watchers.Rule{ID: x.ID, Text: say(x)}, nil
			}
		}
		if f.Label == core.LabelVerified && shield.InferRoute(f).Path == "" {
			return watchers.Rule{}, fmt.Errorf("Kestiro does not know which page of the app %[1]s is on, so a person has to add this rule: kestiro runtime rules add --finding %[1]s --route /path", f.ID)
		}
		nr, err := shield.RuleFromFinding(f, shield.FromFinding{Mode: shield.ModeBlock, Actor: "Kestiro scheduled job", TTL: jobRuleLife}, now())
		if err != nil {
			return watchers.Rule{}, err
		}
		if nr, err = rules.Add(ctx, nr); err != nil {
			return watchers.Rule{}, err
		}
		return watchers.Rule{ID: nr.ID, Text: say(nr) + " It ends when the finding is fixed, and after 14 days at the latest.", Added: true}, nil
	}
}

func (s *Server) jobBlockRule(ctx context.Context, r watchers.RuleRequest) (watchers.Rule, error) {
	out, err := JobBlockRules(s.fnd, s.rules, s.now)(ctx, r)
	if err != nil || !out.Added {
		return out, err
	}
	s.bus.Publish(RuntimeEvent{Source: "guard", Kind: "block_rule.added", ActorKind: "kestiro", ActorName: "Kestiro", Title: "A scheduled job added a temporary block rule for " + r.Finding,
		Subject: &SubjectRef{Type: "finding", ID: r.Finding}})
	return out, nil
}
