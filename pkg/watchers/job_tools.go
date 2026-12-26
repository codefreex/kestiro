// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package watchers

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/agenttools"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/redact"
)

const (
	// EventExtension is attached to a run that an event started.
	EventExtension = "scheduled-job:event"
	// EventToolName reads what started the run.
	EventToolName = "scheduled_job_event"
	// UpgradeExtension is attached to runs that may propose upgrades.
	UpgradeExtension = "scheduled-job:upgrades"
	// UpgradeToolName opens pull requests that upgrade vulnerable packages.
	UpgradeToolName = "upgrade_packages"
	// RuleExtension is attached to runs that may add temporary block rules.
	RuleExtension = "scheduled-job:block-rules"
	// RuleToolName adds a temporary block rule for a confirmed finding.
	RuleToolName = "add_block_rule"
)

// Tools returns the tools only the threads of scheduled jobs get.
func Tools(st *Store, upgrade UpgradeFunc) []agenttools.Tool {
	out := []agenttools.Tool{NotesTool(st), eventTool{st: st}}
	if upgrade != nil {
		out = append(out, upgradeTool{st: st, run: upgrade})
	}
	return out
}

type eventTool struct{ st *Store }

func (eventTool) Spec() agenttools.Spec {
	return agenttools.Spec{Name: EventToolName, Description: "Read what happened that started this run: the finding, advisory, held action, incident or restore, in the words Kestiro recorded.",
		Action: autonomy.ActScan, Verb: "Read what started this run", Extension: EventExtension}
}

func (t eventTool) Run(ctx context.Context, c agenttools.Call) (agenttools.Result, error) {
	run, err := t.st.RunByTask(ctx, c.MissionID)
	if err != nil || run.SourceID == "" {
		return agenttools.Result{}, errors.New("this thread was not started by an event")
	}
	s, err := t.st.Signal(ctx, run.SourceID, run.StartedAt)
	if errors.Is(err, ErrNotFound) {
		return agenttools.Result{Summary: "Only the id is known", Output: "Event " + run.SourceID + ". Nothing more was recorded about it."}, nil
	}
	if err != nil {
		return agenttools.Result{}, err
	}
	return agenttools.Result{Summary: "Read what started this run",
		Output: redact.String(fmt.Sprintf("%s (%s), %s:\n%s", eventWords(s.Kind), s.SourceID, s.At.Format("2006-01-02 15:04 UTC"), s.Detail))}, nil
}

// UpgradeRequest asks for pull requests that upgrade vulnerable packages.
type UpgradeRequest struct {
	ProjectID string
	Root      string
	// Findings limits the upgrades to these findings. Empty means every open
	// finding about a package.
	Findings []string
	// AtMost is how many upgrades may be proposed.
	AtMost int
	// Level is the most the job may do on its own. At "Ask first" every pull
	// request waits for a person.
	Level autonomy.Level
}

// Upgrade is what happened to one vulnerable package.
type Upgrade struct {
	FindingID string
	Package   string
	To        string
	// Text says what was done, in words.
	Text string
	// FixID and URL are set when a fix was made or a pull request opened.
	FixID string
	URL   string
	// Proposed is true when a pull request was opened or waits for a person.
	Proposed bool
}

// UpgradeFunc proposes upgrades (package fix/deliver).
type UpgradeFunc func(ctx context.Context, r UpgradeRequest) ([]Upgrade, error)

type upgradeTool struct {
	st  *Store
	run UpgradeFunc
}

func (upgradeTool) Spec() agenttools.Spec {
	return agenttools.Spec{
		Name: UpgradeToolName,
		Description: "Prepare the smallest version without a known flaw for vulnerable packages, run the project's tests, and open a pull request for each one that passes. " +
			"It keeps to the number of open pull requests this job may have and says what it left for the next run.",
		Params: []agenttools.Param{{Name: "ids", Type: "array", Description: "Findings about packages, e.g. KST-12. Empty looks at every open one."}},
		Action: autonomy.ActOpenFixPR, Verb: "Open pull requests that upgrade vulnerable packages", Undo: "Close the pull requests.",
		Extension: UpgradeExtension, Makes: agenttools.MakesPullRequests, KeepsLimits: true,
	}
}

func (t upgradeTool) Run(ctx context.Context, c agenttools.Call) (agenttools.Result, error) {
	run, err := t.st.RunByTask(ctx, c.MissionID)
	if err != nil {
		return agenttools.Result{}, errors.New("only the threads of scheduled jobs can open upgrades this way")
	}
	most := 0
	if c.Left != nil {
		most = c.Left.PullRequests
	}
	if most <= 0 {
		return agenttools.Result{Summary: "No pull request opened: the job has as many open as it may have",
			Output: "This job already has as many pull requests open as it may have. Nothing was prepared. A person has to merge or close some first."}, nil
	}
	list, err := t.run(ctx, UpgradeRequest{ProjectID: c.ProjectID, Root: c.Root, Findings: agenttools.Strs(c.Args, "ids"), AtMost: most, Level: c.Level})
	var made agenttools.Made
	var b strings.Builder
	opened := 0
	for _, u := range list {
		if u.FixID != "" {
			if perr := t.st.AddPull(ctx, run.JobID, run.ID, u.FixID, u.URL); perr != nil && err == nil {
				err = perr
			}
		}
		// Only what was opened or waits for a person counts. An upgrade that
		// failed its tests must not use up the job's limit.
		if u.Proposed {
			opened++
			made.PullRequests++
		}
		fmt.Fprintf(&b, "- %s %s", u.FindingID, u.Package)
		if u.To != "" {
			b.WriteString(" to " + u.To)
		}
		fmt.Fprintf(&b, ": %s\n", u.Text)
	}
	if err != nil {
		return agenttools.Result{Made: made}, err
	}
	if len(list) == 0 {
		return agenttools.Result{Summary: "No open finding is about a package", Output: "No open finding is about a package, so there is nothing to upgrade."}, nil
	}
	return agenttools.Result{Summary: fmt.Sprintf("%d of %d vulnerable packages got a pull request", opened, len(list)), Output: redact.String(b.String()), Made: made}, nil
}

// RuleRequest asks for a temporary block rule.
type RuleRequest struct {
	ProjectID string
	// Finding is the confirmed finding the rule stands in for, e.g. KST-12.
	Finding string
}

// Rule is what happened.
type Rule struct {
	ID string
	// Text says what the rule stops and where, in words.
	Text string
	// Added is false when the finding already had a rule.
	Added bool
}

// RuleFunc adds a temporary block rule (package shield).
type RuleFunc func(ctx context.Context, r RuleRequest) (Rule, error)

// RuleTool returns the tool that adds temporary block rules.
func RuleTool(st *Store, add RuleFunc) agenttools.Tool { return ruleTool{st: st, add: add} }

type ruleTool struct {
	st  *Store
	add RuleFunc
}

func (ruleTool) Spec() agenttools.Spec {
	return agenttools.Spec{
		Name: RuleToolName,
		Description: "Add a temporary rule that blocks attacks on one confirmed finding until its fix ships, where Kestiro protects the running app. " +
			"It works for SQL injection, cross-site scripting, path traversal, command injection and server-side request forgery. One finding per call.",
		Params: []agenttools.Param{{Name: "id", Type: "string", Description: "The confirmed finding, e.g. KST-12.", Required: true}},
		Action: autonomy.ActEdgeBlock, Verb: "Add a temporary block rule", Undo: "Remove it with kestiro runtime rules remove.",
		Extension: RuleExtension, Makes: agenttools.MakesRules,
	}
}

func (t ruleTool) Run(ctx context.Context, c agenttools.Call) (agenttools.Result, error) {
	if _, err := t.st.RunByTask(ctx, c.MissionID); err != nil {
		return agenttools.Result{}, errors.New("only the threads of scheduled jobs can add block rules this way")
	}
	id, _ := c.Args["id"].(string)
	if id = strings.TrimSpace(id); id == "" {
		return agenttools.Result{}, fmt.Errorf("%w: id is required", agenttools.ErrBadArgs)
	}
	r, err := t.add(ctx, RuleRequest{ProjectID: c.ProjectID, Finding: id})
	if err != nil {
		return agenttools.Result{}, err
	}
	res := agenttools.Result{Summary: "Added a temporary block rule", Output: redact.String(r.Text)}
	if !r.Added {
		res.Summary = "The finding already has a block rule"
		return res, nil
	}
	res.Made.Rules = 1
	return res, nil
}
