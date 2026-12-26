// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
)

// What may be merged automatically.
const (
	// MergePatchUpgrades: a package goes up by its last number only.
	MergePatchUpgrades = "patch_upgrades"
	// MergeUpgrades: every package upgrade without a breaking change.
	MergeUpgrades = "upgrades"
	MergeSettings = "settings"
	MergeCode     = "code"
)

// MergeKinds in display order.
var MergeKinds = []string{MergePatchUpgrades, MergeUpgrades, MergeSettings, MergeCode}

// Limits of a policy.
const (
	// MinReviewFloor is the lowest review score that ever merges by itself.
	MinReviewFloor   = 0.9
	DefaultOpenPulls = 5
	MaxOpenPulls     = 50
)

// Policy is what a project allows Kestiro to do with fixes by itself. It is
// kept on this computer and never read from the repository.
type Policy struct {
	// AutoMerge is off until a person turns it on.
	AutoMerge bool `json:"auto_merge"`
	// Environment is the one the main branch is deployed to.
	Environment string `json:"environment"`
	// Production must be true as well when that is production.
	Production bool     `json:"allow_production"`
	Kinds      []string `json:"kinds"`
	MinReview  float64  `json:"min_review"`
	// TwoPerson: a change that allows more needs another person's approval.
	TwoPerson bool `json:"two_person"`
	// MaxOpen is how many pull requests Kestiro may have open by itself.
	MaxOpen int `json:"max_open_pull_requests"`
}

// StoredPolicy is the policy in force, and a change that waits for approval.
type StoredPolicy struct {
	Policy
	ProjectID string     `json:"project_id"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	Pending   *Pending   `json:"pending,omitempty"`
}

// Pending is a policy change that another person has to approve.
type Pending struct {
	Policy     Policy    `json:"policy"`
	By         string    `json:"by"`
	At         time.Time `json:"at"`
	ApprovalID string    `json:"approval_id"`
}

// DefaultPolicy merges nothing.
func DefaultPolicy() Policy {
	return Policy{Environment: string(assets.EnvProduction), Kinds: []string{MergePatchUpgrades}, MinReview: MinReviewFloor, MaxOpen: DefaultOpenPulls}
}

func (p *Policy) check() error {
	env, err := assets.ParseEnv(p.Environment)
	if err != nil {
		return core.Usage("the environment must be lab, staging or production")
	}
	p.Environment = string(env)
	var kinds []string
	for _, k := range MergeKinds {
		if slices.Contains(p.Kinds, k) {
			kinds = append(kinds, k)
		}
	}
	for _, k := range p.Kinds {
		if !slices.Contains(MergeKinds, k) {
			return core.Usage("%q cannot be merged automatically; choose from %s", k, strings.Join(MergeKinds, ", "))
		}
	}
	p.Kinds = kinds
	switch {
	case p.AutoMerge && len(kinds) == 0:
		return core.Usage("choose what may be merged automatically: %s", strings.Join(MergeKinds, ", "))
	case !(p.MinReview >= MinReviewFloor && p.MinReview <= 1):
		return core.Usage("the review score must be between %.1f and 1", MinReviewFloor)
	case p.MaxOpen < 1 || p.MaxOpen > MaxOpenPulls:
		return core.Usage("the number of open pull requests must be between 1 and %d", MaxOpenPulls)
	}
	return nil
}

var envRank = map[string]int{string(assets.EnvLab): 0, string(assets.EnvStaging): 1, string(assets.EnvProduction): 2}

// AllowsMore says what a change allows that was not allowed before.
func AllowsMore(old, now Policy) (what []string) {
	if old.TwoPerson && !now.TwoPerson {
		what = append(what, "no longer ask a second person")
	}
	if now.MaxOpen > old.MaxOpen {
		what = append(what, fmt.Sprintf("up to %d open pull requests", now.MaxOpen))
	}
	if envRank[now.Environment] < envRank[old.Environment] {
		what = append(what, "the rules of "+now.Environment+" instead of "+old.Environment)
	}
	if !now.AutoMerge {
		return what // nothing is merged, so the rest changes nothing yet
	}
	if !old.AutoMerge {
		return append(what, now.String())
	}
	if now.Production && !old.Production {
		what = append(what, "merge into production")
	}
	for _, k := range now.Kinds {
		if !slices.Contains(old.Kinds, k) {
			what = append(what, "merge "+strings.ReplaceAll(k, "_", " "))
		}
	}
	if now.MinReview < old.MinReview {
		what = append(what, fmt.Sprintf("a review score of %.2f", now.MinReview))
	}
	return what
}

// Policy returns the policy of a project.
func (s *Service) Policy(ctx context.Context, projectID string) (*StoredPolicy, error) {
	p := &StoredPolicy{Policy: DefaultPolicy(), ProjectID: projectID}
	var doc string
	err := s.DB.QueryRowContext(ctx, `SELECT doc FROM fix_policies WHERE project_id=?`, projectID).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the merge rules: %w", err)
	}
	if err := json.Unmarshal([]byte(doc), p); err != nil {
		return nil, fmt.Errorf("read the merge rules: %w", err)
	}
	if err := p.check(); err != nil {
		return nil, fmt.Errorf("the saved merge rules are damaged: %w", err)
	}
	return p, nil
}

func (s *Service) putPolicy(ctx context.Context, p *StoredPolicy, by, text string) error {
	now := s.now()
	p.UpdatedAt, p.UpdatedBy = &now, by
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO fix_policies(project_id,doc,updated_at,updated_by) VALUES(?,?,?,?)
		ON CONFLICT(project_id) DO UPDATE SET doc=excluded.doc, updated_at=excluded.updated_at, updated_by=excluded.updated_by`, p.ProjectID, string(raw), now.Format(ts), by); err != nil {
		return fmt.Errorf("save the merge rules: %w", err)
	}
	return s.event(ctx, &Record{ID: policyID(p.ProjectID), ProjectID: p.ProjectID}, by, "policy", text)
}

func policyID(projectID string) string { return "policy:" + projectID }

// PolicyHistory lists every change of a project's merge rules.
func (s *Service) PolicyHistory(ctx context.Context, projectID string) ([]Event, error) {
	return s.History(ctx, policyID(projectID))
}

func policyDigest(projectID string, p Policy) string {
	return approvals.ActionDigest("fix_policy", projectID, p)
}

// SetPolicy changes the policy. When two people are asked for, a change that
// allows more waits for the approval of another person; a change that allows
// less is made at once.
func (s *Service) SetPolicy(ctx context.Context, projectID string, p Policy, by string) (*StoredPolicy, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	pr, err := s.Findings.Project(ctx, projectID)
	if err != nil {
		return nil, err
	}
	cur, err := s.Policy(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if cur.Pending != nil && s.Approvals != nil {
		_, _ = s.Approvals.Cancel(ctx, cur.Pending.ApprovalID, by, "replaced by a newer change")
	}
	more := AllowsMore(cur.Policy, p)
	if !cur.TwoPerson || len(more) == 0 {
		cur.Policy, cur.Pending = p, nil
		return cur, s.putPolicy(ctx, cur, by, "Changed: "+p.String())
	}
	if s.Approvals == nil {
		return nil, core.Refused("this change needs the approval of a second person, and approvals are not set up here")
	}
	rec, err := s.Approvals.Request(ctx, approvals.Request{Source: approvals.SourceFix, Kind: "fix_policy", Who: by, Gate: true,
		What: "Change what Kestiro may do with fixes: " + strings.Join(more, "; "), Target: pr.Name, Undo: "Change the rules back at any time",
		Digest: policyDigest(projectID, p), Timeout: approvals.MaxTimeout, ValidFor: approvals.MaxValidFor,
		Data: map[string]any{"fix_policy_project": projectID}})
	if err != nil {
		return nil, err
	}
	cur.Pending = &Pending{Policy: p, By: by, At: s.now(), ApprovalID: rec.ID}
	return cur, s.putPolicy(ctx, cur, by, "Asked for approval: "+p.String())
}

// applyPending makes a policy change that was approved.
func (s *Service) applyPending(ctx context.Context, projectID string) error {
	cur, err := s.Policy(ctx, projectID)
	if err != nil || cur.Pending == nil || s.Approvals == nil {
		return err
	}
	pend := cur.Pending
	rec, err := s.Approvals.Get(ctx, pend.ApprovalID)
	if err != nil || !rec.Final() {
		return err
	}
	cur.Pending = nil
	if !rec.Approved() {
		return s.putPolicy(ctx, cur, orText(rec.DecidedBy, Kestiro), "Not approved ("+strings.ToLower(rec.Status.Label())+"); nothing was changed")
	}
	if _, err := s.Approvals.Consume(ctx, rec.ID, policyDigest(projectID, pend.Policy)); err != nil {
		return s.putPolicy(ctx, cur, Kestiro, "The approval could not be used ("+err.Error()+"); nothing was changed")
	}
	cur.Policy = pend.Policy
	return s.putPolicy(ctx, cur, pend.By, "Changed, approved by "+rec.DecidedBy+": "+cur.Policy.String())
}

// String is the policy in one line.
func (p Policy) String() string {
	s := "automatic merging is off"
	if p.AutoMerge {
		s = fmt.Sprintf("merge %s automatically with a review of at least %.0f in 100; the main branch goes to %s", strings.ReplaceAll(strings.Join(p.Kinds, ", "), "_", " "), p.MinReview*100, p.Environment)
		if p.Environment == string(assets.EnvProduction) && !p.Production {
			s += ", where a person merges"
		}
	}
	s += fmt.Sprintf("; at most %d open pull requests", p.MaxOpen)
	if p.TwoPerson {
		s += "; a second person approves changes that allow more"
	}
	return s
}
