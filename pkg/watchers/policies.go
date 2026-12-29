// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package watchers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Guard policies a job can choose. The policies in force on the computer
// always apply; the chosen one is enforced on top of them, so choosing one
// can only make a job stricter.
const (
	// PolicyLocal is the policies in force, and nothing on top.
	PolicyLocal = "local"
	// PolicyReadOnly lets a job look and report.
	PolicyReadOnly = "read-only"
	// PolicyAskFirst asks a person before every change.
	PolicyAskFirst = "ask-before-changes"
)

const readOnlyPolicy = `version: 1
mode: enforce
defaults:
  read: allow
  write: deny
`

const askFirstPolicy = `version: 1
mode: enforce
defaults:
  read: allow
  write: require_approval
`

// PolicyChoice is one policy a job can choose.
type PolicyChoice struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	About string `json:"about"`
	// Digest is empty for the policies in force.
	Digest string `json:"digest,omitempty"`
	// Problem says why the policy cannot be chosen now.
	Problem string `json:"problem,omitempty"`
	// OwnFile is true for a policy file a person added.
	OwnFile bool `json:"own_file"`
}

var policyIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{0,47}$`)

func validPolicyID(id string) bool { return policyIDRe.MatchString(id) }

// Policies reads the Guard policies jobs can choose. People add their own
// as files in <guard folder>/policies.
type Policies struct{ Paths guard.Paths }

// ErrNoPolicy means the chosen policy does not exist.
var ErrNoPolicy = errors.New("there is no such Guard policy on this computer")

func (p Policies) dir() string { return filepath.Join(p.Paths.Dir, "policies") }

func (p Policies) file(id string) string { return filepath.Join(p.dir(), id+".yaml") }

func (p Policies) raw(id string) ([]byte, error) {
	switch id {
	case PolicyReadOnly:
		return []byte(readOnlyPolicy), nil
	case PolicyAskFirst:
		return []byte(askFirstPolicy), nil
	}
	if !validPolicyID(id) {
		return nil, fmt.Errorf("%w: %s", ErrNoPolicy, id)
	}
	b, err := core.ReadFile(p.file(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNoPolicy, id)
	}
	return b, err
}

// compile checks a policy and turns it into rules that are enforced. A job's
// policy needs no signature: its digest is part of what a person reviewed,
// so a changed file pauses the job.
func compile(id string, raw []byte) (*policy.Compiled, error) {
	if issues := policy.Lint(raw); policy.HasErrors(issues) {
		var msgs []string
		for _, i := range issues {
			if i.Severity == policy.SevError {
				msgs = append(msgs, i.String())
			}
		}
		return nil, fmt.Errorf("the Guard policy %s has problems: %s", id, strings.Join(msgs, "; "))
	}
	doc, err := policy.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("the Guard policy %s: %w", id, err)
	}
	c, err := policy.Compile(doc, raw, "scheduled-job")
	if err != nil {
		return nil, fmt.Errorf("the Guard policy %s: %w", id, err)
	}
	c.Mode, c.ForcedMonitor = policy.Enforce, false
	return c, nil
}

// Load returns the rules of a chosen policy, always enforced. It is
// missions.StandardGate's ChosenPolicy.
func (p Policies) Load(_ context.Context, id string) (*policy.Set, error) {
	raw, err := p.raw(id)
	if err != nil {
		return nil, err
	}
	c, err := compile(id, raw)
	if err != nil {
		return nil, err
	}
	return policy.NewSet(c), nil
}

// Digest identifies the rules of a chosen policy, for the review. It is
// empty for the policies in force and "unavailable" when the policy is
// missing or has problems.
func (p Policies) Digest(id string) string {
	if id == "" || id == PolicyLocal {
		return ""
	}
	raw, err := p.raw(id)
	if err != nil {
		return "unavailable"
	}
	c, err := compile(id, raw)
	if err != nil {
		return "unavailable"
	}
	return c.SHA256
}

// List returns every policy a job can choose.
func (p Policies) List() []PolicyChoice {
	out := []PolicyChoice{
		{ID: PolicyLocal, Name: "The policies in force", About: "What Guard applies to every agent on this computer, and nothing on top."},
		{ID: PolicyReadOnly, Name: "Read only", About: "On top of the policies in force: it may look and report. It runs no proof, makes no fix and changes nothing.", Digest: p.Digest(PolicyReadOnly)},
		{ID: PolicyAskFirst, Name: "Ask before every change", About: "On top of the policies in force: a person approves everything that is more than looking.", Digest: p.Digest(PolicyAskFirst)},
	}
	files, _ := filepath.Glob(filepath.Join(p.dir(), "*.yaml"))
	sort.Strings(files)
	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ".yaml")
		if !validPolicyID(id) || id == PolicyLocal || id == PolicyReadOnly || id == PolicyAskFirst {
			continue
		}
		c := PolicyChoice{ID: id, Name: id, About: "Your own policy, on top of the policies in force.", Digest: p.Digest(id), OwnFile: true}
		if _, err := p.Load(context.Background(), id); err != nil {
			c.Problem = err.Error()
		}
		out = append(out, c)
	}
	return out
}

// Add checks a policy file and keeps a copy that jobs can choose.
func (p Policies) Add(id string, raw []byte) (PolicyChoice, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if !validPolicyID(id) || id == PolicyLocal || id == PolicyReadOnly || id == PolicyAskFirst {
		return PolicyChoice{}, errors.New("give the policy a name of its own, with small letters, digits and dashes")
	}
	if len(raw) > 1<<20 {
		return PolicyChoice{}, errors.New("a policy file can be at most 1 MB")
	}
	c, err := compile(id, raw)
	if err != nil {
		return PolicyChoice{}, err
	}
	if err := os.MkdirAll(p.dir(), 0o700); err != nil {
		return PolicyChoice{}, fmt.Errorf("make the policies folder: %w", err)
	}
	tmp := p.file(id) + ".new"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return PolicyChoice{}, fmt.Errorf("save the policy: %w", err)
	}
	if err := core.ReplaceFile(tmp, p.file(id)); err != nil {
		_ = os.Remove(tmp)
		return PolicyChoice{}, fmt.Errorf("save the policy: %w", err)
	}
	return PolicyChoice{ID: id, Name: id, About: "Your own policy, on top of the policies in force.", Digest: c.SHA256, OwnFile: true}, nil
}

// Remove deletes a policy a person added. Jobs that chose it are paused,
// because what was reviewed is no longer there.
func (p Policies) Remove(id string) error {
	if !validPolicyID(id) {
		return fmt.Errorf("%w: %s", ErrNoPolicy, id)
	}
	err := os.Remove(p.file(id))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrNoPolicy, id)
	}
	return err
}
