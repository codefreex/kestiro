// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/pentest"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/verify"
)

// What a check after a deploy showed.
const (
	// DeployFixed: the same check that showed the flaw no longer shows it.
	DeployFixed = "fixed"
	// DeployStill: the flaw is still there.
	DeployStill = "still_there"
	// DeployUnknown: the check could not say anything.
	DeployUnknown = "could_not_check"
)

// How a finding was checked after a deploy.
const (
	// MethodLive asks the deployed system itself.
	MethodLive = "live"
	// MethodVersion runs the proof on the code of the deployed version.
	MethodVersion = "version"
)

// Production is the newest check of a fix after a deploy.
type Production struct {
	Check       string    `json:"check_id"`
	State       string    `json:"state"`
	Environment string    `json:"environment,omitempty"`
	Text        string    `json:"text"`
	At          time.Time `json:"at"`
}

// DeployCheck is one finding checked again after a deploy.
type DeployCheck struct {
	ID           string `json:"id"`
	ProjectID    string `json:"project_id"`
	FindingUID   string `json:"finding_uid"`
	FindingID    string `json:"finding_id"`
	FindingTitle string `json:"finding_title"`
	FixID        string `json:"fix_id,omitempty"`
	Method       string `json:"method"`
	Target       string `json:"target,omitempty"`
	Environment  string `json:"environment,omitempty"`
	Commit       string `json:"commit,omitempty"`
	State        string `json:"state"`
	// Label is the short customer wording, for example "Fixed in production".
	Label  string `json:"label"`
	Detail string `json:"detail"`
	// HasFix says whether the deployed version contains the merged fix (nil
	// when that is not known).
	HasFix *bool `json:"has_fix,omitempty"`
	// Reopened is true when the finding was closed and is open again.
	Reopened bool               `json:"reopened,omitempty"`
	Status   core.FindingStatus `json:"finding_status"`
	Requests int                `json:"requests,omitempty"`
	Proof    string             `json:"proof,omitempty"`
	ProofKey string             `json:"proof_key,omitempty"`
	By       string             `json:"by"`
	At       time.Time          `json:"at"`
}

// Alarming reports whether a person must hear about it: the fix is out, or the
// finding was closed, and the flaw is there all the same.
func (c *DeployCheck) Alarming() bool {
	return c.State == DeployStill && (c.Reopened || c.HasFix != nil && *c.HasFix)
}

// DeployRun says what was deployed, where, and what to check.
type DeployRun struct {
	ProjectID string
	// Root is the project folder; the code of Commit is read from it.
	Root string
	// Target is the address of the deployed system. It must be registered and
	// proven to be the customer's own.
	Target string
	Env    string
	// OwnProduction is the person's word that a production target is theirs.
	OwnProduction bool
	// Commit is the version that was deployed.
	Commit string
	// Findings to check; empty means every finding with a merged fix, and every
	// flaw that was seen on this target.
	Findings []string
	AtMost   int // default 50
	By       string

	Assets  *assets.Registry
	Sandbox *verify.Sandbox
	Signer  *evidence.Signer
	// EvidenceDir keeps the signed proofs.
	EvidenceDir string
	TempDir     string
	Offline     bool
	Log         func(string)
}

// Deployed checks findings again after a deploy. A finding is closed only when
// the same check that showed the flaw ran and did not show it, and opened again
// when it did (FIX-012, CMP-023).
func (s *Service) Deployed(ctx context.Context, o DeployRun) ([]*DeployCheck, error) {
	if err := s.notStopped(ctx); err != nil {
		return nil, err
	}
	if o.Signer == nil || o.EvidenceDir == "" {
		return nil, core.Refused("no signing key is set up, so the result could not be proven later")
	}
	if o.Target == "" && o.Commit == "" {
		return nil, core.Usage("say what was deployed: --target with the address, --commit with the version, or both")
	}
	if o.Log == nil {
		o.Log = func(string) {}
	}
	if o.AtMost <= 0 {
		o.AtMost = 50
	}
	d := &deployRun{DeployRun: o, s: s, runs: map[string]*pentest.Report{}}
	if o.Target != "" {
		if o.Offline {
			return nil, core.Refused("offline mode is on, so the deployed system was not contacted")
		}
		if o.Assets == nil {
			return nil, core.Refused("the list of your systems cannot be read, so nothing was contacted")
		}
		// The ownership proof is read again right before the run, and a target
		// that is not registered and proven is refused here.
		dec, err := d.scope(ctx, "")
		if err != nil {
			return nil, err
		}
		d.dec = dec
	}
	if o.Commit != "" {
		if err := d.checkout(ctx); err != nil {
			return nil, err
		}
		defer d.close()
	}
	list, err := d.findings(ctx)
	if err != nil {
		return nil, err
	}
	out := []*DeployCheck{}
	for i, f := range list {
		if i >= o.AtMost {
			o.Log(fmt.Sprintf("Checked %d findings; %d more are left for the next run.", o.AtMost, len(list)-i))
			break
		}
		o.Log(fmt.Sprintf("Checking %s again (%d of %d)", f.ID, i+1, len(list)))
		c, err := d.check(ctx, f)
		if err != nil {
			return out, err
		}
		if err := ctx.Err(); err != nil {
			return out, err // stopped: this check says nothing
		}
		if err := d.save(ctx, f, c); err != nil {
			return out, err
		}
		out = append(out, c)
	}
	return out, nil
}

type deployRun struct {
	DeployRun
	s    *Service
	dec  *assets.Decision
	runs map[string]*pentest.Report // live runs of this deploy, by what they asked

	tmp, dir string // the code of the deployed version
	// What the proof of the current finding holds.
	proof  map[string]string
	extra  map[string]any
	output string
}

func (d *deployRun) scope(ctx context.Context, path string) (*assets.Decision, error) {
	target := d.Target
	if path != "" {
		target = address(d.dec) + path
	}
	opts := []assets.Option{assets.WithRecheck()}
	if d.Env != "" {
		e, err := assets.ParseEnv(d.Env)
		if err != nil {
			return nil, core.Usage("%v", err)
		}
		opts = append(opts, assets.WithEnv(e))
	}
	if d.OwnProduction {
		opts = append(opts, assets.WithProductionConfirmed())
	}
	return d.Assets.ScopeCheck(ctx, target, opts...)
}

func (d *deployRun) env() string {
	if d.dec != nil {
		return string(d.dec.Env)
	}
	return d.Env
}

// findings chooses what to check: what the person named, or everything that a
// deploy can have fixed or broken again.
func (d *deployRun) findings(ctx context.Context) ([]*findings.Finding, error) {
	st := d.s.Findings
	if len(d.Findings) > 0 {
		var out []*findings.Finding
		for _, ref := range d.Findings {
			f, err := st.Get(ctx, d.ProjectID, ref)
			if err != nil {
				return nil, err
			}
			out = append(out, f)
		}
		return out, nil
	}
	fixes, err := d.s.List(ctx, Filter{ProjectID: d.ProjectID, Statuses: []Status{StatusMerged}})
	if err != nil {
		return nil, err
	}
	merged := map[string]bool{}
	for _, r := range fixes {
		merged[r.FindingID] = true
		if w := r.Winner(); w != nil && w.Upgrade != nil {
			for _, id := range w.Upgrade.AlsoFixes {
				merged[id] = true
			}
		}
	}
	all, err := st.List(ctx, findings.Filter{ProjectID: d.ProjectID})
	if err != nil {
		return nil, err
	}
	var out []*findings.Finding
	for i := range all {
		f := &all[i]
		if f.Status == core.StatusAccepted {
			continue // a person decided to live with it
		}
		take := d.dir != "" && (merged[f.ID] || f.Status == core.StatusFixed && testable(f))
		if f.Kind == "web" {
			take = d.dec != nil && d.reaches(f)
		}
		if take {
			out = append(out, f)
		}
	}
	// Merged fixes first, then the worst.
	slices.SortStableFunc(out, func(a, b *findings.Finding) int {
		if merged[a.ID] != merged[b.ID] {
			if merged[a.ID] {
				return -1
			}
			return 1
		}
		return b.Severity.Rank() - a.Severity.Rank()
	})
	return out, nil
}

// testable reports whether f can be checked on code without a merged fix.
func testable(f *findings.Finding) bool {
	switch scan.Kind(f.Kind) {
	case scan.KindDeps, scan.KindConfig, scan.KindCI:
		return true
	case scan.KindSecrets:
		return false
	}
	return f.Label == core.LabelVerified
}

func (d *deployRun) check(ctx context.Context, f *findings.Finding) (*DeployCheck, error) {
	c := &DeployCheck{ID: core.NewID("dep"), ProjectID: f.ProjectID, FindingUID: f.UID, FindingID: f.ID, FindingTitle: redact.String(f.Title),
		Environment: d.env(), State: DeployUnknown, Status: f.Status, By: d.By, At: d.s.now()}
	if d.dec != nil {
		c.Target = d.dec.Target.String()
	}
	rec, err := d.s.fixOf(ctx, f)
	if err != nil {
		return nil, err
	}
	if rec != nil {
		c.FixID = rec.ID
	}
	d.proof, d.extra, d.output = map[string]string{}, map[string]any{}, ""
	if d.dir != "" {
		c.Commit = d.Commit
		if rec != nil && rec.Pull != nil && rec.Pull.MergeSHA != "" {
			c.HasFix = d.contains(ctx, rec.Pull.MergeSHA)
		}
	}
	switch {
	case f.Kind == "web" && d.dec == nil:
		c.Method, c.Detail = MethodLive, "This flaw was seen on a running system. Name the address with --target."
	case f.Kind == "web":
		c.Method = MethodLive
		err = d.live(ctx, f, c)
	case d.dir == "":
		c.Method, c.Detail = MethodVersion, "This flaw was found in the code. Name the deployed version with --commit, so that its code can be checked."
	default:
		c.Method = MethodVersion
		err = d.version(ctx, f, rec, c)
	}
	if err != nil {
		return nil, err
	}
	c.Detail = redact.String(c.Detail)
	if c.State == DeployStill && c.HasFix != nil && !*c.HasFix {
		c.Detail += " The deployed version does not contain the merged fix yet."
	}
	c.Label = deployLabel(c)
	return c, nil
}

func deployLabel(c *DeployCheck) string {
	switch c.State {
	case DeployFixed:
		if c.Method == MethodVersion {
			return "Fixed in the deployed version"
		}
		return "Fixed " + inEnv(c.Environment)
	case DeployStill:
		if c.Method == MethodVersion {
			return "Still in the deployed version"
		}
		return "Still there " + inEnv(c.Environment)
	}
	return "Could not check"
}

func inEnv(env string) string {
	switch env {
	case "production":
		return "in production"
	case "staging":
		return "on staging"
	case "lab":
		return "in the lab"
	}
	return "on the deployed system"
}

// fixOf is the newest fix that was proposed for f, also as part of an upgrade.
func (s *Service) fixOf(ctx context.Context, f *findings.Finding) (*Record, error) {
	list, err := s.List(ctx, Filter{ProjectID: f.ProjectID})
	if err != nil {
		return nil, err
	}
	var other *Record
	for _, r := range list {
		mine := r.FindingUID == f.UID
		if w := r.Winner(); !mine && w != nil && w.Upgrade != nil {
			mine = slices.Contains(w.Upgrade.AlsoFixes, f.ID)
		}
		if !mine {
			continue
		}
		if r.Status == StatusMerged {
			return r, nil
		}
		if other == nil && r.Pull != nil {
			other = r
		}
	}
	return other, nil
}

// save signs what was seen, moves the finding and writes the history.
func (d *deployRun) save(ctx context.Context, f *findings.Finding, c *DeployCheck) error {
	if c.State != DeployUnknown {
		if err := d.sign(f, c); err != nil {
			return err
		}
	}
	to := core.FindingStatus("")
	switch {
	case c.State == DeployFixed && f.Status != core.StatusFixed && f.Status != core.StatusAccepted &&
		(c.Method == MethodVersion || c.Environment == "production" || d.sameHost(f)):
		to = core.StatusFixed
	case c.State == DeployStill && (f.Status == core.StatusFixed || f.Status == core.StatusNotReproduced),
		c.State == DeployStill && f.Status == core.StatusFixing && c.HasFix != nil && *c.HasFix:
		to, c.Reopened = core.StatusOpen, true
	}
	if to != "" {
		nf, err := d.s.Findings.UpdateStatus(ctx, f.ProjectID, f.UID, findings.StatusChange{To: to, Actor: findings.SystemActor,
			Reason: "check after a deploy: " + lower(c.Label) + ". " + c.Detail})
		if err != nil {
			return err
		}
		c.Status = nf.Status
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if _, err := d.s.DB.ExecContext(ctx, `INSERT INTO fix_deploys(id,project_id,finding_uid,at,doc) VALUES(?,?,?,?,?)`,
		c.ID, c.ProjectID, c.FindingUID, c.At.Format(ts), string(raw)); err != nil {
		return fmt.Errorf("save check: %w", err)
	}
	if c.FixID != "" && c.State != DeployUnknown {
		r, err := d.s.Update(ctx, c.FixID, func(r *Record) error {
			r.Production = &Production{Check: c.ID, State: c.State, Environment: c.Environment, Text: c.Label, At: c.At}
			return nil
		})
		if err != nil {
			return err
		}
		kind := "deploy_fixed"
		if c.State == DeployStill {
			kind = "deploy_still_there"
		}
		if err := d.s.event(ctx, r, c.By, kind, c.FindingID+": "+lower(c.Label)+". "+c.Detail); err != nil {
			return err
		}
	}
	if d.s.Checked != nil {
		d.s.Checked(ctx, c)
	}
	return nil
}

func lower(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func (d *deployRun) sign(f *findings.Finding, c *DeployCheck) error {
	name := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
				return r
			}
			return '-'
		}, s)
	}
	dir := filepath.Join(d.EvidenceDir, name(c.ProjectID), name(c.FindingID)+"-deploy-"+c.At.Format("20060102T150405Z")+"-"+verify.NewNonce()[:6])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create proof folder: %w", err)
	}
	doc := map[string]any{
		"finding": map[string]any{"id": f.ID, "rule": f.RuleID, "title": f.Title, "kind": f.Kind, "severity": f.Severity, "file": f.Location.File, "line": f.Location.StartLine},
		"method":  c.Method, "target": c.Target, "environment": c.Environment, "commit": c.Commit, "result": c.State, "detail": c.Detail,
		"has_fix": c.HasFix, "fix_id": c.FixID, "checked_at": c.At, "checked_by": c.By}
	for k, v := range d.extra {
		doc[k] = v
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	files := map[string]string{"result.json": string(b)}
	if d.output != "" {
		files["output.txt"] = d.output
	}
	for n, text := range d.proof {
		files[n] = text
	}
	for n, text := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(redact.String(text)), 0o600); err != nil {
			return fmt.Errorf("write proof: %w", err)
		}
	}
	env, err := evidence.Bundle(dir, evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Commit: c.Commit, Kind: "deploy-check",
		Counts: map[string]int{"findings": 1}}, d.Signer)
	if err != nil {
		return fmt.Errorf("sign proof: %w", err)
	}
	c.Proof = dir
	if len(env.Signatures) > 0 {
		c.ProofKey = env.Signatures[0].KeyID
	}
	return nil
}

// DeployFilter narrows Deploys.
type DeployFilter struct {
	ProjectID  string
	FindingUID string
	Limit      int
}

// Deploys returns the checks after deploys, newest first.
func (s *Service) Deploys(ctx context.Context, f DeployFilter) ([]*DeployCheck, error) {
	q, args := `SELECT doc FROM fix_deploys WHERE 1=1`, []any{}
	if f.ProjectID != "" {
		q, args = q+` AND project_id=?`, append(args, f.ProjectID)
	}
	if f.FindingUID != "" {
		q, args = q+` AND finding_uid=?`, append(args, f.FindingUID)
	}
	q += ` ORDER BY at DESC, rowid DESC`
	if f.Limit > 0 {
		q += fmt.Sprintf(` LIMIT %d`, f.Limit)
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list checks: %w", err)
	}
	defer rows.Close()
	out := []*DeployCheck{}
	for rows.Next() {
		var doc string
		var c DeployCheck
		if err := rows.Scan(&doc); err != nil {
			return nil, fmt.Errorf("list checks: %w", err)
		}
		if err := json.Unmarshal([]byte(doc), &c); err != nil {
			return nil, fmt.Errorf("list checks: %w", err)
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}
