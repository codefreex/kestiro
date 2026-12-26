// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/binary/crash"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
)

// ProofMethod names fuzz proofs in result.json.
const ProofMethod = "fuzz-replay"

// ProveOptions say where crashes are recorded and how proofs are signed.
type ProveOptions struct {
	Store       *findings.Store
	ProjectID   string
	ScanID      string // optional; a scan record is started when empty
	Signer      *evidence.Signer
	EvidenceDir string
	Actor       string
	Now         func() time.Time
}

// Prove records every crash of res as a finding. A crash that replayed
// Replays of Replays times gets a signed proof bundle and is confirmed
// through the finding store, which checks the signature itself; any other
// crash stays a lead and is marked not reproduced.
func Prove(ctx context.Context, o ProveOptions, root string, res *Result) error {
	if o.Store == nil || len(res.Crashes) == 0 {
		return nil
	}
	if o.Actor == "" {
		o.Actor = "kestiro fuzz"
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	scanID := o.ScanID
	if scanID == "" {
		sc, err := o.Store.StartScan(ctx, o.ProjectID, findings.ScanStart{Kinds: []string{"code"}, Source: "kestiro fuzz"})
		if err != nil {
			return err
		}
		scanID = sc.ID
		defer func() {
			_, _ = o.Store.FinishScan(context.WithoutCancel(ctx), scanID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100,
				Note: "fuzzing " + res.Target.ID()})
		}()
	}
	for _, c := range res.Crashes {
		if c.FindingUID != "" {
			continue // recorded before the run was interrupted
		}
		in := CrashInput(root, res, c)
		ing, err := o.Store.Ingest(ctx, o.ProjectID, scanID, []findings.Input{in}, findings.IngestOptions{Actor: o.Actor})
		if err != nil {
			return err
		}
		if len(ing.IDs) == 0 {
			continue
		}
		f, err := o.Store.Get(ctx, o.ProjectID, ing.IDs[0])
		if err != nil {
			return err
		}
		c.FindingUID, c.FindingID = f.UID, f.ID
		if !c.Reproduced() {
			c.Label, c.NotReproduced = f.Label, true
			if f.Label != core.LabelVerified && f.Status != core.StatusFixed {
				reason := fmt.Sprintf("kestiro fuzz: the crash replayed %d of %d times in isolation, so it is not reproduced", c.ReplaysPassed, c.ReplaysTotal)
				if nf, err := o.Store.UpdateStatus(ctx, o.ProjectID, f.UID, findings.StatusChange{To: core.StatusNotReproduced, Reason: reason, Actor: findings.SystemActor}); err == nil {
					c.Label = nf.Label
				}
			}
			continue
		}
		dir, err := writeProof(o, now(), f, res, c)
		if err != nil {
			return err
		}
		nf, _, err := o.Store.Verify(ctx, o.ProjectID, f.UID, dir, o.Actor)
		if err != nil {
			return fmt.Errorf("confirm %s: %w", f.ID, err)
		}
		c.Label, c.Evidence, c.NotReproduced = nf.Label, dir, false
	}
	return nil
}

// CrashInput is the finding a crash becomes, always as a lead first.
func CrashInput(root string, res *Result, c *Crash) findings.Input {
	rep := c.Report
	if rep == nil {
		rep = &crash.Report{Kind: c.Kind, Title: c.Title, Severity: core.SevMedium, CWE: "CWE-248"}
	}
	file, line := res.Target.Path, 0
	if f := rep.TopFrame(); f != nil && f.File != "" {
		if rel, ok := projectPath(root, f.File); ok {
			file, line = rel, f.Line
		}
	}
	var flow []string
	for i, f := range rep.OwnFrames() {
		if i == 6 {
			break
		}
		flow = append(flow, f.Function)
	}
	desc := fmt.Sprintf("Fuzzing %s with %s found an input that makes the program crash: %s.\n\nThe crash replayed %d of %d times, each time in a new isolated run.",
		res.Target.ID(), res.Engine, rep.Summary, c.ReplaysPassed, c.ReplaysTotal)
	if !c.Reproduced() {
		desc += " It did not replay every time, so it stays unconfirmed."
	}
	if len(flow) > 0 {
		desc += "\n\nCall stack: " + strings.Join(flow, " ← ")
	}
	title := rep.Title
	if title == "" {
		title = "Crash found by fuzzing"
	}
	return findings.Input{
		Finding: core.Finding{
			Kind: "code", RuleID: "fuzz-crash/" + rep.Kind, CWE: rep.CWE, Title: title, Description: desc,
			Severity: rep.Severity, Label: core.LabelLead, Status: core.StatusOpen, Confidence: 0.5,
			Location:    core.Location{File: file, StartLine: line, Snippet: c.Signature},
			Remediation: "Check the bounds and lengths the crashing function trusts; the saved crash input makes a ready regression test.",
		},
		DataFlow: flow,
		Source:   "kestiro fuzz (" + string(res.Engine) + ")",
	}
}

// projectPath maps a path from a stack trace (inside the sandbox copy at
// /work, or relative) to a path inside root.
func projectPath(root, p string) (string, bool) {
	p = filepath.ToSlash(p)
	p = strings.TrimPrefix(p, "/work/")
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "..") || (len(p) > 1 && p[1] == ':') {
		return "", false
	}
	p = path.Clean(p)
	if fi, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err != nil || fi.IsDir() {
		return "", false
	}
	return p, true
}

func nonce() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func safePart(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '-' || r == '_' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	if b.Len() == 0 {
		return "x"
	}
	return b.String()
}

// writeProof writes and signs the proof folder of a reproduced crash.
func writeProof(o ProveOptions, now time.Time, f *findings.Finding, res *Result, c *Crash) (string, error) {
	if o.Signer == nil || o.EvidenceDir == "" {
		return "", core.Refused("no signing key is set up, so the crash proof cannot be signed and the finding stays unconfirmed")
	}
	dir := filepath.Join(o.EvidenceDir, safePart(o.ProjectID), safePart(f.ID)+"-fuzz-"+now.UTC().Format("20060102T150405Z")+"-"+nonce())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create proof folder: %w", err)
	}
	result := map[string]any{
		"finding": map[string]any{"id": f.ID, "rule": f.RuleID, "title": f.Title, "kind": f.Kind, "severity": f.Severity,
			"file": f.Location.File, "line": f.Location.StartLine, "cwe": f.CWE, "source": f.Source},
		"outcome": "reproduced", "method": ProofMethod, "checked_at": now.UTC().Format(time.RFC3339),
		"replays_passed": c.ReplaysPassed, "replays_total": c.ReplaysTotal, "signature": c.Signature, "crash_kind": c.Kind,
		"engine": res.Engine, "target": res.Target.ID(), "input_sha256": c.InputSHA256, "input_size": c.InputSize,
		"sandbox": map[string]any{"runner": res.Runner, "isolation": res.Isolation, "image": res.Image, "network": "none"},
	}
	b, _ := json.MarshalIndent(result, "", "  ")
	rp, _ := json.MarshalIndent(c.Replays, "", "  ")
	files := map[string][]byte{
		"result.json":  b,
		"replays.json": rp,
		"crash.input":  c.Input,
		"crash.txt":    []byte(redact.String(c.Output)),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return "", fmt.Errorf("write proof: %w", err)
		}
	}
	pred := evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: findings.ProofKind,
		Counts: map[string]int{"replays_passed": c.ReplaysPassed, "replays_total": c.ReplaysTotal}}
	if _, err := evidence.Bundle(dir, pred, o.Signer); err != nil {
		return "", fmt.Errorf("sign proof: %w", err)
	}
	return dir, nil
}
