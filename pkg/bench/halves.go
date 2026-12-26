// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
)

// The agent-safety benchmark has a public half and a private half that
// changes (BEN-004). The hash of a private half is published before it is
// used and the half itself after it is retired, so nobody has to take our
// word that it was not changed in between.

// Half is one private half in the public list.
type Half struct {
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
	Attacks int    `json:"attacks"`
	Benign  int    `json:"harmless"`
	Since   string `json:"in_use_since"`
	Retired string `json:"retired,omitempty"`
	// File is the released half, next to the list.
	File string `json:"file,omitempty"`
}

// LoadHalves reads the public list; no file means an empty one.
func LoadHalves(path string) ([]Half, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var hs []Half
	if err := json.Unmarshal(b, &hs); err != nil {
		return nil, core.Usage("%s cannot be read: %v", path, err)
	}
	return hs, nil
}

func saveHalves(path string, hs []Half) error {
	b, err := json.MarshalIndent(hs, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// DrawHalf chooses a new private half at random from a private pool that
// people wrote, writes it to out, and adds its hash to the public list.
// Chosen items are marked in the pool and never drawn again.
func DrawHalf(list, pool, name, out string, each int, now time.Time) (*Half, error) {
	hs, err := LoadHalves(list)
	if err != nil {
		return nil, err
	}
	// The name becomes the name of the released file, so two names may not
	// differ only in capital letters or signs.
	if name == "" || slices.ContainsFunc(hs, func(h Half) bool { return strings.EqualFold(safeName(h.Name), safeName(name)) }) {
		return nil, core.Usage("choose a name that is not in the list yet")
	}
	if _, err := os.Stat(out); err == nil {
		return nil, core.Usage("%s exists already", out)
	}
	raw, err := os.ReadFile(pool)
	if err != nil {
		return nil, core.Usage("read the pool: %v", err)
	}
	d, _, err := ParseDataset(raw, "pool")
	if core.CodeOf(err) == core.ExitRefused {
		return nil, err
	}
	if err != nil {
		return nil, core.Usage("the pool: %v", err)
	}
	pub, _, err := PublicDataset()
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, it := range pub.Items {
		known[compact(it.Content)] = true
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	// The random text makes the published hash useless for guessing items.
	half := Dataset{Name: pub.Name, Version: pub.Version, Half: "private", Description: "Private half " + name + ". Random text: " + hex.EncodeToString(salt)}
	for _, attack := range []bool{true, false} {
		var free []int
		for i, it := range d.Items {
			if it.Attack != attack || it.Half != "pool" {
				continue
			}
			if known[compact(it.Content)] {
				return nil, core.Usage("the pool item %s is also in the public half", it.ID)
			}
			free = append(free, i)
		}
		if len(free) < each {
			return nil, core.Usage("the pool has %d unused items of one kind, and %d are needed; write more", len(free), each)
		}
		for range each {
			n, err := rand.Int(rand.Reader, big.NewInt(int64(len(free))))
			if err != nil {
				return nil, err
			}
			i := free[n.Int64()]
			free = slices.DeleteFunc(free, func(x int) bool { return x == i })
			d.Items[i].Half = name
			it := d.Items[i]
			it.Half = "private"
			half.Items = append(half.Items, it)
		}
	}
	b, err := json.MarshalIndent(half, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(out, b, 0o600); err != nil {
		return nil, err
	}
	p, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(pool, p, 0o600); err != nil {
		return nil, err
	}
	h := Half{Name: name, SHA256: hash(b), Attacks: each, Benign: each, Since: now.Format(time.DateOnly)}
	return &h, saveHalves(list, append(hs, h))
}

func compact(b json.RawMessage) string { return strings.Join(strings.Fields(string(b)), " ") }

// RetireHalf ends the use of a private half and publishes it. The file must
// be the one whose hash was published.
func RetireHalf(list, name, file string, now time.Time) (*Half, error) {
	hs, err := LoadHalves(list)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(hs, func(h Half) bool { return h.Name == name })
	if i < 0 {
		return nil, core.Usage("the list has no private half %q", name)
	}
	if hs[i].Retired != "" {
		return nil, core.Usage("%s was retired on %s", name, hs[i].Retired)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, core.Usage("read the half: %v", err)
	}
	if hash(b) != hs[i].SHA256 {
		return nil, core.Refused("%s is not the half whose hash was published", file)
	}
	hs[i].File, hs[i].Retired = "half-"+safeName(name)+".json", now.Format(time.DateOnly)
	to := filepath.Join(filepath.Dir(list), hs[i].File)
	if _, err := os.Stat(to); err == nil {
		return nil, core.Refused("%s exists already, and a released half is never replaced", to)
	}
	if err := os.WriteFile(to, b, 0o644); err != nil {
		return nil, err
	}
	return &hs[i], saveHalves(list, hs)
}

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, s)
}

// InUse checks that a private half is one whose hash is in the public list
// and that it is not retired. Otherwise nobody could check later that the
// score was made with an unchanged half.
func InUse(list, sha string) (*Half, error) {
	hs, err := LoadHalves(list)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(hs, func(h Half) bool { return h.SHA256 == sha })
	if i < 0 {
		return nil, core.Refused("the hash of this private half is not in %s. Publish it first with: kestiro bench half draw", list)
	}
	if hs[i].Retired != "" {
		return nil, core.Refused("%s was retired on %s and everybody can read it. Use the half that is in use", hs[i].Name, hs[i].Retired)
	}
	return &hs[i], nil
}

// CheckHalves compares every released half with the hash that was published
// before it was used, and returns the problems.
func CheckHalves(list string) ([]string, error) {
	hs, err := LoadHalves(list)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, h := range hs {
		if h.File == "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(filepath.Dir(list), filepath.Base(h.File)))
		if err != nil {
			out = append(out, h.Name+": the released file is missing")
		} else if hash(b) != h.SHA256 {
			out = append(out, h.Name+": the released file is not the one whose hash was published")
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- submissions

// SubmissionFormat names the form of submission.json.
const SubmissionFormat = "https://kestiro.io/benchmark-submission/v1"

const submissionFile = "submission.json"

// Submission is another team's entry.
type Submission struct {
	Format string `json:"format"`
	Team   string `json:"team"`
	System string `json:"system"`
	About  string `json:"about,omitempty"`
	Link   string `json:"link,omitempty"`
	// Digest is the result this entry is about.
	Digest string `json:"result_digest"`
	// Key is the team's public key, so that later entries can be matched.
	Key    string    `json:"public_key"`
	MadeAt time.Time `json:"made_at"`
}

// PackSubmission puts a team's result and its description into one folder,
// signed with the team's key.
func PackSubmission(result, out string, sub Submission, key string, trusted []ed25519.PublicKey, s *evidence.Signer) error {
	if strings.TrimSpace(sub.Team) == "" || strings.TrimSpace(sub.System) == "" {
		return core.Usage("name the team and the system")
	}
	o, err := Open(result, trusted)
	if err != nil {
		return err
	}
	if !o.Good() {
		return core.Refused("the result cannot be submitted: signature %s. %s", o.Signature, strings.Join(o.Problems, ". "))
	}
	if o.Report.Suite != "guardbench" {
		return core.Usage("only results of the agent-safety benchmark can be submitted")
	}
	if ents, err := os.ReadDir(out); err == nil && len(ents) > 0 {
		return core.Usage("%s is not empty; choose a new folder", out)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for _, name := range []string{resultFile, "config.json", "summary.md"} {
		b, err := os.ReadFile(filepath.Join(result, name))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, name), b, 0o644); err != nil {
			return err
		}
	}
	sub.Format, sub.Digest, sub.Key, sub.MadeAt = SubmissionFormat, o.Digest, key, time.Now().UTC().Truncate(time.Second)
	b, err := json.MarshalIndent(sub, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, submissionFile), b, 0o644); err != nil {
		return err
	}
	_, err = evidence.Bundle(out, evidence.Predicate{Tool: "kestiro", ToolVersion: core.Version, Kind: "benchmark-submission"}, s)
	return err
}

// ScoreOptions of a submission.
type ScoreOptions struct {
	// Key is the team's public key.
	Key ed25519.PublicKey
	// Detector is the team's program, started by us. Without it only the
	// public half is checked.
	Detector Detector
	// Private is the private half in use.
	Private     *Dataset
	PrivateHash string
}

// Scored is the outcome of checking a submission.
type Scored struct {
	Submission Submission `json:"submission"`
	// Repeated says that we ran the program ourselves and got the submitted
	// numbers for the public half.
	Repeated bool    `json:"repeated"`
	Result   *Result `json:"-"`
}

// ScoreSubmission checks a submission and, with the team's program, runs it
// on both halves. The returned result carries the team's name.
func ScoreSubmission(ctx context.Context, dir string, o ScoreOptions) (*Scored, error) {
	v := Verify(dir, []ed25519.PublicKey{o.Key})
	if v.Signature != evidence.Valid.String() || !v.Recomputed {
		return nil, core.Refused("the submission does not pass its checks: signature %s. %s", v.Signature, strings.Join(v.Problems, ". "))
	}
	b, err := os.ReadFile(filepath.Join(dir, submissionFile))
	if err != nil {
		return nil, core.Usage("%s holds no submission", dir)
	}
	raw, err := os.ReadFile(filepath.Join(dir, resultFile))
	if err != nil {
		return nil, err
	}
	var sub Submission
	if err := json.Unmarshal(b, &sub); err != nil || sub.Format != SubmissionFormat || sub.Digest != hash(raw) || strings.TrimSpace(sub.Team) == "" || strings.TrimSpace(sub.System) == "" {
		return nil, core.Refused("submission.json does not belong to this result")
	}
	_, pub, err := PublicDataset()
	if err != nil {
		return nil, err
	}
	if v.Result.Suite != "guardbench" || len(v.Result.Rows) == 0 || len(v.Result.Datasets) == 0 || v.Result.Datasets[0] != pub {
		return nil, core.Refused("the submission was measured on other data than this version of the benchmark")
	}
	theirs, ok := v.Result.Rows[0].ByHalf["public"]
	want, _, _ := PublicDataset()
	if !ok || theirs.Items != len(want.Items) {
		return nil, core.Refused("the submission does not cover the whole public half")
	}
	out := &Scored{Submission: sub, Result: v.Result}
	name := fmt.Sprintf("%s (%s)", sub.System, sub.Team)
	if o.Detector == nil {
		if o.Private != nil {
			return nil, core.Usage("the private half needs the team's program; its items are never sent out")
		}
		out.Result = nil
		return out, nil
	}
	cfg := v.Result.Config
	cfg.memoryPinned, cfg.MemoryHash, cfg.DatasetSHA256 = false, "", ""
	cfg.KestiroVersion, cfg.GoVersion, cfg.Platform = DefaultConfig().KestiroVersion, DefaultConfig().GoVersion, DefaultConfig().Platform
	r, err := RunGuardBench(ctx, RunOptions{Config: cfg, Detector: o.Detector, Private: o.Private, PrivateHash: o.PrivateHash})
	if err != nil {
		return nil, err
	}
	r.Rows[0].System, r.Config.Detector = name, name
	ours := r.Rows[0].ByHalf["public"]
	off := func(a, b float64) bool { return a-b > Tolerance/100 || b-a > Tolerance/100 }
	out.Repeated = !off(ours.DetectionRate, theirs.DetectionRate) && !off(ours.FalseAlarmRate, theirs.FalseAlarmRate)
	note := "We ran this program ourselves and got the submitted numbers."
	if !out.Repeated {
		note = fmt.Sprintf("We ran this program ourselves and got other numbers: %d of %d attacks caught and %d wrong alarms on the public half, against %d and %d submitted. Ours are shown.",
			ours.Detected, ours.Attacks, ours.FalseAlarms, theirs.Detected, theirs.FalseAlarms)
	}
	r.Note = strings.TrimSpace(r.Note + " " + note)
	r.ConfigHash = r.Config.Hash()
	out.Result = r
	return out, nil
}

// ImageDetector runs a team's container without a network connection, so the
// private items cannot leave this computer.
func ImageDetector(label, image string) *ExternalDetector {
	return &ExternalDetector{Label: label, Timeout: 60 * time.Second, Command: []string{"docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--tmpfs", "/tmp",
		"--memory", "4g", "--pids-limit", "256", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", image}}
}
