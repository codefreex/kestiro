// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/verify"
)

// Proof timeline: how a finding got its label, built from the finding's own
// history and the signed bundles behind it (the proof that confirmed it and
// any fix proof). A step is only shown when its evidence exists, and the
// current label reads "verified" only when a reproduced step is present and
// its signed proof checks out now.

func (es *engineState) hProofTimeline(w http.ResponseWriter, r *http.Request) {
	f, err := es.s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	tl, err := es.s.proofTimeline(r.Context(), f)
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, tl)
}

// safePart turns an id into the folder-name form verify, fix and fuzz use.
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

type bundleDoc struct {
	dir    string
	report evidence.Report
	result map[string]any
}

func readBundle(dir, jsonFile string, keys []ed25519.PublicKey) (*bundleDoc, bool) {
	if dir == "" {
		return nil, false
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, false
	}
	d := &bundleDoc{dir: dir, report: evidence.Verify(dir, keys)}
	if b, err := os.ReadFile(filepath.Join(dir, jsonFile)); err == nil {
		_ = json.Unmarshal(b, &d.result)
	}
	return d, true
}

func str(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func num(m map[string]any, k string) int {
	if m == nil {
		return 0
	}
	if v, ok := m[k].(float64); ok {
		return int(v)
	}
	return 0
}

func parseAt(v string, fallback time.Time) time.Time {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC()
	}
	return fallback.UTC()
}

func (b *bundleDoc) signedAt(fallback time.Time) time.Time {
	if st := b.report.Statement; st != nil && !st.Predicate.SignedAt.IsZero() {
		return st.Predicate.SignedAt.UTC()
	}
	return fallback.UTC()
}

func shortKey(k string) string {
	if len(k) > 12 {
		return k[:12]
	}
	return k
}

func (s *Server) proofTimeline(ctx context.Context, f *findings.Finding) (*ProofTimeline, error) {
	events, err := s.fnd.History(ctx, f.UID)
	if err != nil {
		return nil, err
	}
	// The keys a proof may be signed with, read now: the local signing key,
	// the trusted folder, and the keys the finding store was started with.
	keys, _ := trustedProofKeys(s.o.Home)
	keys = append(keys, s.fnd.Trusted()...)
	kestiro := &Actor{Kind: "kestiro", Name: "Kestiro"}
	actorOf := func(name string) *Actor {
		if name == "" || name == findings.SystemActor || strings.HasPrefix(name, "kestiro") {
			return kestiro
		}
		return &Actor{Kind: "human", Name: name}
	}
	var steps []ProofStep
	label := string(core.LabelLead)
	for _, e := range events {
		switch e.Kind {
		case findings.EventCreated, findings.EventImported:
			src := f.Source
			if src == "" || src == findings.SystemActor {
				src = "the Kestiro scan"
			}
			sum := "Found by " + src + "."
			if e.Kind == findings.EventImported {
				sum = "Brought in from " + src + "."
			}
			if e.To != "" && (e.To == "likely" || e.To == "lead") {
				label = e.To
			}
			steps = append(steps, ProofStep{Kind: "detected", At: e.At.UTC(), Label: label, Summary: sum, Actor: actorOf(e.Actor)})
		case findings.EventLabel:
			if e.To == string(core.LabelVerified) {
				continue // shown by the proof steps below
			}
			label = e.To
			sum := "Marked " + findings.LabelShort(core.ProofLabel(e.To)) + "."
			if e.Reason != "" {
				sum = "Marked " + findings.LabelShort(core.ProofLabel(e.To)) + ": " + e.Reason
			}
			steps = append(steps, ProofStep{Kind: "triaged", At: e.At.UTC(), Label: label, Summary: sum, Actor: actorOf(e.Actor)})
		case findings.EventStatus:
			switch core.FindingStatus(e.To) {
			case core.StatusNotReproduced:
				steps = append(steps, ProofStep{Kind: "not_reproduced", At: e.At.UTC(), Label: label, Summary: e.Reason, Actor: actorOf(e.Actor)})
			case core.StatusFixed:
				sum := "Marked fixed."
				if e.Reason != "" {
					sum = "Marked fixed: " + e.Reason
				}
				steps = append(steps, ProofStep{Kind: "fixed", At: e.At.UTC(), Label: label, Summary: sum, Actor: actorOf(e.Actor)})
			case core.StatusOpen:
				if core.FindingStatus(e.From) == core.StatusFixed {
					steps = append(steps, ProofStep{Kind: "retested", At: e.At.UTC(), Label: label, Summary: "Found again after it was marked fixed.", Actor: actorOf(e.Actor)})
				}
			}
		}
	}

	// The proof that confirmed the finding.
	reproducedOK := false
	if b, ok := readBundle(f.EvidenceRef, "result.json", keys); ok {
		valid := b.report.Result == evidence.Valid
		at := parseAt(str(b.result, "checked_at"), b.signedAt(f.UpdatedAt))
		method := str(b.result, "method")
		sum, how := "Reproduced", ""
		if sb, ok := b.result["sandbox"].(map[string]any); ok && str(sb, "runner") != "" {
			// Which runner did it is in the signed bundle; the step says it plainly.
			sum += " in an isolated run, away from your system"
			how = isolationNote(sb)
		}
		switch method {
		case "fuzz-replay":
			sum += " from a crash input found by fuzzing."
		case "":
			sum += "."
		default:
			sum += " with a failing test (" + method + ")."
		}
		sum += how + controlNote(b.result)
		steps = append(steps, ProofStep{Kind: "reproduced", At: at, Label: string(core.LabelVerified), Summary: sum, Actor: kestiro, EvidenceBundle: b.dir})
		if total := num(b.result, "replays_total"); total > 0 {
			steps = append(steps, ProofStep{Kind: "replayed", At: at.Add(time.Millisecond), Label: string(core.LabelVerified), Actor: kestiro, EvidenceBundle: b.dir,
				Summary: fmt.Sprintf("Replayed %d of %d times in fresh isolated runs, crashing in the same place.", num(b.result, "replays_passed"), total)})
		}
		sum = "Signed proof checked against your trusted keys (key " + shortKey(b.report.KeyID) + ")."
		if !valid {
			sum = "The signed proof does not check out now (" + strings.Join(b.report.Reasons, "; ") + "), so the finding is not shown as confirmed."
		}
		steps = append(steps, ProofStep{Kind: "signed", At: b.signedAt(at).Add(2 * time.Millisecond), Label: string(core.LabelVerified), Actor: kestiro,
			EvidenceBundle: b.dir, SignatureValid: &valid, Summary: sum})
		reproducedOK = valid
	}

	// Fix proofs: <home>/evidence/<project>/<finding id>-fix-*.
	if s.o.Home != "" {
		dir := filepath.Join(s.o.Home, "evidence", safePart(f.ProjectID))
		ents, _ := os.ReadDir(dir)
		prefix := safePart(findings.DisplayID(f.Seq)) + "-fix-"
		for _, e := range ents {
			if !e.IsDir() || !strings.HasPrefix(e.Name(), prefix) {
				continue
			}
			b, ok := readBundle(filepath.Join(dir, e.Name()), "fix.json", keys)
			if !ok || b.report.Statement == nil || b.report.Statement.Predicate.Kind != "fix-proof" {
				continue
			}
			valid := b.report.Result == evidence.Valid
			at := b.signedAt(parseAt(str(b.result, "created_at"), f.UpdatedAt))
			sum := "Patch applied"
			if br := str(b.result, "branch"); br != "" {
				sum += " on branch " + br
			}
			if c := str(b.result, "commit"); c != "" {
				sum += " (commit " + shortKey(c) + ")"
			}
			steps = append(steps, ProofStep{Kind: "patch_applied", At: at, Label: label, Summary: sum + ".", Actor: kestiro, EvidenceBundle: b.dir})
			tests := "Tests passed in an isolated run"
			if tc := str(b.result, "test_command"); tc != "" {
				tests += ": " + tc
			}
			steps = append(steps, ProofStep{Kind: "tests_passed", At: at.Add(time.Millisecond), Label: label, Summary: tests + ".", Actor: kestiro, EvidenceBundle: b.dir})
			v := "The regression test that failed before the patch now passes"
			if rm := str(b.result, "review_model"); rm != "" {
				v += ", and a second model (" + rm + ") reviewed the patch"
			}
			v += "."
			if !valid {
				v = "The signed fix proof does not check out now (" + strings.Join(b.report.Reasons, "; ") + ")."
			}
			steps = append(steps, ProofStep{Kind: "validated", At: b.signedAt(at).Add(2 * time.Millisecond), Label: label, Summary: v, Actor: kestiro,
				EvidenceBundle: b.dir, SignatureValid: &valid})
		}
	}
	// Order by time to the second (some proofs record whole seconds), then
	// by the natural order of a proof.
	order := map[string]int{"detected": 0, "triaged": 1, "not_reproduced": 2, "reproduced": 3, "replayed": 4, "signed": 5,
		"patch_applied": 6, "tests_passed": 7, "validated": 8, "fixed": 9, "retested": 10}
	sort.SliceStable(steps, func(i, j int) bool {
		a, b := steps[i].At.Truncate(time.Second), steps[j].At.Truncate(time.Second)
		if !a.Equal(b) {
			return a.Before(b)
		}
		return order[steps[i].Kind] < order[steps[j].Kind]
	})
	if steps == nil {
		steps = []ProofStep{}
	}
	current := string(f.Label)
	if f.Label == core.LabelVerified && !reproducedOK {
		current = string(core.LabelLikely)
	}
	return &ProofTimeline{FindingUID: f.UID, CurrentLabel: current, Steps: steps}, nil
}

// maxProofText is the most of one evidence file that the finding page shows.
const maxProofText = 64 << 10

// proofRunSteps reads from a signed proof what was run and what it printed.
// The caller has checked the signature.
func proofRunSteps(dir string) []ProofRunStep {
	read := func(name string) string {
		if name = filepath.Base(name); name == "." || name == string(filepath.Separator) {
			return ""
		}
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return ""
		}
		defer f.Close()
		b, _ := io.ReadAll(io.LimitReader(f, maxProofText+1))
		if len(b) > maxProofText {
			return redact.String(strings.ToValidUTF8(string(b[:maxProofText]), "")) + "\n... (cut, the whole text is in the evidence file)"
		}
		return redact.String(strings.ToValidUTF8(string(b), ""))
	}
	var res struct {
		Test *struct {
			Path    string   `json:"path"`
			Command []string `json:"command"`
			File    string   `json:"file"`
		} `json:"test"`
		Control *verify.Control `json:"control"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "result.json"))
	if err != nil || json.Unmarshal(b, &res) != nil {
		return nil
	}
	var out []ProofRunStep
	switch {
	case res.Test != nil:
		out = append(out, ProofRunStep{Title: "Ran the test " + res.Test.Path + ", which shows the flaw", Request: read(res.Test.File), Output: read("output.txt")})
	case read("crash.txt") != "":
		return []ProofRunStep{{Title: "Ran the program with the input that crashes it", Output: read("crash.txt")}}
	case read("output.txt") != "":
		return []ProofRunStep{{Title: "Ran the check", Output: read("output.txt")}}
	default:
		return nil
	}
	if res.Control.Goes() {
		out = append(out, ProofRunStep{Title: "Ran it again with the program ending at " + res.Control.At() + ": the flaw no longer shows, so the test goes through that code", Output: read("second-run.txt")})
	}
	return out
}

// controlNote says that the test is known to run the reported code.
func controlNote(result map[string]any) string {
	c, _ := result["control"].(map[string]any)
	if reached, _ := c["reached"].(bool); !reached {
		return ""
	}
	return " A second run showed that the test goes through the reported line."
}

// isolationNote says, from the signed result, how strong the isolation of the
// run was and whether anything could reach the network.
func isolationNote(sb map[string]any) string {
	var s string
	switch {
	case str(sb, "isolation") == sandbox.LevelMicroVM.String():
		s = " It ran in a virtual machine of its own"
	case str(sb, "isolation") == sandbox.LevelUserKernel.String():
		s = " It ran in a container with a system kernel of its own"
	case str(sb, "isolation") == sandbox.LevelContainer.String():
		s = " It ran in a locked-down container"
	default:
		return ""
	}
	if str(sb, "network") == "none" {
		s += " with the network off"
	}
	s += "."
	if pk, ok := sb["packages"].(map[string]any); ok {
		if hosts, _ := pk["registries"].([]any); len(hosts) > 0 {
			var names []string
			for _, h := range hosts {
				if n, ok := h.(string); ok {
					names = append(names, n)
				}
			}
			s += " The project's packages came from " + strings.Join(names, ", ") + " in a separate step before it" + installNote(str(pk, "isolation")) + "."
		}
	}
	if str(sb, "note") != "" {
		s += " Stronger isolation is available on this computer, but it cannot install this project's packages."
	}
	return s
}

// installNote says how the packages were kept apart while they were installed.
// For a run in a virtual machine that step still uses a container.
func installNote(isolation string) string {
	switch isolation {
	case sandbox.LevelUserKernel.String():
		return ", in a container with a system kernel of its own"
	case sandbox.LevelContainer.String():
		return ", in a locked-down container"
	}
	return ""
}

func (es *engineState) hListVariants(w http.ResponseWriter, r *http.Request) {
	f, err := es.s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	vs, err := es.s.fnd.Variants(r.Context(), f.ProjectID, f.UID)
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	items := make([]FindingSummary, 0, len(vs))
	for _, v := range vs {
		items = append(items, toSummary(v))
	}
	listPage(w, r, items, true)
}

func (es *engineState) hHuntVariants(w http.ResponseWriter, r *http.Request) {
	f, err := es.s.getFinding(r.Context(), r.PathValue("finding_id"))
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	var req struct {
		MaxResults *int `json:"max_results"`
	}
	if p := decode(r, &req, true); p != nil {
		writeProblem(w, r, p)
		return
	}
	max := findings.DefaultVariantResults
	if req.MaxResults != nil {
		if *req.MaxResults < 1 || *req.MaxResults > findings.MaxVariantResults {
			writeProblem(w, r, invalidField("max_results", "Look for 1 to 200 variants."))
			return
		}
		max = *req.MaxResults
	}
	started := es.s.now().UTC()
	h, err := es.s.fnd.HuntVariants(r.Context(), f.ProjectID, f.UID, findings.VariantOptions{MaxResults: max, Actor: localActor()})
	if err != nil {
		es.s.fail(w, r, err)
		return
	}
	es.s.audit(r, "finding.variants", fmt.Sprintf("Looked for variants of %s: %d found", findings.DisplayID(f.Seq), h.Found), nil)
	writeJSON(w, http.StatusAccepted, VariantHunt{FindingUID: f.UID, Status: "done", Found: h.Found, StartedAt: started})
}
