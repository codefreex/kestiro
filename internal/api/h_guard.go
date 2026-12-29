// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/guard/watch"
	"github.com/codefreex/kestiro/pkg/hooks"
)

// ---------------------------------------------------------------- agents

// knownAgents builds the agent list from the sessions Guard recorded on this
// machine. An agent is "known" once Guard has seen it.
func (s *Server) knownAgents(ctx context.Context) ([]Agent, error) {
	sessions, err := s.rec.Sessions(ctx, recorder.Filter{Limit: 100000})
	if err != nil {
		return nil, err
	}
	now := s.now()
	type acc struct {
		a        Agent
		lastSeen time.Time
		open     bool
		source   string // of the newest session
		sessions []recorder.Session
	}
	by := map[string]*acc{}
	var order []string
	for _, ss := range sessions {
		name := strings.TrimSpace(ss.Agent)
		if name == "" {
			continue
		}
		x, ok := by[name]
		if !ok {
			x = &acc{a: Agent{ID: name, Name: name, Kind: agentKind(ss.Source), Tool: ss.Source, Guarded: true, CreatedAt: ss.StartedAt.UTC()}}
			by[name] = x
			order = append(order, name)
		}
		if ss.StartedAt.Before(x.a.CreatedAt) {
			x.a.CreatedAt = ss.StartedAt.UTC()
		}
		seen := ss.StartedAt
		if ss.EndedAt != nil {
			seen = *ss.EndedAt
		} else if now.Sub(ss.StartedAt) < 12*time.Hour {
			x.open = true
		}
		if seen.After(x.lastSeen) {
			x.lastSeen = seen
			x.source = ss.Source
			if ss.Team != "" {
				x.a.Team = ss.Team
			}
			if ss.Mode != "" {
				x.a.Mode = ss.Mode
			}
		}
		if now.Sub(seen) < 24*time.Hour || ss.EndedAt == nil {
			x.sessions = append(x.sessions, ss)
		}
	}
	policyID := ""
	if fileExists(s.gpaths.Policy) {
		policyID = "local"
	} else if fileExists(s.gpaths.Central) {
		policyID = "central"
	}
	modes := s.liveModes(now)
	agentModes, _ := guard.LoadAgentModes(s.gpaths)
	out := make([]Agent, 0, len(order))
	for _, name := range order {
		x := by[name]
		a := x.a
		a.PolicyID = policyID
		// The mode is the one that applies now, not the one recorded when the
		// session started: an unsigned policy runs in monitor mode whatever its
		// mode line says, and coding-agent hooks follow their own rules.
		switch x.source {
		case "hooks":
			a.Mode, a.PolicyID = modes.hooks, ""
		case "autonomy", "redteam":
			// Kestiro's own threads and model tests always pass Guard's gate.
		default:
			a.Mode = modes.gateway
		}
		if m := agentModes[a.Name]; m != "" {
			a.Mode = string(m)
		}
		if a.Mode != "enforce" {
			a.Mode = "monitor"
		}
		a.LastSeenAt = timePtr(x.lastSeen)
		_, stopped := s.kill.Stopped(a.Name, a.Team)
		a.StoppedByKill = ptr(stopped)
		switch {
		case stopped:
			a.Status = "stopped"
		case x.open:
			a.Status = "live"
		case now.Sub(x.lastSeen) < 7*24*time.Hour:
			a.Status = "idle"
		default:
			a.Status = "offline"
		}
		calls, blocked, cost := 0, 0, 0.0
		for _, ss := range x.sessions {
			recs, err := s.rec.Records(ctx, ss.ID)
			if err != nil {
				continue
			}
			for _, rc := range recs {
				if rc.Kind != recorder.KindCall || now.Sub(rc.Time) > 24*time.Hour {
					continue
				}
				calls++
				cost += rc.CostUSD
				switch callDecision(rc) {
				case "denied", "stopped", "quarantined", "denied_by_person", "timed_out":
					blocked++
				}
			}
		}
		a.Calls24h, a.Blocked24h, a.CostUSD24h = ptr(calls), ptr(blocked), ptr(cost)
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		li, lj := out[i].LastSeenAt, out[j].LastSeenAt
		if li == nil || lj == nil {
			return li != nil
		}
		return li.After(*lj)
	})
	return out, nil
}

// agentModes are the modes Guard decides in right now.
type agentModes struct {
	gateway string // agents behind a Guard gateway or SDK: the signed central and local policies
	hooks   string // coding agents through hooks: the built-in rules plus a signed hooks policy
}

// liveModes reads the policies as Guard would load them now. A layer that is
// not signed by a trusted key runs in monitor mode, so it never makes an
// agent enforce.
func (s *Server) liveModes(now time.Time) agentModes {
	m := agentModes{gateway: "monitor", hooks: string(hooks.EffectiveMode(hooks.Dir{Root: filepath.Join(s.gpaths.Dir, "hooks")}, s.gpaths, now))}
	if trusted, err := guard.TrustedKeys(s.gpaths.KeysDir); err == nil {
		if set, _, err := guard.LoadPolicies(s.gpaths, trusted); err == nil {
			m.gateway = string(set.Mode())
		}
	}
	return m
}

func agentKind(source string) string {
	switch source {
	case "hooks":
		return "coding_tool"
	case "sdk":
		return "sdk"
	case "browser":
		return "browser"
	}
	return "mcp_client"
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

// GET /guard/agents
func (s *Server) hListAgents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	st := q.Get("status")
	if st != "" && st != "live" && st != "idle" && st != "stopped" && st != "offline" {
		writeProblem(w, r, invalidField("status", "status must be live, idle, stopped or offline."))
		return
	}
	all, err := s.knownAgents(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	text := strings.ToLower(q.Get("q"))
	out := []Agent{}
	for _, a := range all {
		if st != "" && a.Status != st {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(a.Name+" "+a.Team), text) {
			continue
		}
		out = append(out, a)
	}
	listPage(w, r, out, true)
}

func (s *Server) findAgent(ctx context.Context, id string) (*Agent, error) {
	all, err := s.knownAgents(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range all {
		if a.ID == id {
			a := a
			return &a, nil
		}
	}
	return nil, problemf("not_found", "Guard has not seen an agent named %q on this machine.", id)
}

// GET /guard/agents/{agent_id}
func (s *Server) hGetAgent(w http.ResponseWriter, r *http.Request) {
	a, err := s.findAgent(r.Context(), r.PathValue("agent_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// PATCH /guard/agents/{agent_id}
//
// A person can put one agent in monitor or enforce. Enforce still needs a
// signed policy: an unsigned policy never blocks, whatever this setting says.
func (s *Server) hSetAgentMode(w http.ResponseWriter, r *http.Request) {
	a, err := s.findAgent(r.Context(), r.PathValue("agent_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var body SetAgentModeRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if body.Mode != "monitor" && body.Mode != "enforce" {
		writeProblem(w, r, invalidField("mode", "Mode must be monitor or enforce."))
		return
	}
	if len([]rune(strings.TrimSpace(body.Reason))) < 4 {
		p := problemf("reason_required", "Say why, in at least 4 characters.")
		p.Errors = []FieldError{{Field: "reason", Message: "Give a reason of at least 4 characters."}}
		writeProblem(w, r, p)
		return
	}
	if body.Mode == "enforce" && !s.anySignedPolicy() {
		writeProblem(w, r, problemf("policy_not_signed", "Enforce needs a signed policy. Sign the policy first (Policies, Sign) or run kestiro guard policy sign."))
		return
	}
	if err := guard.SaveAgentMode(s.gpaths, a.Name, policy.Mode(body.Mode)); err != nil {
		s.fail(w, r, err)
		return
	}
	a.Mode = body.Mode
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) anySignedPolicy() bool {
	for _, id := range []string{"local", "central"} {
		if pv, err := s.readPolicy(context.Background(), id); err == nil && pv.Signed {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- policies

type policyMeta struct {
	Version   int       `json:"version"`
	SHA       string    `json:"sha"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

func (s *Server) policyFiles(id string) (path, sig, source string, ok bool) {
	switch id {
	case "local":
		return s.gpaths.Policy, s.gpaths.PolicySig, "local", true
	case "central":
		return s.gpaths.Central, s.gpaths.CentralSig, "central", true
	}
	return "", "", "", false
}

// readPolicy reads one policy file and its signature. The version counts
// every change of the file's bytes seen by this API, including edits made
// outside the console.
func (s *Server) readPolicy(ctx context.Context, id string) (*Policy, error) {
	path, sigPath, source, ok := s.policyFiles(id)
	if !ok {
		return nil, problemf("not_found", "Policies are local and central.")
	}
	raw, err := core.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, problemf("not_found", "There is no %s policy yet. Create one with kestiro guard init.", id)
	}
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	sha := hex.EncodeToString(sum[:])
	var meta policyMeta
	if _, err := s.kvGet(ctx, "policy_meta:"+id, &meta); err != nil {
		return nil, err
	}
	if meta.SHA != sha {
		meta.Version++
		meta.SHA = sha
		if fi, err := os.Stat(path); err == nil {
			meta.UpdatedAt = fi.ModTime().UTC()
		} else {
			meta.UpdatedAt = s.now()
		}
		if err := s.kvPut(ctx, "policy_meta:"+id, meta); err != nil {
			return nil, err
		}
	}
	out := &Policy{YAML: string(raw)}
	out.ID, out.Version, out.UpdatedAt, out.UpdatedBy = id, meta.Version, meta.UpdatedAt, meta.UpdatedBy
	out.Scope, out.Mode, out.EffectiveMode = "global", "monitor", "monitor"
	if p, err := policy.Parse(raw); err == nil && p != nil {
		switch {
		case p.Agent != "":
			out.Scope, out.Target = "agent", p.Agent
		case p.Team != "":
			out.Scope, out.Target = "team", p.Team
		}
		if p.Mode == policy.Enforce {
			out.Mode = "enforce"
		}
		out.Rules = ptr(len(p.Rules))
	}
	sig, _ := core.ReadFile(sigPath)
	trusted, err := guard.TrustedKeys(s.gpaths.KeysDir)
	if err != nil {
		trusted = nil
	}
	if c, err := policy.Load(raw, sig, trusted, source); err == nil {
		out.Signed = c.Signature.Valid
		if c.Signature.Valid {
			out.SignedBy = c.Signature.KeyID
			if len(out.SignedBy) > 12 {
				out.SignedBy = "key " + out.SignedBy[:12]
			}
		}
		out.EffectiveMode = string(c.Mode)
	}
	return out, nil
}

// GET /guard/policies
func (s *Server) hListPolicies(w http.ResponseWriter, r *http.Request) {
	out := ItemList[PolicySummary]{Items: []PolicySummary{}}
	for _, id := range []string{"central", "local"} {
		p, err := s.readPolicy(r.Context(), id)
		var pr *Problem
		if errors.As(err, &pr) && pr.Status == 404 {
			continue
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out.Items = append(out.Items, p.PolicySummary)
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /guard/policies/{policy_id}
func (s *Server) hGetPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.readPolicy(r.Context(), r.PathValue("policy_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func lintResult(raw []byte) PolicyLintResult {
	issues := policy.Lint(raw)
	out := PolicyLintResult{Valid: !policy.HasErrors(issues), Issues: []PolicyLintIssue{}}
	for _, i := range issues {
		out.Issues = append(out.Issues, PolicyLintIssue{Severity: i.Severity, Message: i.Message, Line: i.Line, Column: i.Column})
	}
	if p, err := policy.Parse(raw); err == nil && p != nil {
		out.Mode = "monitor"
		if p.Mode == policy.Enforce {
			out.Mode = "enforce"
		}
		out.Rules = ptr(len(p.Rules))
	}
	return out
}

func lintProblem(lr PolicyLintResult) *Problem {
	p := problemf("invalid", "The policy has errors; nothing was changed.")
	for _, i := range lr.Issues {
		if i.Severity != policy.SevError {
			continue
		}
		msg := i.Message
		if i.Line > 0 {
			msg = fmt.Sprintf("Line %d: %s", i.Line, i.Message)
		}
		p.Errors = append(p.Errors, FieldError{Field: "yaml", Message: msg})
	}
	return p
}

// POST /guard/policies/lint
func (s *Server) hLintPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		YAML string `json:"yaml"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	writeJSON(w, http.StatusOK, lintResult([]byte(body.YAML)))
}

// PUT /guard/policies/{policy_id}
func (s *Server) hPutPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("policy_id")
	path, _, _, ok := s.policyFiles(id)
	if !ok {
		writeProblem(w, r, problemf("not_found", "Policies are local and central."))
		return
	}
	var body struct {
		YAML        string `json:"yaml"`
		BaseVersion *int   `json:"base_version"`
		Reason      string `json:"reason"`
	}
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	if body.BaseVersion == nil {
		writeProblem(w, r, invalidField("base_version", "Send the version you edited."))
		return
	}
	if id == "central" {
		writeProblem(w, r, problemf("forbidden", "The central policy comes from Kestiro Cloud. Change it there, or tighten it with the local policy."))
		return
	}
	cur := 0
	if p, err := s.readPolicy(r.Context(), id); err == nil {
		cur = p.Version
	} else if pr := (*Problem)(nil); !errors.As(err, &pr) || pr.Status != 404 {
		s.fail(w, r, err)
		return
	}
	if *body.BaseVersion != cur {
		writeProblem(w, r, problemf("version_mismatch", "Someone saved version %d after the one you edited. Reload, then make your change again.", cur))
		return
	}
	lr := lintResult([]byte(body.YAML))
	if !lr.Valid {
		writeProblem(w, r, lintProblem(lr))
		return
	}
	if err := writeFileAtomic(path, []byte(body.YAML)); err != nil {
		s.fail(w, r, err)
		return
	}
	sum := sha256.Sum256([]byte(body.YAML))
	meta := policyMeta{Version: cur + 1, SHA: hex.EncodeToString(sum[:]), UpdatedAt: s.now(), UpdatedBy: s.o.Actor}
	if err := s.kvPut(r.Context(), "policy_meta:"+id, meta); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "guard.policy.saved", "Saved the "+id+" policy as version "+fmt.Sprint(meta.Version), map[string]any{"reason": body.Reason})
	s.bus.Publish(RuntimeEvent{Source: "guard", Kind: "guard.policy_changed", ActorKind: "human", ActorName: s.o.Actor,
		Title: "The " + id + " Guard policy was saved (version " + fmt.Sprint(meta.Version) + ")", Subject: &SubjectRef{Type: "policy", ID: id, Label: id + " policy"}})
	s.hGetPolicy(w, r)
}

// POST /guard/policies/{policy_id}/sign
func (s *Server) hSignPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("policy_id")
	var body SignPolicyRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	pv, err := s.readPolicy(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if id == "central" {
		writeProblem(w, r, problemf("forbidden", "The central policy is signed by Kestiro Cloud, not on this machine."))
		return
	}
	if body.Version != pv.Version {
		writeProblem(w, r, problemf("version_mismatch", "The policy changed to version %d after you reviewed it. Review it again before signing.", pv.Version))
		return
	}
	lr := lintResult([]byte(pv.YAML))
	if !lr.Valid {
		writeProblem(w, r, lintProblem(lr))
		return
	}
	signer, err := evidence.LoadOrCreateSigner(s.gpaths.KeysDir)
	if err != nil {
		writeProblem(w, r, problemf("forbidden", "No signing key is set up on this machine and one could not be made."))
		return
	}
	sig, err := policy.Sign([]byte(pv.YAML), signer.Priv, s.now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	path, _, _, _ := s.policyFiles(id)
	if err := writeFileAtomic(guard.SigPath(path), sig); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "guard.policy.signed", "Signed the "+id+" policy version "+fmt.Sprint(pv.Version), map[string]any{"reason": body.Reason, "key_id": signer.KeyID()})
	s.bus.Publish(RuntimeEvent{Source: "guard", Kind: "guard.policy_signed", ActorKind: "human", ActorName: s.o.Actor,
		Title: "The " + id + " Guard policy was signed", Subject: &SubjectRef{Type: "policy", ID: id, Label: id + " policy"}})
	s.hGetPolicy(w, r)
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := core.ReplaceFile(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// ---------------------------------------------------------------- sessions and calls

// callDecision maps a recorded call to the console's decision words.
func callDecision(rc recorder.Record) string {
	var data map[string]any
	_ = json.Unmarshal(rc.Data, &data)
	step, _ := data["step"].(string)
	status, _ := data["status"].(string)
	// Hook records always carry the key; only a ticket id means a person decided.
	approvalID, _ := data["approval_id"].(string)
	hasApproval := approvalID != ""
	if step == string(engine.StepKillSwitch) {
		return "stopped"
	}
	switch policy.Action(rc.Decision) {
	case policy.Allow:
		if hasApproval {
			return "approved"
		}
		return "allowed"
	case policy.Deny:
		if hasApproval {
			if strings.Contains(strings.ToLower(rc.Reason), "expired") || strings.Contains(strings.ToLower(rc.Reason), "timed out") {
				return "timed_out"
			}
			return "denied_by_person"
		}
		return "denied"
	case policy.RequireApproval:
		if status == engine.StatusDenied {
			return "denied_by_person"
		}
		if status == engine.StatusOK {
			return "approved"
		}
		return "waiting"
	case policy.Quarantine:
		return "quarantined"
	}
	return "allowed"
}

func (s *Server) sessionSummary(ctx context.Context, ss recorder.Session) GuardSession {
	g := GuardSession{ID: ss.ID, AgentID: ss.Agent, AgentName: ss.Agent, StartedAt: ss.StartedAt.UTC(), EndedAt: ss.EndedAt, HashHead: ss.HeadHash}
	if g.AgentName == "" {
		g.AgentName = "Unnamed agent"
	}
	recs, err := s.rec.Records(ctx, ss.ID)
	if err != nil {
		return g
	}
	for _, rc := range recs {
		if rc.Kind != recorder.KindCall {
			continue
		}
		g.Calls++
		g.CostUSD += rc.CostUSD
		switch callDecision(rc) {
		case "allowed":
			g.Decisions.Allowed++
		case "denied":
			g.Decisions.Denied++
		case "approved":
			g.Decisions.Approved++
		case "denied_by_person":
			g.Decisions.DeniedByPerson++
		case "timed_out":
			g.Decisions.TimedOut++
		case "quarantined":
			g.Decisions.Quarantined++
		case "stopped":
			g.Decisions.Stopped++
		}
	}
	return g
}

// GET /guard/sessions
func (s *Server) hListSessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := recorder.Filter{Agent: q.Get("agent"), Limit: 100000}
	var until time.Time
	for _, x := range []struct {
		name string
		dst  *time.Time
	}{{"since", &f.Since}, {"until", &until}} {
		if v := q.Get(x.name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeProblem(w, r, invalidField(x.name, x.name+" must be a date and time such as 2026-12-20T10:00:00Z."))
				return
			}
			*x.dst = t
		}
	}
	off, lim, p := pageParams(r)
	if p != nil {
		writeProblem(w, r, p)
		return
	}
	all, err := s.rec.Sessions(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var kept []recorder.Session
	for _, ss := range all {
		if !until.IsZero() && ss.StartedAt.After(until) {
			continue
		}
		kept = append(kept, ss)
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].StartedAt.After(kept[j].StartedAt) })
	pg := paginate(kept, off, lim, true)
	out := Page[GuardSession]{Items: []GuardSession{}, NextCursor: pg.NextCursor, Total: pg.Total}
	changed := s.sessionsWithChanges(r.Context())
	for _, ss := range pg.Items {
		it := s.sessionSummary(r.Context(), ss)
		it.ChangedData = changed[ss.ID]
		out.Items = append(out.Items, it)
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /guard/sessions/{session_id}
func (s *Server) hGetSession(w http.ResponseWriter, r *http.Request) {
	ss, err := s.rec.Session(r.Context(), r.PathValue("session_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d := GuardSessionDetail{GuardSession: s.sessionSummary(r.Context(), ss)}
	d.ChangedData = s.sessionsWithChanges(r.Context())[ss.ID]
	rep, err := s.rec.Verify(r.Context(), ss.ID)
	d.Chain = ChainVerification{HeadHash: ss.HeadHash, CheckedCalls: rep.Records, CheckedAt: timePtr(s.now())}
	switch {
	case err == nil && rep.OK:
		d.Chain.Result = "valid"
	case rep.Broken != nil:
		d.Chain.Result = "broken"
		d.Chain.BrokenAtSeq = ptr(rep.Broken.Seq)
		d.Chain.Reasons = []string{rep.Broken.Problem}
	default:
		d.Chain.Result = "inconclusive"
		d.Chain.Reasons = []string{"The record could not be read completely."}
	}
	if fileExists(s.gpaths.Policy) {
		d.PolicyID = "local"
	} else if fileExists(s.gpaths.Central) {
		d.PolicyID = "central"
	}
	writeJSON(w, http.StatusOK, d)
}

func rawObject(raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		return m
	}
	var v any
	if json.Unmarshal(raw, &v) == nil && v != nil {
		return map[string]any{"value": v}
	}
	return nil
}

// GET /guard/sessions/{session_id}/calls
func (s *Server) hListCalls(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("session_id")
	want := r.URL.Query().Get("decision")
	if _, err := s.rec.Session(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	recs, err := s.rec.Records(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []GuardCall{}
	later := linkedResults(recs)
	for _, rc := range recs {
		if rc.Kind != recorder.KindCall {
			continue
		}
		d := callDecision(rc)
		if want != "" && d != want {
			continue
		}
		c := GuardCall{Seq: rc.Seq, TS: rc.Time.UTC(), Tool: rc.Tool, ArgsRedacted: rawObject(rc.Args), ResultRedacted: rawObject(rc.Result),
			Decision: d, RuleID: rc.RuleID, Reason: rc.Reason, LatencyMS: float64(rc.LatencyUS) / 1000, PrevHash: rc.PrevHash, Hash: rc.Hash}
		if rc.CostUSD > 0 {
			c.CostUSD = ptr(rc.CostUSD)
		}
		if v := later[rc.Seq]; v != nil {
			c.ResultRedacted = v
		}
		var data map[string]any
		if json.Unmarshal(rc.Data, &data) == nil {
			if a, ok := data["approval_id"].(string); ok {
				c.ApprovalID = a
			}
		}
		out = append(out, c)
	}
	listPage(w, r, out, true)
}

// callFromRecord rebuilds a call from a record (arguments are the redacted
// ones that were stored), as kestiro guard replay does.
func callFromRecord(ss recorder.Session, rc recorder.Record) *engine.Call {
	c := &engine.Call{SessionID: ss.ID, AgentID: ss.Agent, TeamID: ss.Team, Server: rc.Server, Tool: rc.Tool, Time: rc.Time, CostUSD: rc.CostUSD}
	var args map[string]any
	if json.Unmarshal(rc.Args, &args) == nil {
		if _, wrapped := args["args"]; wrapped {
			_, hasCmd := args["command"]
			_, hasPath := args["path"]
			if hasCmd || hasPath {
				c.Command, _ = args["command"].(string)
				c.Path, _ = args["path"].(string)
				inner, _ := args["args"].(map[string]any)
				args = inner
			}
		}
		c.Args = args
	}
	var data map[string]any
	if json.Unmarshal(rc.Data, &data) == nil {
		if k, ok := data["kind"].(string); ok {
			c.Kind = policy.ToolKind(k)
		}
	}
	return c
}

// POST /guard/sessions/{session_id}/replay
func (s *Server) hReplay(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PolicyYAML string `json:"policy_yaml"`
	}
	if p := decode(r, &body, true); p != nil {
		writeProblem(w, r, p)
		return
	}
	ss, err := s.rec.Session(r.Context(), r.PathValue("session_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	raw := []byte(body.PolicyYAML)
	var version *int
	if len(strings.TrimSpace(body.PolicyYAML)) == 0 {
		pv, err := s.readPolicy(r.Context(), "local")
		if err != nil {
			pv, err = s.readPolicy(r.Context(), "central")
		}
		if err != nil {
			writeProblem(w, r, problemf("invalid", "There is no policy to replay under. Send one, or create one with kestiro guard init."))
			return
		}
		raw = []byte(pv.YAML)
		version = ptr(pv.Version)
	}
	lr := lintResult(raw)
	if !lr.Valid {
		writeProblem(w, r, lintProblem(lr))
		return
	}
	p, err := policy.Parse(raw)
	if err != nil {
		writeProblem(w, r, invalidField("policy_yaml", "The policy could not be read."))
		return
	}
	p.Mode = policy.Enforce // a what-if replay decides as if enforcing
	c, err := policy.Compile(p, raw, "what-if")
	if err != nil {
		writeProblem(w, r, invalidField("policy_yaml", err.Error()))
		return
	}
	c.Signature = policy.SignatureStatus{Valid: true, Reason: "treated as signed for this replay"}
	eng := &engine.Engine{Policy: policy.NewSet(c), Limits: engine.NewLimiter(), Watchers: []engine.Watcher{watch.New(nil)}}
	out := ReplayResult{SessionID: ss.ID, PolicyVersion: version, Changed: []ReplayChange{}}
	rep, err := s.rec.Replay(r.Context(), ss.ID, func(st recorder.Step) error {
		rc := st.Record
		if rc.Kind != recorder.KindCall {
			return nil
		}
		out.Calls++
		call := callFromRecord(ss, rc)
		d := eng.Decide(call)
		if d.Action == policy.Allow {
			if lim, ok := eng.Limits.(*engine.Limiter); ok {
				lim.Observe(call, d.Money, call.Time)
			}
		}
		replayed := "allowed"
		switch d.Action {
		case policy.Allow:
			out.Summary.WouldAllow++
		case policy.RequireApproval:
			replayed = "waiting"
			out.Summary.WouldHold++
		default:
			replayed = "denied"
			out.Summary.WouldDeny++
		}
		recorded := callDecision(rc)
		if rc.WouldBe != "" {
			switch policy.Action(rc.WouldBe) {
			case policy.Allow:
				recorded = "allowed"
			case policy.RequireApproval:
				recorded = "waiting"
			case policy.Deny:
				recorded = "denied"
			case policy.Quarantine:
				recorded = "quarantined"
			}
		}
		same := recorded == replayed || (replayed == "denied" && recorded == "quarantined")
		if !same {
			out.Changed = append(out.Changed, ReplayChange{Seq: rc.Seq, Tool: rc.Tool, Recorded: recorded, Replayed: replayed, RuleID: d.RuleID})
		}
		return nil
	})
	if err != nil {
		if rep.Broken != nil {
			writeProblem(w, r, problemf("conflict", "This session's record was changed after it was written, so it is not replayed."))
			return
		}
		s.fail(w, r, err)
		return
	}
	s.audit(r, "guard.replay", "Safety replay of session "+ss.ID, map[string]any{"changed": len(out.Changed)})
	writeJSON(w, http.StatusOK, out)
}

// ---------------------------------------------------------------- kill switch

func killTrigger(source string) string {
	switch source {
	case "console", "cli", "slack", "phone", "api", "budget", "anomaly", "loop":
		return source
	}
	return ""
}

func killActor(actor, source string) Actor {
	kind := "human"
	switch source {
	case "budget", "anomaly", "loop", "automatic":
		kind = "kestiro"
	}
	if actor == "" {
		actor = "Unknown"
	}
	return Actor{Kind: kind, Name: actor}
}

// stoppedCount counts the known agents a switch covers. The team this
// computer belongs to covers all of them.
func (s *Server) stoppedCount(agents []Agent, scope killswitch.Scope, target string) int {
	switch {
	case s.kill.Everyone(killswitch.Entry{Scope: scope, Target: target}):
		return len(agents)
	case scope == killswitch.ScopeAgent:
		return 1
	case scope == killswitch.ScopeTeam:
		n := 0
		for _, a := range agents {
			if killswitch.Key(a.Team) == killswitch.Key(target) {
				n++
			}
		}
		return n
	}
	return len(agents)
}

func (s *Server) killState(ctx context.Context) KillState {
	agents, _ := s.knownAgentsCheap(ctx)
	audit, _ := s.kill.Audit(ctx, 200)
	sources := map[string]string{}
	for _, a := range audit { // newest first: keep the latest stop per switch
		k := string(a.Scope) + "|" + a.Target
		if a.Action == "stop" {
			if _, ok := sources[k]; !ok {
				sources[k] = a.Source
			}
		}
	}
	st := s.killStateFrom(agents, sources)
	for _, a := range audit {
		if a.Action == "resume" {
			lr := &LastResume{Scope: string(a.Scope), ResumedAt: timePtr(a.At), ResumedBy: ptr(killActor(a.Actor, a.Source)), Reason: a.Reason}
			if a.Scope != killswitch.ScopeGlobal {
				lr.Target = a.Target
			}
			st.LastResume = lr
			break
		}
	}
	return st
}

// killStateFrom builds the switches in force from the in-memory state.
func (s *Server) killStateFrom(agents []Agent, sources map[string]string) KillState {
	st := KillState{Switches: []KillSwitchOn{}}
	for _, e := range s.kill.Active() {
		if e.Scope == killswitch.ScopeGlobal {
			st.GlobalEngaged = true
		}
		src := sources[string(e.Scope)+"|"+e.Target]
		on := KillSwitchOn{Scope: string(e.Scope), EngagedAt: e.ChangedAt.UTC(), EngagedBy: killActor(e.Actor, src), Trigger: killTrigger(src),
			Reason: e.Reason, StoppedAgents: s.stoppedCount(agents, e.Scope, e.Target)}
		if e.Scope != killswitch.ScopeGlobal {
			on.Target = e.Target
			on.TargetLabel = e.Target // the page adds "Agent" or "Team"
		}
		st.Switches = append(st.Switches, on)
	}
	return st
}

// knownAgentsCheap lists agent names and teams without reading call records
// (the kill switch path must stay fast).
func (s *Server) knownAgentsCheap(ctx context.Context) ([]Agent, error) {
	sessions, err := s.rec.Sessions(ctx, recorder.Filter{Limit: 100000})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Agent
	for _, ss := range sessions {
		if ss.Agent == "" || seen[ss.Agent] {
			continue
		}
		seen[ss.Agent] = true
		out = append(out, Agent{ID: ss.Agent, Name: ss.Agent, Team: ss.Team})
	}
	return out, nil
}

// GET /guard/kill
func (s *Server) hGetKill(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.killState(r.Context()))
}

func killScope(scope string) (killswitch.Scope, bool) {
	switch scope {
	case "global":
		return killswitch.ScopeGlobal, true
	case "team":
		return killswitch.ScopeTeam, true
	case "agent":
		return killswitch.ScopeAgent, true
	}
	return "", false
}

// POST /guard/kill
//
// Stops agents through the same switch as kestiro guard kill: the stop is in
// this process's memory at once, in the database, and in the signal file
// every gateway watches (100 ms poll). It answers as soon as that is done.
func (s *Server) hKill(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var body KillRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	scope, ok := killScope(body.Scope)
	if !ok {
		writeProblem(w, r, invalidField("scope", "Scope must be global, team or agent."))
		return
	}
	if scope != killswitch.ScopeGlobal && strings.TrimSpace(body.Target) == "" {
		writeProblem(w, r, invalidField("target", "Say which "+body.Scope+" to stop."))
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = "Stopped from the console"
	}
	target := strings.TrimSpace(body.Target)
	if scope == killswitch.ScopeGlobal {
		target = ""
	}
	e, err := s.kill.Stop(r.Context(), killswitch.Request{Scope: scope, Target: target, Reason: reason, Actor: s.o.Actor, Source: "console", Hard: body.Hard})
	var sigErr *killswitch.SignalError
	if errors.As(err, &sigErr) {
		s.logf("kill switch: %v", err)
		err = nil
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The stop is in force once Stop returns. The answer is built from
	// memory and reads only (reads never wait for writers in the database's
	// write-ahead log); the timing record and the audit line are written
	// after the answer so they cannot delay it.
	took := time.Since(start)
	ms := took.Milliseconds()
	agents, _ := s.knownAgentsCheap(r.Context())
	n := s.stoppedCount(agents, e.Scope, e.Target)
	res := KillResult{Scope: body.Scope, Stopped: n, MS: ms, State: s.killStateFrom(agents, map[string]string{string(e.Scope) + "|" + e.Target: "console"})}
	if scope != killswitch.ScopeGlobal {
		res.Target = target
	}
	writeJSON(w, http.StatusOK, res)
	ar := r.Clone(context.WithValue(context.Background(), keyRequestID, requestID(r)))
	go func() {
		_ = s.recPut(context.Background(), "kill_ms", string(e.Scope)+"|"+e.Target+"|"+e.ChangedAt.UTC().Format(time.RFC3339Nano), s.now(), ms)
		s.audit(ar, "guard.kill", "Stopped "+killswitch.Label(e.Scope, e.Target), map[string]any{"reason": reason, "hard": body.Hard, "ms": ms})
	}()
}

// POST /guard/resume
func (s *Server) hResume(w http.ResponseWriter, r *http.Request) {
	var body ResumeRequest
	if p := decode(r, &body, false); p != nil {
		writeProblem(w, r, p)
		return
	}
	scope, ok := killScope(body.Scope)
	if !ok {
		writeProblem(w, r, invalidField("scope", "Scope must be global, team or agent."))
		return
	}
	if scope != killswitch.ScopeGlobal && strings.TrimSpace(body.Target) == "" {
		writeProblem(w, r, invalidField("target", "Say which "+body.Scope+" to resume."))
		return
	}
	if len([]rune(strings.TrimSpace(body.Reason))) < 4 {
		p := problemf("reason_required", "Resuming needs a reason of at least 4 characters.")
		p.Errors = []FieldError{{Field: "reason", Message: "Give a reason of at least 4 characters."}}
		writeProblem(w, r, p)
		return
	}
	target := strings.TrimSpace(body.Target)
	if scope == killswitch.ScopeGlobal {
		target = ""
	}
	// Only a stop that is on needs a confirmation; it is for this stop, so
	// a later stop of the same agent stays.
	for _, e := range s.kill.Active() {
		if e.Scope == scope && (scope == killswitch.ScopeGlobal || strings.EqualFold(e.Target, target)) {
			what := killswitch.Label(scope, target)
			if !s.confirmed(w, r, approvals.Request{Kind: "resume", What: "Let " + what + " run again", Target: what, Undo: "Stop it again",
				Digest: approvals.ActionDigest("guard_resume", string(e.Scope), e.Target, e.ChangedAt.UTC())}, body.ApprovalID) {
				return
			}
		}
	}
	_, err := s.kill.Resume(r.Context(), killswitch.Request{Scope: scope, Target: target, Reason: strings.TrimSpace(body.Reason), Actor: s.o.Actor, Source: "console"})
	var sigErr *killswitch.SignalError
	if errors.As(err, &sigErr) {
		s.logf("kill switch: %v", err)
		err = nil
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "guard.resume", "Resumed "+killswitch.Label(scope, target), map[string]any{"reason": body.Reason})
	writeJSON(w, http.StatusOK, s.killState(r.Context()))
}

// GET /guard/kill/history
func (s *Server) hKillHistory(w http.ResponseWriter, r *http.Request) {
	want := r.URL.Query().Get("scope")
	if want != "" {
		if _, ok := killScope(want); !ok {
			writeProblem(w, r, invalidField("scope", "Scope must be global, team or agent."))
			return
		}
	}
	audit, err := s.kill.Audit(r.Context(), 5000)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Oldest first, to pair each stop with the resume that followed it.
	sort.SliceStable(audit, func(i, j int) bool { return audit[i].ID < audit[j].ID })
	agents, _ := s.knownAgentsCheap(r.Context())
	var evs []KillEvent
	open := map[string]int{} // switch -> index in evs of the stop not yet resumed
	for _, a := range audit {
		id := string(a.Scope) + "|" + a.Target
		k := string(a.Scope) + "|" + killswitch.Key(a.Target)
		switch a.Action {
		case "stop":
			if _, ok := open[k]; ok {
				continue // stopping again while stopped updates the reason only
			}
			ev := KillEvent{ID: fmt.Sprintf("kill_%d", a.ID), Scope: string(a.Scope), EngagedAt: a.At.UTC(), EngagedBy: killActor(a.Actor, a.Source),
				Trigger: killTrigger(a.Source), Reason: a.Reason, StoppedAgents: s.stoppedCount(agents, a.Scope, a.Target), TargetLabel: a.Target}
			if a.Scope != killswitch.ScopeGlobal {
				ev.Target = a.Target
			}
			var ms int64
			if ok, _ := s.recGet(r.Context(), "kill_ms", id+"|"+a.At.UTC().Format(time.RFC3339Nano), &ms); ok {
				ev.MS = ptr(ms)
			}
			evs = append(evs, ev)
			open[k] = len(evs) - 1
		case "resume":
			if i, ok := open[k]; ok {
				evs[i].ResumedAt = timePtr(a.At)
				evs[i].ResumedBy = ptr(killActor(a.Actor, a.Source))
				evs[i].ResumeReason = a.Reason
				delete(open, k)
			}
		}
	}
	out := []KillEvent{}
	for i := len(evs) - 1; i >= 0; i-- {
		if want != "" && evs[i].Scope != want {
			continue
		}
		out = append(out, evs[i])
	}
	listPage(w, r, out, true)
}

// watchKill turns kill switch changes (from this process, the CLI, Cloud
// sync or a phone) into guard.kill_switch and guard.resumed events.
func (s *Server) watchKill(ctx context.Context) {
	ch, stop := s.kill.Subscribe()
	defer stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			kind, title := "guard.kill_switch", "Stopped "+killswitch.Label(ev.Entry.Scope, ev.Entry.Target)
			if ev.Action == "resume" {
				kind, title = "guard.resumed", "Resumed "+killswitch.Label(ev.Entry.Scope, ev.Entry.Target)
			}
			e := RuntimeEvent{Source: "guard", Kind: kind, Severity: "high", ActorKind: "human", ActorName: ev.Entry.Actor, Title: title,
				Summary: ev.Entry.Reason, Payload: map[string]any{"scope": string(ev.Entry.Scope), "target": ev.Entry.Target, "hard": ev.Entry.Hard}}
			if ev.Entry.Scope == killswitch.ScopeAgent {
				e.AgentID = ev.Entry.Target
			}
			s.bus.Publish(e)
		}
	}
}

// hooksInstalled reports whether coding-agent hooks are installed.
func (s *Server) hooksInstalled() bool {
	st, err := hooks.LoadState(hooks.Dir{Root: filepath.Join(s.gpaths.Dir, "hooks")})
	return err == nil && st != nil && len(st.Installs) > 0
}
