// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/agenttools"
	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/budget"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/knowledge"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/skills"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// MissionModelFunc builds the model a thread uses: model is the provider:model
// the person chose, empty for the routed thread model (Kestiro AI credits,
// the thread's model or the default). It returns an error when no model is
// set, so a thread is refused before it starts.
type MissionModelFunc func(ctx context.Context, model string) (missions.Model, error)

var (
	missionModelMu      sync.RWMutex
	missionModelFactory MissionModelFunc
)

// SetMissionModel sets how threads reach a model. `kestiro ui` passes the
// same model runtime the CLI commands use (keys, Kestiro Cloud routes,
// budget ledger). Without it, the server builds a router from the settings.
func SetMissionModel(f MissionModelFunc) {
	missionModelMu.Lock()
	defer missionModelMu.Unlock()
	missionModelFactory = f
}

func currentMissionModel() MissionModelFunc {
	missionModelMu.RLock()
	defer missionModelMu.RUnlock()
	return missionModelFactory
}

// missionsAPI is WP-1's state: the thread engine and the knowledge index.
type missionsAPI struct {
	s   *Server
	eng *missions.Engine
	st  *missions.Store
	kx  *knowledge.Index

	idxMu sync.Mutex
}

// lazyModel builds the model on each call, so settings changed in the
// console apply to the next model call.
type lazyModel struct{ m *missionsAPI }

func (l lazyModel) Complete(ctx context.Context, req missions.ModelRequest) (*missions.ModelResult, error) {
	mdl, err := l.m.model(ctx, req.Model)
	if err != nil {
		return nil, err
	}
	return mdl.Complete(ctx, req)
}

func (m *missionsAPI) model(ctx context.Context, choice string) (missions.Model, error) {
	if f := currentMissionModel(); f != nil {
		return f(ctx, choice)
	}
	cfg, err := m.s.loadConfig()
	if err != nil {
		return nil, err
	}
	ks, err := m.s.keyStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ledger := budget.New(m.s.o.DB, budget.Limits{PerJobUSD: cfg.Budget.PerCommandUSD, PerDayUSD: cfg.Budget.PerDayUSD,
		PerMonthUSD: cfg.Budget.PerMonthUSD, Teams: cfg.Budget.Teams, AlertAt: cfg.Budget.AlertAt})
	rt, err := m.s.modelRouter(ctx, cfg, ks, ledger)
	if err != nil {
		return nil, err
	}
	if _, err := rt.Chain(missions.ModelTask, choice); err != nil {
		return nil, err
	}
	return missions.RouterModel(rt, budget.Scope{Team: cfg.Budget.Team, Task: missions.ModelTask}), nil
}

type projectRoots struct{ s *Server }

func (p projectRoots) Root(ctx context.Context, id string) (string, string, error) {
	pr, err := p.s.fnd.Project(ctx, id)
	if err != nil {
		return "", "", err
	}
	if st, err := os.Stat(pr.Root); err != nil || !st.IsDir() {
		return "", "", errors.New("the project folder is not on this computer")
	}
	return pr.Root, pr.Name, nil
}

type verifiedAssets struct{ s *Server }

func (v verifiedAssets) Verified(ctx context.Context, id string) (bool, error) {
	a, err := v.s.assets.Get(ctx, id)
	if err != nil {
		if errors.Is(err, assets.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	mid, _ := assets.MachineID()
	return a.StatusAt(v.s.now(), mid) == assets.StatusVerified, nil
}

// mountMissions registers the routes of WP-1: missions, knowledge and
// retrieval (docs/api/fragments/missions.openapi.yaml).
func (s *Server) mountMissions(mux *http.ServeMux) {
	m := &missionsAPI{s: s, st: missions.NewStore(s.o.DB), kx: knowledge.New(s.o.DB, knowledge.Options{Now: s.o.Now})}
	m.eng = missions.New(missions.Options{
		Store: m.st, Model: lazyModel{m}, Tools: agenttools.NewRegistry(m.tools()...), Gate: m.gate(),
		Kill: s.kill, Assets: verifiedAssets{s}, Projects: projectRoots{s}, Retriever: m.kx,
		EnvLevel: m.envLevel, Logf: s.logf,
		SkillText: SkillText(&skills.Store{DB: s.o.DB, Home: s.o.Home, Now: s.o.Now}),
	})
	_ = m.eng.Recover(context.Background())
	// Scheduled, event and pull-request runs start in-process with their real
	// trigger (which HTTP cannot set), so a fork never mistakes their first
	// message for the person's words.
	s.useThreadEngine(threadStarter{m})
	s.wg.Add(2)
	go func() { defer s.wg.Done(); m.eng.Watch(s.runCtx) }()
	go func() { defer s.wg.Done(); <-s.runCtx.Done(); m.eng.Close() }()

	h := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, f) }
	const v = "/api/v1"
	h("GET "+v+"/threads", m.hList)
	h("POST "+v+"/threads", m.hStart)
	h("GET "+v+"/threads/locations", m.hLocations)
	h("GET "+v+"/threads/{thread_id}", m.hGet)
	h("POST "+v+"/threads/{thread_id}/messages", m.hMessage)
	h("POST "+v+"/threads/{thread_id}/stop", m.hStop)
	h("POST "+v+"/threads/{thread_id}/retry", m.hRetry)
	h("POST "+v+"/threads/{thread_id}/fork", m.hFork)
	h("GET "+v+"/threads/{thread_id}/stream", m.hStream)
	h("GET "+v+"/threads/{thread_id}/events", m.hEvents)
	h("GET "+v+"/threads/{thread_id}/tool-calls", m.hToolCalls)

	h("GET "+v+"/knowledge/sources", m.hListSources)
	h("POST "+v+"/knowledge/sources", m.hAddSource)
	h("DELETE "+v+"/knowledge/sources/{knowledge_source_id}", m.hRemoveSource)
	h("POST "+v+"/knowledge/sources/{knowledge_source_id}/reindex", m.hReindexSource)
	h("POST "+v+"/knowledge/search", m.hSearch)
}

// threadExtensionTools returns the tools of extensions and connectors, each
// with Spec.Extension set ("connector:github"). The automation mount sets it
// (connectors.Tools); a thread is offered only the ones it attached, and
// every call still goes through the thread's gate and Guard. Connector
// tokens stay on this computer.
var threadExtensionTools = func(s *Server) []agenttools.Tool { return nil }

// threadStarter starts threads in-process (scheduled, event and pull-request
// runs) with the same checks POST /threads makes before anything starts: a
// model is ready, the project is on this computer, and its code and
// findings are indexed.
type threadStarter struct{ m *missionsAPI }

func (t threadStarter) StartWith(ctx context.Context, spec missions.Spec, opts missions.RunOptions) (string, error) {
	if _, err := t.m.model(ctx, opts.Model); err != nil {
		return "", errors.New("No AI model is connected. Connect one in Settings › Models.")
	}
	root, _, err := projectRoots{t.m.s}.Root(ctx, spec.Scope.ProjectID)
	if err != nil {
		return "", fmt.Errorf("%w: choose a project that is on this computer", missions.ErrScopeRefused)
	}
	t.m.ensureIndex(ctx, spec.Scope.ProjectID, root)
	return t.m.eng.StartWith(ctx, spec, opts)
}

func (t threadStarter) Stop(id string) error { return t.m.eng.Stop(id) }

func (t threadStarter) Get(ctx context.Context, id string) (*missions.Detail, error) {
	return t.m.eng.Get(ctx, id)
}

// tools are the built-in tools the server's runners allow, plus the
// extension and connector tools threads can attach.
func (m *missionsAPI) tools() []agenttools.Tool {
	built := m.builtinTools()
	names := map[string]bool{}
	for _, t := range built {
		names[t.Spec().Name] = true
	}
	out := built
	for _, t := range threadExtensionTools(m.s) {
		sp := t.Spec()
		// An extension tool never replaces a built-in one, and one without
		// its extension named is not offered at all.
		if names[sp.Name] || sp.Extension == "" {
			m.s.logf("thread tools: skipped extension tool %q (%s)", sp.Name, sp.Extension)
			continue
		}
		names[sp.Name] = true
		out = append(out, t)
	}
	return out
}

func (m *missionsAPI) builtinTools() []agenttools.Tool {
	s := m.s
	d := agenttools.Deps{Findings: s.fnd, Knowledge: m.kx}
	if s.o.Runners.Scan != nil {
		d.Scan = func(ctx context.Context, projectID, root string, kinds []string) (*agenttools.ScanOutcome, error) {
			out, err := s.o.Runners.Scan(ctx, ScanJob{ProjectID: projectID, ProjectRoot: root, Kinds: kinds})
			if err != nil {
				return nil, err
			}
			// New findings become searchable at once.
			m.indexFindings(context.Background(), projectID)
			return &agenttools.ScanOutcome{ScanID: out.ScanID, Partial: out.Partial, Notes: out.Notes}, nil
		}
	}
	if s.o.Runners.Verify != nil {
		d.Verify = func(ctx context.Context, root, ref string) (*agenttools.VerifyOutcome, error) {
			res, err := s.o.Runners.Verify(ctx, root, ref)
			if err != nil {
				return nil, err
			}
			return &agenttools.VerifyOutcome{Outcome: string(res.Outcome), Text: res.Text}, nil
		}
	}
	if s.o.Runners.Fix != nil {
		d.Fix = func(ctx context.Context, root, ref string) (*agenttools.FixOutcome, error) {
			res, err := s.recordedFix(ctx, root, ref, 1, nil)
			if err != nil {
				return nil, err
			}
			return &agenttools.FixOutcome{Outcome: string(res.Outcome), Text: res.Text, Branch: res.Branch}, nil
		}
	}
	return agenttools.Builtin(d)
}

// missionApprovalTimeout is how long a person has to answer a thread's
// approval card. Tests shorten it.
var missionApprovalTimeout = 10 * time.Minute

func (m *missionsAPI) gate() missions.Gate {
	s := m.s
	return &missions.StandardGate{
		Approvals: s.appr, Recorder: s.rec, ApprovalTimeout: missionApprovalTimeout,
		ChosenPolicy: watchers.Policies{Paths: s.gpaths}.Load,
		Policies: func(ctx context.Context) (*policy.Set, error) {
			trusted, err := guard.TrustedKeys(s.gpaths.KeysDir)
			if err != nil {
				trusted = nil
			}
			set, _, err := guard.LoadPolicies(s.gpaths, trusted)
			return set, err
		},
	}
}

// envLevel is the automation level set in Settings for an environment.
func (m *missionsAPI) envLevel(ctx context.Context, env assets.Env) autonomy.Level {
	a, _, err := m.s.automation(ctx)
	if err != nil {
		return autonomy.Suggest
	}
	for _, e := range a.Environments {
		if e.Environment == string(env) {
			return autonomy.Level(e.Level)
		}
	}
	return autonomy.Suggest
}

// ensureIndex makes sure a project's code and findings are searchable. The
// code index is rebuilt when it is missing or older than five minutes.
func (m *missionsAPI) ensureIndex(ctx context.Context, projectID, root string) {
	m.idxMu.Lock()
	defer m.idxMu.Unlock()
	src, err := m.kx.EnsureSource(ctx, projectID, knowledge.KindCode, "", "")
	if err == nil && (src.Status != knowledge.StatusReady || src.IndexedAt == nil || m.s.now().Sub(*src.IndexedAt) > 5*time.Minute) {
		if _, err := m.kx.IndexFolder(ctx, src.ID, root); err != nil {
			m.s.logf("index project code: %v", err)
		}
	}
	m.indexFindingsLocked(ctx, projectID)
}

func (m *missionsAPI) indexFindings(ctx context.Context, projectID string) {
	m.idxMu.Lock()
	defer m.idxMu.Unlock()
	m.indexFindingsLocked(ctx, projectID)
}

func (m *missionsAPI) indexFindingsLocked(ctx context.Context, projectID string) {
	src, err := m.kx.EnsureSource(ctx, projectID, knowledge.KindFindings, "", "")
	if err != nil {
		return
	}
	list, err := m.s.fnd.List(ctx, findingsFilter(projectID))
	if err != nil {
		m.kx.MarkFailed(ctx, src.ID, err)
		return
	}
	docs := make([]knowledge.Doc, 0, len(list))
	for _, f := range list {
		docs = append(docs, knowledge.Doc{Path: f.Location.File, LineStart: f.Location.StartLine, LineEnd: f.Location.StartLine,
			Text:        f.ID + " " + f.Title + " (" + string(f.Severity) + ", " + string(f.Label) + ")\n" + f.Description,
			SubjectKind: "finding", SubjectID: f.ID})
	}
	if _, err := m.kx.Replace(ctx, src.ID, docs); err != nil {
		m.kx.MarkFailed(ctx, src.ID, err)
	}
}

func missionProblem(err error) *Problem {
	switch {
	case errors.Is(err, missions.ErrUnknownMission):
		return problemf("not_found", "There is no such thread.")
	case errors.Is(err, missions.ErrStopped):
		return problemf("conflict", "Stop agents is on. Resume agents before starting or continuing a thread.")
	case errors.Is(err, missions.ErrBusy):
		return problemf("conflict", "This thread is still running.")
	case errors.Is(err, missions.ErrNotRetryable):
		return problemf("conflict", "Only a thread that failed or was stopped can be tried again.")
	case errors.Is(err, missions.ErrScopeRefused):
		p := problemf("invalid", "Kestiro will not work on this scope: %s.", plainScope(err))
		p.Errors = []FieldError{{Field: "scope", Message: "Use a project on this computer and only registered, verified assets."}}
		return p
	case errors.Is(err, missions.ErrInvalidSpec):
		return problemf("invalid", "%s", plainScope(err))
	case errors.Is(err, knowledge.ErrNotFound):
		return problemf("not_found", "That memory source no longer exists.")
	case errors.Is(err, knowledge.ErrBuiltIn):
		return problemf("conflict", "Project code and findings are always searchable and cannot be removed.")
	case errors.Is(err, knowledge.ErrOutsideProject):
		return invalidField("path", "Choose a folder inside the project.")
	}
	return nil
}

func plainScope(err error) string {
	msg := err.Error()
	for _, prefix := range []string{missions.ErrScopeRefused.Error() + ": ", missions.ErrInvalidSpec.Error() + ": "} {
		if i := len(prefix); len(msg) >= i && msg[:i] == prefix {
			msg = msg[i:]
		}
	}
	return msg
}
