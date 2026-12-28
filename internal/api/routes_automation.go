// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/extensions"
	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/extensions/pinned"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/guard"
	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/skills"
	"github.com/codefreex/kestiro/pkg/watchers"
)

// mountAutomation registers the routes of WP-2: skills, extensions,
// connectors and scheduled jobs (docs/api/fragments/automation.openapi.yaml).
// Scheduled jobs run in the background with s.runCtx, tracked in s.wg, and
// stop at once on "Stop agents".
func (s *Server) mountAutomation(mux *http.ServeMux) {
	a := newAutomationAPI(s)
	const v = "/api/v1"
	h := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, f) }
	person := func(pattern string, f http.HandlerFunc) { mux.HandleFunc(pattern, s.personOnly(f)) }

	h("GET "+v+"/skills", a.hListSkills)
	person("POST "+v+"/skills", a.hInstallSkill)
	h("GET "+v+"/skills/{skill_id}", a.hGetSkill)
	person("PATCH "+v+"/skills/{skill_id}", a.hSetSkillEnabled)
	person("DELETE "+v+"/skills/{skill_id}", a.hRemoveSkill)
	a.mountRegistries(mux)

	h("GET "+v+"/extensions", a.hListExtensions)
	person("POST "+v+"/extensions", a.hInstallExtension)
	h("GET "+v+"/extensions/{extension_id}", a.hGetExtension)
	person("PATCH "+v+"/extensions/{extension_id}", a.hSetExtensionEnabled)
	person("DELETE "+v+"/extensions/{extension_id}", a.hRemoveExtension)
	person("POST "+v+"/extensions/{extension_id}/approve", a.hApproveExtension)
	person("POST "+v+"/extensions/{extension_id}/update", a.hUpdateExtension)
	person("POST "+v+"/extensions/{extension_id}/check", a.hCheckExtension)

	h("GET "+v+"/connectors", a.hListConnectors)
	person("POST "+v+"/connectors/{connector_id}/connect", a.hConnect)
	person("POST "+v+"/connectors/{connector_id}/disconnect", a.hDisconnect)

	h("GET "+v+"/scheduled-jobs", a.hListJobs)
	h("POST "+v+"/scheduled-jobs", a.hCreateJob)
	h("GET "+v+"/scheduled-jobs/presets", a.hListPresets)
	h("GET "+v+"/scheduled-jobs/policies", a.hListJobPolicies)
	h("GET "+v+"/scheduled-jobs/{scheduled_job_id}", a.hGetJob)
	h("PATCH "+v+"/scheduled-jobs/{scheduled_job_id}", a.hUpdateJob)
	h("DELETE "+v+"/scheduled-jobs/{scheduled_job_id}", a.hDeleteJob)
	person("POST "+v+"/scheduled-jobs/{scheduled_job_id}/review", a.hReviewJob)
	h("POST "+v+"/scheduled-jobs/{scheduled_job_id}/pause", a.hPauseJob)
	person("POST "+v+"/scheduled-jobs/{scheduled_job_id}/resume", a.hResumeJob)
	h("POST "+v+"/scheduled-jobs/{scheduled_job_id}/run", a.hRunJob)
	h("GET "+v+"/scheduled-jobs/{scheduled_job_id}/runs", a.hListJobRuns)
	h("GET "+v+"/scheduled-jobs/{scheduled_job_id}/notes", a.hListJobNotes)

	a.jobs.Recover(context.Background())
	// Read before the console answers its first request: a finding stored from
	// then on starts its jobs, however late the watcher gets its turn.
	from := a.firstFindingEvent(s.runCtx)
	s.wg.Add(3)
	go func() { defer s.wg.Done(); a.jobs.Run(s.runCtx, automationTick) }()
	go func() { defer s.wg.Done(); a.watchFindingEvents(s.runCtx, from) }()
	go func() { defer s.wg.Done(); <-s.runCtx.Done(); a.closeGateway() }()
}

// automationTick is how often scheduled jobs are looked at. Tests shorten it.
var automationTick = time.Second

// automationFetch tunes pinned sources. Only tests change it (to install
// from file:// repositories); people install from https.
var automationFetch pinned.Options

// TaskRunnerFunc returns what scheduled jobs start tasks with, and how they
// read a task's state.
type TaskRunnerFunc func(s *Server) (missions.Runner, watchers.TaskStatus)

var (
	taskRunnerMu  sync.RWMutex
	taskRunnerFor TaskRunnerFunc
)

// SetScheduledJobRunner replaces how scheduled jobs start tasks (tests, and
// a command tree that wires the task engine directly). Nil restores the
// default, which starts threads through this server's own /threads endpoint.
func SetScheduledJobRunner(f TaskRunnerFunc) {
	taskRunnerMu.Lock()
	defer taskRunnerMu.Unlock()
	taskRunnerFor = f
}

type automationAPI struct {
	s      *Server
	skills *skills.Store
	exts   *extensions.Store
	conns  *connectors.Store
	jobs   *watchers.Service

	gwMu sync.Mutex
	gw   *gateway.Gateway
}

func newAutomationAPI(s *Server) *automationAPI {
	a := &automationAPI{s: s}
	a.skills = &skills.Store{DB: s.o.DB, Home: s.o.Home, Now: s.o.Now, Fetch: automationFetch}
	a.exts = &extensions.Store{DB: s.o.DB, Home: s.o.Home, Now: s.o.Now, Fetch: automationFetch}
	a.conns = &connectors.Store{DB: s.o.DB, Keys: lazyKeys{s}, Now: s.o.Now}
	taskRunnerMu.RLock()
	f := taskRunnerFor
	taskRunnerMu.RUnlock()
	var runner missions.Runner
	var status watchers.TaskStatus
	if f != nil {
		runner, status = f(s)
	} else {
		r := &threadJobRunner{s: s, bridge: &taskBridge{s: s, st: missions.NewStore(s.o.DB)}}
		runner, status = r, r.status
	}
	a.jobs = &watchers.Service{
		St: &watchers.Store{DB: s.o.DB, Now: s.o.Now}, Runner: runner, Status: status,
		Resolver: jobResolver{a}, Kill: s.kill, Pulls: &githubPulls{a: a}, Now: s.o.Now, Logf: s.logf,
		Alert: func(ctx context.Context, key string, e notify.Event) error {
			_, err := s.alertHub().Center().Publish(ctx, key, e)
			return err
		},
		OnChange: func(jobID, what string) {
			s.bus.Publish(RuntimeEvent{Source: "scheduled_jobs", Kind: "scheduled_job." + what, ActorKind: "kestiro", ActorName: "Kestiro",
				Title: "Scheduled job " + what, Subject: &SubjectRef{Type: "scheduled_job", ID: jobID}})
		},
	}
	if s.o.Runners.OpenPulls != nil {
		a.jobs.OpenPulls = s.o.Runners.OpenPulls
	}
	return a
}

// lazyKeys opens the key store when used and keeps it open for a short
// while, so a changed key setting applies within seconds without paying the
// key file's unlock cost for every connector in a list.
type lazyKeys struct{ s *Server }

type keyAPI interface {
	Set(string, string) error
	Delete(string) error
	Lookup(string, ...string) (string, string, error)
}

var keyCache struct {
	sync.Mutex
	s    *Server
	ks   keyAPI
	at   time.Time
	mode string
}

func (k lazyKeys) open() (keyAPI, error) {
	cfg, err := k.s.loadConfig()
	if err != nil {
		return nil, err
	}
	keyCache.Lock()
	defer keyCache.Unlock()
	if keyCache.ks != nil && keyCache.s == k.s && keyCache.mode == cfg.Keys.Backend && time.Since(keyCache.at) < 30*time.Second {
		return keyCache.ks, nil
	}
	ks, err := k.s.keyStore(context.Background(), cfg)
	if err != nil {
		return nil, err
	}
	if ks.Unavailable() != nil {
		return nil, ks.Unavailable()
	}
	keyCache.s, keyCache.ks, keyCache.at, keyCache.mode = k.s, ks, time.Now(), cfg.Keys.Backend
	return ks, nil
}

func (k lazyKeys) Set(name, secret string) error {
	ks, err := k.open()
	if err != nil {
		return err
	}
	return ks.Set(name, secret)
}

func (k lazyKeys) Delete(name string) error {
	ks, err := k.open()
	if err != nil {
		return err
	}
	return ks.Delete(name)
}

func (k lazyKeys) Lookup(name string, env ...string) (string, string, error) {
	ks, err := k.open()
	if err != nil {
		return "", "", err
	}
	return ks.Lookup(name, env...)
}

// gateway returns the Guard gateway extension calls go through.
func (a *automationAPI) gateway(ctx context.Context) (*gateway.Gateway, error) {
	a.gwMu.Lock()
	defer a.gwMu.Unlock()
	if a.gw != nil {
		return a.gw, nil
	}
	gp := a.s.gpaths
	check, err := a.s.guardResultCheck(ctx)
	if err != nil {
		return nil, err
	}
	rt, err := guard.Open(ctx, a.s.o.DB, guard.Options{Paths: &gp, ApprovalWait: -1, ResultCheck: check})
	if err != nil {
		return nil, err
	}
	a.s.watchGuardRuntime(rt)
	a.exts.Pins = rt.Pins
	a.gw = gateway.New(rt, gateway.Options{ApprovalWait: -1, NoCloud: true, Logf: a.s.logf})
	return a.gw, nil
}

func (a *automationAPI) closeGateway() {
	a.gwMu.Lock()
	defer a.gwMu.Unlock()
	if a.gw != nil {
		a.gw.Close()
	}
}

// jobResolver reads skill versions and extension approvals for jobs.
type jobResolver struct{ a *automationAPI }

func (r jobResolver) Pins(ctx context.Context, d watchers.Definition) watchers.Pins {
	cfg, err := r.a.s.loadConfig()
	if err != nil {
		cfg = nil
	}
	return JobPins(ctx, d, r.a.skills, r.a.exts, cfg, r.a.s.gpaths)
}

func (r jobResolver) Resolve(ctx context.Context, d watchers.Definition) ([]missions.SkillRef, []missions.ExtensionRef, error) {
	return JobResolve(ctx, d, r.a.skills, r.a.exts)
}

// ThreadEngine is what scheduled jobs need of the thread engine
// (*missions.Engine implements it).
type ThreadEngine interface {
	StartWith(ctx context.Context, spec missions.Spec, opts missions.RunOptions) (string, error)
	Stop(id string) error
	Get(ctx context.Context, id string) (*missions.Detail, error)
}

var threadEngines sync.Map // *Server -> ThreadEngine

// useThreadEngine gives scheduled jobs the server's thread engine, so a
// run starts in process with its real trigger (schedule, pull request,
// event) instead of through POST /threads, where every thread is a
// person's. mountMissions calls it once: s.useThreadEngine(m.eng).
func (s *Server) useThreadEngine(e ThreadEngine) { threadEngines.Store(s, e) }

func (s *Server) threadEngine() ThreadEngine {
	if v, ok := threadEngines.Load(s); ok {
		return v.(ThreadEngine)
	}
	return nil
}

// threadJobRunner starts a scheduled job's threads with the in-process engine
// when the thread routes provided it, and through the thread endpoint
// otherwise. Either way the instructions hold only the job's reviewed text
// and checked identifiers; untrusted text (pull request titles, event
// text, notes) reaches the thread only through its tools, as data.
type threadJobRunner struct {
	s      *Server
	bridge *taskBridge
}

func (r *threadJobRunner) Start(ctx context.Context, spec missions.Spec) (string, error) {
	return r.StartModel(ctx, spec, "")
}

// StartModel starts a thread with a chosen model.
func (r *threadJobRunner) StartModel(ctx context.Context, spec missions.Spec, model string) (string, error) {
	if e := r.s.threadEngine(); e != nil {
		return e.StartWith(ctx, spec, missions.RunOptions{Model: model})
	}
	return r.bridge.StartModel(ctx, spec, model)
}

func (r *threadJobRunner) Stop(id string) error {
	if e := r.s.threadEngine(); e != nil {
		return e.Stop(id)
	}
	return r.bridge.Stop(id)
}

func (r *threadJobRunner) status(ctx context.Context, id string) (watchers.TaskOutcome, error) {
	if e := r.s.threadEngine(); e != nil {
		d, err := e.Get(ctx, id)
		if err != nil {
			return watchers.TaskOutcome{}, err
		}
		return JobOutcome(d), nil
	}
	return r.bridge.status(ctx, id)
}

// taskBridge starts threads through this server's own thread endpoint, so
// scheduled jobs use the same engine, checks and stream as threads a person
// starts.
type taskBridge struct {
	s  *Server
	st *missions.Store
}

func (b *taskBridge) call(ctx context.Context, method, path string, body any) (int, []byte) {
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	b.s.api.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func problemText(raw []byte) string {
	var p Problem
	if json.Unmarshal(raw, &p) == nil && p.Detail != "" {
		return p.Detail
	}
	return strings.TrimSpace(string(raw))
}

func (b *taskBridge) Start(ctx context.Context, spec missions.Spec) (string, error) {
	return b.StartModel(ctx, spec, "")
}

// StartModel starts a task with a chosen model.
func (b *taskBridge) StartModel(ctx context.Context, spec missions.Spec, model string) (string, error) {
	if err := spec.Validate(); err != nil {
		return "", err
	}
	lvl := int(spec.Ceiling)
	body := StartMissionRequest{Prompt: spec.Prompt, MaxLevel: &lvl, Model: model,
		Scope:  MissionScopeRequest{ProjectID: spec.Scope.ProjectID, Paths: spec.Scope.Paths, AssetIDs: spec.Scope.AssetIDs, Environment: string(spec.Scope.Environment)},
		Policy: &PolicyRefBody{ID: spec.GuardPolicy.ID, Version: spec.GuardPolicy.Version},
		Budget: &MissionBudgetBody{MaxUSD: spec.Budget.MaxUSD}}
	for _, sk := range spec.Skills {
		body.Skills = append(body.Skills, PinnedRef{ID: sk.ID, Version: sk.Version})
	}
	for _, ex := range spec.Extensions {
		body.Extensions = append(body.Extensions, PinnedRef{ID: ex.ID, Version: ex.Version, Tools: ex.Tools})
	}
	code, raw := b.call(ctx, http.MethodPost, "/api/v1/threads", body)
	if code/100 != 2 {
		return "", errors.New(problemText(raw))
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.ID == "" {
		return "", fmt.Errorf("the thread did not start")
	}
	return out.ID, nil
}

func (b *taskBridge) Stop(id string) error {
	code, raw := b.call(context.Background(), http.MethodPost, "/api/v1/threads/"+id+"/stop", nil)
	switch {
	case code == http.StatusNotFound:
		return missions.ErrUnknownMission
	case code/100 != 2 && code != http.StatusConflict:
		return errors.New(problemText(raw))
	}
	return nil
}

func (b *taskBridge) status(ctx context.Context, id string) (watchers.TaskOutcome, error) {
	d, err := b.st.Detail(ctx, id)
	if err != nil {
		return watchers.TaskOutcome{}, err
	}
	return JobOutcome(d), nil
}

// githubPulls lists open pull requests with the GitHub connector's token.
type githubPulls struct{ a *automationAPI }

func (g *githubPulls) OpenPulls(ctx context.Context, repo string) ([]watchers.Pull, error) {
	tok, err := g.a.conns.Secret(ctx, "github")
	if err != nil {
		return nil, errors.New("connect GitHub first (Extensions, Connectors)")
	}
	return listOpenPulls(ctx, g.a.conns.BaseURL(ctx, "github"), tok, repo)
}

// listOpenPulls reads up to 50 open pull requests, most recently updated
// first.
func listOpenPulls(ctx context.Context, base, token, repo string) ([]watchers.Pull, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/repos/"+repo+"/pulls?state=open&sort=updated&direction=desc&per_page=50", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "kestiro")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, errors.New(redact.String(strings.ReplaceAll(err.Error(), token, "[token]")))
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("GitHub answered HTTP %d for %s", resp.StatusCode, repo)
	}
	var raw []struct {
		Number  int    `json:"number"`
		Title   string `json:"title"`
		HTMLURL string `json:"html_url"`
		Head    struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]watchers.Pull, 0, len(raw))
	for _, p := range raw {
		out = append(out, watchers.Pull{Number: p.Number, HeadSHA: p.Head.SHA, Title: p.Title, URL: p.HTMLURL})
	}
	return out, nil
}

const (
	// jobFindingsMark is how far the finding triggers have read.
	jobFindingsMark = "scheduled-jobs:findings"
	// jobFindingsLife is the age from which a finding starts no job any more.
	jobFindingsLife = 6 * time.Hour
)

// firstFindingEvent is where the finding triggers go on reading. A scan from
// a terminal or a build may have run while nothing watched, so it goes on
// where the last program stopped, but not further back than a few hours.
func (a *automationAPI) firstFindingEvent(ctx context.Context) int64 {
	var newest, old int64
	_ = a.s.o.DB.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM finding_events`).Scan(&newest)
	ms := &notify.ChannelStore{DB: a.s.o.DB, Now: a.s.o.Now}
	v, ok, err := ms.Mark(ctx, jobFindingsMark)
	if err != nil {
		return newest
	}
	last, perr := strconv.ParseInt(v, 10, 64)
	if !ok || perr != nil || last > newest {
		_ = ms.SetMark(ctx, jobFindingsMark, strconv.FormatInt(newest, 10))
		return newest
	}
	_ = a.s.o.DB.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM finding_events WHERE at<?`, a.s.now().Add(-jobFindingsLife).UTC().Format(time.RFC3339Nano)).Scan(&old)
	return max(last, old)
}

// watchFindingEvents fires finding_created (and, for dependency findings,
// dependency_advisory) triggers for new findings. Findings of one scan arrive
// together, so they start a job once per project, with all of them named in
// the event. It reads the events after last.
func (a *automationAPI) watchFindingEvents(ctx context.Context, last int64) {
	marks := &notify.ChannelStore{DB: a.s.o.DB, Now: a.s.o.Now}
	failed := false
	t := time.NewTicker(2 * automationTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rows, err := a.s.o.DB.QueryContext(ctx, `SELECT e.id, f.uid, f.project_id, f.seq, f.kind, f.severity, f.label, f.title FROM finding_events e JOIN findings f ON f.uid = e.finding_uid
			WHERE e.id > ? AND e.kind = 'created' ORDER BY e.id LIMIT 500`, last)
		if err != nil {
			if !failed && ctx.Err() == nil {
				a.s.logf("scheduled jobs: read new findings: %v", err)
			}
			failed = true
			continue
		}
		failed = false
		type group struct {
			project, trigger, source string
			lines                    []string
			more                     int
		}
		var groups []*group
		add := func(project, trigger, uid, line string) {
			for _, g := range groups {
				if g.project == project && g.trigger == trigger {
					if len(g.lines) < 40 {
						g.lines = append(g.lines, line)
					} else {
						g.more++
					}
					return
				}
			}
			groups = append(groups, &group{project: project, trigger: trigger, source: uid, lines: []string{line}})
		}
		for rows.Next() {
			var uid, project, kind, sev, label, title string
			var no int64
			if rows.Scan(&last, &uid, &project, &no, &kind, &sev, &label, &title) == nil {
				line := fmt.Sprintf("%s (%s, %s) %s", findings.DisplayID(no), sev, label, title)
				add(project, watchers.TriggerFinding, uid, line)
				if kind == "deps" {
					add(project, watchers.TriggerAdvisory, uid, line)
				}
			}
		}
		rows.Close()
		for _, g := range groups {
			text := strings.Join(g.lines, "\n")
			if g.more > 0 {
				text += fmt.Sprintf("\nand %d more", g.more)
			}
			a.jobs.FireFor(ctx, g.project, g.trigger, g.source, text)
		}
		if len(groups) > 0 {
			_ = marks.SetMark(ctx, jobFindingsMark, strconv.FormatInt(last, 10))
		}
	}
}
