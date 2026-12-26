// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/internal/api"
	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/desk"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/notify"
	"github.com/codefreex/kestiro/pkg/pentest"
	"github.com/codefreex/kestiro/pkg/router"
	"github.com/codefreex/kestiro/pkg/router/config"
	"github.com/codefreex/kestiro/pkg/safegit"
	"github.com/codefreex/kestiro/pkg/sandbox"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

// dskTune changes how the disclosure service is opened. Tests point it at
// local servers.
var dskTune = func(*desk.Options) {}

// dskOpen opens the disclosure service. It has a database and folder of its
// own; of the user's projects it can only ask whether a repository is one of
// them (GAP-049). ctx bounds the watch for Stop agents.
func dskOpen(ctx context.Context, app *App, logf func(string, ...any)) (*desk.Service, error) {
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	signer, err := ptSigner()
	if err != nil {
		return nil, fmt.Errorf("open the signing key: %w", err)
	}
	keys, err := fndTrustedKeys(nil, true)
	if err != nil {
		return nil, err
	}
	keys = append(keys, ed25519.PublicKey(signer.Pub))
	ks, err := grdKill(ctx, app)
	if err != nil {
		return nil, err
	}
	go ks.Watch(ctx, 0)
	db, err := app.DB(ctx)
	if err != nil {
		return nil, err
	}
	cfg, err := loadUserConfig(app)
	if err != nil {
		return nil, err
	}
	secrets, err := openKeyStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	adv, err := intelDB(ctx, app)
	if err != nil {
		return nil, err
	}
	channels := &notify.ChannelStore{DB: db, Keys: secrets}
	center := &notify.Center{Channels: channels, Logf: logf}
	mail := &dskMail{ctx: ctx, channels: channels}
	o := desk.Options{
		Dir: filepath.Join(home, "disclosure"), Trusted: keys, Approvals: approvals.New(db, approvals.Options{}),
		Stopped: func() (string, bool) {
			e, on := dskStopped(ks)
			return e, on
		},
		OwnRepo:    func(ctx context.Context, repo string) (bool, error) { return dskOwnRepo(ctx, app, repo) },
		Keys:       secrets,
		Advisories: adv, Model: &dskModel{app: app}, Mail: mail, Logf: logf,
		Alert: func(ctx context.Context, a desk.Alert) { dskAlert(ctx, center, a, logf) },
	}
	dskTune(&o)
	s, err := desk.Open(ctx, o)
	if err != nil {
		return nil, err
	}
	mail.mu.Lock()
	mail.svc = s
	mail.mu.Unlock()
	return s, nil
}

// uiDisclosure opens the service for the console. The console works without
// it when it cannot be opened, and the terminal says why.
func uiDisclosure(ctx context.Context, app *App) (*api.Disclosure, func()) {
	s, err := dskOpen(ctx, app, func(format string, a ...any) { fmt.Fprintf(app.Err, format+"\n", a...) })
	if err != nil {
		app.Infof("Disclosure is not available: %v", err)
		return nil, func() {}
	}
	d := &api.Disclosure{Service: s, Engine: func(budgetUSD *float64) desk.Engine { return &dskEngine{app: app, svc: s, budgetUSD: budgetUSD} }}
	if l, err := newDskLive(s); err != nil {
		app.Infof("Live tests in Disclosure are not available: %v", err)
	} else {
		d.Live = l
	}
	d.MailChannels = func(ctx context.Context) ([]api.DisclosureMailChannel, error) {
		db, err := app.DB(ctx)
		if err != nil {
			return nil, err
		}
		l, err := (&notify.ChannelStore{DB: db}).List(ctx)
		var out []api.DisclosureMailChannel
		for _, c := range l {
			if c.Kind == notify.KindEmail && c.Enabled {
				out = append(out, api.DisclosureMailChannel{ID: c.ID, Name: c.Name()})
			}
		}
		return out, err
	}
	return d, func() { _ = s.Close() }
}

func dskStopped(ks *killswitch.Switch) (string, bool) {
	e, on := ks.Stopped("", "")
	return e.Reason, on
}

// dskOwnRepo reports whether repo is the remote of a project the user
// scanned. repo has the form host/owner/name.
func dskOwnRepo(ctx context.Context, app *App, repo string) (bool, error) {
	st, err := fndOpen(ctx, app)
	if err != nil {
		return false, err
	}
	ps, err := st.Projects(ctx)
	if err != nil {
		return false, err
	}
	for _, p := range ps {
		urls := []string{p.RepoURL}
		if fi, err := os.Stat(p.Root); err == nil && fi.IsDir() {
			gctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			out, err := safegit.Text(gctx, p.Root, "config", "--get-regexp", `^remote\..*\.url$`)
			cancel()
			if err == nil {
				for _, l := range strings.Split(out, "\n") {
					if _, u, ok := strings.Cut(l, " "); ok {
						urls = append(urls, u)
					}
				}
			}
		}
		if slices.ContainsFunc(urls, func(u string) bool { return desk.SameRepo(u, repo) }) {
			return true, nil
		}
	}
	return false, nil
}

// dskAlert puts an alert into the queue of the person's channels.
func dskAlert(ctx context.Context, c *notify.Center, a desk.Alert, logf func(string, ...any)) {
	e := notify.Event{Type: notify.EventDisclosureAttention, Title: a.Title, Summary: a.Body, Severity: a.Severity, Time: time.Now().UTC(), Thread: "disclosure:" + a.Subject}
	if a.Kind == "report_sent" {
		e.Type = notify.EventDisclosureSubmitted
	}
	key := fmt.Sprintf("disclosure:%s:%s:%d", a.Kind, a.Subject, time.Now().Unix()/60)
	if _, err := c.Publish(ctx, key, e); err != nil && logf != nil {
		logf("an alert about disclosure could not be queued: %v", err)
	}
}

// dskMail sends through the mail channel the person chose.
type dskMail struct {
	ctx      context.Context
	channels *notify.ChannelStore
	mu       sync.Mutex
	svc      *desk.Service
}

func (m *dskMail) sender(ctx context.Context) *notify.Email {
	m.mu.Lock()
	svc := m.svc
	m.mu.Unlock()
	if svc == nil {
		return nil
	}
	id, err := svc.MailChannel(ctx)
	if err != nil || id == "" {
		return nil
	}
	e, err := m.channels.Mail(ctx, id)
	if err != nil {
		return nil
	}
	return e
}

func (m *dskMail) From() string {
	if e := m.sender(m.ctx); e != nil {
		return e.From
	}
	return ""
}

func (m *dskMail) SendMail(ctx context.Context, to []string, msg []byte) error {
	e := m.sender(ctx)
	if e == nil {
		return errors.New("no mail channel is set up for disclosures")
	}
	err := e.SendMessage(ctx, to, msg)
	if notify.MayHaveArrived(err) {
		return desk.MaybeSent(err)
	}
	return err
}

// dskModel connects the person's model when it is first needed, so a model
// that is connected while the console runs is used too.
type dskModel struct{ app *App }

func (m *dskModel) Complete(ctx context.Context, r router.Request) (*router.Result, error) {
	cfg, err := loadUserConfig(m.app)
	if err != nil {
		return nil, err
	}
	if !modelConfigured(m.app, cfg) {
		return nil, desk.ErrNoModel
	}
	a := uiJobApp(m.app, m.app.Project())
	a.owner = m.app.main()
	rt, err := newModelRuntime(uiCmd(ctx, a, nil), a, r.Task)
	if err != nil {
		return nil, err
	}
	r.Scope = rt.Scope
	return rt.Router.Complete(ctx, r)
}

// dskEngine runs the real scan, check and fix on a local copy. Everything it
// stores goes into the database of the disclosure service; the spending
// limits and Stop agents are the user's.
type dskEngine struct {
	app       *App
	svc       *desk.Service
	budgetUSD *float64
}

func (e *dskEngine) on(root string) *App {
	a := uiJobApp(e.app, root)
	a.db, a.owner = e.svc.DB(), e.app.main()
	return a
}

func (e *dskEngine) env(ctx context.Context, a *App, root string) (*vfyEnv, error) {
	env, err := vfyOpenAt(ctx, a, root)
	if err != nil {
		return nil, err
	}
	env.evDir = e.svc.ProofDir()
	return env, nil
}

// dskKinds are the parts of a scan that find flaws in a project's own code.
// Known flaws in its dependencies belong to other people and are public.
var dskKinds = []scan.Kind{scan.KindCode, scan.KindAI, scan.KindFrontend, scan.KindCMS}

func (e *dskEngine) Scan(ctx context.Context, root string) error {
	a := e.on(root)
	out, err := runScan(ctx, uiCmd(ctx, a, e.budgetUSD), a, scanRun{Root: root, Kinds: dskKinds, Review: true, MaxFiles: 300})
	if err != nil {
		return err
	}
	if out.Partial {
		a.main().Debugf("the scan of %s is not complete", root)
	}
	return nil
}

func (e *dskEngine) Prove(ctx context.Context, root, finding string) error {
	a := e.on(root)
	env, err := e.env(ctx, a, root)
	if err != nil {
		return err
	}
	o := verify.Options{
		Store: env.st, ProjectID: env.project.ID, Root: env.project.Root, ModelName: a.Model,
		Sandbox: &verify.Sandbox{Runners: vfySandboxRunners(), Preference: sandbox.PreferAuto, DB: env.db},
		Signer:  env.signer, EvidenceDir: env.evDir, Offline: a.Offline, Actor: "kestiro", Attempts: 2, Log: func(string) {},
	}
	if rt, err := newModelRuntime(uiCmd(ctx, a, e.budgetUSD), a, "verify"); err == nil {
		o.Model, o.Scope = rt.Router, rt.Scope
	}
	_, err = verify.Run(ctx, o, finding)
	return vfyErr(err)
}

func (e *dskEngine) Fix(ctx context.Context, root, finding string) (*desk.Patch, error) {
	a := e.on(root)
	env, err := e.env(ctx, a, root)
	if err != nil {
		return nil, err
	}
	var testCmd, buildCmd string
	if d, err := config.Detect(root); err == nil && d != nil {
		testCmd, buildCmd = d.TestCommand, d.BuildCommand
	}
	rt, err := newModelRuntime(uiCmd(ctx, a, e.budgetUSD), a, "fix")
	if err != nil {
		return nil, err
	}
	res, err := fix.Run(ctx, fix.Options{
		Store: env.st, ProjectID: env.project.ID, Root: env.project.Root, Models: rt.Router, FixModel: a.Model,
		Scope: rt.Scope, Candidates: 2, TestCmd: testCmd, BuildCmd: buildCmd,
		Sandbox: &verify.Sandbox{Runners: vfySandboxRunners(), Preference: sandbox.PreferAuto, DB: env.db},
		Offline: a.Offline, DefaultBranch: env.project.DefaultBranch, Remote: "origin", NoPR: true, Draft: true,
		Signer: env.signer, EvidenceDir: env.evDir, Actor: "kestiro", Log: func(string) {},
		Registry: &fix.Registry{}, Advisories: fixAdvisories(a),
	}, finding)
	if err != nil {
		return nil, vfyErr(err)
	}
	return dskPatch(ctx, root, res)
}

// dskPatch turns the branch of a fix into the patch of a report.
func dskPatch(ctx context.Context, root string, res *fix.Result) (*desk.Patch, error) {
	if res.Outcome != fix.OutcomeReady || res.Commit == "" {
		return nil, core.Refused("%s", res.Text)
	}
	p := &desk.Patch{Base: res.Base}
	if r := res.Regression; r != nil {
		p.TestPath, p.Command, p.FailedBefore = r.Path, strings.Join(r.Command, " "), r.FailedBefore
	}
	for _, c := range res.Candidates {
		if c.N != res.Winner {
			continue
		}
		p.PassedAfter = c.RegressionPassed != nil && *c.RegressionPassed
		if !res.NoTests && c.Tests != nil {
			ok := c.TestsPassed
			p.SuitePassed = &ok
		}
	}
	diff, err := safegit.Output(ctx, root, nil, "diff", "--no-color", "--no-ext-diff", "--no-renames", res.Base, res.Commit)
	if err != nil {
		return nil, fmt.Errorf("read the fix: %w", err)
	}
	p.Diff = string(diff)
	names, err := safegit.Output(ctx, root, nil, "diff", "--raw", "-z", "--no-renames", "--no-abbrev", res.Base, res.Commit)
	if err != nil {
		return nil, fmt.Errorf("read the fix: %w", err)
	}
	// ":100644 100755 <old> <new> M\0path\0" for each file.
	parts := strings.Split(strings.TrimSuffix(string(names), "\x00"), "\x00")
	for i := 0; i+1 < len(parts); i += 2 {
		f := strings.Fields(strings.TrimPrefix(parts[i], ":"))
		if len(f) != 5 {
			return nil, fmt.Errorf("read the fix: unexpected answer from git")
		}
		pf := desk.PatchFile{Path: parts[i+1], Delete: f[4] == "D", Executable: f[1] == "100755"}
		if !pf.Delete {
			if f[1] != "100644" && f[1] != "100755" {
				return nil, core.Refused("the fix changes a link, so it is not offered")
			}
			if pf.Content, err = safegit.Output(ctx, root, nil, "cat-file", "blob", f[3]); err != nil {
				return nil, fmt.Errorf("read the fix: %w", err)
			}
		}
		p.Files = append(p.Files, pf)
	}
	return p, nil
}

// dskLive tests one address of a programme with the harmless checks of
// kestiro pentest, through the programme's own list and at its speed.
type dskLive struct {
	svc    *desk.Service
	signer *evidence.Signer
	keys   []ed25519.PublicKey
}

func newDskLive(svc *desk.Service) (*dskLive, error) {
	s, err := ptSigner()
	if err != nil {
		return nil, fmt.Errorf("open the signing key: %w", err)
	}
	return &dskLive{svc: svc, signer: s, keys: []ed25519.PublicKey{ed25519.PublicKey(s.Pub)}}, nil
}

func (l *dskLive) Test(ctx context.Context, p *desk.Permission, root string) error {
	rep, err := pentest.Run(ctx, p.Decision, pentest.Options{Rate: p.Rate, MaxRequests: 600, MaxPages: 40, Deep: true, Mode: pentest.ModeBlack, AllowedMethods: []string{"GET", "HEAD"}, Wrap: p.Transport})
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	dir := filepath.Join(l.svc.ProofDir(), core.NewID("live"))
	if err := pentest.SaveBundle(dir, rep, l.signer); err != nil {
		return err
	}
	in := pentest.FindingInputs(rep, dir)
	st := findings.New(l.svc.DB(), findings.Options{Trusted: l.keys})
	proj, err := st.EnsureProject(ctx, root, p.Decision.Target.Host)
	if err != nil {
		return err
	}
	sc, err := st.StartScan(ctx, proj.ID, findings.ScanStart{Kinds: []string{"web"}, Source: "kestiro"})
	if err != nil {
		return err
	}
	if _, err := st.Ingest(ctx, proj.ID, sc.ID, in, findings.IngestOptions{Actor: "kestiro"}); err != nil {
		return err
	}
	_, err = st.FinishScan(ctx, sc.ID, findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: 100})
	return err
}
