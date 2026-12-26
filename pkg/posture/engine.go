// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
)

// Options are the things around a check that tests and callers replace.
type Options struct {
	HTTP *http.Client
	Now  func() time.Time
	// Env reads the environment of this computer (AWS_PROFILE and so on).
	Env func(string) string
	// Secret returns the stored secret of an account, or "" when there is
	// none.
	Secret func(ctx context.Context, name string) (string, error)
	// GitHubToken is used for GitHub accounts that have no token of their own.
	GitHubToken func(ctx context.Context) (string, error)

	// AgentLogins lists the database users that agents were seen working with.
	AgentLogins func(ctx context.Context) ([]AgentLogin, error)

	fast bool // tests: no pauses between requests
}

func (o Options) getenv() func(string) string {
	if o.Env != nil {
		return o.Env
	}
	return os.Getenv
}

// every is the pause between two requests.
func (o Options) every(ms int) time.Duration {
	if o.fast {
		return 0
	}
	return time.Duration(ms) * time.Millisecond
}

func (o Options) now() func() time.Time {
	if o.Now != nil {
		return o.Now
	}
	return time.Now
}

var sharedHTTP = sync.OnceValue(newHTTP)

func (o Options) http() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return sharedHTTP()
}

const (
	firstLook = 7 * 24 * time.Hour
	overlap   = 26 * time.Hour // sign-ins of the day before, to compare with
)

// since is how far back the logs are read.
func (o Options) since(a Account) time.Time {
	now := o.now()().UTC()
	t := now.Add(-firstLook)
	if a.LastCheckAt.After(t) {
		t = a.LastCheckAt.Add(-overlap)
		if f := now.Add(-firstLook); t.Before(f) {
			t = f
		}
	}
	return t
}

// Collect reads one account. It changes nothing.
func (o Options) Collect(ctx context.Context, a Account, secret string) (*Snapshot, error) {
	if err := a.ownSignIn(secret); err != nil {
		return nil, err
	}
	var sn *Snapshot
	var err error
	switch a.Provider {
	case AWS:
		sn, err = o.collectAWS(ctx, a, secret)
	case GCP:
		sn, err = o.collectGCP(ctx, a, secret)
	case Azure:
		sn, err = o.collectAzure(ctx, a, secret)
	case Entra:
		sn, err = o.collectEntra(ctx, a, secret)
	case Workspace:
		sn, err = o.collectWorkspace(ctx, a, secret)
	case Okta:
		sn, err = o.collectOkta(ctx, a, secret)
	case GitHub:
		sn, err = o.collectGitHub(ctx, a, secret)
	case Database:
		sn, err = o.collectDatabase(ctx, a, secret)
	default:
		return nil, core.Usage("Kestiro cannot check %s accounts", a.Provider)
	}
	if err != nil {
		return nil, err
	}
	sn.tidy(a)
	return sn, nil
}

// Engine runs the checks and keeps the results.
type Engine struct {
	Store    *Store
	Findings *findings.Store
	Options  Options
	// Dir is the folder of Kestiro where the project for findings without
	// code, and the proofs, are kept.
	Dir   string
	Actor string
	// Signer signs the records and proofs; nil means nothing is signed and no
	// path can be proven.
	Signer func(ctx context.Context) (*evidence.Signer, error)
	// Progress gets a short line now and then.
	Progress func(string)

	keys Keys
	mu   sync.Mutex
	busy map[string]bool
}

// Result is what one check found.
type Result struct {
	Check   Check   `json:"check"`
	Account Account `json:"account"`
	Issues  []Issue `json:"issues"`
	Gaps    []Gap   `json:"gaps"`
}

// ErrBusy means that the account is being checked right now.
var ErrBusy = errors.New("this account is being checked right now")

func (e *Engine) lock(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.busy[id] {
		return false
	}
	if e.busy == nil {
		e.busy = map[string]bool{}
	}
	e.busy[id] = true
	return true
}

func (e *Engine) unlock(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.busy, id)
}

// Busy reports whether an account is being checked by this program.
func (e *Engine) Busy(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.busy[id]
}

func (e *Engine) say(format string, a ...any) {
	if e.Progress != nil {
		e.Progress(fmt.Sprintf(format, a...))
	}
}

func (e *Engine) secret(ctx context.Context, a Account) (string, error) {
	if e.Options.Secret == nil {
		return "", nil
	}
	return e.Options.Secret(ctx, a.SecretName())
}

// Check reads an account, reports what is wrong, and stores all of it.
func (e *Engine) Check(ctx context.Context, ref string) (*Result, error) {
	a, err := e.Store.Account(ctx, ref)
	if err != nil {
		return nil, err
	}
	if !e.lock(a.ID) {
		return nil, ErrBusy
	}
	defer e.unlock(a.ID)
	run := Check{ID: core.NewID("chk"), AccountID: a.ID, StartedAt: e.Store.now()}
	fail := func(err error) error {
		if ctx.Err() != nil && context.Cause(ctx) != nil {
			err = context.Cause(ctx)
		}
		run.FinishedAt, run.Status, run.Note = e.Store.now(), StatusFailed, clip(plainError(err), 500)
		// The caller may have stopped; the record is still written.
		if serr := e.Store.saveCheck(context.WithoutCancel(ctx), run); serr != nil {
			return errors.Join(err, serr)
		}
		return err
	}
	secret, err := e.secret(ctx, a)
	if err != nil {
		return nil, fail(err)
	}
	e.say("Reading %s %s", a.Provider.Label(), orElse(a.Name, a.Ref))
	sn, err := e.Options.Collect(ctx, a, secret)
	if err != nil {
		return nil, fail(err)
	}
	if a.Config.SampleData {
		e.say("Looking for personal data and secrets in samples")
		if err := e.Options.sample(ctx, a, secret, sn); err != nil {
			if ctx.Err() != nil {
				return nil, fail(err)
			}
			sn.done("data", "Samples of the stored data", err)
			// What was found before is still the best knowledge.
			if old, oerr := e.Store.Snapshot(ctx, a.ID); oerr == nil && old != nil && len(sn.Data) == 0 {
				sn.Data = old.Data
			}
		}
	}
	if err := e.save(ctx, a, sn, &run); err != nil {
		return nil, fail(err)
	}
	if err := e.signRecord(ctx, a, secret, sn); err != nil {
		return nil, err
	}
	a, err = e.Store.Account(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	return &Result{Check: run, Account: a, Issues: sn.Issues, Gaps: sn.Gaps}, nil
}

const keepEvents = 200

func (e *Engine) save(ctx context.Context, a Account, sn *Snapshot, run *Check) error {
	learned, err := e.Store.learned(ctx, a.ID)
	if err != nil {
		return err
	}
	if err := e.Store.saveGrants(ctx, sn); err != nil {
		return err
	}
	breaches, err := e.Store.Breaches(ctx, false)
	if err != nil {
		return err
	}
	if len(learned) == 0 {
		learned = nil
	}
	snaps, err := e.Store.Snapshots(ctx)
	if err != nil {
		return err
	}
	borrowNames(sn, snaps)
	sn.Issues = Examine(sn, a)
	sn.Issues = append(sn.Issues, Signals(sn, a, learned)...)
	sn.Issues = append(sn.Issues, breachIssues(sn, a, breaches)...)
	sn.Issues = append(sn.Issues, dataIssues(sn, a)...)
	if err := e.Store.learn(ctx, a.ID, AgentUse(sn, a), learned); err != nil {
		return err
	}
	if len(sn.Events) > keepEvents { // the checks are done with them
		sn.Events = sn.Events[len(sn.Events)-keepEvents:]
	}
	// People who left are found by comparing all accounts.
	all := []*Snapshot{sn}
	for _, s := range snaps {
		if s.AccountID != a.ID {
			all = append(all, s)
		}
	}
	across := Across(all)
	sn.Issues = append(sn.Issues, across[a.ID]...)
	if err := e.record(ctx, a, sn, run); err != nil {
		return err
	}
	if sn.Provider.Area() == "identity" {
		for _, other := range all[1:] {
			if err := e.recordAcross(ctx, other, across[other.AccountID]); err != nil {
				return err
			}
		}
	}
	return nil
}

// borrowNames gives people their names from the directory they are in: Azure
// and others list them only by a number.
func borrowNames(sn *Snapshot, others []*Snapshot) {
	for i := range sn.Identities {
		id := &sn.Identities[i]
		if id.Name != id.ID {
			continue
		}
		for _, o := range others {
			if o.AccountID == sn.AccountID || o.Provider.Area() != "identity" {
				continue
			}
			if x := o.identity(id.ID); x != nil {
				id.Name, id.Email, id.Kind = x.Name, x.Email, x.Kind
				break
			}
		}
	}
}

// recordAcross updates the findings of another account about people who left.
func (e *Engine) recordAcross(ctx context.Context, sn *Snapshot, now []Issue) error {
	var keep []Issue
	had := 0
	for _, i := range sn.Issues {
		if i.Across {
			had++
			continue
		}
		keep = append(keep, i)
	}
	if had == 0 && len(now) == 0 {
		return nil
	}
	a, err := e.Store.Account(ctx, sn.AccountID)
	if errors.Is(err, ErrNoAccount) {
		return nil
	}
	if err != nil {
		return err
	}
	sn.Issues = append(keep, now...)
	return e.record(ctx, a, sn, nil)
}

// DefaultProject is the name of the project that findings go to when an
// account is not linked to code.
const DefaultProject = "Connected accounts"

func (e *Engine) project(ctx context.Context, a Account) (*findings.Project, error) {
	if a.Code != "" {
		if st, err := os.Stat(a.Code); err == nil && st.IsDir() {
			return e.Findings.EnsureProject(ctx, a.Code, "")
		}
	}
	dir := filepath.Join(e.Dir, "accounts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return e.Findings.EnsureProject(ctx, dir, DefaultProject)
}

// FileOf is the place of an issue as the findings list shows it.
func FileOf(sn *Snapshot, on string) string {
	root := sn.AccountNode()
	if on == root || strings.HasPrefix(on, root+"/") || strings.HasPrefix(on, root+"#") {
		return on
	}
	return root + "/" + strings.TrimPrefix(on, "/")
}

// mailAddress keeps the part before the @, and the project of a Google service
// account.
var mailAddress = regexp.MustCompile(`([A-Za-z0-9._%+-]+)@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

// fromOutside are the checks that say that strangers can reach something.
var fromOutside = map[string]bool{"storage-public": true, "storage-public-write": true, "network-admin": true, "network-database": true, "network-all": true,
	"database-public": true, "copy-public": true, "cluster-open": true, "role-open": true, "function-open": true, "vault-open": true, "data-public": true}

// contextOf is what raises the priority of an issue.
func contextOf(sn *Snapshot, i Issue) findings.ContextFactors {
	c := findings.ContextFactors{InternetExposed: fromOutside[i.Check]}
	for _, h := range sn.Data {
		if h.Resource == i.On {
			c.HandlesMoneyOrPII = true
		}
	}
	return c
}

func input(sn *Snapshot, i Issue) findings.Input {
	title := i.Title
	if i.Name != "" && i.On != sn.AccountNode() {
		title += ": " + i.Name
	}
	var d strings.Builder
	d.WriteString(i.Why)
	if len(i.Facts) > 0 {
		d.WriteString("\n\nWhat Kestiro saw in " + sn.NameOf(sn.AccountNode()) + " on " + when(sn.TakenAt) + ":\n")
		for _, f := range i.Facts {
			d.WriteString("- " + f + "\n")
		}
	}
	var fix strings.Builder
	for n, f := range i.Fix {
		if len(i.Fix) == 1 {
			fix.WriteString(f)
			break
		}
		fmt.Fprintf(&fix, "%d. %s\n", n+1, f)
	}
	// The list of findings hides e-mail addresses, because it is shared with
	// more people and tools. Names stay readable this way.
	text := func(s string) string { return mailAddress.ReplaceAllString(s, "$1") }
	label := core.LabelLikely
	if i.Lead {
		label = core.LabelLead
	}
	return findings.Input{Source: "kestiro", Context: contextOf(sn, i), Finding: core.Finding{Kind: "config", RuleID: i.Rule, CWE: i.CWE, Title: clip(text(title), 300), Description: strings.TrimSpace(text(d.String())),
		Severity: i.Severity, Label: label, Confidence: 0.9, Location: core.Location{File: FileOf(sn, i.On), Snippet: i.Title}, Remediation: strings.TrimSpace(text(fix.String()))}}
}

// record writes the issues of a snapshot to the findings, closes the ones
// that are gone, and stores the snapshot.
func (e *Engine) record(ctx context.Context, a Account, sn *Snapshot, run *Check) error {
	p, err := e.project(ctx, a)
	if err != nil {
		return err
	}
	scan, err := e.Findings.StartScan(ctx, p.ID, findings.ScanStart{Kinds: []string{"config"}, Source: "kestiro"})
	if err != nil {
		return err
	}
	finish := findings.ScanFinish{Status: findings.ScanComplete, CoveragePct: coverage(sn)}
	if len(sn.Gaps) > 0 {
		var w []string
		for _, g := range sn.Gaps {
			w = append(w, g.What)
		}
		finish.Status, finish.Note = findings.ScanPartial, "Not read: "+joinAnd(uniqSorted(w), 6)
	}
	known, err := e.Findings.List(ctx, findings.Filter{ProjectID: p.ID, FilePrefix: sn.AccountNode(), Kinds: []string{"config"}, Sources: []string{"kestiro"}})
	if err != nil {
		return err
	}
	have := map[string]*findings.Finding{}
	for i := range known {
		have[known[i].RuleID+"\x00"+known[i].Location.File] = &known[i]
	}
	var ins []findings.Input
	var at []int
	for i := range sn.Issues {
		is := &sn.Issues[i]
		in := input(sn, *is)
		if f := have[in.RuleID+"\x00"+in.Location.File]; f != nil && !is.At.IsZero() && !findings.ActiveStatus(f.Status) && f.UpdatedAt.After(is.At) {
			// A person already dealt with this event. Reading the same log
			// line again must not open the finding again.
			is.Finding, is.FindingUID = f.ID, f.UID
			continue
		}
		ins, at = append(ins, in), append(at, i)
	}
	res, err := e.Findings.Ingest(ctx, p.ID, scan.ID, ins, findings.IngestOptions{Actor: "kestiro"})
	if err != nil {
		_, _ = e.Findings.FinishScan(context.WithoutCancel(ctx), scan.ID, findings.ScanFinish{Status: findings.ScanFailed, Note: "the findings could not be saved"})
		return err
	}
	seen := map[string]bool{}
	for n, id := range res.IDs {
		is := &sn.Issues[at[n]]
		is.Finding = id
		in := ins[n]
		k := in.RuleID + "\x00" + in.Location.File
		seen[k] = true
		owner := orElse(is.Owner, a.Owner)
		if id == "" || owner == "" || have[k] != nil {
			continue
		}
		if who, err := findings.CleanAssignee(owner); err == nil && who != "" {
			if _, err := e.Findings.SetAssignee(ctx, p.ID, id, who, "kestiro"); err != nil {
				return err
			}
		}
	}
	if len(ins) > 0 {
		now, err := e.Findings.List(ctx, findings.Filter{ProjectID: p.ID, FilePrefix: sn.AccountNode(), Kinds: []string{"config"}, Sources: []string{"kestiro"}})
		if err != nil {
			return err
		}
		uid := map[string]string{}
		for _, f := range now {
			uid[f.ID] = f.UID
		}
		for _, i := range at {
			sn.Issues[i].FindingUID = uid[sn.Issues[i].Finding]
		}
	}
	fixed := 0
	for k, f := range have {
		if seen[k] || f.Status != core.StatusOpen && f.Status != core.StatusFixing || !closes(sn, f) {
			continue
		}
		if _, err := e.Findings.UpdateStatus(ctx, p.ID, f.ID, findings.StatusChange{To: core.StatusFixed, Actor: "kestiro", Reason: "The check on " + when(sn.TakenAt) + " no longer finds it."}); err != nil {
			return err
		}
		fixed++
	}
	if _, err := e.Findings.FinishScan(ctx, scan.ID, finish); err != nil {
		return err
	}
	if err := e.Store.SaveSnapshot(ctx, sn); err != nil {
		return err
	}
	if run == nil {
		return nil
	}
	run.FinishedAt, run.Status = e.Store.now(), StatusOK
	run.Calls, run.Found, run.Created, run.Fixed = sn.Calls, len(sn.Issues), res.Created, fixed
	if len(sn.Gaps) > 0 {
		run.Status, run.Note = StatusPartial, finish.Note
	}
	return e.Store.saveCheck(ctx, *run)
}

// closes reports whether a finding that was not seen again is really gone:
// only when everything the check needs was read this time.
func closes(sn *Snapshot, f *findings.Finding) bool {
	parts := strings.SplitN(f.RuleID, ".", 3)
	if len(parts) != 3 || parts[1] != string(sn.Provider) {
		return false
	}
	c, ok := checks[parts[2]]
	if !ok || c.family == "signal" {
		return false // an attack does not go away because the log is older now
	}
	area := c.area
	switch parts[2] {
	case "key-no-rotation", "key-weak":
		if sn.Provider == Azure {
			area = "vaults"
		}
	case "key-old", "key-unused", "key-admin":
		if sn.Provider == GCP {
			area = "users"
		}
	case "left-company":
		area = "users"
	}
	return sn.Read[area]
}

func coverage(sn *Snapshot) float64 {
	if len(sn.Read) == 0 {
		return 0
	}
	n := 0
	for _, ok := range sn.Read {
		if ok {
			n++
		}
	}
	return float64(n) * 100 / float64(len(sn.Read))
}

// RunDue checks every account whose time has come.
func (e *Engine) RunDue(ctx context.Context) (done int, err error) {
	accs, err := e.Store.Accounts(ctx)
	if err != nil {
		return 0, err
	}
	var errs []error
	for _, a := range accs {
		if ctx.Err() != nil {
			return done, context.Cause(ctx)
		}
		if !a.Due(e.Store.now()) {
			continue
		}
		if _, err := e.Check(ctx, a.ID); err != nil {
			if errors.Is(err, ErrBusy) {
				continue
			}
			errs = append(errs, fmt.Errorf("%s: %w", a.Name, err))
			continue
		}
		done++
	}
	return done, errors.Join(errs...)
}

// Test signs in once to see whether the settings work, and returns the id of
// the account that answered.
func (o Options) Test(ctx context.Context, a Account, secret string) (string, error) {
	if err := a.ownSignIn(secret); err != nil {
		return "", err
	}
	switch a.Provider {
	case AWS:
		return o.awsWhoAmI(ctx, a, secret)
	case GCP:
		m, err := o.gcpProject(ctx, a, secret)
		return m.id, err
	case Azure:
		m, err := o.azureSubscription(ctx, a, secret)
		return m.id, err
	case Entra:
		if a.Config.Directory == "" {
			a.Config.Directory = a.Ref
		}
		c, base, err := o.microsoftClient(a, secret, "https://graph.microsoft.com", getOnly)
		if err != nil {
			return "", err
		}
		v, err := c.Get(ctx, orElse(base, "https://graph.microsoft.com")+"/v1.0/organization")
		if err != nil {
			return "", err
		}
		if l := v.list("value"); len(l) > 0 {
			return l[0].s("id"), nil
		}
		return "", errors.New("Microsoft did not say which directory this is")
	case Database:
		return o.databaseName(ctx, a, secret)
	case Okta, GitHub, Workspace:
		// These sign in with one request; the first request of the check
		// says whether it works.
		cctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		return a.Ref, o.testIdentity(cctx, a, secret)
	}
	return "", core.Usage("Kestiro cannot check %s accounts", a.Provider)
}

func (o Options) testIdentity(ctx context.Context, a Account, secret string) error {
	stop := errors.New("stop")
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	first := true
	hc := *o.http()
	next := hc.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	// Let the sign-in and the first read through, then stop.
	hc.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost {
			return next.RoundTrip(r)
		}
		if !first {
			cancel(stop)
			return nil, stop
		}
		first = false
		return next.RoundTrip(r)
	})
	o.HTTP, o.fast = &hc, true
	_, err := o.Collect(ctx, a, secret)
	if errors.Is(err, stop) {
		return nil
	}
	return err
}

// ownSignIn refuses to send the sign-in of this computer (a cloud profile, a
// GitHub token) to an address that is not the vendor's.
func (a Account) ownSignIn(secret string) error {
	if yes, local := a.replaced(); yes && !local && secret == "" {
		return core.Usage("an account with an address of its own needs a sign-in of its own; the sign-in of this computer is only sent to %s itself", a.Provider.Label())
	}
	return nil
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Connect checks the settings of an account, fills in what the vendor knows
// better, and stores it. An account that is connected already gets the new
// settings; without a new secret it keeps the one it has. put saves the secret
// and may be nil.
func (e *Engine) Connect(ctx context.Context, a Account, secret string, put func(ctx context.Context, name, value string) error) (Account, error) {
	a.Ref = cleanRef(a.Provider, a.Ref)
	if a.Provider != AWS && a.Provider != Database && a.Ref == "" {
		return a, core.Usage("%s is missing", strings.ToLower(a.Provider.RefName()))
	}
	if a.Code != "" {
		abs, err := filepath.Abs(a.Code)
		if err != nil {
			return a, err
		}
		if st, err := os.Stat(abs); err != nil || !st.IsDir() {
			return a, core.Usage("%s is not a folder", abs)
		}
		a.Code = abs
	}
	if a.Config.BaseURL != "" && a.Provider != Database {
		b, err := checkBase(a.Config.BaseURL)
		if err != nil {
			return a, core.Usage("%v", err)
		}
		a.Config.BaseURL = b
	}
	if err := a.valid(); err != nil {
		return a, err
	}
	if err := e.same(ctx, &a); err != nil {
		return a, err
	}
	use := secret
	if use == "" && a.ID != "" {
		s, err := e.secret(ctx, a)
		if err != nil {
			return a, err
		}
		if s != "" {
			was, err := e.Store.Account(ctx, a.ID)
			if err != nil {
				return a, err
			}
			if !strings.EqualFold(was.Config.BaseURL, a.Config.BaseURL) {
				return a, core.Refused("The address of this account changed, so give its sign-in again. Kestiro never sends a stored sign-in to another address.")
			}
		}
		use = s
	}
	got, err := e.Options.Test(ctx, a, use)
	if err != nil {
		return a, core.Refused("Kestiro could not sign in: %s", plainError(err))
	}
	if a.Ref == "" {
		a.Ref = got
	}
	if got != "" && !strings.EqualFold(got, a.Ref) {
		return a, core.Refused("These settings sign in to %s, not to %s.", got, a.Ref)
	}
	if err := e.same(ctx, &a); err != nil {
		return a, err
	}
	if a.ID == "" {
		a.ID = core.NewID("acc")
	}
	if secret != "" {
		if put == nil {
			return a, errors.New("there is no key store to keep the secret in")
		}
		if err := put(ctx, a.SecretName(), secret); err != nil {
			return a, err
		}
	}
	if err := e.settle(ctx, &a); err != nil {
		return a, err
	}
	return e.Store.SaveAccount(ctx, a)
}

// settle chooses the project for the findings of an account: the one of its
// code. Findings that are there already come along, with their history.
func (e *Engine) settle(ctx context.Context, a *Account) error {
	if e.Findings == nil {
		return nil
	}
	p, err := e.project(ctx, *a)
	if err != nil {
		return err
	}
	was := a.ProjectID
	a.ProjectID = p.ID
	if was == "" || was == p.ID {
		return nil
	}
	sn, err := e.Store.Snapshot(ctx, a.ID)
	if err != nil {
		return err
	}
	if sn == nil {
		return nil
	}
	if _, err := e.Findings.Move(ctx, was, p.ID, sn.AccountNode(), e.Actor); err != nil {
		return err
	}
	l, err := e.Findings.List(ctx, findings.Filter{ProjectID: p.ID, FilePrefix: sn.AccountNode(), Kinds: []string{"config"}, Sources: []string{"kestiro"}})
	if err != nil {
		return err
	}
	id := map[string]string{}
	for _, f := range l {
		id[f.UID] = f.ID
	}
	for i := range sn.Issues {
		if n := id[sn.Issues[i].FindingUID]; n != "" {
			sn.Issues[i].Finding = n
		}
	}
	return e.Store.SaveSnapshot(ctx, sn)
}

// Known reports whether the account is connected already.
func (e *Engine) Known(ctx context.Context, a Account) (bool, error) {
	a.Ref = cleanRef(a.Provider, a.Ref)
	err := e.same(ctx, &a)
	return a.ID != "", err
}

// same fills in what is known about an account that is connected already.
func (e *Engine) same(ctx context.Context, a *Account) error {
	if a.ID != "" || a.Ref == "" {
		return nil
	}
	l, err := e.Store.Accounts(ctx)
	if err != nil {
		return err
	}
	for _, x := range l {
		if x.Provider == a.Provider && strings.EqualFold(x.Ref, a.Ref) {
			a.ID, a.CreatedAt, a.ProjectID, a.LastCheckAt, a.Status, a.LastError, a.Open = x.ID, x.CreatedAt, x.ProjectID, x.LastCheckAt, x.Status, x.LastError, x.Open
			a.Name, a.Owner, a.Code = orElse(a.Name, x.Name), orElse(a.Owner, x.Owner), orElse(a.Code, x.Code)
		}
	}
	return nil
}

func cleanRef(p Provider, s string) string {
	s = strings.TrimSpace(s)
	switch p {
	case AWS:
		return strings.ReplaceAll(s, "-", "")
	case Okta, Workspace:
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
		return strings.ToLower(strings.TrimSuffix(s, "/"))
	case GitHub:
		s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "github.com/")
		return strings.Trim(s, "/")
	case Azure, Entra:
		return strings.ToLower(s)
	}
	return s
}

// SortIssues puts the most serious first.
func SortIssues(l []Issue) {
	sort.SliceStable(l, func(i, j int) bool {
		if l[i].Severity != l[j].Severity {
			return l[i].Severity.Rank() > l[j].Severity.Rank()
		}
		return l[i].Title < l[j].Title
	})
}
