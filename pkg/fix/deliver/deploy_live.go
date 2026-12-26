// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deliver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/pentest"
)

const livePrefix = "kestiro.pentest."

// seen is where and how a flaw of a running system was seen.
type seen struct {
	rule    string
	check   string // "" when the proof is not here any more
	host    string
	path    string // of the page
	params  []string
	locator string
	start   string // the path where that run began
	status  []int  // what the page answered then
}

// address is the origin of the registered target.
func address(d *assets.Decision) string {
	scheme, host := d.Target.Scheme, d.Target.Host
	if scheme == "" {
		scheme = "https"
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if d.Target.Port != 0 {
		host += fmt.Sprintf(":%d", d.Target.Port)
	}
	return scheme + "://" + host
}

func (d *deployRun) seen(f *findings.Finding) (*seen, bool) {
	where, locator := f.Location.File, ""
	if i := strings.LastIndexByte(where, '#'); i >= 0 {
		where, locator = where[:i], where[i+1:]
	}
	u, err := url.Parse(where)
	if err != nil || u.Host == "" || !strings.HasPrefix(f.RuleID, livePrefix) {
		return nil, false
	}
	s := &seen{rule: strings.TrimPrefix(f.RuleID, livePrefix), path: orText(u.Path, "/"), locator: locator, start: "/", host: strings.ToLower(u.Host)}
	for k := range u.Query() {
		s.params = append(s.params, k)
	}
	slices.Sort(s.params)
	if f.EvidenceRef == "" || evidence.Verify(f.EvidenceRef, d.s.Findings.Trusted()).Result != evidence.Valid {
		return s, true
	}
	var rep pentest.Report
	b, err := os.ReadFile(filepath.Join(f.EvidenceRef, "pentest-run.json"))
	if err != nil || json.Unmarshal(b, &rep) != nil {
		return s, true
	}
	if t, err := url.Parse(rep.Target); err == nil && t.Path != "" {
		s.start = t.Path
	}
	for _, r := range rep.Results {
		if r.RuleID != s.rule || r.Locator != locator || r.URL != where {
			continue
		}
		s.check = r.Check
		for _, x := range rep.Transcript {
			if slices.Contains(r.Exchanges, x.N) {
				s.status = append(s.status, x.Status)
			}
		}
		break
	}
	return s, true
}

// reaches reports whether f was seen on the system that was deployed.
func (d *deployRun) reaches(f *findings.Finding) bool {
	return strings.HasPrefix(f.RuleID, livePrefix) && d.sameHost(f)
}

func (d *deployRun) sameHost(f *findings.Finding) bool {
	if d.dec == nil {
		return false
	}
	s, ok := d.seen(f)
	if !ok {
		return false
	}
	u, err := url.Parse(address(d.dec))
	return err == nil && bare(s.host) == bare(strings.ToLower(u.Host))
}

func bare(host string) string {
	return strings.TrimSuffix(strings.TrimSuffix(host, ":443"), ":80")
}

// checkOf names the check behind a rule when the signed proof is not here (a
// finding that came with a file, as in CI).
func checkOf(rule string) string {
	head, _, _ := strings.Cut(rule, ".")
	switch head {
	case "tls":
		return pentest.CheckTLS
	case "headers", "cookies", "cookie":
		return pentest.CheckHeaders
	case "redirect":
		return pentest.CheckRedirect
	case "reflect":
		return pentest.CheckReflect
	case "files", "exposed":
		return pentest.CheckFiles
	case "traversal":
		return pentest.ActTraversal
	case "sqli":
		return pentest.ActSQLi
	case "xss":
		return pentest.ActXSS
	case "cors":
		return pentest.ActCORS
	case "csrf":
		return pentest.ActCSRF
	case "listing":
		return pentest.ActListing
	case "components":
		return pentest.ActComponents
	case "jwt":
		return pentest.ActJWT
	}
	return ""
}

// live runs the check that showed the flaw against the deployed system. The
// live tester sends harmless requests at a limited rate, and nothing that
// changes data on production.
func (d *deployRun) live(ctx context.Context, f *findings.Finding, c *DeployCheck) error {
	s, ok := d.seen(f)
	if !ok {
		c.Detail = "The address of this flaw cannot be read, so it was not checked."
		return nil
	}
	if s.check == "" {
		if s.check = checkOf(s.rule); s.check == "" {
			c.Detail = "Kestiro cannot tell which check showed this flaw. Run the live test again."
			return nil
		}
	}
	base := slices.Contains(pentest.AllChecks, s.check)
	if !base && !slices.Contains(pentest.ActiveChecks, s.check) {
		c.Detail = "This flaw was seen with your test sign-ins. Run the live test again with them."
		return nil
	}
	// Header checks look at one page; the others start where that run began.
	path, only := s.start, ""
	if s.check == pentest.CheckHeaders {
		path = s.path
	}
	if !base {
		only = s.path
		if len(s.params) > 0 {
			q := url.Values{}
			for _, p := range s.params {
				q.Set(p, "1")
			}
			only += "?" + q.Encode()
		}
	}
	rep, err := d.run(ctx, s.check, base, path, only)
	if err != nil {
		if ref, ok := assets.AsRefusal(err); ok {
			c.Detail = "The scope rules stopped this check: " + ref.Msg
			return nil
		}
		return err
	}
	c.Requests = rep.Requests
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	d.proof["pentest-run.json"] = string(b)
	c.State, c.Detail = judge(s, rep)
	return nil
}

func (d *deployRun) run(ctx context.Context, check string, base bool, path, only string) (*pentest.Report, error) {
	key := strings.Join([]string{check, path, only}, "\x00")
	if r := d.runs[key]; r != nil {
		return r, nil
	}
	dec, err := d.scope(ctx, path)
	if err != nil {
		return nil, err
	}
	o := pentest.Options{Checks: []string{check}}
	if !base {
		o = pentest.Options{Checks: []string{pentest.CheckTLS}, Deep: true, ActiveChecks: []string{check}, OnlyPaths: []string{only}, MaxPages: 1}
	}
	r, err := pentest.Run(ctx, dec, o)
	if err != nil {
		return nil, err
	}
	d.runs[key] = r
	return r, nil
}

// judge says what a run shows about one flaw. "Fixed" needs more than an empty
// result: the check must have run to its end, and the same page must have
// answered it in a usable way.
func judge(s *seen, rep *pentest.Report) (state, detail string) {
	where := rep.Target
	if u, err := url.Parse(rep.Target); err == nil {
		where = u.Scheme + "://" + u.Host + s.path
	}
	for _, r := range rep.Results {
		u, err := url.Parse(r.URL)
		if err == nil && r.RuleID == s.rule && r.Locator == s.locator && orText(u.Path, "/") == s.path && sameParams(u, s.params) {
			return DeployStill, fmt.Sprintf("The same check still shows the flaw at %s.", where)
		}
	}
	i := slices.IndexFunc(rep.Checks, func(c pentest.CheckStatus) bool { return c.Check == s.check })
	switch {
	case i < 0:
		return DeployUnknown, "The check did not run, so it says nothing."
	case !rep.Checks[i].Ran:
		return DeployUnknown, "The check did not run: " + orText(rep.Checks[i].Note, "no reason given") + "."
	case rep.Checks[i].Note != "" || rep.Partial:
		return DeployUnknown, "The check did not finish: " + orText(rep.Checks[i].Note, "it was stopped") + "."
	}
	fixed := fmt.Sprintf("The same check no longer shows the flaw at %s.", where)
	if s.check == pentest.CheckTLS {
		return DeployFixed, fixed
	}
	asked, usable := 0, 0
	for _, x := range rep.Transcript {
		u, err := url.Parse(x.URL)
		if err != nil || orText(u.Path, "/") != s.path || !sameParams(u, s.params) {
			continue
		}
		asked++
		if x.Error != "" {
			return DeployUnknown, fmt.Sprintf("%s did not answer, so the check says nothing.", where)
		}
		if x.Status == 429 || x.Status >= 500 {
			return DeployUnknown, fmt.Sprintf("%s answered with status %d, so the check says nothing.", where, x.Status)
		}
		if answers(s, x.Status) {
			usable++
		}
	}
	switch {
	case asked == 0:
		return DeployUnknown, fmt.Sprintf("%s was not asked in this run, so nothing shows that the flaw is gone.", where)
	case usable == 0:
		return DeployUnknown, fmt.Sprintf("%s does not answer the way it did when the flaw was seen, so nothing shows that the flaw is gone.", where)
	}
	return DeployFixed, fixed
}

// answers reports whether a status can show that the flaw is gone. A sign-in
// page or a missing page in front of the flaw shows nothing about it.
func answers(s *seen, status int) bool {
	if status >= 200 && status < 400 || slices.Contains(s.status, status) {
		return true
	}
	switch s.check {
	case pentest.CheckFiles, pentest.ActListing:
		return true // the file or list is not given out any more
	case pentest.ActTraversal, pentest.ActSQLi, pentest.CheckRedirect:
		return status == 400 || status == 403 || status == 404 || status == 422 // the input is refused
	}
	return false
}

func sameParams(u *url.URL, want []string) bool {
	q := u.Query()
	for _, p := range want {
		if _, ok := q[p]; !ok {
			return false
		}
	}
	return true
}
