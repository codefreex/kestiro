// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/ti"
)

// Known already? A report is compared with this computer's own history, the
// advisories Kestiro has on this computer, the advisories the project
// published, and the platform's public reports.

const (
	// DuplicateStop is the score from which a person has to say why the
	// report is a different flaw.
	DuplicateStop = 0.6
	// duplicateAge is how old the check may be when a report is sent.
	duplicateAge = 24 * time.Hour
)

// Advisories is the local advisory database (package ti).
type Advisories interface {
	ForPackage(ctx context.Context, eco, name string) ([]ti.Advisory, error)
}

// DupMatch is something that may be the same flaw.
type DupMatch struct {
	Source string  `json:"source"`
	Ref    string  `json:"ref"`
	Title  string  `json:"title"`
	URL    string  `json:"url,omitempty"`
	Score  float64 `json:"score"`
	Why    string  `json:"why"`
}

// Duplicate is the result of the check. Score runs from 0 (nothing like it
// was found) to 1 (the same flaw is on record).
type Duplicate struct {
	CheckedAt time.Time  `json:"checked_at"`
	Score     float64    `json:"score"`
	Matches   []DupMatch `json:"matches"`
	Checked   []string   `json:"checked"`
	// NotChecked names the sources that could not be read, with the reason.
	NotChecked []string  `json:"not_checked,omitempty"`
	Override   *Override `json:"override,omitempty"`
}

var wordRe = regexp.MustCompile(`[a-z0-9_]{3,}`)

var plainWords = map[string]bool{"the": true, "and": true, "for": true, "with": true, "from": true, "that": true, "this": true, "vulnerability": true, "vulnerable": true, "security": true, "issue": true,
	"via": true, "are": true, "can": true, "into": true, "not": true, "allows": true, "allow": true, "attacker": true, "user": true, "input": true, "when": true, "which": true, "could": true, "code": true}

func wordsOf(v string) map[string]bool {
	out := map[string]bool{}
	for _, w := range wordRe.FindAllString(strings.ToLower(v), 4000) {
		if !plainWords[w] {
			out[w] = true
		}
	}
	return out
}

// overlap is how much of a is found in b.
func overlap(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	n := 0
	for w := range a {
		if b[w] {
			n++
		}
	}
	return float64(n) / float64(len(a))
}

// alike compares a report with a published text about the same project.
func alike(r *Report, title, text string, cwes []string) (float64, string) {
	var why []string
	score := 0.0
	for _, c := range cwes {
		if r.CWE != "" && strings.EqualFold(c, r.CWE) {
			score += 0.35
			why = append(why, "same kind of flaw ("+r.CWE+")")
			break
		}
	}
	body := strings.ToLower(title + "\n" + text)
	if r.File != "" {
		if f := strings.ToLower(r.File); r.Kind == KindCode && strings.Contains(body, f) {
			score += 0.45
			why = append(why, "names the same file")
		} else if b := path.Base(f); r.Kind == KindCode && len(b) > 5 && strings.Contains(body, b) {
			score += 0.3
			why = append(why, "names a file called "+b)
		}
	}
	if o := overlap(wordsOf(r.Draft.Title), wordsOf(title+" "+text)); o >= 0.4 {
		score += 0.25 * o
		why = append(why, "similar wording")
	}
	return min(score, 0.95), strings.Join(why, ", ")
}

// checkDuplicate reads every source it can. It only reads; for research on
// a repository it asks the public address of that repository.
func (s *Service) checkDuplicate(ctx context.Context, r *Report) Duplicate {
	d := Duplicate{CheckedAt: s.now().Truncate(time.Millisecond), Matches: []DupMatch{}, Checked: []string{}}
	add := func(m DupMatch) {
		if m.Score >= 0.25 {
			m.Title = oneLine(redact.String(m.Title), 250)
			d.Matches = append(d.Matches, m)
		}
	}
	// 1. What this computer reported before.
	if all, err := s.Reports(ctx, ReportFilter{}); err != nil {
		d.NotChecked = append(d.NotChecked, "Your own reports: "+err.Error())
	} else {
		d.Checked = append(d.Checked, "Your own reports")
		for _, o := range all {
			if o.ID == r.ID || o.State == ReportDropped || !sameSubject(r, &o) || !strings.EqualFold(o.CWE, r.CWE) && o.RuleID != r.RuleID {
				continue
			}
			switch near := o.Line - r.Line; {
			case o.File == r.File && near > -20 && near < 20:
				add(DupMatch{Source: "Your own reports", Ref: o.ID, Title: o.Draft.Title, Score: 1, Why: "same place in the same project"})
			case o.File == r.File:
				add(DupMatch{Source: "Your own reports", Ref: o.ID, Title: o.Draft.Title, Score: 0.5, Why: "same kind of flaw in the same file"})
			default:
				add(DupMatch{Source: "Your own reports", Ref: o.ID, Title: o.Draft.Title, Score: 0.3, Why: "same kind of flaw in the same project"})
			}
		}
	}
	// 2. Advisories on this computer.
	if r.Package != nil && s.o.Advisories != nil {
		advs, err := s.o.Advisories.ForPackage(ctx, r.Package.Ecosystem, r.Package.Name)
		if err != nil {
			d.NotChecked = append(d.NotChecked, "Advisories on this computer: "+oneLine(redact.String(err.Error()), 200))
		} else {
			d.Checked = append(d.Checked, "Advisories on this computer")
			for _, a := range advs {
				score, why := alike(r, a.Summary, a.Details, a.CWEs)
				add(DupMatch{Source: "Published advisories", Ref: a.ID, Title: a.Summary, Score: score, Why: why})
			}
		}
	}
	// 3. What the project itself published.
	if key, ok := repoKey(r.Repo); ok && strings.HasPrefix(key, "github.com/") {
		var list []struct {
			ID      string `json:"ghsa_id"`
			Summary string `json:"summary"`
			Desc    string `json:"description"`
			URL     string `json:"html_url"`
			CWEs    []struct {
				ID string `json:"cwe_id"`
			} `json:"cwes"`
		}
		err := s.call(ctx, GitHub, http.MethodGet, s.o.Endpoints.GitHub+"/repos/"+strings.TrimPrefix(key, "github.com/")+"/security-advisories?state=published&per_page=100", nil, &list)
		if err != nil {
			d.NotChecked = append(d.NotChecked, "The project's advisories: "+oneLine(err.Error(), 200))
		} else {
			d.Checked = append(d.Checked, "The project's advisories")
			for _, a := range list {
				var cw []string
				for _, c := range a.CWEs {
					cw = append(cw, c.ID)
				}
				score, why := alike(r, a.Summary, a.Desc, cw)
				add(DupMatch{Source: "The project's advisories", Ref: a.ID, Title: a.Summary, URL: safeLink(a.URL), Score: score, Why: why})
			}
		}
	}
	// 4. Reports the platform made public.
	if r.Platform == HackerOne {
		if p, err := s.Program(ctx, r.ProgramID); err == nil {
			var doc struct {
				Data []struct {
					ID         any `json:"id"`
					Attributes struct {
						Title string `json:"title"`
						CWE   string `json:"cwe"`
						URL   string `json:"url"`
					} `json:"attributes"`
				} `json:"data"`
			}
			err := s.call(ctx, HackerOne, http.MethodGet, s.o.Endpoints.HackerOne+"/v1/hackers/hacktivity?queryString="+url.QueryEscape("disclosed:true AND team:"+p.Handle)+"&page%5Bsize%5D=100", nil, &doc)
			if err != nil {
				d.NotChecked = append(d.NotChecked, "Public HackerOne reports: "+oneLine(err.Error(), 200))
			} else {
				d.Checked = append(d.Checked, "Public HackerOne reports")
				for _, x := range doc.Data {
					score, why := alike(r, x.Attributes.Title, x.Attributes.CWE, []string{x.Attributes.CWE})
					add(DupMatch{Source: "Public HackerOne reports", Ref: fmt.Sprint(x.ID), Title: x.Attributes.Title, URL: safeLink(x.Attributes.URL), Score: score, Why: why})
				}
			}
		}
	}
	sort.SliceStable(d.Matches, func(i, j int) bool { return d.Matches[i].Score > d.Matches[j].Score })
	if len(d.Matches) > 20 {
		d.Matches = d.Matches[:20]
	}
	if len(d.Matches) > 0 {
		d.Score = d.Matches[0].Score
	}
	return d
}

func sameSubject(a, b *Report) bool {
	if a.Kind == KindLive || b.Kind == KindLive {
		return a.Kind == b.Kind && a.ProgramID == b.ProgramID
	}
	x, ok1 := repoKey(a.Repo)
	y, ok2 := repoKey(b.Repo)
	return ok1 && ok2 && x == y
}

// safeLink keeps only plain https addresses that came from a platform.
func safeLink(v string) string {
	if strings.HasPrefix(v, "https://") && !strings.ContainsAny(v, " \"'<>\\\r\n\t") && len(v) < 500 {
		return v
	}
	return ""
}
