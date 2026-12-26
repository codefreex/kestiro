// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/cvss"
)

// Public research pages (DSK-008, DSK-012). They are written as files into
// the folder "public"; nothing is uploaded. A page holds only what its
// signed proof and its record say, and exists only after a person released
// it.

// PublicDir is the folder of the prepared pages.
func (s *Service) PublicDir() string { return filepath.Join(s.o.Dir, "public") }

// PublishState says whether the details of a report may be public.
type PublishState struct {
	Allowed bool       `json:"allowed"`
	Why     string     `json:"why"`
	From    *time.Time `json:"from,omitempty"`
}

func (s *Service) publishState(p *Program, r *Report) PublishState {
	no := func(from *time.Time, format string, a ...any) PublishState {
		return PublishState{Why: fmt.Sprintf(format, a...), From: from}
	}
	info, _ := platformInfo(r.Platform)
	switch {
	case p == nil:
		return no(nil, "The programme of this report is gone")
	case r.Publication != nil:
		return no(nil, "The page was made on %s", r.Publication.At.Format("2 January 2006"))
	case r.Sent == nil || r.State == ReportHanded || r.Clock == nil:
		return no(nil, "The people who can fix it have not been told yet")
	case r.Outcome != "" && r.Outcome != OutcomeAccepted:
		return no(nil, "The report was not accepted (%s)", strings.ToLower(outcomes[r.Outcome]))
	case p.Rules.Publish.Answer == No:
		return no(nil, "%s does not allow publishing: %q", p.Name, p.Rules.Publish.Quote)
	case info.Bounty && p.Rules.Publish.Answer != Yes:
		return no(nil, "Write down first that %s allows publishing", p.Name)
	case info.Bounty && r.Clock.FixAt == nil:
		return no(nil, "%s has not fixed it yet. The deadline does not count inside a bounty programme", p.Name)
	}
	now := s.now()
	if f := r.Clock.FixAt; f != nil && !now.Before(*f) {
		return PublishState{Allowed: true, Why: "The fix is out since " + f.Format("2 January 2006")}
	}
	end := r.Clock.Ends()
	if now.Before(end) {
		return no(&end, "There is no fix yet, and the disclosure date is %s", end.Format("2 January 2006"))
	}
	return PublishState{Allowed: true, Why: "The disclosure date passed on " + end.Format("2 January 2006")}
}

// Page is one public research page, and the entry it has in the lists.
type Page struct {
	Slug        string     `json:"slug"`
	Title       string     `json:"title"`
	Severity    string     `json:"severity"`
	CVSS        string     `json:"cvss"`
	Score       float64    `json:"cvss_score"`
	CWE         string     `json:"cwe,omitempty"`
	CVE         string     `json:"cve,omitempty"`
	Project     string     `json:"project"`
	Repo        string     `json:"repository,omitempty"`
	Package     *Package   `json:"package,omitempty"`
	File        string     `json:"file"`
	Summary     string     `json:"summary"`
	Impact      string     `json:"impact"`
	Steps       string     `json:"steps"`
	Fix         string     `json:"fix"`
	FixVersion  string     `json:"fixed_in,omitempty"`
	FixURL      string     `json:"fix_url,omitempty"`
	ReportedAt  time.Time  `json:"reported_at"`
	FixedAt     *time.Time `json:"fixed_at,omitempty"`
	PublishedAt time.Time  `json:"published_at"`
	DaysToFix   *int       `json:"days_to_fix,omitempty"`
	SentFix     bool       `json:"we_sent_a_fix"`
	Commit      string     `json:"commit,omitempty"`
	ProofKey    string     `json:"proof_key"`
	Credit      string     `json:"credit"`
}

func (s *Service) page(p *Program, r *Report, at time.Time) Page {
	n, _ := cvss.Score(r.CVSS)
	name := p.Name
	if r.Package != nil {
		name = r.Package.Name
	}
	pg := Page{Title: r.Draft.Title, Severity: string(r.Severity), CVSS: r.CVSS, Score: n, CWE: r.CWE, Project: name, Repo: r.Repo, Package: r.Package, File: place(r), Summary: r.Draft.Summary, Impact: r.Draft.Impact,
		Steps: r.Draft.Steps, Fix: r.Draft.Fix, FixVersion: r.Clock.FixVersion, FixURL: r.Clock.FixURL, ReportedAt: r.Sent.At, FixedAt: r.Clock.FixAt, PublishedAt: at, SentFix: r.Patch.tested(),
		Commit: r.Evidence.Commit, ProofKey: r.Evidence.KeyID, Credit: "Kestiro (by Codefreex)"}
	if r.CVE != nil {
		pg.CVE = r.CVE.ID
	}
	if pg.FixedAt != nil {
		d := max(int(pg.FixedAt.Sub(r.Sent.At)/(24*time.Hour)), 0)
		pg.DaysToFix = &d
	}
	pg.Slug = slugOf(pg, r.ID)
	return pg
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slugOf(p Page, id string) string {
	base := p.CVE
	if base == "" {
		base = p.Project + "-" + p.CWE
	}
	v := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(base), "-"), "-")
	return strings.Trim(clip(v, 60), "-") + "-" + id[len(id)-6:]
}

// Preview shows the page as it would be published now, whether or not it is
// allowed yet.
func (s *Service) Preview(ctx context.Context, id string) ([]byte, error) {
	r, err := s.Report(ctx, id)
	if err != nil {
		return nil, err
	}
	p, err := s.Program(ctx, r.ProgramID)
	if err != nil {
		return nil, err
	}
	if r.Sent == nil || r.Clock == nil {
		return nil, core.Refused("the people who can fix it have not been told yet, so there is no page")
	}
	return renderPage(s.page(p, r, s.now().Truncate(24*time.Hour)))
}

// ReleasePage makes the public page of one report. Like every release it is
// one confirmed click on one item.
func (s *Service) ReleasePage(ctx context.Context, id string, c Click) (*Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.releasePage(ctx, id, c)
	return r, s.refuse(ctx, c, "publish a page", id, err)
}

func (s *Service) releasePage(ctx context.Context, id string, c Click) (*Report, error) {
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	r, err := s.Report(ctx, id)
	if err != nil {
		return nil, err
	}
	p, err := s.Program(ctx, r.ProgramID)
	if err != nil {
		return nil, err
	}
	if st := s.publishState(p, r); !st.Allowed {
		return nil, core.Refused("%s", st.Why)
	}
	if err := s.checkProof(r); err != nil {
		return nil, err
	}
	if err := checkText(r); err != nil {
		return nil, err
	}
	pg := s.page(p, r, s.now().Truncate(24*time.Hour))
	digest := approvals.ActionDigest("page", r.ID, pg)
	rec, err := s.confirmed(ctx, approvals.Request{Source: approvals.SourceDisclosure, Kind: "publish", Who: requester, What: "Make the public page: " + pg.Title, Target: "The page " + pg.Slug + " and the list of findings, as files on this computer",
		Undo: "Take the page back before you upload it", Digest: digest, Data: map[string]any{"report_id": r.ID}}, "", c)
	if err != nil {
		return nil, err
	}
	if err := s.record(ctx, rec.DecidedBy, "page_released", r.ID, map[string]any{"slug": pg.Slug, "digest": digest, "approval": rec.ID, "device": rec.PresenceKey}); err != nil {
		return nil, err
	}
	if err := s.writePage(pg); err != nil {
		return nil, err
	}
	r.Publication = &Publication{At: s.now().Truncate(time.Millisecond), By: rec.DecidedBy, Slug: pg.Slug, ApprovalID: rec.ID, Device: rec.PresenceKey, Digest: digest}
	if err := s.saveReport(ctx, r); err != nil {
		return nil, err
	}
	return r, s.rebuild()
}

// Unpublish takes a page back from the prepared files.
func (s *Service) Unpublish(ctx context.Context, id, by string) (*Report, error) {
	r, err := s.changeReport(ctx, id, by, "page_removed", func(r *Report) error {
		if r.Publication == nil {
			return core.Refused("there is no page for this report")
		}
		for _, ext := range []string{".html", ".md", ".json", ".post.txt"} {
			if err := os.Remove(filepath.Join(s.PublicDir(), "research", r.Publication.Slug+ext)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove the page: %w", err)
			}
		}
		r.Publication = nil
		return nil
	})
	if err != nil {
		return nil, err
	}
	return r, s.rebuild()
}

func (s *Service) writePage(pg Page) error {
	dir := filepath.Join(s.PublicDir(), "research")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("write the page: %w", err)
	}
	h, err := renderPage(pg)
	if err != nil {
		return err
	}
	j, err := json.MarshalIndent(pg, "", "  ")
	if err != nil {
		return fmt.Errorf("write the page: %w", err)
	}
	for ext, b := range map[string][]byte{".html": h, ".json": j, ".md": []byte(pageMarkdown(pg)), ".post.txt": []byte(pagePost(pg))} {
		if err := os.WriteFile(filepath.Join(dir, pg.Slug+ext), b, 0o600); err != nil {
			return fmt.Errorf("write the page: %w", err)
		}
	}
	return nil
}

// Ledger is what the lists say about all public findings.
type Ledger struct {
	Pages    []Page `json:"findings"`
	CVEs     int    `json:"cves"`
	Projects int    `json:"projects"`
	Fixes    int    `json:"fixes_sent"`
	Fixed    int    `json:"fixed"`
	// MedianDays is the middle time from report to fix.
	MedianDays *int `json:"median_days_to_fix,omitempty"`
}

// Published reads the released pages back from the folder.
func (s *Service) Published() (*Ledger, error) {
	l := &Ledger{Pages: []Page{}}
	files, err := filepath.Glob(filepath.Join(s.PublicDir(), "research", "*.json"))
	if err != nil {
		return nil, fmt.Errorf("read the pages: %w", err)
	}
	projects, days := map[string]bool{}, []int{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read the pages: %w", err)
		}
		var p Page
		if json.Unmarshal(b, &p) != nil || p.Slug == "" {
			continue
		}
		l.Pages = append(l.Pages, p)
		projects[p.Project] = true
		if p.CVE != "" {
			l.CVEs++
		}
		if p.SentFix {
			l.Fixes++
		}
		if p.DaysToFix != nil {
			l.Fixed++
			days = append(days, *p.DaysToFix)
		}
	}
	l.Projects = len(projects)
	sort.SliceStable(l.Pages, func(i, j int) bool { return l.Pages[i].PublishedAt.After(l.Pages[j].PublishedAt) })
	if len(days) > 0 {
		sort.Ints(days)
		m := days[(len(days)-1)/2]
		l.MedianDays = &m
	}
	return l, nil
}

// rebuild writes the list, the CVE table, and the badge from the pages.
func (s *Service) rebuild() error {
	l, err := s.Published()
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := listTmpl.Execute(&b, l); err != nil {
		return fmt.Errorf("write the list: %w", err)
	}
	cves := []Page{}
	for _, p := range l.Pages {
		if p.CVE != "" {
			cves = append(cves, p)
		}
	}
	type line struct {
		CVE      string    `json:"cve"`
		Title    string    `json:"title"`
		Project  string    `json:"project"`
		Severity string    `json:"severity"`
		Score    float64   `json:"cvss_score"`
		Page     string    `json:"page"`
		At       time.Time `json:"published_at"`
	}
	lines := []line{}
	for _, p := range cves {
		lines = append(lines, line{p.CVE, p.Title, p.Project, p.Severity, p.Score, "research/" + p.Slug + ".html", p.PublishedAt})
	}
	j, err := json.MarshalIndent(map[string]any{"cves": lines, "count": len(lines), "credit": "Kestiro (by Codefreex)"}, "", "  ")
	if err != nil {
		return fmt.Errorf("write the list: %w", err)
	}
	bj, _ := json.MarshalIndent(map[string]any{"schemaVersion": 1, "label": "CVEs found by Kestiro", "message": fmt.Sprint(len(lines)), "color": "7146FF"}, "", "  ")
	for name, data := range map[string][]byte{"index.html": b.Bytes(), "cves.json": j, "badge.json": bj, "badge.svg": badge("CVEs found by Kestiro", fmt.Sprint(len(lines)))} {
		if err := os.WriteFile(filepath.Join(s.PublicDir(), name), data, 0o600); err != nil {
			return fmt.Errorf("write the list: %w", err)
		}
	}
	return nil
}

func badge(label, value string) []byte {
	lw, vw := 12+len(label)*6, 14+len(value)*7
	return []byte(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s"><title>%s: %s</title><rect width="%d" height="20" rx="3" fill="#14161C"/><rect x="%d" width="%d" height="20" rx="3" fill="#7146FF"/><g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11"><text x="%d" y="14">%s</text><text x="%d" y="14" font-weight="bold">%s</text></g></svg>
`, lw+vw, label, value, label, value, lw+vw, lw, vw, lw/2, label, lw+vw/2, value))
}

func pageMarkdown(p Page) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", mdText(p.Title))
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "- %s: %s\n", k, mdText(v))
		}
	}
	row("CVE", p.CVE)
	row("Severity", fmt.Sprintf("%s (CVSS 4.0: %.1f, `%s`)", p.Severity, p.Score, p.CVSS))
	row("Project", p.Project)
	row("Repository", p.Repo)
	row("Fixed in", p.FixVersion)
	row("Fix", p.FixURL)
	row("Reported", p.ReportedAt.Format("2 January 2006"))
	if p.FixedAt != nil {
		row("Fixed", p.FixedAt.Format("2 January 2006"))
	}
	row("Published", p.PublishedAt.Format("2 January 2006"))
	for _, x := range [][2]string{{"What is wrong", p.Summary}, {"What it could do", p.Impact}, {"How to reproduce it", p.Steps}, {"The fix", p.Fix}} {
		if x[1] != "" {
			fmt.Fprintf(&b, "\n## %s\n\n%s\n", x[0], mdText(x[1]))
		}
	}
	fmt.Fprintf(&b, "\nFound by %s, an automated security tool, and released by a person. Signed proof: key %s.\n", p.Credit, p.ProofKey)
	return b.String()
}

var mdFence = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})([^`]*)$")

// mdText takes the HTML out of a text that goes into a Markdown page. Parts
// of it come from other people's code, and a website shows such a page with
// its own rights. Code between fences stays as it is.
func mdText(v string) string {
	lines, fence := strings.Split(v, "\n"), ""
	for i, l := range lines {
		m := mdFence.FindStringSubmatch(strings.TrimRight(l, " \t\r"))
		switch {
		case fence != "":
			if m != nil && m[2] == "" && m[1][0] == fence[0] && len(m[1]) >= len(fence) {
				fence = ""
			}
		case m != nil:
			fence = m[1]
		default:
			lines[i] = strings.ReplaceAll(l, "<", "&lt;")
		}
	}
	if fence != "" {
		lines = append(lines, fence)
	}
	return strings.Join(lines, "\n")
}

// pagePost is a short text the person can post on their own channels.
func pagePost(p Page) string {
	id := p.CVE
	if id != "" {
		id += ": "
	}
	v := fmt.Sprintf("%s%s\n\nReported on %s.", id, p.Title, p.ReportedAt.Format("2 January 2006"))
	if p.DaysToFix != nil {
		v += fmt.Sprintf(" Fixed %s later.", countWord(*p.DaysToFix, "day", "days"))
	}
	if p.SentFix {
		v += " We sent the maintainers a tested fix with the report."
	}
	return v + "\n\nFound by Kestiro, an automated security tool.\n"
}

const pageCSS = `:root{--bg:#0B0D12;--card:#12151D;--line:#232836;--ink:#F2F4F8;--soft:#A6ADBD;--accent:#A78BFF}
@media (prefers-color-scheme:light){:root{--bg:#FBFAF7;--card:#FFFFFF;--line:#E3E0D8;--ink:#14161C;--soft:#565C6B;--accent:#5B2FE0}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.65 "Instrument Sans",system-ui,sans-serif}
main{max-width:860px;margin:0 auto;padding:48px 20px 80px}h1,h2{font-family:"Schibsted Grotesk","Instrument Sans",system-ui,sans-serif;line-height:1.2;letter-spacing:-.01em}
h1{font-size:clamp(26px,5vw,38px);margin:8px 0 20px;overflow-wrap:anywhere}h2{font-size:20px;margin:36px 0 10px}a{color:var(--accent)}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px}dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 20px;margin:0}
dt{color:var(--soft)}dd{margin:0;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;font:14px/1.6 "JetBrains Mono",ui-monospace,monospace}
.soft{color:var(--soft)}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:10px 12px 10px 0;border-bottom:1px solid var(--line);vertical-align:top}.nums{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:24px 0}.nums b{display:block;font-size:28px}
.wide{overflow-x:auto}`

var tmplFuncs = template.FuncMap{"first": upperFirst, "day": func(t any) string {
	switch v := t.(type) {
	case time.Time:
		return v.Format("2 January 2006")
	case *time.Time:
		if v != nil {
			return v.Format("2 January 2006")
		}
	}
	return ""
}, "css": func() template.CSS { return pageCSS }}

var pageTmpl = template.Must(template.New("page").Funcs(tmplFuncs).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>{{.Title}} | Kestiro research</title><style>{{css}}</style></head>
<body><main><p><a href="../index.html">All findings</a></p><h1>{{.Title}}</h1>
<div class="card"><dl>{{with .CVE}}<dt>CVE</dt><dd>{{.}}</dd>{{end}}<dt>Severity</dt><dd>{{first .Severity}}, {{printf "%.1f" .Score}}</dd><dt>CVSS 4.0</dt><dd>{{.CVSS}}</dd>{{with .CWE}}<dt>Kind of flaw</dt><dd>{{.}}</dd>{{end}}<dt>Project</dt><dd>{{.Project}}</dd>{{with .Repo}}<dt>Repository</dt><dd><a href="{{.}}" rel="noopener">{{.}}</a></dd>{{end}}<dt>Where</dt><dd>{{.File}}</dd>{{with .FixVersion}}<dt>Fixed in</dt><dd>{{.}}</dd>{{end}}{{with .FixURL}}<dt>Fix</dt><dd><a href="{{.}}" rel="noopener">{{.}}</a></dd>{{end}}<dt>Reported</dt><dd>{{day .ReportedAt}}</dd>{{with .FixedAt}}<dt>Fixed</dt><dd>{{day .}}</dd>{{end}}<dt>Published</dt><dd>{{day .PublishedAt}}</dd></dl></div>
{{if not .FixedAt}}<p class="card">There is no fix yet. The details are public because the disclosure date passed.</p>{{end}}
<h2>What is wrong</h2><pre>{{.Summary}}</pre><h2>What it could do</h2><pre>{{.Impact}}</pre><h2>How to reproduce it</h2><pre>{{.Steps}}</pre>{{with .Fix}}<h2>The fix</h2><pre>{{.}}</pre>{{end}}
<p class="soft">Found by {{.Credit}}, an automated security tool, and released by a person. Signed proof: key {{.ProofKey}}.</p></main></body></html>
`))

var listTmpl = template.Must(template.New("list").Funcs(tmplFuncs).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Findings | Kestiro research</title><style>{{css}}</style></head>
<body><main><h1>We do not send bugs. We send fixes.</h1><p class="soft">Every flaw here was reproduced with a signed proof and reported in private first.</p>
<div class="nums"><div class="card"><b>{{.CVEs}}</b>CVE numbers</div><div class="card"><b>{{.Projects}}</b>projects</div><div class="card"><b>{{.Fixes}}</b>fixes sent</div><div class="card"><b>{{with .MedianDays}}{{.}}{{else}}-{{end}}</b>days to a fix (median)</div></div>
{{if .Pages}}<div class="wide"><table><thead><tr><th>Finding</th><th>Project</th><th>Severity</th><th>CVE</th><th>Published</th></tr></thead><tbody>{{range .Pages}}<tr><td><a href="research/{{.Slug}}.html">{{.Title}}</a></td><td>{{.Project}}</td><td>{{first .Severity}} {{printf "%.1f" .Score}}</td><td>{{.CVE}}</td><td>{{day .PublishedAt}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>Nothing is public yet.</p>{{end}}
</main></body></html>
`))

func renderPage(p Page) ([]byte, error) {
	var b bytes.Buffer
	if err := pageTmpl.Execute(&b, p); err != nil {
		return nil, fmt.Errorf("write the page: %w", err)
	}
	return b.Bytes(), nil
}
