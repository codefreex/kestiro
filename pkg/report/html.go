// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// wordmark is the outlined Kestiro wordmark (K-bird + "estiro"), drawn with
// currentColor so it follows the page theme. No font is needed to show it.
//
//go:embed assets/wordmark.svg
var wordmark string

type htmlFinding struct {
	CVSS findings.CVSS
	*findings.Finding
	Where      string
	SevClass   string
	SevText    string
	LabelClass string
	LabelText  string
	StatusText string
	StatusCls  string
	Accepted   string
	FirstSeen  string
	LastSeen   string
	ShowSource bool
}

type htmlRow struct {
	Sev   string
	Class string
	Cells []int
}

type htmlData struct {
	Title      string
	Generated  string
	Project    string
	ScanLine   string
	Filters    string
	SampleData bool
	Sum        Summary
	Rows       []htmlRow
	Findings   []htmlFinding
	Footer     string
	Version    string
	Wordmark   template.HTML
	Fixed      int
	Accepted   int
	NotRepro   int
}

func labelClass(l core.ProofLabel) string {
	switch l {
	case core.LabelVerified:
		return "verified"
	case core.LabelLikely:
		return "likely"
	}
	return "lead"
}

func writeHTML(w io.Writer, r *Report) error {
	sum := Summarize(r.Findings)
	d := htmlData{
		Title: r.title(), Generated: stamp(r.generated()), ScanLine: scanLine(r.Scan), Filters: r.Filters,
		SampleData: r.SampleData, Sum: sum, Footer: Footer(r.version()), Version: r.version(),
		Wordmark: template.HTML(wordmark), // trusted, embedded at build time
		Fixed:    sum.ByStatus[core.StatusFixed], Accepted: sum.ByStatus[core.StatusAccepted], NotRepro: sum.ByStatus[core.StatusNotReproduced],
	}
	if r.Project != nil {
		d.Project = r.Project.Name
	}
	for _, sev := range Severities {
		m := sum.Matrix[sev]
		row := htmlRow{Sev: findings.SeverityText(sev), Class: string(sev)}
		for _, st := range Statuses {
			row.Cells = append(row.Cells, m[string(st)])
		}
		d.Rows = append(d.Rows, row)
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		d.Findings = append(d.Findings, htmlFinding{
			CVSS:    findings.CVSSOf(f.CVSSVector, f.CWE, f.Severity),
			Finding: f, Where: location(f), SevClass: string(f.Severity), SevText: findings.SeverityText(f.Severity),
			LabelClass: labelClass(f.Label), LabelText: findings.LabelText(f.Label),
			StatusText: findings.StatusText(f.Status), StatusCls: strings.ReplaceAll(string(f.Status), "_", "-"),
			Accepted: acceptanceLine(f.Acceptance), FirstSeen: day(f.FirstSeen), LastSeen: day(f.LastSeen),
			ShowSource: f.Source != "" && f.Source != findings.SystemActor,
		})
	}
	if err := htmlTmpl.Execute(w, d); err != nil {
		return fmt.Errorf("write HTML report: %w", err)
	}
	return nil
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"paras": func(s string) []string {
		var out []string
		for _, p := range strings.Split(strings.TrimSpace(s), "\n\n") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	},
	"score": func(f float64) string { return fmt.Sprintf("%.1f", f) },
	"isURL": func(s string) bool {
		return (strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")) && !strings.ContainsAny(s, " \t\n\"'<>")
	},
}).Parse(htmlTemplate))

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="generator" content="{{.Footer}}">
<title>{{.Title}}</title>
<style>
:root{
  --font-sans:"Instrument Sans",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --font-display:"Schibsted Grotesk","Instrument Sans",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --font-mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
  --bg:#F5F6F8;--panel:#FFFFFF;--card:#FFFFFF;--border-1:rgba(16,20,30,.10);--border-2:rgba(16,20,30,.16);
  --text:#14161C;--text-2:#5B6170;--text-3:#6A7080;--link:#1A22E0;--focus:#1A22E0;
  --verified:#1A22E0;--verified-bg:rgba(26,34,224,.08);--likely:#8A6100;--lead:#5B6170;
  --critical:#C8102E;--critical-bg:rgba(200,16,46,.08);--high:#B4570F;--high-bg:rgba(180,87,15,.08);
  --medium:#8A6100;--medium-bg:rgba(138,97,0,.08);--low:#2F6AA8;--low-bg:rgba(47,106,168,.08);
  --success:#13803F;--success-bg:rgba(19,128,63,.08);--code-bg:#F1F3F6;
}
@media (prefers-color-scheme: dark){
  :root{
    --bg:#0B0E15;--panel:#11151F;--card:#171C28;--border-1:rgba(255,255,255,.08);--border-2:rgba(255,255,255,.13);
    --text:#E9ECF3;--text-2:#9AA3B5;--text-3:#8891A4;--link:#97A1FF;--focus:#97A1FF;
    --verified:#97A1FF;--verified-bg:rgba(151,161,255,.14);--likely:#F2C94C;--lead:#9AA3B5;
    --critical:#FF5C6C;--critical-bg:rgba(255,92,108,.14);--high:#FF9A4D;--high-bg:rgba(255,154,77,.14);
    --medium:#F2C94C;--medium-bg:rgba(242,201,76,.14);--low:#7FB0E0;--low-bg:rgba(127,176,224,.14);
    --success:#3DD68C;--success-bg:rgba(61,214,140,.14);--code-bg:#11151F;
  }
}
*{box-sizing:border-box}
html{background:var(--bg);color:var(--text);font:14px/20px var(--font-sans);-webkit-text-size-adjust:100%}
body{margin:0 auto;max-width:1040px;padding:32px 24px 48px}
a{color:var(--link)}
a:focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:2px}
header{display:flex;flex-direction:column;gap:12px;margin-bottom:24px}
.wordmark{height:28px;width:auto;align-self:flex-start;color:var(--text)}
.wm-eye{fill:var(--bg)}
h1,h2,h3{font-family:var(--font-display);margin:0}
h1{font-size:24px;line-height:30px;font-weight:600}
h2{font-size:18px;line-height:24px;font-weight:600;margin:32px 0 12px}
h3{font-size:15px;line-height:22px;font-weight:600}
.meta{color:var(--text-2);font-size:13px;line-height:18px}
.sample{border:1px solid var(--medium);background:var(--medium-bg);border-radius:8px;padding:10px 14px;margin:0 0 16px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.tile{background:var(--card);border:1px solid var(--border-1);border-radius:10px;padding:14px 16px}
.tile .n{font-family:var(--font-display);font-size:24px;line-height:30px;font-weight:600}
.tile .l{color:var(--text-2);font-size:13px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--border-1);border-radius:10px;overflow:hidden;font-size:13px;line-height:18px}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--border-1);vertical-align:top}
th{color:var(--text-2);font-weight:500}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
tr:last-child td{border-bottom:0}
.badge{display:inline-flex;align-items:center;gap:4px;border-radius:6px;padding:1px 7px;font-size:12px;line-height:16px;font-weight:500;white-space:nowrap;border:1px solid transparent}
.sev-critical{color:var(--critical);background:var(--critical-bg)}
.sev-high{color:var(--high);background:var(--high-bg)}
.sev-medium{color:var(--medium);background:var(--medium-bg)}
.sev-low{color:var(--low);background:var(--low-bg)}
.sev-info{color:var(--text-2);border-color:var(--border-2)}
.lab-verified{color:var(--verified);background:var(--verified-bg)}
.lab-likely{color:var(--likely);border-color:var(--likely)}
.lab-lead{color:var(--lead);border-color:var(--border-2)}
.st-fixed{color:var(--success);background:var(--success-bg)}
.st-open,.st-fixing,.st-accepted,.st-not-reproduced{color:var(--text-2);border-color:var(--border-2)}
.finding{background:var(--card);border:1px solid var(--border-1);border-radius:10px;padding:16px 18px;margin:12px 0;break-inside:avoid}
.finding header{flex-direction:row;flex-wrap:wrap;align-items:center;gap:8px;margin:0 0 8px}
.fid{font-family:var(--font-mono);color:var(--text-2);font-size:12.5px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:12px 0;font-size:13px;line-height:18px}
dt{color:var(--text-2)}
dd{margin:0;overflow-wrap:anywhere}
code,pre{font-family:var(--font-mono);font-size:12.5px;line-height:18px}
pre{background:var(--code-bg);border:1px solid var(--border-1);border-radius:8px;padding:10px 12px;overflow-x:auto;white-space:pre}
.note{border-left:3px solid var(--medium);padding:6px 12px;background:var(--medium-bg);border-radius:0 6px 6px 0}
.empty{color:var(--text-2);background:var(--card);border:1px dashed var(--border-2);border-radius:10px;padding:24px;text-align:center}
footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--border-1);color:var(--text-2);font-size:12px}
@media print{
  html{background:#fff}
  body{max-width:none;padding:0}
  .finding,.tile,table{border-color:#ccc}
  a{color:inherit}
}
</style>
</head>
<body>
<header>
{{.Wordmark}}
<h1>{{.Title}}</h1>
<div class="meta">{{.Generated}}{{if .Project}} · Project {{.Project}}{{end}}{{if .Filters}} · Showing {{.Filters}}{{end}}</div>
{{if .ScanLine}}<div class="meta">{{.ScanLine}}</div>{{end}}
</header>
<main>
{{if .SampleData}}<p class="sample" role="note"><strong>Sample data.</strong> These findings are examples, not results from your code.</p>{{end}}
<section aria-labelledby="summary">
<h2 id="summary">Summary</h2>
<div class="tiles">
  <div class="tile"><div class="n">{{.Sum.Active}}</div><div class="l">Still open</div></div>
  <div class="tile"><div class="n">{{.Sum.ActiveCritHigh}}</div><div class="l">Open and critical or high</div></div>
  <div class="tile"><div class="n">{{.Sum.Confirmed}}</div><div class="l">Confirmed (proof attached)</div></div>
  <div class="tile"><div class="n">{{.Fixed}}</div><div class="l">Fixed</div></div>
</div>
<h2 id="by-severity">By severity and status</h2>
<table>
<thead><tr><th scope="col">Severity</th><th scope="col" class="num">Open</th><th scope="col" class="num">Being fixed</th><th scope="col" class="num">Fixed</th><th scope="col" class="num">Accepted risk</th><th scope="col" class="num">Not reproduced</th></tr></thead>
<tbody>
{{range .Rows}}<tr><th scope="row"><span class="badge sev-{{.Class}}">{{.Sev}}</span></th>{{range .Cells}}<td class="num">{{.}}</td>{{end}}</tr>
{{end}}</tbody>
</table>
</section>
<section aria-labelledby="findings">
<h2 id="findings">Findings</h2>
{{if not .Findings}}<p class="empty">No findings match this report.</p>{{else}}
<table>
<thead><tr><th scope="col">ID</th><th scope="col">Severity</th><th scope="col">Proof</th><th scope="col">Status</th><th scope="col">Title</th><th scope="col">Where</th></tr></thead>
<tbody>
{{range .Findings}}<tr><td><a href="#{{.ID}}" class="fid">{{.ID}}</a></td><td><span class="badge sev-{{.SevClass}}">{{.SevText}}</span></td><td><span class="badge lab-{{.LabelClass}}">{{.LabelText}}</span></td><td><span class="badge st-{{.StatusCls}}">{{.StatusText}}</span></td><td>{{.Title}}</td><td>{{if .Where}}<code>{{.Where}}</code>{{end}}</td></tr>
{{end}}</tbody>
</table>
{{range .Findings}}
<article class="finding" id="{{.ID}}" aria-labelledby="{{.ID}}-title">
<header><span class="fid">{{.ID}}</span><span class="badge sev-{{.SevClass}}">{{.SevText}}</span><span class="badge lab-{{.LabelClass}}">{{.LabelText}}</span><span class="badge st-{{.StatusCls}}">{{.StatusText}}</span></header>
<h3 id="{{.ID}}-title">{{.Title}}</h3>
<dl>
{{if .Where}}<dt>Where</dt><dd><code>{{.Where}}</code></dd>{{end}}
{{if or .RuleID .CWE}}<dt>Rule</dt><dd>{{if .RuleID}}<code>{{.RuleID}}</code>{{end}}{{if and .RuleID .CWE}} · {{end}}{{.CWE}}</dd>{{end}}
<dt>CVSS 4.0</dt><dd>{{score .CVSS.Score}}, <code>{{.CVSS.Vector}}</code>{{with .CVSS.Note}} ({{.}}){{end}}</dd>
<dt>Context score</dt><dd>{{score .ContextScore}} / 10</dd>
{{if .ShowSource}}<dt>Reported by</dt><dd>{{.Source}}</dd>{{end}}
<dt>First seen</dt><dd>{{.FirstSeen}}</dd>
<dt>Last seen</dt><dd>{{.LastSeen}}</dd>
</dl>
{{if .Accepted}}<p class="note"><strong>Risk accepted.</strong> {{.Accepted}}</p>{{end}}
{{range paras .Description}}<p>{{.}}</p>{{end}}
{{if .Location.Snippet}}<pre><code>{{.Location.Snippet}}</code></pre>{{end}}
{{with .Trace}}<h3>Step by step</h3><ol>{{range .}}<li>{{.Text}}{{if and .Text .Where}} · {{end}}{{if .Where}}<code>{{.Where}}</code>{{end}}</li>{{end}}</ol>{{end}}
{{if .Remediation}}<h3>How to fix</h3>{{range paras .Remediation}}<p>{{.}}</p>{{end}}{{end}}
{{if .References}}<h3>References</h3><ul>{{range .References}}<li>{{if isURL .}}<a href="{{.}}" rel="noopener noreferrer">{{.}}</a>{{else}}{{.}}{{end}}</li>{{end}}</ul>{{end}}
</article>
{{end}}{{end}}
</section>
</main>
<footer>Generated by Kestiro v{{.Version}} · <a href="https://kestiro.io">kestiro.io</a></footer>
</body>
</html>
`
