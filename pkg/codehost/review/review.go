// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package review builds one pull-request review from a SARIF 2.1.0 file and
// the pull request's changed lines.
//
// Only findings on lines the pull request adds become inline comments. A
// baseline SARIF removes findings that were already there. Every text that
// came from a scanner or a model is neutralised (no links, images, HTML,
// mentions or issue references) and capped in length. The number of inline
// comments is capped (50 by default); the worst findings are kept and the
// rest are counted in the review body. The body starts with a hidden marker
// so a later run can find and replace Kestiro's earlier review.
//
// The result is the exact JSON body of GitHub's "create a review for a pull
// request" call. Building it changes nothing anywhere: posting is a separate,
// gated step.
package review

import (
	"fmt"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// Marker starts the body of every review Kestiro writes. It is an HTML
// comment, so GitHub does not show it. Neutralised text can never contain
// it, because Neutralise escapes "<".
const Marker = "<!-- kestiro-review -->"

// ReplacedMarker starts the body of an earlier review once a newer one
// replaced it, so it is not matched again.
const ReplacedMarker = "<!-- kestiro-review-replaced -->"

// ReplacedBody is the body an earlier Kestiro review gets once replaced.
const ReplacedBody = ReplacedMarker + "\nReplaced by a newer Kestiro review."

// Defaults.
const (
	DefaultMax        = 50   // inline comments per review
	DefaultCommentMax = 1500 // characters per inline comment
	// MaxComments is the most inline comments one review may carry,
	// whatever the caller asks for.
	MaxComments = 300
)

// Per-field caps inside one comment.
const (
	capTitle       = 200
	capText        = 700
	capRemediation = 400
	capRule        = 120
	capID          = 40
)

// Payload is GitHub's "create a review for a pull request" request body.
type Payload struct {
	CommitID string    `json:"commit_id,omitempty"`
	Event    string    `json:"event"`
	Body     string    `json:"body"`
	Comments []Comment `json:"comments"`
}

// Comment is one inline review comment on the new side of the diff.
type Comment struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Side string `json:"side"`
	Body string `json:"body"`
}

// Options tune Build.
type Options struct {
	// CommitID is the pull request's head commit the comments refer to.
	CommitID string
	// Max caps the inline comments (0 means DefaultMax; never above
	// MaxComments).
	Max int
	// CommentMax caps each comment's length in characters (0 means
	// DefaultCommentMax).
	CommentMax int
	// Baseline lists findings that already existed; they are left out.
	Baseline []Item
}

// Summary counts what Build did with the SARIF results.
type Summary struct {
	Results             int            `json:"results"`               // results read
	Suppressed          int            `json:"suppressed"`            // suppressed, fixed or level none
	InBaseline          int            `json:"in_baseline"`           // left out: already in the baseline
	OnChangedLines      int            `json:"on_changed_lines"`      // new findings on added lines
	Commented           int            `json:"commented"`             // inline comments in the review
	OverLimit           int            `json:"over_limit"`            // on changed lines but over the cap
	OutsideChangedLines int            `json:"outside_changed_lines"` // elsewhere (other lines or files)
	BySeverity          map[string]int `json:"by_severity"`           // of OnChangedLines
}

type placed struct {
	it   Item
	path string
	line int
}

// Build turns SARIF items and a pull request's changes into one review.
// The output is deterministic for the same input.
func Build(items []Item, ch *Changes, o Options) (*Payload, *Summary) {
	max := o.Max
	if max <= 0 {
		max = DefaultMax
	}
	if max > MaxComments {
		max = MaxComments
	}
	cmax := o.CommentMax
	if cmax <= 0 {
		cmax = DefaultCommentMax
	}
	base := newBaseline(o.Baseline)
	sum := &Summary{Results: len(items), BySeverity: map[string]int{}}

	var hits []placed
	seen := map[string]bool{}
	for _, it := range items {
		switch {
		case it.Suppressed:
			sum.Suppressed++
			continue
		case base.has(it):
			sum.InBaseline++
			continue
		}
		path, line := place(it, ch)
		if line == 0 {
			sum.OutsideChangedLines++
			continue
		}
		key := fmt.Sprintf("%s\x00%d\x00%s\x00%s", path, line, it.RuleID, it.Title)
		if seen[key] {
			continue // the same finding reported twice on one line
		}
		seen[key] = true
		hits = append(hits, placed{it: it, path: path, line: line})
	}
	sort.SliceStable(hits, func(i, j int) bool { return less(hits[i], hits[j]) })

	sum.OnChangedLines = len(hits)
	for _, h := range hits {
		sum.BySeverity[string(h.it.Severity)]++
	}
	shown := hits
	if len(shown) > max {
		shown = shown[:max]
	}
	sum.Commented = len(shown)
	sum.OverLimit = len(hits) - len(shown)

	p := &Payload{CommitID: o.CommitID, Event: "COMMENT", Comments: make([]Comment, 0, len(shown))}
	for _, h := range shown {
		p.Comments = append(p.Comments, Comment{Path: h.path, Line: h.line, Side: "RIGHT", Body: commentBody(h.it, cmax)})
	}
	p.Body = reviewBody(sum, max)
	return p, sum
}

// place finds the line a finding is commented on: its start line when the
// pull request added it, else the first added line inside the finding's
// region. 0 when the finding is not on an added line.
func place(it Item, ch *Changes) (string, int) {
	if it.Path == "" || it.StartLine <= 0 {
		return "", 0
	}
	path := ch.resolve(it.Path)
	if path == "" {
		return "", 0
	}
	end := it.EndLine
	if end > it.StartLine+200 {
		end = it.StartLine + 200
	}
	for n := it.StartLine; n <= end; n++ {
		if ch.Added(path, n) {
			return path, n
		}
	}
	return "", 0
}

func labelRank(l core.ProofLabel) int {
	switch l {
	case core.LabelVerified:
		return 3
	case core.LabelLikely:
		return 2
	}
	return 1
}

func less(a, b placed) bool {
	if ra, rb := a.it.Severity.Rank(), b.it.Severity.Rank(); ra != rb {
		return ra > rb
	}
	if ra, rb := labelRank(a.it.Label), labelRank(b.it.Label); ra != rb {
		return ra > rb
	}
	if a.path != b.path {
		return a.path < b.path
	}
	if a.line != b.line {
		return a.line < b.line
	}
	if a.it.RuleID != b.it.RuleID {
		return a.it.RuleID < b.it.RuleID
	}
	if a.it.Title != b.it.Title {
		return a.it.Title < b.it.Title
	}
	return a.it.Fingerprint < b.it.Fingerprint
}

type baseline struct {
	fps  map[string]bool
	keys map[string]bool
}

func newBaseline(items []Item) baseline {
	b := baseline{fps: map[string]bool{}, keys: map[string]bool{}}
	for _, it := range items {
		if it.Fingerprint != "" {
			b.fps[it.Fingerprint] = true
		}
		b.keys[it.matchKey()] = true
	}
	return b
}

// has matches by fingerprint, else by rule, path and normalised message.
func (b baseline) has(it Item) bool {
	if it.Fingerprint != "" && b.fps[it.Fingerprint] {
		return true
	}
	return b.keys[it.matchKey()]
}

// sameText reports whether a message only repeats the title (Kestiro writes
// "KST-12: <title>" as the SARIF message).
func sameText(msg, title, id string) bool {
	norm := func(s string) string { return strings.Join(strings.Fields(strings.ToLower(s)), " ") }
	m := norm(msg)
	if id != "" {
		m = strings.TrimPrefix(m, norm(id)+":")
		m = strings.TrimSpace(m)
	}
	m = leadingID.ReplaceAllString(m, "")
	return m == "" || m == norm(title)
}

func commentBody(it Item, cmax int) string {
	var b strings.Builder
	head := findings.SeverityText(it.Severity) + " · " + findings.LabelText(it.Label)
	b.WriteString("**" + head + "**")
	if id := Neutralise(it.ID, capID); id != "" {
		b.WriteString(" · Finding " + id)
	}
	b.WriteString("\n\n**" + Neutralise(it.Title, capTitle) + "**")
	text := it.Description
	if !sameText(it.Message, it.Title, it.ID) {
		text = it.Message
	}
	if t := Neutralise(text, capText); t != "" {
		b.WriteString("\n\n" + t)
	}
	if r := Neutralise(it.Remediation, capRemediation); r != "" {
		b.WriteString("\n\n**How to fix:** " + r)
	}
	if rule := Neutralise(it.RuleID, capRule); rule != "" {
		b.WriteString("\n\nRule: " + rule)
	}
	return truncateRunes(b.String(), cmax)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func reviewBody(s *Summary, max int) string {
	var b strings.Builder
	b.WriteString(Marker + "\n")
	b.WriteString("### Kestiro security review\n\n")
	if s.OnChangedLines == 0 {
		b.WriteString("Kestiro found no new findings on the lines this pull request changes.\n")
	} else {
		b.WriteString("Kestiro found " + plural(s.OnChangedLines, "new finding", "new findings") +
			" on the lines this pull request changes.\n\n")
		b.WriteString("| Severity | Findings |\n| --- | --- |\n")
		for _, sev := range []core.Severity{core.SevCritical, core.SevHigh, core.SevMedium, core.SevLow, core.SevInfo} {
			if n := s.BySeverity[string(sev)]; n > 0 {
				fmt.Fprintf(&b, "| %s | %d |\n", findings.SeverityText(sev), n)
			}
		}
		b.WriteString("\n")
		if s.OverLimit > 0 {
			fmt.Fprintf(&b, "The %s are shown as inline comments. %s not shown, because one review shows at most %d comments. Run `kestiro scan` to see every finding.\n",
				plural(s.Commented, "most severe finding", "most severe findings"),
				plural(s.OverLimit, "more finding is", "more findings are"), max)
		} else {
			b.WriteString("Each one has an inline comment, most severe first.\n")
		}
	}
	var notes []string
	if s.OutsideChangedLines > 0 {
		notes = append(notes, plural(s.OutsideChangedLines, "finding is", "findings are")+
			" outside the changed lines, so "+map[bool]string{true: "it has", false: "they have"}[s.OutsideChangedLines == 1]+" no comment here.")
	}
	if s.InBaseline > 0 {
		notes = append(notes, plural(s.InBaseline, "finding was", "findings were")+" already in the baseline and "+
			map[bool]string{true: "is", false: "are"}[s.InBaseline == 1]+" left out.")
	}
	if len(notes) > 0 {
		b.WriteString("\n" + strings.Join(notes, " ") + "\n")
	}
	if s.OnChangedLines > 0 {
		b.WriteString("\n" + findings.LabelText(core.LabelLikely) + " means two signals agree. " +
			findings.LabelText(core.LabelLead) + " means one signal, so check it before acting. " +
			findings.LabelText(core.LabelVerified) + " means Kestiro reproduced it and attached a signed proof.\n")
	}
	return b.String()
}
