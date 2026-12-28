// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package lsp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/scan"
)

// farHit is a finding that a quick look at the file does not give, with the
// text of its line.
type farHit struct {
	scan.Hit
	line string
}

// job is one check of one document as it was when the check started.
type job struct {
	d         *document
	changes   int
	text      string
	version   *int64
	whole     bool
	root, rel string
	took      time.Duration
	far       []farHit
	near      []scan.Hit // what the quick look found
	looked    bool       // there was a quick look
	queued    time.Time  // when the look at the whole project began to wait
	held      int        // how often it was stopped for other documents
	broken    bool       // the packages in the file cannot be read now
}

// maxHeld is how often one look at the whole project is stopped so that
// other documents do not wait for their results.
const maxHeld = 3

// work checks one document after another until ctx ends. Quick looks go
// before looks at the whole project.
func (s *session) work(ctx context.Context) {
	for ctx.Err() == nil {
		s.mu.Lock()
		d, left := s.nextDue()
		if d != nil && left <= 0 {
			run, stop := context.WithCancel(ctx)
			root, rel := s.locate(d.uri, d.lang)
			j := &job{d: d, changes: d.changes, text: d.text, version: d.version, whole: d.whole, root: root, rel: rel, took: s.took[root], far: d.far}
			d.due, d.whole, d.stop, d.wide = time.Time{}, false, stop, j.whole
			s.mu.Unlock()
			s.check(run, j)
			s.ended(d, stop)
			continue
		}
		if j := s.nextRest(); j != nil {
			run, stop := context.WithCancel(ctx)
			j.d.rest, j.d.stop, j.d.wide = nil, stop, j.whole
			s.mu.Unlock()
			s.runRest(run, stop, j)
			s.ended(j.d, stop)
			continue
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-s.wake:
		case <-alarm(d, left):
		}
	}
}

// ended forgets a check that is over.
func (s *session) ended(d *document, stop context.CancelFunc) {
	stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	d.stop = nil
}

// alarm rings when d is due, and never without a document.
func alarm(d *document, left time.Duration) <-chan time.Time {
	if d == nil {
		return nil
	}
	return time.After(left)
}

// nextDue is the document to look at next and how long that is from now.
// The caller holds mu.
func (s *session) nextDue() (d *document, left time.Duration) {
	for _, x := range s.docs {
		if !x.due.IsZero() && (d == nil || x.due.Before(d.due)) {
			d = x
		}
	}
	if d != nil {
		left = time.Until(d.due)
	}
	return d, left
}

// nextRest is the look at the whole project that has waited longest. The
// caller holds mu.
func (s *session) nextRest() (j *job) {
	for _, x := range s.docs {
		if x.rest != nil && (j == nil || x.rest.queued.Before(j.queued)) {
			j = x.rest
		}
	}
	return j
}

// runRest looks at the whole project. When another document is due
// meanwhile, that one goes first and this look starts again later.
func (s *session) runRest(ctx context.Context, stop context.CancelFunc, j *job) {
	over := make(chan bool, 1)
	go func() { over <- s.checkWhole(ctx, j) }()
	for {
		s.mu.Lock()
		d, left := s.nextDue()
		s.mu.Unlock()
		if d != nil && left <= 0 && j.held < maxHeld {
			stop()
			if done := <-over; !done {
				j.held++
				s.wait(j)
			}
			return
		}
		if j.held >= maxHeld {
			d = nil
		}
		select {
		case <-over:
			return
		case <-s.wake:
		case <-alarm(d, left):
		}
	}
}

// wait queues the look at the whole project, unless the text changed.
func (s *session) wait(j *job) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current(j) {
		j.d.rest = j
	}
}

// check publishes what the scanner says about the text. In a project where
// following data through every file takes time, the findings of the file and
// what it imports come first.
func (s *session) check(ctx context.Context, j *job) {
	if j.root == "" || j.took > 0 && j.took <= fastEnough {
		s.checkWhole(ctx, j)
		return
	}
	near, ok := s.scan(ctx, j, true)
	if !ok {
		return
	}
	s.publish(j, withFar(near, j.far, j.text), nil, false)
	if j.took > s.tooSlow() && !j.whole {
		s.log("This project is large. The checks that follow a request through all of its files run when a file is opened or saved, not while you type.")
		return
	}
	j.near, j.looked, j.queued = near, true, time.Now()
	s.wait(j)
}

// checkWhole publishes what the scanner says with the whole project in view.
// It returns false when it was stopped before it knew.
func (s *session) checkWhole(ctx context.Context, j *job) bool {
	start := time.Now()
	hits, ok := s.scan(ctx, j, false)
	if !ok {
		return ctx.Err() == nil
	}
	s.mu.Lock()
	s.took[j.root] = max(time.Since(start), 1)
	s.mu.Unlock()
	var far []scan.Hit
	if j.looked {
		for _, h := range hits {
			if !slices.ContainsFunc(j.near, func(n scan.Hit) bool {
				return n.RuleID == h.RuleID && n.Line == h.Line && n.Title == h.Title && n.Severity == h.Severity
			}) {
				far = append(far, h)
			}
		}
	}
	s.publish(j, hits, withLines(far, j.text), true)
	return true
}

// withLines adds the text of its line to each finding.
func withLines(hits []scan.Hit, text string) []farHit {
	var out []farHit
	lines := strings.Split(text, "\n")
	for _, h := range hits {
		if h.Line >= 1 && h.Line <= len(lines) {
			out = append(out, farHit{h, lines[h.Line-1]})
		}
	}
	return out
}

// scan runs the scanner. It returns false when there is nothing to publish:
// the text changed meanwhile, or the check failed and the person was told.
func (s *session) scan(ctx context.Context, j *job, quick bool) ([]scan.Hit, bool) {
	o := scan.Options{Root: j.root, Offline: true, Open: &scan.OpenFile{Path: j.rel, Text: []byte(j.text), Quick: quick}}
	hits, res, err := func() ([]scan.Hit, *scan.Result, error) {
		if s.srv.Settings != nil {
			if err := s.srv.Settings(ctx, j.root, &o); err != nil {
				return nil, nil, err
			}
			o.Offline = true
		}
		res, err := scan.Run(ctx, o)
		if err != nil {
			return nil, nil, err
		}
		if len(res.Failed) > 0 {
			return nil, res, fmt.Errorf("the %s checks ended with an internal error", strings.Join(res.Failed, " and "))
		}
		if res.Partial {
			return nil, res, errors.New("the check was interrupted")
		}
		if s.srv.Decide == nil || j.root == "" || len(res.Hits) == 0 {
			return res.Hits, res, nil
		}
		hits, err := s.srv.Decide(ctx, j.root, j.text, res.Hits)
		return hits, res, err
	}()
	if ctx.Err() != nil {
		return nil, false
	}
	if res != nil {
		for _, n := range res.Notes {
			s.log(n)
		}
	}
	name := j.rel[strings.LastIndex(j.rel, "/")+1:]
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(j) {
		return nil, false
	}
	if err != nil {
		why := redact.String(err.Error())
		if j.d.problem = why; !s.told[why] {
			s.told[why] = true
			_ = s.notify("window/showMessage", map[string]any{"type": 2,
				"message": fmt.Sprintf("Kestiro could not check %s: %s. The findings you see are from the last check that worked, if there was one.", name, strings.TrimSuffix(why, "."))})
		}
		return nil, false
	}
	j.broken = j.d.shown && slices.ContainsFunc(res.Notes, func(n string) bool { return strings.HasPrefix(n, "Could not parse "+j.rel+": ") })
	if j.broken { // half-typed: what was found in its packages still stands
		hits = slices.DeleteFunc(slices.Clone(hits), isPackage)
		lines := strings.Split(j.text, "\n")
		for i := range j.d.packages {
			p := &j.d.packages[i]
			if at := lineNear(lines, *p); at > 0 {
				p.Line = at
			}
			p.Line = min(p.Line, len(lines))
			hits = append(hits, p.Hit)
		}
	}
	delete(s.told, j.d.problem)
	j.d.problem = ""
	if n := res.Unchecked; n > 0 && !j.d.asked {
		j.d.asked = true
		what := fmt.Sprintf("%d packages in %s were", n, name)
		if n == 1 {
			what = fmt.Sprintf("1 package in %s was", name)
		}
		_ = s.notify("window/showMessage", map[string]any{"type": 3,
			"message": what + " not checked for known flaws, because this computer has no data about them yet. The editor never goes online for this. Run kestiro scan once, then save the file."})
	}
	return hits, true
}

// current reports whether the document still has the text of the job.
// The caller holds mu.
func (s *session) current(j *job) bool {
	return !s.closed && s.docs[j.d.uri] == j.d && j.d.changes == j.changes
}

func (s *session) publish(j *job, hits []scan.Hit, far []farHit, whole bool) {
	diags := make([]map[string]any, 0, len(hits))
	for _, h := range hits {
		diags = append(diags, map[string]any{
			"range":    lineRange(j.text, h.Line),
			"severity": lspSeverity(h.Severity),
			"source":   "kestiro",
			"code":     h.RuleID,
			"message":  redact.String(h.Title),
		})
	}
	p := map[string]any{"uri": j.d.uri, "diagnostics": diags}
	if j.version != nil {
		p["version"] = *j.version
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current(j) {
		return
	}
	if whole {
		j.d.far = far
	}
	others := slices.ContainsFunc(hits, func(h scan.Hit) bool { return !isPackage(h) })
	if j.broken && !others && !j.d.others {
		return // the results on screen still stand
	}
	if !j.broken {
		j.d.packages = withLines(slices.DeleteFunc(slices.Clone(hits), func(h scan.Hit) bool { return !isPackage(h) }), j.text)
	}
	j.d.shown, j.d.others = true, others
	_ = s.notify("textDocument/publishDiagnostics", p)
}

// withFar adds the findings of the last check of the whole project whose
// line is still in the text, until the next one is done.
func withFar(near []scan.Hit, far []farHit, text string) []scan.Hit {
	if len(far) == 0 {
		return near
	}
	out := slices.Clone(near)
	lines := strings.Split(text, "\n")
	for _, f := range far {
		at := lineNear(lines, f)
		if at == 0 {
			continue
		}
		f.Line = at
		out = slices.DeleteFunc(out, func(h scan.Hit) bool { return h.RuleID == f.RuleID && h.Line == at })
		out = append(out, f.Hit)
	}
	return out
}

// lineNear is where the line of f is now: the same text, nearest to where it
// was. It is 0 when no line has that text.
func lineNear(lines []string, f farHit) int {
	at := 0
	for i, l := range lines {
		if l == f.line && (at == 0 || abs(i+1-f.Line) < abs(at-f.Line)) {
			at = i + 1
		}
	}
	return at
}

func isPackage(h scan.Hit) bool { return h.Kind == scan.KindDeps }

func abs(n int) int { return max(n, -n) }

// log writes a line to the editor's log, once.
func (s *session) log(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.told[text] || s.closed {
		return
	}
	s.told[text] = true
	_ = s.notify("window/logMessage", map[string]any{"type": 3, "message": redact.String(text)})
}

func lspSeverity(s core.Severity) int {
	switch s {
	case core.SevCritical, core.SevHigh:
		return 1
	case core.SevMedium:
		return 2
	case core.SevLow:
		return 3
	}
	return 4
}

// lineRange is where line n of the scanner is in the protocol: lines from 0,
// and positions in a line counted in UTF-16 units. The scanner ends lines at
// \n only, the protocol also at a single \r.
func lineRange(text string, n int) map[string]any {
	start, line := 0, 0
	for ; n > 1; n-- {
		i := strings.IndexByte(text[start:], '\n')
		if i < 0 {
			break
		}
		start += i + 1
	}
	for i := range start {
		if text[i] == '\n' || text[i] == '\r' && text[i+1] != '\n' {
			line++
		}
	}
	own := text[start:]
	if i := strings.IndexAny(own, "\r\n"); i >= 0 {
		own = own[:i]
	}
	full := strings.TrimRight(own, " \t")
	from := len(full) - len(strings.TrimLeft(full, " \t"))
	return map[string]any{
		"start": map[string]int{"line": line, "character": utf16Len(full[:from])},
		"end":   map[string]int{"line": line, "character": utf16Len(full)},
	}
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if n++; r > 0xFFFF {
			n++
		}
	}
	return n
}
