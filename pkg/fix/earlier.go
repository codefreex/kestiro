// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"errors"
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/router"
)

const (
	maxEarlierDiff = 3000
	maxEarlierLog  = 1500
)

// earlier describes the candidates so far for the next one: what each changed
// and, when it was not accepted, why. Without the reason a model makes the
// same mistake again.
func earlier(cs []*Candidate) []string {
	var out []string
	for _, c := range cs {
		if c.Summary == "" {
			continue // there was no usable answer
		}
		s := c.Summary
		if c.Discarded != "" {
			s += "\nNot accepted: " + c.Discarded
			if d := strings.TrimSpace(c.Diff); d != "" {
				s += "\nIt was:\n" + clipText(redact.String(d), maxEarlierDiff)
			}
			if o := c.Review.objections(); o != "" {
				s += "\nThe tests passed. A second model read the change and said:" + o
			} else if l := strings.TrimSpace(redact.String(c.TestLog)); l != "" {
				s += "\nThe end of the output:\n" + endOf(l, maxEarlierLog)
			}
		}
		out = append(out, s)
	}
	return out
}

func earlierText(previous []string) string {
	var b strings.Builder
	b.WriteString(" The earlier candidates were:\n")
	for i, p := range previous {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, strings.ReplaceAll(p, "\n", "\n     "))
	}
	b.WriteString(`Do not send one of these again. When one was not accepted because something was missing or wrong in it, write it in full with that put right. When a reviewer objected, answer every objection in the code.
Otherwise take a different approach. Look at every line that uses what you change, also the lines after it, and change them in the same edit when they need it.
`)
	return b.String()
}

// endOf keeps the last whole lines of s, where test programs say what failed.
func endOf(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return "(cut) ...\n" + strings.ToValidUTF8(s, "")
}

// stillReported is what a person reads when nothing shows that the flaw is
// gone and the check that found it still reports the place.
const stillReported = "Kestiro's own check still reports this place after the change, and no test shows that the flaw is gone. Look at it closely."

// pointless says why testing a candidate would say nothing about the flaw: it
// changes nothing, so the project's tests pass as they did before, or it is a
// patch again that was refused already.
func pointless(diff string, c *Candidate, all []*Candidate) string {
	if strings.TrimSpace(diff) == "" {
		return "the patch changes nothing"
	}
	for _, p := range all {
		if p != c && p.N < c.N && p.Discarded != "" && p.Diff == c.Diff {
			return fmt.Sprintf("the same patch as candidate %d, which was not accepted: %s", p.N, p.Discarded)
		}
	}
	return ""
}

// onlyThisAnswer reports whether a model was reached but gave no usable answer
// this time: it never came to an end, or could not be read. Small models do
// that now and then. The next try can be fine, so only this one is lost. A
// provider that cannot be reached, a missing key and a spent budget are not
// like that.
func onlyThisAnswer(err error) bool {
	var fe *router.FailedError
	if !errors.As(err, &fe) || len(fe.Errors) == 0 {
		return false
	}
	for _, x := range fe.Errors {
		re, ok := router.AsError(x)
		if !ok || re.Kind != router.KindCutOff && re.Kind != router.KindBadResponse && re.Kind != router.KindTimeout {
			return false
		}
	}
	return true
}
