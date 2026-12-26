// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"
	"testing"
)

func TestPrefilterNeedles(t *testing.T) {
	cases := []struct {
		re   string
		want []string
	}{
		{`\bglpat-[A-Za-z0-9_\-]{20,}\b`, []string{"glpat-"}},
		{`\bos\.(?:system|popen)\s*\(`, []string{"system", "popen"}},
		{`\bfetch\s*\(|\baxios\s*\(`, []string{"fetch", "axios"}},
		{`\beval\s*\(|x`, nil},
		{`(?i)aws_?secret`, []string{"secret"}},
	}
	for _, c := range cases {
		pf := newPrefilter(regexp.MustCompile(c.re))
		var got []string
		if pf != nil {
			got = pf.needles
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.re, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: %v, want %v", c.re, got, c.want)
			}
		}
	}
	// Every provider and sink pattern must still find its own fixture (the
	// fixture tests cover this); here check that no prefilter rejects a
	// sample that the regular expression accepts.
	for _, p := range providerPatterns {
		idx := newTextIndex(p.sample)
		if p.re.MatchString(p.sample) && !idx.may(p.pf) {
			t.Errorf("%s: prefilter rejects its own sample", p.id)
		}
	}
}
