// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package offline

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/deps"
	"github.com/codefreex/kestiro/pkg/ti"
)

// oldAfter is when a person is told that the stored lists are getting old.
const oldAfter = 14 * 24 * time.Hour

// Source answers the scanner's advisory questions from this computer only.
// Next is what the scanner used before: its own cache of earlier answers.
type Source struct {
	DB   *DB
	Next deps.Source
}

// Lookup implements deps.Source. A package counts as checked when its whole
// ecosystem is stored here or when Next knew it; every other package is
// counted as not checked, even if a flaw happens to be known for it.
func (s *Source) Lookup(ctx context.Context, pkgs []deps.Package) (map[string][]deps.Advisory, deps.Stats, error) {
	var st deps.Stats
	cov, err := s.DB.Coverage(ctx)
	if err != nil {
		return nil, st, err
	}
	complete := map[string]Coverage{}
	for _, c := range cov {
		complete[c.Name] = c
	}
	out := map[string][]deps.Advisory{}
	seen, used, missing := map[string]bool{}, map[string]Coverage{}, map[string]bool{}
	notes := map[string]bool{}
	fromLists := 0
	for _, p := range pkgs {
		k := p.Key()
		if p.Version == "" || seen[k] {
			continue
		}
		seen[k] = true
		eco := ti.NormalizeEcosystem(string(p.Ecosystem))
		known, err := s.DB.TI.ForPackage(ctx, eco, p.Name)
		if err != nil {
			return nil, st, err
		}
		var found []deps.Advisory
		for _, a := range known {
			if !a.Withdrawn.IsZero() {
				continue
			}
			if hit, fix := a.Affects(eco, p.Name, p.Version); hit {
				d := convert(a, fix)
				d.Affects = func(v string) (bool, string) { return a.Affects(eco, p.Name, v) }
				found = append(found, d)
			}
		}
		checked := false
		if c, ok := complete[eco]; ok {
			checked, used[eco] = true, c
			fromLists++
		}
		if s.Next != nil {
			adv, nst, err := s.Next.Lookup(ctx, []deps.Package{p})
			if err != nil {
				return nil, st, err
			}
			if nst.Unchecked == 0 && nst.Checked > 0 {
				checked = true
				for _, a := range adv[k] {
					found = addNew(found, a)
				}
				for _, n := range nst.Notes {
					notes[n] = true
				}
			}
		}
		if checked {
			st.Checked++
			st.FromCache++
		} else {
			st.Unchecked++
			missing[eco] = true
		}
		if len(found) > 0 {
			sort.Slice(found, func(i, j int) bool { return found[i].ID < found[j].ID })
			out[k] = found
		}
	}
	for n := range notes {
		st.Notes = append(st.Notes, n)
	}
	sort.Strings(st.Notes)
	if fromLists > 0 {
		oldest, names := time.Time{}, []string{}
		for n, c := range used {
			names = append(names, n)
			if oldest.IsZero() || c.AsOf.Before(oldest) {
				oldest = c.AsOf
			}
		}
		sort.Strings(names)
		st.Notes = append(st.Notes, fmt.Sprintf("Offline: %d packages were checked against the advisory lists stored on this computer (%s, as of %s).", fromLists, strings.Join(names, ", "), oldest.Format("2 January 2006")))
		if age := s.DB.Now().Sub(oldest); age > oldAfter {
			st.Notes = append(st.Notes, fmt.Sprintf("These lists are %d days old, so newer flaws are not known here. Import a new bundle: kestiro coverage intel import FOLDER", int(age/(24*time.Hour))))
		}
	}
	if st.Unchecked > 0 {
		names := []string{}
		for n := range missing {
			names = append(names, n)
		}
		sort.Strings(names)
		st.Notes = append(st.Notes, fmt.Sprintf("Offline: %d packages were NOT checked for known flaws, because this computer has no complete advisory list for %s. On a computer with internet access: kestiro coverage intel sync --ecosystems %s, then export a bundle and import it here.",
			st.Unchecked, strings.Join(names, ", "), strings.Join(names, ",")))
	}
	return out, st, nil
}

// addNew adds an advisory unless one with the same identifier is there.
func addNew(list []deps.Advisory, a deps.Advisory) []deps.Advisory {
	ids := map[string]bool{a.ID: true}
	for _, x := range a.Aliases {
		ids[x] = true
	}
	for _, h := range list {
		for _, x := range append([]string{h.ID}, h.Aliases...) {
			if ids[x] {
				return list
			}
		}
	}
	return append(list, a)
}

func convert(a ti.Advisory, fix string) deps.Advisory {
	d := deps.Advisory{ID: a.ID, Aliases: a.Aliases, Summary: strings.TrimSpace(a.Summary), Details: strings.TrimSpace(a.Details),
		Severity: a.SeverityOf(), CVSS: a.CVSSVector, Score: a.CVSSScore, CWEs: a.CWEs, Modified: a.Modified}
	for _, id := range a.IDs() {
		if strings.HasPrefix(id, "MAL-") {
			d.Malicious = true
		}
	}
	low := strings.ToLower(d.Summary)
	if strings.HasPrefix(low, "malicious code in ") || strings.HasPrefix(low, "malware in ") || strings.HasPrefix(low, "malicious package ") {
		d.Malicious = true
	}
	if a.KEV != nil || d.Malicious {
		d.Severity = core.SevCritical
	}
	if d.Severity == "" {
		d.Severity = core.SevMedium
	}
	if fix != "" {
		d.Fixed = []string{fix}
	}
	d.References = a.References
	if len(d.References) > 6 {
		d.References = d.References[:6]
	}
	if len(d.References) == 0 {
		d.References = []string{"https://osv.dev/vulnerability/" + a.ID}
	}
	return d
}
