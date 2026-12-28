// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// UpgradeTo is the lowest version after the installed one that has none of
// the flaws, or "" when no fix is known. Each flaw is asked for the first
// version with its fix after a given one; it answers "" when that version does
// not have the flaw, or no fix for it is known. Asking again matters: the
// version with the fix of one flaw can have another one, in a release line
// with a fix of its own.
func UpgradeTo(installed string, newer func(a, b string) bool, flaws []func(version string) string) string {
	to := installed
	for range 50 {
		next := to
		for _, fix := range flaws {
			if f := fix(to); f != "" && newer(f, next) {
				next = f
			}
		}
		if next == to {
			break
		}
		to = next
	}
	if to == installed {
		return ""
	}
	return to
}

// FixForAll is UpgradeTo for the advisories of one package. A malicious
// package is removed and not upgraded, so those do not count.
func FixForAll(version string, as []Advisory) string {
	var flaws []func(string) string
	for _, a := range as {
		if a.Malicious {
			continue
		}
		flaws = append(flaws, func(v string) string {
			if v == version {
				return a.FixFor(version)
			}
			if a.Affects == nil {
				return ""
			}
			_, fix := a.Affects(v)
			return sameLine(version, fix)
		})
	}
	return UpgradeTo(version, Newer, flaws)
}

// AloneNote is said after the advice to upgrade to a version when the flaw it
// stands with was fixed earlier.
func AloneNote(own, to string) string {
	if own == "" || own == to {
		return ""
	}
	return fmt.Sprintf(" This flaw alone is fixed in %s, but that version still has other known flaws.", own)
}

var aloneRe = regexp.MustCompile(`This flaw alone is fixed in (\S+), but`)

// AloneFix reads the version back from the text of AloneNote.
func AloneFix(advice string) string {
	if m := aloneRe.FindStringSubmatch(advice); m != nil {
		return m[1]
	}
	return ""
}

// osvEvent is one border in a range of affected versions.
type osvEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

// affects says whether a version is in one of the ranges, and the first fixed
// version after it in that range.
func affects(ranges [][]osvEvent, version string) (hit bool, fix string) {
	at := func(e osvEvent) string { return e.Introduced + e.Fixed + e.LastAffected } // one of them is set
	for _, evs := range ranges {
		evs = slices.Clone(evs)
		slices.SortStableFunc(evs, func(a, b osvEvent) int { return compareVersions(at(a), at(b)) })
		in := false
		next := ""
		for _, e := range evs {
			switch c := compareVersions(version, at(e)); {
			case e.Introduced != "":
				in = in || c >= 0
			case e.Fixed != "" && c >= 0:
				in = false
			case e.Fixed != "" && next == "":
				next = e.Fixed
			case e.LastAffected != "" && c > 0:
				in = false
			}
		}
		if in {
			hit = true
			if next != "" && (fix == "" || compareVersions(next, fix) < 0) {
				fix = next
			}
		}
	}
	return hit, fix
}

// sameLine keeps the line of an installed version. Guava has two with the same
// numbers; advisories name only one.
func sameLine(installed, fix string) string {
	if strings.HasSuffix(installed, "-jre") && strings.HasSuffix(fix, "-android") {
		return strings.TrimSuffix(fix, "-android") + "-jre"
	}
	return fix
}

// OtherNames are the GHSA and CVE numbers of an advisory besides the one that
// names its finding. Another tool can report it under one of those.
func OtherNames(id string, all []string) []string {
	var out []string
	for _, n := range all {
		if n != id && (strings.HasPrefix(n, "GHSA-") || strings.HasPrefix(n, "CVE-")) {
			out = appendUnique(out, n)
		}
	}
	return out
}
