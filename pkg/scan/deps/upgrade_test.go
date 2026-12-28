// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"encoding/json"
	"testing"
)

const (
	log4Shell    = `{"id":"GHSA-jfh8-c2jp-5v3q","affected":[{"package":{"ecosystem":"Maven","name":"l"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},{"fixed":"2.15.0"}]}]},{"package":{"ecosystem":"Maven","name":"l"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0-beta9"},{"fixed":"2.3.1"},{"introduced":"2.4"},{"fixed":"2.12.2"}]}]}]}`
	log4jSecond  = `{"id":"GHSA-7rjr-3q55-vv33","affected":[{"package":{"ecosystem":"Maven","name":"l"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},{"fixed":"2.16.0"}]}]},{"package":{"ecosystem":"Maven","name":"l"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0-beta9"},{"fixed":"2.12.2"}]}]}]}`
	twoLines     = `{"id":"GHSA-a","affected":[{"package":{"ecosystem":"Maven","name":"l"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"1.2.3"},{"introduced":"2.0.0"},{"fixed":"2.0.1"}]}]}]}`
	onlyInNext   = `{"id":"GHSA-b","affected":[{"package":{"ecosystem":"Maven","name":"l"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`
	fixedInBoth  = `{"id":"GHSA-c","affected":[{"package":{"ecosystem":"Maven","name":"l"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.1"},{"introduced":"3.0.0"},{"fixed":"3.0.5"}]}]}]}`
	neverFixed   = `{"id":"GHSA-d","affected":[{"package":{"ecosystem":"Maven","name":"l"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	lastAffected = `{"id":"GHSA-e","affected":[{"package":{"ecosystem":"Maven","name":"l"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"1.9.0"}]}]}]}`
)

// TestREQ_DET005_FixForAll: the version has the fixes of every advisory, and
// no lower one has them all.
func TestREQ_DET005_FixForAll(t *testing.T) {
	for _, c := range []struct {
		name, installed, want string
		records               []string
	}{
		{"log4j", "2.14.1", "2.16.0", []string{log4Shell, log4jSecond}},
		{"log4j the other way round", "2.14.1", "2.16.0", []string{log4jSecond, log4Shell}},
		{"log4j in the old line", "2.12.1", "2.12.2", []string{log4Shell, log4jSecond}},
		{"log4j in the oldest line", "2.3.0", "2.12.2", []string{log4Shell, log4jSecond}},
		{"one alone", "2.14.1", "2.15.0", []string{log4Shell}},
		{"the first version of the next line has a flaw", "1.1.0", "2.0.1", []string{twoLines, onlyInNext}},
		{"a later line is not needed", "1.1.0", "1.2.3", []string{twoLines, fixedInBoth}},
		{"one without a fix", "1.1.0", "1.2.3", []string{twoLines, neverFixed}},
		{"no fix at all", "1.1.0", "", []string{neverFixed, lastAffected}},
	} {
		p := Package{Ecosystem: Maven, Name: "l", Version: c.installed}
		var as []Advisory
		for _, r := range c.records {
			v := &osvVuln{}
			if err := json.Unmarshal([]byte(r), v); err != nil {
				t.Fatal(err)
			}
			as = append(as, v.advisory(p))
		}
		if got := FixForAll(c.installed, as); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestREQ_DET005_FixForAllWithGitHubRanges: the same from GitHub's records,
// which name one range at a time.
func TestREQ_DET005_FixForAllWithGitHubRanges(t *testing.T) {
	p := Package{Ecosystem: NPM, Name: "l", Version: "1.1.0"}
	var as []Advisory
	for _, r := range []string{
		`{"ghsa_id":"GHSA-a","vulnerabilities":[{"package":{"ecosystem":"npm","name":"l"},"vulnerable_version_range":">= 1.0.0, < 1.2.3","first_patched_version":"1.2.3"},{"package":{"ecosystem":"npm","name":"l"},"vulnerable_version_range":">= 2.0.0, < 2.0.1","first_patched_version":"2.0.1"}]}`,
		`{"ghsa_id":"GHSA-b","vulnerabilities":[{"package":{"ecosystem":"npm","name":"l"},"vulnerable_version_range":"< 2.0.0","first_patched_version":"2.0.0"}]}`,
	} {
		v := &ghAdvisory{}
		if err := json.Unmarshal([]byte(r), v); err != nil {
			t.Fatal(err)
		}
		a, ok := v.advisory(p)
		if !ok {
			t.Fatal(r)
		}
		as = append(as, a)
	}
	if got := FixForAll("1.1.0", as); got != "2.0.1" {
		t.Errorf("%q", got)
	}
}

func TestREQ_DET005_FixForAllKeepsGuavasLine(t *testing.T) {
	as := []Advisory{{Fixed: []string{"30.0-android"}}, {Fixed: []string{"32.0.0-android"}}, {Malicious: true, Fixed: []string{"99.0"}}}
	if got := FixForAll("29.0-jre", as); got != "32.0.0-jre" {
		t.Error(got)
	}
}

func TestREQ_DET005_AloneNoteReadsBack(t *testing.T) {
	if AloneNote("2.16.0", "2.16.0") != "" || AloneNote("", "2.16.0") != "" || AloneFix("Upgrade l to 2.16.0 or later.") != "" {
		t.Error("a note where there is nothing to say")
	}
	if got := AloneFix("Upgrade l to 2.16.0 or later in pom.xml." + AloneNote("2.15.0", "2.16.0")); got != "2.15.0" {
		t.Error(got)
	}
}
