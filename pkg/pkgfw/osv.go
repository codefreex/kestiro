// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// OSV is an advisory in the Open Source Vulnerabilities format
// (https://ossf.github.io/osv-schema/). Malicious-package reports use IDs
// starting with MAL-.
type OSV struct {
	ID               string         `json:"id"`
	Modified         string         `json:"modified,omitempty"`
	Published        string         `json:"published,omitempty"`
	Withdrawn        string         `json:"withdrawn,omitempty"`
	Aliases          []string       `json:"aliases,omitempty"`
	Summary          string         `json:"summary,omitempty"`
	Details          string         `json:"details,omitempty"`
	Severity         []OSVSeverity  `json:"severity,omitempty"`
	Affected         []OSVAffected  `json:"affected"`
	References       []OSVReference `json:"references,omitempty"`
	DatabaseSpecific map[string]any `json:"database_specific,omitempty"`
}

// OSVSeverity is a scored severity (for example a CVSS vector).
type OSVSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// OSVReference is a link.
type OSVReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// OSVAffected lists the affected versions of one package.
type OSVAffected struct {
	Package          OSVPackage     `json:"package"`
	Ranges           []OSVRange     `json:"ranges,omitempty"`
	Versions         []string       `json:"versions,omitempty"`
	DatabaseSpecific map[string]any `json:"database_specific,omitempty"`
}

// OSVPackage names a package.
type OSVPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	PURL      string `json:"purl,omitempty"`
}

// OSVRange is a version range made of events.
type OSVRange struct {
	Type   string     `json:"type"`
	Events []OSVEvent `json:"events"`
}

// OSVEvent is one boundary in a range.
type OSVEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Malicious reports whether the advisory is a malicious-package report.
func (o *OSV) Malicious() bool {
	if strings.HasPrefix(o.ID, "MAL-") || strings.HasPrefix(o.ID, "BUILTIN-MAL-") {
		return true
	}
	for _, a := range o.Aliases {
		if strings.HasPrefix(a, "MAL-") {
			return true
		}
	}
	return false
}

// DisplayID prefers a GHSA or CVE id for vulnerabilities (the id findings
// use as their rule), and the MAL id for malicious packages.
func (o *OSV) DisplayID() string {
	if o.Malicious() {
		if strings.HasPrefix(o.ID, "MAL-") {
			return o.ID
		}
		for _, a := range o.Aliases {
			if strings.HasPrefix(a, "MAL-") {
				return a
			}
		}
		return o.ID
	}
	for _, pre := range []string{"GHSA-", "CVE-"} {
		if strings.HasPrefix(o.ID, pre) {
			return o.ID
		}
		for _, a := range o.Aliases {
			if strings.HasPrefix(a, pre) {
				return a
			}
		}
	}
	return o.ID
}

// AdvisoryLabel is how an advisory ID is shown to people: entries of the
// built-in list are named as such rather than by their internal ID.
func AdvisoryLabel(id string) string {
	if strings.HasPrefix(id, "BUILTIN-") {
		return "Kestiro built-in list"
	}
	return id
}

// URL is the best link for the advisory.
func (o *OSV) URL() string {
	for _, r := range o.References {
		if r.Type == "ADVISORY" {
			return r.URL
		}
	}
	if strings.HasPrefix(o.ID, "BUILTIN-") {
		if len(o.References) > 0 {
			return o.References[0].URL
		}
		return ""
	}
	return "https://osv.dev/vulnerability/" + o.ID
}

func (a *OSVAffected) matchesVersion(eco, v string) bool {
	for _, x := range a.Versions {
		if SameVersion(eco, x, v) {
			return true
		}
	}
	for _, r := range a.Ranges {
		if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
			continue
		}
		if rangeAffects(eco, r.Events, v) {
			return true
		}
	}
	return false
}

func eventVersion(e OSVEvent) string {
	switch {
	case e.Introduced != "":
		return e.Introduced
	case e.Fixed != "":
		return e.Fixed
	case e.LastAffected != "":
		return e.LastAffected
	}
	return e.Limit
}

func rangeAffects(eco string, events []OSVEvent, v string) bool {
	evs := append([]OSVEvent(nil), events...)
	sort.SliceStable(evs, func(i, j int) bool {
		a, b := eventVersion(evs[i]), eventVersion(evs[j])
		if a == "0" {
			return b != "0"
		}
		if b == "0" {
			return false
		}
		c, ok := Compare(eco, a, b)
		return ok && c < 0
	})
	affected := false
	for _, e := range evs {
		switch {
		case e.Introduced != "":
			if e.Introduced == "0" {
				affected = true
			} else if c, ok := Compare(eco, v, e.Introduced); ok && c >= 0 {
				affected = true
			}
		case e.Fixed != "":
			if c, ok := Compare(eco, v, e.Fixed); ok && c >= 0 {
				affected = false
			}
		case e.LastAffected != "":
			if c, ok := Compare(eco, v, e.LastAffected); ok && c > 0 {
				affected = false
			}
		case e.Limit != "":
			if c, ok := Compare(eco, v, e.Limit); ok && c >= 0 {
				affected = false
			}
		}
	}
	return affected
}

// coversAll reports whether every version of the package is affected.
func (o *OSV) coversAll(eco, name string) bool {
	n := NormalizeName(eco, name)
	for _, a := range o.Affected {
		if canonicalEco(a.Package.Ecosystem) != eco || NormalizeName(eco, a.Package.Name) != n {
			continue
		}
		if len(a.Versions) == 0 && len(a.Ranges) == 0 {
			return true
		}
		for _, r := range a.Ranges {
			open := false
			bounded := false
			for _, e := range r.Events {
				if e.Introduced == "0" {
					open = true
				}
				if e.Fixed != "" || e.LastAffected != "" || e.Limit != "" {
					bounded = true
				}
			}
			if open && !bounded {
				return true
			}
		}
	}
	return false
}

// FixedVersions lists the versions that fix the advisory for a package.
func (o *OSV) FixedVersions(eco, name string) []string {
	var out []string
	n := NormalizeName(eco, name)
	for _, a := range o.Affected {
		if canonicalEco(a.Package.Ecosystem) != canonicalEco(eco) || NormalizeName(eco, a.Package.Name) != n {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					out = append(out, e.Fixed)
				}
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Database

// DB is an in-memory index of advisories by ecosystem and package name.
type DB struct {
	mu     sync.RWMutex
	byName map[string][]*OSV // key eco|normalized name
	ids    map[string]bool
	count  int
}

// NewDB returns an empty database.
func NewDB() *DB { return &DB{byName: map[string][]*OSV{}, ids: map[string]bool{}} }

// Add indexes one advisory (withdrawn ones are skipped; duplicates ignored).
func (d *DB) Add(o *OSV) {
	if o.Withdrawn != "" || o.ID == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ids[o.ID] {
		return
	}
	d.ids[o.ID] = true
	d.count++
	seen := map[string]bool{}
	for _, a := range o.Affected {
		eco := canonicalEco(a.Package.Ecosystem)
		if eco == "" {
			continue
		}
		key := eco + "|" + NormalizeName(eco, a.Package.Name)
		if !seen[key] {
			seen[key] = true
			d.byName[key] = append(d.byName[key], o)
		}
	}
}

func canonicalEco(e string) string {
	switch strings.ToLower(e) {
	case "npm":
		return NPM
	case "pypi":
		return PyPI
	case "go":
		return Go
	case "maven":
		return Maven
	case "crates.io":
		return Crates
	case "packagist":
		return Packagist
	}
	return ""
}

// Len is the number of advisories.
func (d *DB) Len() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.count
}

// Lookup returns the advisories affecting a package version. With version
// "", every advisory naming the package is returned.
func (d *DB) Lookup(eco, name, version string) []*OSV {
	eco = canonicalEco(eco)
	key := eco + "|" + NormalizeName(eco, name)
	d.mu.RLock()
	list := d.byName[key]
	d.mu.RUnlock()
	var out []*OSV
	for _, o := range list {
		for i := range o.Affected {
			a := &o.Affected[i]
			if canonicalEco(a.Package.Ecosystem) != eco || NormalizeName(eco, a.Package.Name) != NormalizeName(eco, name) {
				continue
			}
			if version == "" || a.matchesVersion(eco, version) || len(a.Versions) == 0 && len(a.Ranges) == 0 {
				out = append(out, o)
				break
			}
		}
	}
	return out
}

// Malicious returns the malicious-package reports for a version.
func (d *DB) Malicious(eco, name, version string) []*OSV {
	var out []*OSV
	for _, o := range d.Lookup(eco, name, version) {
		if o.Malicious() {
			out = append(out, o)
		}
	}
	return out
}

// Vulnerabilities returns the non-malicious advisories for a version.
func (d *DB) Vulnerabilities(eco, name, version string) []*OSV {
	var out []*OSV
	for _, o := range d.Lookup(eco, name, version) {
		if !o.Malicious() {
			out = append(out, o)
		}
	}
	return out
}

// ParseOSV reads one advisory, or an array of them.
func ParseOSV(b []byte) ([]*OSV, error) {
	t := strings.TrimSpace(string(b))
	if strings.HasPrefix(t, "[") {
		var list []*OSV
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var o OSV
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, err
	}
	return []*OSV{&o}, nil
}

// LoadPath adds advisories from a file or folder: OSV JSON files (one
// advisory or an array), JSON Lines files (.jsonl, one per line) and OSV
// zip exports (all.zip). Folders are walked. It returns how many were read.
func (d *DB) LoadPath(p string) (int, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return 0, fmt.Errorf("read advisory list %s: %w", p, err)
	}
	if !fi.IsDir() {
		return d.loadFile(p)
	}
	total := 0
	err = filepath.WalkDir(p, func(path string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if de.IsDir() {
			if n := de.Name(); n == ".git" || n == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".json", ".jsonl", ".zip":
			n, err := d.loadFile(path)
			if err != nil {
				return err
			}
			total += n
		}
		return nil
	})
	return total, err
}

func (d *DB) loadFile(p string) (int, error) {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".zip":
		return d.loadZip(p)
	case ".jsonl":
		f, err := os.Open(p)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		return d.loadLines(f, p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	list, err := ParseOSV(b)
	if err != nil {
		return 0, fmt.Errorf("%s is not an OSV advisory: %w", p, err)
	}
	for _, o := range list {
		d.Add(o)
	}
	return len(list), nil
}

func (d *DB) loadLines(r io.Reader, name string) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var o OSV
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			return n, fmt.Errorf("%s line %d is not an OSV advisory: %w", name, n+1, err)
		}
		d.Add(&o)
		n++
	}
	return n, sc.Err()
}

func (d *DB) loadZip(p string) (int, error) {
	zr, err := zip.OpenReader(p)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", p, err)
	}
	defer zr.Close()
	n := 0
	for _, f := range zr.File {
		if !strings.HasSuffix(strings.ToLower(f.Name), ".json") || f.UncompressedSize64 > 16<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return n, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, 16<<20))
		rc.Close()
		if err != nil {
			return n, err
		}
		list, err := ParseOSV(b)
		if err != nil {
			continue // one bad entry does not spoil the export
		}
		for _, o := range list {
			d.Add(o)
		}
		n += len(list)
	}
	return n, nil
}

// ErrNoAdvisories is returned when no advisory list has been downloaded.
var ErrNoAdvisories = errors.New("no advisory list is downloaded yet; run kestiro packages update (only the built-in list of known malicious packages is in use)")
