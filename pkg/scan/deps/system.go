// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Distro is the Linux distribution of an image or an unpacked root folder.
type Distro struct {
	ID      string // as in os-release: debian, ubuntu, alpine, rhel, amzn, sles
	Version string
	Name    string // for people, e.g. "Debian 12"
	// Ecosystems are the advisory lists that cover it. The first one also
	// names the packages.
	Ecosystems []Ecosystem
	// BySource says that the lists name source packages.
	BySource bool
	// Ended is the day the free security updates ended, or zero.
	Ended time.Time
}

// Line is the name of the release line, without the minor version: images
// of these systems move on inside it.
func (d Distro) Line() string {
	switch d.ID {
	case "rhel", "centos", "rocky", "almalinux":
		name, _, _ := strings.Cut(d.Name, ".")
		return name
	}
	return d.Name
}

// SystemSet is what a package manager has installed below one folder.
type SystemSet struct {
	Root     string // "." or a folder such as rootfs
	Distro   Distro
	Packages []Package
	// Covered is false when no advisory list covers the distribution.
	Covered bool
}

var systemDBs = []string{
	"var/lib/dpkg/status", "lib/apk/db/installed", "usr/lib/apk/db/installed",
	"var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite",
	"var/lib/rpm/Packages.db", "usr/lib/sysimage/rpm/Packages.db",
	"var/lib/rpm/Packages", "usr/lib/sysimage/rpm/Packages", "usr/share/rpm/rpmdb.sqlite",
}

const dpkgParts = "var/lib/dpkg/status.d" // images without a package manager

// HasSystemPackages says whether a folder holds the packages of a Linux
// system.
func HasSystemPackages(fsys fs.FS) bool {
	fsys = newInside(fsys)
	for _, root := range systemRoots {
		for _, db := range append([]string{dpkgParts}, systemDBs...) {
			if _, err := fs.Stat(fsys, path.Join(root, db)); err == nil {
				return true
			}
		}
	}
	return false
}

var systemRoots = []string{".", "rootfs"}

// SystemPackages lists the system packages of an image or root folder.
func SystemPackages(fsys fs.FS) ([]SystemSet, []string) {
	fsys = newInside(fsys)
	var sets []SystemSet
	var notes []string
	for _, root := range systemRoots {
		var found []sysPackage
		for _, db := range systemDBs {
			file := path.Join(root, db)
			if fi, err := fs.Stat(fsys, file); err != nil || fi.IsDir() || fi.Size() == 0 {
				continue
			}
			var got []sysPackage
			var err error
			switch {
			case strings.HasSuffix(db, "dpkg/status"):
				got, err = readStanzas(fsys, file, file, dpkgPackage)
			case strings.HasSuffix(db, "installed"):
				got, err = readStanzas(fsys, file, file, apkPackage)
			default:
				var ps []rpmPackage
				if ps, err = readRPM(fsys, file); err == nil {
					for _, p := range ps {
						got = append(got, fromRPM(p, file))
					}
				}
			}
			if err != nil {
				notes = append(notes, fmt.Sprintf("The system packages in %s could not be read: %v.", file, err))
				continue
			}
			if len(got) > 0 {
				found = got
				break
			}
		}
		if ents, err := fs.ReadDir(fsys, path.Join(root, dpkgParts)); err == nil {
			for _, e := range ents {
				if !e.IsDir() && !strings.HasSuffix(e.Name(), ".md5sums") && len(found) < 20000 {
					got, _ := readStanzas(fsys, path.Join(root, dpkgParts, e.Name()), path.Join(root, dpkgParts, e.Name()), dpkgPackage)
					found = append(found, got...)
				}
			}
		}
		if len(found) == 0 {
			continue
		}
		d, ok := readDistro(fsys, root, found)
		set := SystemSet{Root: root, Distro: d, Covered: ok}
		set.Packages = group(d, found)
		sets = append(sets, set)
	}
	return sets, notes
}

// sysPackage is one installed package.
type sysPackage struct {
	name, version, source, sourceVersion, arch, license, file string
	line                                                      int
}

// group turns installed packages into the ones the advisory lists name.
// Several installed packages can come from one source package.
func group(d Distro, found []sysPackage) []Package {
	eco := Ecosystem(d.Name)
	if len(d.Ecosystems) > 0 {
		eco = d.Ecosystems[0]
	}
	at := map[string]int{}
	var out []Package
	for _, s := range found {
		name, ver := s.name, s.version
		if d.BySource {
			name, ver = s.source, s.sourceVersion
		}
		p := Package{Ecosystem: eco, Name: name, Version: ver, File: s.file, Line: s.line, License: s.license, Direct: true, Arch: s.arch}
		if !d.BySource {
			p.Sources = []string{s.source}
		}
		i, ok := at[p.Key()]
		if !ok {
			i = len(out)
			at[p.Key()] = i
			out = append(out, p)
		}
		out[i].Installed = appendUnique(out[i].Installed, s.name)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// readStanzas reads the text databases of dpkg and apk: blocks of "Key:
// value" lines with an empty line between them.
func readStanzas(fsys fs.FS, name, rel string, make func(map[string]string) (sysPackage, bool)) ([]sysPackage, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 4<<20)
	var out []sysPackage
	cur, start, line := map[string]string{}, 0, 0
	end := func() {
		if p, ok := make(cur); ok {
			p.file, p.line = rel, start
			out = append(out, p)
		}
		cur, start = map[string]string{}, 0
	}
	for sc.Scan() {
		line++
		l := strings.TrimRight(sc.Text(), "\r")
		if l == "" {
			end()
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			continue
		}
		if k, v, ok := strings.Cut(l, ":"); ok {
			if start == 0 || k == "Package" || k == "P" {
				start = line
			}
			if _, had := cur[k]; !had {
				cur[k] = strings.TrimSpace(v)
			}
		}
	}
	end()
	return out, sc.Err()
}

func dpkgPackage(m map[string]string) (sysPackage, bool) {
	p := sysPackage{name: m["Package"], version: m["Version"], arch: m["Architecture"]}
	if p.name == "" || p.version == "" {
		return p, false
	}
	if st := m["Status"]; st != "" && !strings.HasSuffix(st, " installed") {
		return p, false // removed, only its settings are left
	}
	p.source, p.sourceVersion = p.name, p.version
	if s := m["Source"]; s != "" {
		name, v, _ := strings.Cut(s, " (")
		p.source = strings.TrimSpace(name)
		if v = strings.TrimSuffix(v, ")"); v != "" {
			p.sourceVersion = v
		}
	}
	return p, true
}

func apkPackage(m map[string]string) (sysPackage, bool) {
	p := sysPackage{name: m["P"], version: m["V"], arch: m["A"], license: m["L"], source: m["o"]}
	if p.source == "" {
		p.source = p.name
	}
	p.sourceVersion = p.version
	return p, p.name != "" && p.version != ""
}

func fromRPM(r rpmPackage, file string) sysPackage {
	p := sysPackage{name: r.Name, version: r.evr(), arch: r.Arch, license: r.License, file: file, line: 1, source: r.Name, sourceVersion: r.evr()}
	// openssl-3.0.7-27.el9.src.rpm
	if s, ok := strings.CutSuffix(r.Source, ".src.rpm"); ok {
		if i := strings.LastIndexByte(s, '-'); i > 0 {
			if j := strings.LastIndexByte(s[:i], '-'); j > 0 {
				p.source, p.sourceVersion = s[:j], s[j+1:]
				if r.Epoch > 0 {
					p.sourceVersion = fmt.Sprintf("%d:%s", r.Epoch, p.sourceVersion)
				}
			}
		}
	}
	return p
}

// readDistro tells the distribution from os-release, or from the packages.
func readDistro(fsys fs.FS, root string, found []sysPackage) (Distro, bool) {
	rel := map[string]string{}
	for _, f := range []string{"etc/os-release", "usr/lib/os-release"} {
		b, err := fs.ReadFile(fsys, path.Join(root, f))
		if err != nil || len(b) > 64<<10 {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok && rel[k] == "" {
				rel[k] = strings.Trim(v, `"'`)
			}
		}
	}
	if rel["ID"] == "" {
		for _, p := range found {
			switch {
			case p.name == "alpine-release" || p.name == "alpine-baselayout" && rel["ID"] == "" && p.source == "alpine-release":
				rel["ID"], rel["VERSION_ID"] = "alpine", strings.SplitN(p.version, "-", 2)[0]
			case p.name == "base-files" && debianBase.MatchString(p.version):
				rel["ID"], rel["VERSION_ID"] = "debian", debianBase.FindStringSubmatch(p.version)[1]
			}
		}
	}
	return distroOf(rel)
}

var debianBase = regexp.MustCompile(`^(\d+)(?:\.\d+)?(?:\+deb\d+u\d+)?$`)

func major(v string) string { m, _, _ := strings.Cut(v, "."); return m }

// distroOf picks the advisory lists for a distribution.
func distroOf(rel map[string]string) (Distro, bool) {
	id, ver := strings.ToLower(rel["ID"]), rel["VERSION_ID"]
	d := Distro{ID: id, Version: ver, Name: strings.TrimSpace(rel["NAME"] + " " + ver)}
	if d.Name == "" {
		d.Name = "an unknown system"
	}
	eco := func(names ...string) {
		for _, n := range names {
			d.Ecosystems = append(d.Ecosystems, Ecosystem(n))
		}
	}
	key := id + " " + major(ver)
	switch id {
	case "debian":
		d.Name, d.BySource = "Debian "+major(ver), true
		if ver == "" {
			d.Name = "Debian (testing)"
			return d, false
		}
		eco("Debian:" + major(ver))
	case "ubuntu":
		d.Name, d.BySource, key = "Ubuntu "+ver, true, id+" "+ver
		if strings.Contains(rel["VERSION"], "LTS") || strings.HasSuffix(ver, ".04") && len(ver) == 5 && (ver[1]-'0')%2 == 0 {
			eco("Ubuntu:" + ver + ":LTS")
		} else {
			eco("Ubuntu:" + ver)
		}
	case "alpine":
		p := strings.SplitN(ver, ".", 3)
		if len(p) < 2 {
			return d, false
		}
		v := p[0] + "." + strings.SplitN(p[1], "_", 2)[0]
		d.Name, d.BySource, key = "Alpine "+v, true, id+" "+v
		eco("Alpine:v" + v)
	case "wolfi":
		d.Name, d.BySource = "Wolfi", true
		eco("Wolfi")
	case "chainguard":
		d.Name, d.BySource = "Chainguard OS", true
		eco("Chainguard")
	case "rhel", "centos":
		m := major(ver)
		d.Name = "RHEL " + ver
		if id == "centos" {
			d.Name = "CentOS " + ver
		}
		n, _ := strconv.Atoi(m)
		switch {
		case n >= 10: // one list for each minor version; fixes come with the next one
			for i := 0; i <= 10; i++ {
				eco(fmt.Sprintf("Red Hat:enterprise_linux:%s.%d", m, i))
			}
		case n >= 8:
			eco("Red Hat:enterprise_linux:"+m+"::baseos", "Red Hat:enterprise_linux:"+m+"::appstream")
		case n > 0:
			eco("Red Hat:enterprise_linux:"+m+"::server", "Red Hat:enterprise_linux:"+m+"::workstation")
		}
	case "rocky":
		d.Name = "Rocky Linux " + ver
		eco("Rocky Linux:" + major(ver))
	case "almalinux":
		d.Name = "AlmaLinux " + ver
		eco("AlmaLinux:" + major(ver))
	case "amzn":
		d.Name = "Amazon Linux " + ver
		if ver == "2" || major(ver) == "2023" {
			eco("Amazon Linux:" + major(ver))
		}
	case "sles", "sled", "sle_hpc", "sles_sap":
		m, sp, _ := strings.Cut(ver, ".")
		v := m
		if sp != "" && m != "16" {
			v += " SP" + sp
		}
		d.Name, d.BySource = "SUSE Linux Enterprise "+v, true
		if m == "15" {
			eco("SUSE:Linux Enterprise Module for Basesystem "+v, "SUSE:Linux Enterprise Module for Server Applications "+v,
				"SUSE:Linux Enterprise Module for Development Tools "+v, "SUSE:Linux Enterprise Server "+v, "SUSE:Linux Enterprise Server "+v+"-LTSS")
		} else if m == "16" {
			eco("SUSE:Linux Enterprise Server " + ver)
		} else {
			eco("SUSE:Linux Enterprise Server "+v, "SUSE:Linux Enterprise Server "+v+"-LTSS")
		}
	case "opensuse-leap", "opensuse":
		d.Name, d.BySource, key = "openSUSE Leap "+ver, true, id+" "+ver
		eco("openSUSE:Leap " + ver)
	case "opensuse-tumbleweed":
		d.Name, d.BySource = "openSUSE Tumbleweed", true
		eco("openSUSE:Tumbleweed")
	case "openeuler":
		d.Name, d.BySource = "openEuler "+rel["VERSION"], true
		eco("openEuler:" + strings.NewReplacer(" (", "-", ")", "", " ", "-").Replace(rel["VERSION"]))
	case "mageia":
		d.Name = "Mageia " + ver
		eco("Mageia:" + ver)
	}
	if day := updatesEnd[key]; day != "" {
		d.Ended, _ = time.Parse("2006-01-02", day)
	}
	return d, len(d.Ecosystems) > 0
}

// updatesEnd is the day the free security updates of a release end.
var updatesEnd = map[string]string{
	"debian 7": "2018-05-31", "debian 8": "2020-06-30", "debian 9": "2022-06-30", "debian 10": "2024-06-30", "debian 11": "2026-08-31", "debian 12": "2028-06-30",
	"ubuntu 14.04": "2019-04-25", "ubuntu 16.04": "2021-04-30", "ubuntu 18.04": "2023-05-31", "ubuntu 20.04": "2025-05-31", "ubuntu 22.04": "2027-04-30", "ubuntu 24.04": "2029-05-31",
	"alpine 3.12": "2022-05-01", "alpine 3.13": "2022-11-01", "alpine 3.14": "2023-05-01", "alpine 3.15": "2023-11-01", "alpine 3.16": "2024-05-23",
	"alpine 3.17": "2024-11-22", "alpine 3.18": "2025-05-09", "alpine 3.19": "2025-11-01", "alpine 3.20": "2026-04-01", "alpine 3.21": "2026-11-01", "alpine 3.22": "2027-05-01",
	"centos 6": "2020-11-30", "centos 7": "2024-06-30", "centos 8": "2021-12-31", "amzn 2018": "2023-12-31",
	"opensuse-leap 15.3": "2022-12-31", "opensuse-leap 15.4": "2023-12-07", "opensuse-leap 15.5": "2024-12-31",
}

// SystemSource looks up system packages: in OSV, and for Amazon Linux in
// the lists that Amazon publishes with its packages.
type SystemSource struct {
	OSV    Source
	Amazon *Amazon
}

// Lookup asks every list that covers the distribution. The result is keyed
// by Package.Key(), and each advisory stands there once.
func (s SystemSource) Lookup(ctx context.Context, set SystemSet) (map[string][]Advisory, Stats, error) {
	if set.Distro.ID == "amzn" && s.Amazon != nil {
		return s.Amazon.Lookup(ctx, set.Packages)
	}
	var ask []Package
	from := map[string]string{} // key of the question -> key of the package
	for _, p := range set.Packages {
		names := []string{p.Name}
		if set.Distro.ID == "rocky" && len(p.Sources) > 0 && p.Sources[0] != p.Name {
			names = append(names, p.Sources[0])
		}
		for _, e := range set.Distro.Ecosystems {
			for _, n := range names {
				q := p
				q.Ecosystem, q.Name = e, n
				ask = append(ask, q)
				from[q.Key()] = p.Key()
			}
		}
	}
	got, st, err := s.OSV.Lookup(ctx, ask)
	out := map[string][]Advisory{}
	seen := map[string]bool{}
	for _, q := range ask {
		k := from[q.Key()]
		for _, a := range got[q.Key()] {
			if !seen[k+"|"+a.ID] {
				seen[k+"|"+a.ID] = true
				out[k] = append(out[k], a)
			}
		}
	}
	if n := len(set.Distro.Ecosystems); n > 1 {
		st.Checked, st.Unchecked = st.Checked/n, st.Unchecked/n
	}
	return out, st, err
}

// systemPURL writes the package URL of a system package.
func systemPURL(os, rel, name, version string) string {
	typ, ns := "rpm", strings.ToLower(strings.ReplaceAll(os, " ", "-"))
	switch os {
	case "Debian", "Ubuntu":
		typ = "deb"
	case "Alpine", "Wolfi", "Chainguard":
		typ = "apk"
	case "Red Hat":
		ns = "redhat"
	case "Amazon Linux":
		ns = "amzn"
	}
	epoch, v := "", version
	if e, rest, ok := strings.Cut(version, ":"); ok && typ == "rpm" {
		epoch, v = e, rest
	}
	s := "pkg:" + typ + "/" + ns + "/" + url.PathEscape(name) + "@" + url.PathEscape(v)
	var q []string
	if rel != "" && os != "Red Hat" {
		q = append(q, "distro="+url.QueryEscape(ns+"-"+strings.TrimPrefix(strings.TrimSuffix(rel, ":LTS"), "v")))
	}
	if epoch != "" {
		q = append(q, "epoch="+epoch)
	}
	if len(q) > 0 {
		s += "?" + strings.Join(q, "&")
	}
	return s
}

// SystemFix is the version that holds the fixes of all given advisories.
func SystemFix(d Distro, version string, as []Advisory) string {
	best := ""
	for _, a := range as {
		low := "" // the first fixed version above the installed one
		for _, f := range a.Fixed {
			if CompareSystem(d, f, version) > 0 && (low == "" || CompareSystem(d, f, low) < 0) {
				low = f
			}
		}
		if low != "" && (best == "" || CompareSystem(d, low, best) > 0) {
			best = low
		}
	}
	return strings.TrimPrefix(best, "0:")
}

// CompareSystem orders two versions the way the package manager does.
func CompareSystem(d Distro, a, b string) int {
	switch d.ID {
	case "debian", "ubuntu", "alpine", "wolfi", "chainguard":
		return compareDeb(a, b)
	}
	return compareRPM(a, b)
}

func splitEVR(v string) (epoch int, ver, rel string) {
	if e, rest, ok := strings.Cut(v, ":"); ok {
		epoch, _ = strconv.Atoi(e)
		v = rest
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func compareEVR(a, b string, part func(a, b string) int) int {
	ae, av, ar := splitEVR(a)
	be, bv, br := splitEVR(b)
	switch {
	case ae != be:
		return sign(ae - be)
	case part(av, bv) != 0:
		return part(av, bv)
	}
	return part(ar, br)
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// compareDeb follows the rules of the Debian policy manual, 5.6.12.
func compareDeb(a, b string) int {
	return compareEVR(a, b, func(a, b string) int {
		order := func(s string, i int) int {
			switch {
			case i >= len(s) || isDigit(s[i]):
				return 0
			case s[i] == '~':
				return -1
			case isAlpha(s[i]):
				return int(s[i])
			}
			return int(s[i]) + 256
		}
		i, j := 0, 0
		for i < len(a) || j < len(b) {
			for i < len(a) && !isDigit(a[i]) || j < len(b) && !isDigit(b[j]) {
				if x, y := order(a, i), order(b, j); x != y {
					return sign(x - y)
				}
				i, j = i+1, j+1
			}
			var x, y string
			x, i = digits(a, i)
			y, j = digits(b, j)
			if c := compareDigits(x, y); c != 0 {
				return c
			}
		}
		return 0
	})
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func digits(s string, i int) (string, int) {
	if i > len(s) {
		return "", i
	}
	j := i
	for j < len(s) && isDigit(s[j]) {
		j++
	}
	return s[i:j], j
}

func compareDigits(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

// compareRPM orders versions as rpm does: by runs of digits and letters. ~
// sorts before everything, ^ after the version it is added to.
func compareRPM(a, b string) int {
	return compareEVR(a, b, func(a, b string) int {
		if a == "" || b == "" { // no release given: any release will do
			return 0
		}
		i, j := 0, 0
		word := func(s string, i int) (string, int, bool) {
			if i >= len(s) {
				return "", i, false
			}
			num := isDigit(s[i])
			k := i
			for k < len(s) && (num && isDigit(s[k]) || !num && isAlpha(s[k])) {
				k++
			}
			return s[i:k], k, num
		}
		skip := func(s string, i int) int {
			for i < len(s) && !isDigit(s[i]) && !isAlpha(s[i]) && s[i] != '~' && s[i] != '^' {
				i++
			}
			return i
		}
		is := func(s string, i int, c byte) bool { return i < len(s) && s[i] == c }
		for {
			i, j = skip(a, i), skip(b, j)
			if is(a, i, '~') || is(b, j, '~') {
				if !is(a, i, '~') {
					return 1
				}
				if !is(b, j, '~') {
					return -1
				}
				i, j = i+1, j+1
				continue
			}
			if is(a, i, '^') || is(b, j, '^') {
				switch {
				case i >= len(a):
					return -1
				case j >= len(b):
					return 1
				case !is(a, i, '^'):
					return 1
				case !is(b, j, '^'):
					return -1
				}
				i, j = i+1, j+1
				continue
			}
			if i >= len(a) || j >= len(b) {
				return sign((len(a) - i) - (len(b) - j))
			}
			x, ni, xn := word(a, i)
			y, nj, yn := word(b, j)
			if xn != yn { // a number is newer than letters
				if xn {
					return 1
				}
				return -1
			}
			c := strings.Compare(x, y)
			if xn {
				c = compareDigits(x, y)
			}
			if c != 0 {
				return c
			}
			i, j = ni, nj
		}
	})
}
