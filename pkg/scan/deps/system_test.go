// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestREQ_DET018_VersionOrder(t *testing.T) {
	deb := []string{ // each one is older than the next
		"1.0~rc1-1", "1.0-1~deb12u1", "1.0-1", "1.0-1ubuntu1", "1.0-1ubuntu1.10", "1.0-1+b1", "1.0a-1", "1.0.1-1", "1.2-1", "1.10-1", "1:0.9-1",
	}
	for i := 0; i+1 < len(deb); i++ {
		if compareDeb(deb[i], deb[i+1]) >= 0 || compareDeb(deb[i+1], deb[i]) <= 0 || compareDeb(deb[i], deb[i]) != 0 {
			t.Errorf("deb: %s must be older than %s", deb[i], deb[i+1])
		}
	}
	rpm := []string{
		"1.0~rc1-1", "1.0-1.el9", "1.0-1.el9_2", "1.0-2.el9", "1.0-10.el9", "1.0^git1-1", "1.0a-1", "1.0.1-1", "1.10-1", "1:0.9-1",
	}
	for i := 0; i+1 < len(rpm); i++ {
		if compareRPM(rpm[i], rpm[i+1]) >= 0 || compareRPM(rpm[i+1], rpm[i]) <= 0 || compareRPM(rpm[i], rpm[i]) != 0 {
			t.Errorf("rpm: %s must be older than %s", rpm[i], rpm[i+1])
		}
	}
	if compareRPM("1.05-1", "1.5-1") != 0 || compareRPM("1.0-1", "1_0-1") != 0 {
		t.Error("zeros in front and other separators do not count in rpm")
	}
	if compareDeb("1.1.1n-0+deb11u3", "1.1.1n-0+deb11u5") >= 0 || compareDeb("3.1.0-r4", "3.1.1-r0") >= 0 {
		t.Error("real versions are in the wrong order")
	}
}

const (
	dpkgStatus = `Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.9-1
Description: library
 more: text

Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.9-1

Package: gone
Status: deinstall ok config-files
Version: 1.0

Package: libgcc-s1
Status: install ok installed
Source: gcc-12 (12.2.0-14)
Version: 12.2.0-14+b1
`
	apkInstalled = "P:libcrypto3\nV:3.1.0-r4\nA:x86_64\no:openssl\nF:lib\n\nP:musl\nV:1.2.4-r0\no:musl\n"
)

func listed(ps []Package) string {
	var out []string
	for _, p := range ps {
		out = append(out, string(p.Ecosystem)+"|"+p.Name+"|"+p.Version+"|"+strings.Join(p.Installed, "+"))
	}
	return strings.Join(out, "\n")
}

func TestREQ_DET018_TextDatabases(t *testing.T) {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	for name, c := range map[string]struct {
		fs   fstest.MapFS
		want string
		os   string
	}{
		"debian": {fstest.MapFS{"rootfs/usr/lib/os-release": file("ID=debian\nVERSION_ID=\"12\"\nNAME=\"Debian GNU/Linux\"\n"), "rootfs/var/lib/dpkg/status": file(dpkgStatus)},
			"Debian:12|gcc-12|12.2.0-14|libgcc-s1\nDebian:12|openssl|3.0.9-1|libssl3+openssl", "Debian 12"},
		"distroless": {fstest.MapFS{"etc/os-release": file("ID=debian\nVERSION_ID=\"12\"\n"), "var/lib/dpkg/status.d/openssl": file("Package: openssl\nVersion: 3.0.9-1\n"),
			"var/lib/dpkg/status.d/openssl.md5sums": file("x: y\n")},
			"Debian:12|openssl|3.0.9-1|openssl", "Debian 12"},
		"ubuntu": {fstest.MapFS{"etc/os-release": file("ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.4 LTS (Jammy Jellyfish)\"\n"), "var/lib/dpkg/status": file("Package: bash\nVersion: 5.1-6ubuntu1\n")},
			"Ubuntu:22.04:LTS|bash|5.1-6ubuntu1|bash", "Ubuntu 22.04"},
		"alpine": {fstest.MapFS{"etc/os-release": file("ID=alpine\nVERSION_ID=3.18.0\n"), "lib/apk/db/installed": file(apkInstalled)},
			"Alpine:v3.18|musl|1.2.4-r0|musl\nAlpine:v3.18|openssl|3.1.0-r4|libcrypto3", "Alpine 3.18"},
	} {
		if !HasSystemPackages(c.fs) {
			t.Errorf("%s: no packages seen", name)
		}
		sets, notes := SystemPackages(c.fs)
		if len(sets) != 1 || !sets[0].Covered || len(notes) > 0 {
			t.Fatalf("%s: %d sets, notes %v", name, len(sets), notes)
		}
		if got := listed(sets[0].Packages); got != c.want || sets[0].Distro.Name != c.os {
			t.Errorf("%s: %s\n%s", name, sets[0].Distro.Name, got)
		}
	}
	// A distribution that no list covers is said, not passed over.
	sets, _ := SystemPackages(fstest.MapFS{"etc/os-release": file("ID=myos\nNAME=MyOS\nVERSION_ID=1\n"), "var/lib/dpkg/status": file(dpkgStatus)})
	if len(sets) != 1 || sets[0].Covered || sets[0].Distro.Name != "MyOS 1" {
		t.Errorf("unknown distribution: %+v", sets)
	}
	if HasSystemPackages(fstest.MapFS{"package.json": file("{}")}) {
		t.Error("a project folder has no system packages")
	}
}

func TestREQ_DET018_DistroNames(t *testing.T) {
	for _, c := range []struct{ id, ver, version, first string }{
		{"rhel", "9.2", "", "Red Hat:enterprise_linux:9::baseos"},
		{"rhel", "10.0", "", "Red Hat:enterprise_linux:10.0"},
		{"centos", "7", "", "Red Hat:enterprise_linux:7::server"},
		{"rocky", "9.2", "", "Rocky Linux:9"},
		{"almalinux", "8.8", "", "AlmaLinux:8"},
		{"amzn", "2", "", "Amazon Linux:2"},
		{"amzn", "2023", "", "Amazon Linux:2023"},
		{"sles", "15.5", "", "SUSE:Linux Enterprise Module for Basesystem 15 SP5"},
		{"opensuse-leap", "15.5", "", "openSUSE:Leap 15.5"},
		{"ubuntu", "24.10", "24.10 (Oracular Oriole)", "Ubuntu:24.10"},
		{"ubuntu", "24.04", "", "Ubuntu:24.04:LTS"},
		{"wolfi", "20230201", "", "Wolfi"},
	} {
		d, ok := distroOf(map[string]string{"ID": c.id, "VERSION_ID": c.ver, "VERSION": c.version})
		if !ok || string(d.Ecosystems[0]) != c.first {
			t.Errorf("%s %s: %v", c.id, c.ver, d.Ecosystems)
		}
	}
	if d, ok := distroOf(map[string]string{"ID": "fedora", "VERSION_ID": "40"}); ok || len(d.Ecosystems) > 0 {
		t.Error("Fedora has no list, so it must not look checked")
	}
}

// rpmHeader builds a header as rpm stores it.
func rpmHeader(name, version, release, src string, epoch int) []byte {
	var idx, data []byte
	add := func(tag, typ uint32, v []byte) {
		e := make([]byte, 16)
		binary.BigEndian.PutUint32(e, tag)
		binary.BigEndian.PutUint32(e[4:], typ)
		binary.BigEndian.PutUint32(e[8:], uint32(len(data)))
		binary.BigEndian.PutUint32(e[12:], 1)
		idx, data = append(idx, e...), append(data, v...)
	}
	add(1003, 4, binary.BigEndian.AppendUint32(nil, uint32(epoch)))
	for tag, s := range map[uint32]string{1000: name, 1001: version, 1002: release, 1022: "x86_64", 1044: src} {
		add(tag, 6, append([]byte(s), 0))
	}
	h := make([]byte, 8)
	binary.BigEndian.PutUint32(h, uint32(len(idx)/16))
	binary.BigEndian.PutUint32(h[4:], uint32(len(data)))
	return append(append(h, idx...), data...)
}

func ndbFile(blobs ...[]byte) []byte {
	le := binary.LittleEndian
	b := make([]byte, 4096)
	copy(b, "RpmP")
	le.PutUint32(b[12:], 1)
	for i, h := range blobs {
		slot := b[32+i*16:]
		copy(slot, "Slot")
		le.PutUint32(slot[4:], uint32(i+1))
		le.PutUint32(slot[8:], uint32(len(b)/16))
		head := make([]byte, 16)
		copy(head, "BlbS")
		le.PutUint32(head[4:], uint32(i+1))
		le.PutUint32(head[12:], uint32(len(h)))
		n := append(append(append([]byte{}, b...), head...), h...)
		b = append(n, make([]byte, 16-len(n)%16)...)
	}
	return b
}

// bdbFile puts one value on the table page and the others on pages of their
// own.
func bdbFile(blobs ...[]byte) []byte {
	const size = 512
	le := binary.LittleEndian
	b := make([]byte, 2*size)
	le.PutUint32(b[12:], 0x00061561)
	le.PutUint32(b[20:], size)
	table := func() []byte { return b[size : 2*size] }
	table()[25] = 13
	end, items := size, 0
	put := func(v []byte) {
		end -= len(v)
		copy(table()[end:], v)
		le.PutUint16(table()[26+items*2:], uint16(end))
		items++
	}
	for i, h := range blobs {
		put([]byte{1, byte(i), 0, 0, 0})
		if i == 0 {
			put(append([]byte{1}, h...))
			continue
		}
		first := len(b) / size
		for rest := h; len(rest) > 0; {
			n := min(len(rest), size-26)
			pg := make([]byte, size)
			pg[25] = 7
			le.PutUint16(pg[22:], uint16(n))
			if n < len(rest) {
				le.PutUint32(pg[16:], uint32(len(b)/size+1))
			}
			copy(pg[26:], rest[:n])
			b, rest = append(b, pg...), rest[n:]
		}
		ref := make([]byte, 12)
		ref[0] = 3
		le.PutUint32(ref[4:], uint32(first))
		le.PutUint32(ref[8:], uint32(len(h)))
		put(ref)
	}
	le.PutUint16(table()[20:], uint16(items))
	le.PutUint32(b[32:], uint32(len(b)/size-1))
	return b
}

func TestREQ_DET018_RPMDatabases(t *testing.T) {
	long := strings.Repeat("x", 900)
	one, two := rpmHeader("bash", "5.1.8", "6.el9", "bash-5.1.8-6.el9.src.rpm", 0), rpmHeader("openssl-libs", "3.0.1", "41.el9", "openssl-3.0.1-41.el9.src.rpm", 1)
	big := rpmHeader("big", "1", long, "big-1-1.src.rpm", 0)

	file := filepath.Join(t.TempDir(), "x.sqlite")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(file))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)"); err != nil {
		t.Fatal(err)
	}
	for _, h := range [][]byte{one, two, big} {
		if _, err := db.Exec("INSERT INTO Packages (blob) VALUES (?)", h); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	lite, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	want := "bash|5.1.8-6.el9|bash\nbig|1-" + long + "|big\nopenssl-libs|1:3.0.1-41.el9|openssl"
	for name, b := range map[string][]byte{"rpmdb.sqlite": lite, "Packages.db": ndbFile(one, two, big), "Packages": bdbFile(one, two, big)} {
		sets, notes := SystemPackages(fstest.MapFS{"etc/os-release": {Data: []byte("ID=almalinux\nVERSION_ID=9.2\n")}, "var/lib/rpm/" + name: {Data: b}})
		if len(sets) != 1 || len(notes) > 0 {
			t.Fatalf("%s: %d sets, notes %v", name, len(sets), notes)
		}
		var got []string
		for _, p := range sets[0].Packages {
			got = append(got, p.Name+"|"+p.Version+"|"+p.Sources[0])
		}
		if strings.Join(got, "\n") != want {
			t.Errorf("%s: %s", name, strings.Join(got, "\n"))
		}
		// A damaged database gives a note, never a crash or a clean result.
		for cut := 1; cut < len(b); cut += 1 + len(b)/60 {
			sets, notes := SystemPackages(fstest.MapFS{"var/lib/rpm/" + name: {Data: b[:cut]}})
			if len(sets) == 0 && len(notes) == 0 {
				t.Fatalf("%s cut at %d: nothing was said", name, cut)
			}
		}
	}
}

func TestREQ_DET018_AmazonNotices(t *testing.T) {
	const doc = `<?xml version="1.0"?><updates>
<update type="security"><id>ALAS2-2024-1</id><title>Amazon Linux 2 2024.1 - ALAS2-2024-1: important priority package update for openssl</title><severity>important</severity>
<references><reference href="x" id="CVE-2024-0001" type="cve"/></references>
<pkglist><collection><package arch="x86_64" name="openssl-libs" epoch="1" version="1.0.2k" release="24.amzn2.0.9"/><package arch="aarch64" name="openssl-libs" epoch="1" version="1.0.2k" release="24.amzn2.0.9"/></collection></pkglist></update>
<update><id>ALAS2-2024-2</id><severity>medium</severity><pkglist><collection><package name="curl" epoch="0" version="8.3.0" release="1.amzn2"/></collection></pkglist></update></updates>`
	calls := 0
	mirror := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/2/core/latest/x86_64/mirror.list":
			fmt.Fprintln(w, mirror)
		case "/r/repodata/repomd.xml":
			fmt.Fprint(w, `<repomd><data type="primary"><location href="repodata/p.xml"/></data><data type="updateinfo"><location href="repodata/u.xml"/></data></repomd>`)
		case "/r/repodata/u.xml":
			fmt.Fprint(w, doc)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	mirror = srv.URL + "/r/"
	d, _ := distroOf(map[string]string{"ID": "amzn", "VERSION_ID": "2"})
	pk := func(name, v string) Package { return Package{Ecosystem: "Amazon Linux:2", Name: name, Version: v} }
	set := SystemSet{Distro: d, Packages: []Package{pk("openssl-libs", "1:1.0.2k-24.amzn2.0.7"), pk("curl", "8.3.0-1.amzn2"), pk("bash", "4.2.46-34.amzn2")}}
	a := &Amazon{BaseURL: srv.URL, CacheDir: t.TempDir()}
	src := SystemSource{OSV: Static{}, Amazon: a}
	got, st, err := src.Lookup(context.Background(), set)
	if err != nil || st.Checked != 3 || len(got) != 1 {
		t.Fatalf("got %v %+v %v", got, st, err)
	}
	adv := got[set.Packages[0].Key()][0]
	if adv.ID != "ALAS2-2024-1" || adv.Severity != core.SevHigh || adv.Aliases[0] != "CVE-2024-0001" || SystemFix(d, set.Packages[0].Version, []Advisory{adv}) != "1:1.0.2k-24.amzn2.0.9" {
		t.Errorf("%+v", adv)
	}
	before := calls
	a.Offline = true
	if again, _, _ := src.Lookup(context.Background(), set); len(again) != 1 || calls != before {
		t.Error("the second look must come from the cache")
	}
	mirror = "http://203.0.113.9/r/"
	other := &Amazon{BaseURL: srv.URL}
	if _, st, _ := (SystemSource{Amazon: other}).Lookup(context.Background(), set); st.Unchecked != 3 || len(st.Notes) == 0 {
		t.Error("a mirror on another server must not be used, and the packages count as not checked")
	}
}

func TestREQ_DET018_AdvisoryOfOneRelease(t *testing.T) {
	var v osvVuln
	err := json.Unmarshal([]byte(`{"id":"DEBIAN-CVE-2023-2975","upstream":["CVE-2023-2975"],"affected":[
		{"package":{"ecosystem":"Debian:11","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1.1n-0+deb11u9"}]}]},
		{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.10-1~deb12u1"}]}],"ecosystem_specific":{"urgency":"not yet assigned"}},
		{"package":{"ecosystem":"Debian:13","name":"openssl"},"ecosystem_specific":{"urgency":"unimportant"}}]}`), &v)
	if err != nil {
		t.Fatal(err)
	}
	a := v.advisory(Package{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.9-1"})
	if len(a.Fixed) != 1 || a.Fixed[0] != "3.0.10-1~deb12u1" || a.BestID() != "CVE-2023-2975" || a.NoDanger {
		t.Errorf("%+v", a)
	}
	if a := v.advisory(Package{Ecosystem: "Debian:13", Name: "openssl", Version: "3.0.9-1"}); !a.NoDanger || len(a.Fixed) > 0 {
		t.Errorf("Debian 13 says it is unimportant: %+v", a)
	}
}

func TestREQ_DET018_PackageURLs(t *testing.T) {
	for want, p := range map[string]Package{
		"pkg:deb/debian/openssl@3.0.9-1?distro=debian-12":                            {Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.9-1"},
		"pkg:apk/alpine/musl@1.2.4-r0?distro=alpine-3.18":                            {Ecosystem: "Alpine:v3.18", Name: "musl", Version: "1.2.4-r0"},
		"pkg:rpm/redhat/openssl-libs@3.0.1-41.el9?epoch=1":                           {Ecosystem: "Red Hat:enterprise_linux:9::baseos", Name: "openssl-libs", Version: "1:3.0.1-41.el9"},
		"pkg:rpm/rocky-linux/openssl-libs@3.0.1-41.el9?distro=rocky-linux-9&epoch=1": {Ecosystem: "Rocky Linux:9", Name: "openssl-libs", Version: "1:3.0.1-41.el9"},
	} {
		if got := p.PURL(); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}
