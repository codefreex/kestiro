// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func namesAsked(files map[string]string) string {
	fsys, all := mapFS(files)
	var out []string
	for _, d := range DiscoverDeclared(fsys, all) {
		out = append(out, d.Name)
	}
	return strings.Join(out, " ")
}

// TestREQ_DET005_TextsAreNoPackageLists: the words of a text for people are
// not names of packages, for any reader and under any file name.
func TestREQ_DET005_TextsAreNoPackageLists(t *testing.T) {
	for name, text := range map[string]string{
		"sentences":        "System requirements: 8 GB RAM\nYou need Python 3 or later.\n\nWindows\nIt also runs on a Mac.\n",
		"one heading":      "Supported systems:\nWindows\nLinux\nmacOS\n",
		"rules":            "The password must be long.\nPasswords (at least 8 signs)\nLinux; Mac; Windows\nTimeout = 30\nSee https://example.org/docs for more\n",
		"a list of points": "Requirements\n- Windows\n- Linux\n* Mac\n1. Install\n",
		"people":           "Ask\nme@example.org\nyou@example.org\n",
		"settings":         "TOKEN=abc\nHOST=example.org\nname\n",
		"with a version":   "Python >= 3.8\nWindows\nIt also runs on a Mac.\n",
	} {
		for _, f := range []string{"docs/system-requirements.txt", "requirements/login.txt", "requirements.txt", "requirements-for-login.txt", "requirements.in"} {
			if got := namesAsked(map[string]string{f: text}); got != "" {
				t.Errorf("%s in %s: asked for %s", name, f, got)
			}
		}
		if got := namesAsked(map[string]string{"requirements.txt": "-r notes\nflask\n", "notes": text}); got != "flask" {
			t.Errorf("%s, included: asked for %s", name, got)
		}
		// Next to such a text a vulnerable version is still read.
		if got := said(asScan(map[string]string{"requirements.txt": text + "django==3.2.0\n"})); !strings.Contains(got, "django@3.2.0") || !strings.Contains(got, "requirements.txt ?") {
			t.Errorf("%s with a package: %s", name, got)
		}
	}
	p := asScan(map[string]string{"requirements.txt": "You need this and that.\n"})
	if len(p.Packages) != 0 || len(p.Open) != 1 || !strings.Contains(p.Open[0].Problem, "requirements.txt could not be read as a list of packages") {
		t.Errorf("a text named requirements.txt: %+v", p)
	}
	// What pip accepts is still read.
	list := "\ufeff# all\nDjango [argon2] == 3.2.0 ; python_version > '3' # why\nflask>=1,<2 --hash=sha256:aa\njinja2 (==2.10)\nx\\\n  ==1.0 \\\n  --hash=sha256:bb\n./local\nlibs/mine.whl\n-e .\nzope.interface~=5.0\nown @ https://example.org/own.whl\npytest\n"
	if got := namesAsked(map[string]string{"a/dev-requirements.txt": list}); got != "Django flask jinja2 x zope.interface pytest" {
		t.Errorf("names: %s", got)
	}
	want := "requirements.txt ? flask own pytest zope.interface\nrequirements.txt:11 zope.interface@\nrequirements.txt:12 own@\nrequirements.txt:13 pytest@\nrequirements.txt:2 Django@3.2.0\nrequirements.txt:3 flask@\nrequirements.txt:4 jinja2@2.10\nrequirements.txt:5 x@1.0"
	if got := said(asScan(map[string]string{"requirements.txt": list})); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// TestREQ_DET005_ConstraintsInstallNothing: a constraint gives a version to a
// package that a list asks for. One that no list asks for is not installed as
// far as anybody can tell, and that is said.
func TestREQ_DET005_ConstraintsInstallNothing(t *testing.T) {
	runProjects(t, []projectCase{
		{"not asked for", map[string]string{"requirements.txt": "-c constraints.txt\nflask==3.0.0\n", "constraints.txt": "flask==3.0.0\ndjango==3.2.0\nold<2\n"},
			"constraints.txt ?\nconstraints.txt:1 flask@3.0.0\nrequirements.txt:2 flask@3.0.0"},
		{"asked for by another list", map[string]string{"requirements.txt": "-c constraints.txt\n-r more.pip\n", "more.pip": "Django\n", "constraints.txt": "django==3.2.0\n"},
			"constraints.txt:1 django@3.2.0\nmore.pip:1 Django@"},
		{"a list that limits another one", map[string]string{"requirements.txt": "django==3.2.0\nold==1.0\n", "dev-requirements.in": "-c requirements.txt\ndjango\npytest\n"},
			"dev-requirements.in ? pytest\ndev-requirements.in:3 pytest@\nrequirements.txt:1 django@3.2.0\nrequirements.txt:2 old@1.0"},
		{"a limit in the folder of the lists", map[string]string{"requirements/base.txt": "-c constraints.txt\nflask\n", "requirements/constraints.txt": "flask==3.0.0\ndjango==3.2.0\n"},
			"requirements/base.txt:2 flask@\nrequirements/constraints.txt ?\nrequirements/constraints.txt:1 flask@3.0.0"},
		{"also included as a list", map[string]string{"requirements.txt": "-c constraints.txt\n-r constraints.txt\n", "constraints.txt": "django==3.2.0\n"}, "constraints.txt:1 django@3.2.0"},
	})
	files := map[string]string{"requirements.txt": "-c constraints.txt\nflask\n", "constraints.txt": "flask==3.0.0\ndjango==3.2.0\n"}
	p := asScan(files)
	if len(p.Open) != 1 || !strings.Contains(p.Open[0].Problem, "constraints.txt gives the version of 1 package that no list asks for") {
		t.Errorf("notes: %q", p.Notes())
	}
	fsys, _ := mapFS(files)
	if d := DiscoverDeclared(fsys, []string{"requirements.txt"}); len(d) != 1 || d[0].Name != "flask" {
		t.Errorf("names: %+v", d)
	}
}

// TestREQ_DET005_PoetryDynamicIsRead: Poetry 2 keeps the packages in its own
// table when it calls them dynamic.
func TestREQ_DET005_PoetryDynamicIsRead(t *testing.T) {
	const head = "[project]\nname = \"x\"\ndynamic = [\"dependencies\"]\n"
	p := asScan(map[string]string{"pyproject.toml": head + "[tool.poetry.dependencies]\nrequests = \"2.19.0\"\n"})
	if n := p.Notes(); len(p.Packages) != 1 || len(n) != 1 || !strings.Contains(n[0], "its own packages were checked") {
		t.Errorf("%+v, notes %q", p.Packages, n)
	}
	// Other tools do leave them to the build.
	p = asScan(map[string]string{"pyproject.toml": head + "[dependency-groups]\ndev = [\"pytest==1.0\"]\n"})
	if n := strings.Join(p.Notes(), "\n"); !strings.Contains(n, "leaves its packages to the build") {
		t.Errorf("notes %q", n)
	}
}

// TestREQ_DET005_OneFileIsReadWhateverItsName: Discover reads a list with any
// name, and says when it cannot tell what a file has.
func TestREQ_DET005_OneFileIsReadWhateverItsName(t *testing.T) {
	for _, c := range []struct {
		file, text, want string
		note             bool
	}{
		{"reqs/common.pip", "django==3.2.0\n", "django@3.2.0", false},
		{"reqs/common", "django==3.2.0\n", "django@3.2.0", false},
		{"base.in", "flask\n", "flask@", false},
		{"reqs/common.pip", "", "", false},
		{"requirements/x.txt", "One.\nTwo words.\nThree more words.\ndjango==3.2.0\n", "django@3.2.0", true},
		{"package.json", `{"dependencies":{"lodash":"^4.17.15"}}`, "lodash@", false},
		{"pom.xml", "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${v}</version></dependency></dependencies></project>", "g:a@", false},
		{"var/lib/dpkg/status", "Package: openssl\nVersion: 3.0.9-1\n", "", true},
		{"lib/apk/db/installed", "P:openssl\nV:3.0.9\n", "", true},
		{"wp-content/plugins/x/x.php", "<?php\n/*\nPlugin Name: X\nVersion: 1.0\n*/\n", "", true},
		{"Dockerfile", "FROM alpine\nRUN pip install invented\n", "", true},
		{"var/lib/rpm/Packages", "\x00\x01", "", true},
	} {
		fsys, _ := mapFS(map[string]string{c.file: c.text})
		pkgs, open, notes := DiscoverAll(fsys, []string{c.file})
		var got []string
		for _, p := range append(pkgs, open...) {
			got = append(got, p.Name+"@"+p.Version)
		}
		if strings.Join(got, " ") != c.want || len(notes) > 0 != c.note {
			t.Errorf("%s: %q, notes %q", c.file, got, notes)
		}
	}
}

// TestREQ_DET005_HostileFilesAreFast: 50 KB that are made to grow do not, in
// any reader that puts one thing in the place of another or follows a name.
func TestREQ_DET005_HostileFilesAreFast(t *testing.T) {
	const size = 50 << 10
	fill := func(head, item, tail string) string { // item may have %[1]d
		var b strings.Builder
		b.WriteString(head)
		for i := 0; b.Len()+len(tail) < size; i++ {
			if strings.Contains(item, "%[1]d") {
				fmt.Fprintf(&b, item, i)
			} else {
				b.WriteString(item)
			}
		}
		return b.String() + tail
	}
	half := func(s string) string { return s[:size/2] }
	long := strings.Repeat("1", size/2)
	confs, limits, deep := map[string]string{}, map[string]string{}, map[string]string{}
	confs["build.gradle"] = fill("def l = [", "'a:b%[1]d:1',", "]\n")
	for i := range 300 {
		confs[fmt.Sprintf("p%d/build.gradle", i)] = "dependencies {\n implementation l\n}\n"
	}
	limits["requirements.txt"] = half(fill("", "-c c%[1]d\n", "")) + "\n" + half(fill("", "a%[1]d\n", ""))
	for i := range 2000 {
		limits[fmt.Sprintf("c%d", i)] = "x==1\n"
	}
	for i := range 300 {
		deep[fmt.Sprintf("r%d.pip", i)] = fmt.Sprintf("-r r%d.pip\n-r r%d.pip\n", i+1, i)
	}
	deep["requirements.txt"] = "-r r0.pip\n"
	var yaml strings.Builder
	yaml.WriteString("packages:\n  a0: &a0 [x,x,x,x,x,x,x,x,x]\n")
	for i := 1; i < 12; i++ {
		fmt.Fprintf(&yaml, "  a%d: &a%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*a%d,", i-1), 9), ","))
	}
	poms := func(version, props string) string {
		return fill("<project><properties>"+props+"</properties><dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>"+version+"</version></dependency></dependencies></dependencyManagement><dependencies>",
			"<dependency><groupId>g</groupId><artifactId>a</artifactId></dependency>", "</dependencies></project>")
	}
	for name, files := range map[string]map[string]string{
		"gradle, one list many times":         {"build.gradle": half(fill("def l = [", "'a:b%[1]d:1',", "")) + "']\n" + "dependencies {\n" + half(fill("", " implementation l\n", "")) + "\n}\n"},
		"gradle, one list, many names for it": {"build.gradle": half(fill("def l = [", "'a:b%[1]d:1',", "")) + "']\n" + "dependencies {\n" + half(fill("", " c%[1]d l\n", "")) + "\n}\n"},
		"gradle, a list without packages":     {"build.gradle": half(fill("def l = [", "'x',", "")) + "']\n" + "dependencies {\n" + half(fill("", " implementation l\n", "")) + "\n}\n"},
		"gradle, a list of many parts":        confs,
		"gradle, words in a row":              {"build.gradle": fill("dependencies {\n", "api,", "a\n}\n")},
		"gradle, texts in a row":              {"build.gradle": fill("dependencies {\n", "\"api\",", "\"a:b:1\"\n}\n")},
		"gradle, a long value in a text":      {"build.gradle": "ext.v = '" + long + "'\ndependencies {\n implementation \"a:b:" + half(fill("", "${v}", "")) + "\"\n}\n"},
		"gradle, a long value many times":     {"build.gradle": "ext.v = '" + long + "'\ndependencies {\n" + half(fill("", " api \"a:b:${v}\"\n", "")) + "\"\n}\n"},
		"gradle, a long owner":                {"build.gradle": "a" + long + " = [" + half(fill("", "a%[1]d:'1',", "")) + "']\n"},
		"catalogue, a long value":             {"gradle/libs.versions.toml": "[versions]\nv = \"" + long + "\"\n[libraries]\n" + half(fill("", "a%[1]d={module=\"a:b\",version.ref=\"v\"}\n", ""))},
		"dotnet, a long value":                {"a.csproj": "<Project><PropertyGroup><V>" + long + "</V></PropertyGroup><PackageReference Include=\"A\" Version=\"" + half(fill("", "$(V)", "")) + "\" /></Project>"},
		"maven, a long version for many":      {"pom.xml": poms(half(fill("", "${x}", "")), "")},
		"maven, properties in properties":     {"pom.xml": poms("${p}", "<p>"+half(fill("", "${q}", ""))+"</p><q>"+strings.Repeat("${p}", 100)+"</q>")},
		"constraints, many":                   limits,
		"includes in a chain":                 deep,
		"includes, many":                      {"requirements.txt": fill("", "-r a%[1]d\n", "")},
		"requirements, open lines":            {"requirements.txt": fill("", "a\\\n", "")},
		"yaml, names of names":                {"pnpm-lock.yaml": yaml.String(), "pnpm-workspace.yaml": yaml.String(), "a/package.json": "{}"},
		"yaml, one key repeated":              {"pnpm-lock.yaml": "packages:\n" + strings.Repeat("  a:\n", 10_000), "pnpm-workspace.yaml": "x:\n" + strings.Repeat("  a:\n", 10_000), "a/package.json": "{}"},
		"poetry, many needs":                  {"poetry.lock": fill("[[package]]\nname = \"a\"\nversion = \"1\"\n[package.dependencies]\n", "a%[1]d = \"*\"\n", "")},
		"go, many replaces":                   {"go.mod": "module x\n" + half(fill("", "require a%[1]d v1.0.0\n", "")) + "\n" + half(fill("", "replace a%[1]d => b v1.0.0\n", ""))},
		"npm, folders":                        {"package.json": `{"workspaces":["` + half(fill("", "*a", "")) + `"]}`, "package-lock.json": lodashLock, strings.Repeat("a", 250) + "/package.json": "{}"},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		fsys, all := mapFS(files)
		var known []string
		for _, f := range all {
			if IsPackageFile(f) {
				known = append(known, f)
			}
		}
		ReadProject(fsys, known)
		DiscoverDeclared(fsys, known)
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		mb := (after.TotalAlloc - before.TotalAlloc) >> 20
		t.Logf("%-38s %8s %4d MB", name, took.Round(time.Millisecond), mb)
		if took > 5*time.Second || mb > 400 {
			t.Errorf("%s: %s and %d MB", name, took, mb)
		}
	}
}

// TestREQ_DET005_ReadingStopsWithTheScan: nothing more is read when the scan
// is over, and what was not read is said.
func TestREQ_DET005_ReadingStopsWithTheScan(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fsys, all := mapFS(map[string]string{"build.gradle": "dependencies { implementation 'a:b:1' }", "requirements.txt": "a==1\n"})
	p := ReadProjectContext(ctx, fsys, all)
	if len(p.Packages) != 0 || len(p.Open) != 2 || !strings.Contains(p.Open[0].Problem, "the scan was stopped") {
		t.Errorf("%+v", p)
	}
	if d := DiscoverDeclaredContext(ctx, fsys, all); len(d) != 0 {
		t.Errorf("%+v", d)
	}
}

// TestREQ_DET005_ManyListsAreCut: many parts of a build that name one long
// list have a limit together, and the cut is said.
func TestREQ_DET005_ManyListsAreCut(t *testing.T) {
	files, list := map[string]string{}, "def l = ["
	for i := range 1500 {
		list += fmt.Sprintf("'a:b%d:1',", i)
	}
	files["build.gradle"] = list + "]\n"
	for i := range 80 {
		files[fmt.Sprintf("p%02d/build.gradle", i)] = "dependencies {\n implementation l\n}\n"
	}
	p := asScan(files)
	cut := ""
	for _, o := range p.Open {
		if o.Problem != "" && cut == "" {
			cut = o.Problem
		}
	}
	if len(p.Packages) != maxListed || !strings.Contains(cut, "p13/build.gradle uses lists with too many packages") {
		t.Errorf("%d packages, note %q", len(p.Packages), cut)
	}
}

// TestREQ_DET018_HostileRPMDatabases: a small database cannot name the same
// bytes many times, or make rows without end.
func TestREQ_DET018_HostileRPMDatabases(t *testing.T) {
	const size = 32768
	le := binary.LittleEndian
	// Every entry of the first page has the whole second page as its value.
	chain := make([]byte, 3*size)
	le.PutUint32(chain[12:], 0x00061561)
	le.PutUint32(chain[20:], size)
	le.PutUint32(chain[32:], 2)
	pg, over := chain[size:2*size], chain[2*size:]
	pg[25], over[25] = 13, 7
	const items = 8000
	le.PutUint16(pg[20:], items)
	at := size - 12
	pg[at] = 3
	le.PutUint32(pg[at+4:], 2)
	le.PutUint32(pg[at+8:], 3*size)
	for i := range items {
		le.PutUint16(pg[26+i*2:], uint16(size-(i%2)*12))
	}
	le.PutUint32(over[16:], 2) // the page names itself as the next one
	le.PutUint16(over[22:], size-26)

	// Every slot names the same package.
	slots := make([]byte, 12*4096)
	copy(slots, "RpmP")
	le.PutUint32(slots[12:], 6)
	head := make([]byte, 8+1000*16)
	binary.BigEndian.PutUint32(head, 1000)
	binary.BigEndian.PutUint32(head[4:], 8000)
	for i := range 1000 {
		binary.BigEndian.PutUint32(head[8+i*16:], 1000)
	}
	head = append(head, []byte(strings.Repeat("a", 8000))...)
	copy(slots[6*4096:], "BlbS")
	le.PutUint32(slots[6*4096+4:], 1)
	le.PutUint32(slots[6*4096+12:], uint32(len(head)))
	copy(slots[6*4096+16:], head)
	for i := 32; i+16 <= 6*4096; i += 16 {
		copy(slots[i:], "Slot")
		le.PutUint32(slots[i+4:], 1)
		le.PutUint32(slots[i+8:], 6*4096/16)
	}

	file := filepath.Join(t.TempDir(), "x.sqlite")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(file))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE VIEW Packages AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 3000000) SELECT zeroblob(1000) AS blob FROM c"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	endless, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"Packages": chain, "Packages.db": slots, "rpmdb.sqlite": endless} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		_, notes := SystemPackages(fstest.MapFS{"var/lib/rpm/" + name: {Data: b}})
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		mb := (after.TotalAlloc - before.TotalAlloc) >> 20
		t.Logf("%s, %d KB: %s, %d MB", name, len(b)>>10, took.Round(time.Millisecond), mb)
		if took > 3*time.Second || mb > 100 || len(notes) != 1 {
			t.Errorf("%s: %s, %d MB, notes %q", name, took, mb, notes)
		}
	}
}
