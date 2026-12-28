// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// linkTo makes a link the way a repository can have one, or skips the test on
// a computer that allows none.
func linkTo(t *testing.T, to, at string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
		t.Fatal(err)
	}
	err := os.Symlink(to, at)
	if err != nil && runtime.GOOS == "windows" {
		full := to
		if !filepath.IsAbs(full) {
			full = filepath.Join(filepath.Dir(at), to)
		}
		if st, serr := os.Stat(full); serr == nil && st.IsDir() {
			err = exec.Command("cmd", "/c", "mklink", "/J", at, full).Run()
		}
	}
	if err != nil {
		t.Skipf("no links on this computer: %v", err)
	}
}

func onDisk(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for f, text := range files {
		full := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// noLinks is a file system that does not say where a link leads, as the one
// for an open file in an editor.
type noLinks struct{ fs.FS }

// TestREQ_DET005_LinksOutOfTheProjectAreNotRead: no reader opens a file next
// to the project through a link, whatever file names it.
func TestREQ_DET005_LinksOutOfTheProjectAreNotRead(t *testing.T) {
	const secret = "made-up-private-value"
	pom := func(name, more string) string {
		return "<project><groupId>g</groupId><artifactId>" + name + "</artifactId><version>1</version>" + more + "</project>"
	}
	top := onDisk(t, map[string]string{
		"out/private.txt": secret + "==1.0\n", "out/pom.xml": pom("up", "<properties><v>1.0-"+secret+"</v></properties>"),
		"out/gradle.properties": "v=1.0-" + secret + "\n", "out/build.gradle": "ext.libs = ['g:" + secret + ":1.0']\n",
		"out/Directory.Build.props": "<Project><PropertyGroup><V>1.0-" + secret + "</V></PropertyGroup></Project>",
		"out/.npmrc":                "registry=https://npm.example.com\n", "out/status": "Package: " + secret + "\nVersion: 1\n",
		"out/index.js": "require('x')." + "danger()\n", "out/os-release": "ID=debian\nVERSION_ID=\"12\"\nNAME=\"" + secret + "\"\n",
	})
	out := filepath.Join(top, "out")
	root := filepath.Join(top, "project")
	for f, text := range map[string]string{
		"requirements.txt": "-r notes\n-c conf/private.txt\n-r in/../twice/private.txt\n", "pyproject.toml": "[project]\nname = \"x\"\ndynamic = [\"dependencies\"]\n[tool.setuptools.dynamic]\ndependencies = { file = [\"conf/private.txt\"] }\n",
		"java/pom.xml":             pom("x", "<parent><groupId>g</groupId><artifactId>up</artifactId><version>1</version><relativePath>../conf/pom.xml</relativePath></parent><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${v}</version></dependency></dependencies>"),
		"conf2/sub/build.gradle":   "dependencies {\n  implementation \"g:a:${v}\"\n  implementation libs\n}\n",
		"net/a.csproj":             "<Project><ItemGroup><PackageReference Include=\"A\" Version=\"$(V)\" /></ItemGroup></Project>",
		"web/package.json":         `{"dependencies":{"left-pad":"1.0.0"}}`,
		"in/keep.txt":              "",
		"img/etc/os-release.local": "",
	} {
		full := filepath.Join(root, filepath.FromSlash(f))
		_ = os.MkdirAll(filepath.Dir(full), 0o700)
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	linkTo(t, out, filepath.Join(root, "conf"))
	linkTo(t, filepath.Join("..", "out"), filepath.Join(root, "twice"))
	for to, at := range map[string]string{"private.txt": "notes", "gradle.properties": "conf2/gradle.properties", "build.gradle": "conf2/build.gradle", "Directory.Build.props": "net/Directory.Build.props", ".npmrc": "web/.npmrc", "status": "var/lib/dpkg/status"} {
		linkTo(t, filepath.Join(out, to), filepath.Join(root, filepath.FromSlash(at)))
	}
	files := []string{"conf2/sub/build.gradle", "java/pom.xml", "net/a.csproj", "pyproject.toml", "requirements.txt", "web/package.json"}
	for name, fsys := range map[string]fs.FS{"disk": os.DirFS(root), "editor": noLinks{os.DirFS(root)}} {
		p := ReadProject(fsys, files)
		notes := strings.Join(p.Notes(), "\n")
		if got := said(p) + "\n" + notes; strings.Contains(got, secret) || !strings.Contains(notes, "requirements.txt includes notes, which is behind a link") {
			t.Errorf("%s: %s", name, got)
		}
		for _, d := range DiscoverDeclared(fsys, files) {
			if strings.Contains(d.Name+d.Version, secret) || d.Name == "left-pad" && d.Private {
				t.Errorf("%s: %+v", name, d)
			}
		}
		for _, f := range []string{"notes", "conf/private.txt", "conf2/gradle.properties"} {
			if pkgs, said := Discover(fsys, []string{f}); len(pkgs) != 0 || len(said) == 0 {
				t.Errorf("%s: %s gave %v, %q", name, f, pkgs, said)
			}
		}
		if HasSystemPackages(fsys) {
			t.Errorf("%s: system packages behind a link", name)
		}
		if sets, _ := SystemPackages(fsys); len(sets) != 0 {
			t.Errorf("%s: %+v", name, sets)
		}
	}
	linkTo(t, out, filepath.Join(root, "node_modules", "helper"))
	if ix := (&Installed{FS: os.DirFS(root)}).index(Package{Ecosystem: NPM, Name: "helper", Version: "1"}); ix != nil {
		t.Error("the code of a package was read behind a link")
	}
}

// TestREQ_DET005_LinksInTheProjectAreFollowed: package managers link folders
// of a project to other ones in it.
func TestREQ_DET005_LinksInTheProjectAreFollowed(t *testing.T) {
	root := onDisk(t, map[string]string{"requirements.txt": "-r shared/base.pip\n", "real/base.pip": "django==3.2.0\n", "node_modules/.pnpm/a@1/node_modules/a/index.js": "x\n"})
	linkTo(t, "real", filepath.Join(root, "shared"))
	linkTo(t, filepath.Join(root, "node_modules", ".pnpm", "a@1", "node_modules", "a"), filepath.Join(root, "node_modules", "a"))
	if got := said(ReadProject(os.DirFS(root), []string{"requirements.txt"})); got != "shared/base.pip:1 django@3.2.0" {
		t.Errorf("got %s", got)
	}
	if ix := (&Installed{FS: os.DirFS(root)}).index(Package{Ecosystem: NPM, Name: "a", Version: "1"}); ix == nil {
		t.Error("a linked package was not read")
	}
	loop := onDisk(t, map[string]string{"requirements.txt": "-r a/x\n"})
	if os.Symlink("b", filepath.Join(loop, "a")) == nil && os.Symlink("a", filepath.Join(loop, "b")) == nil {
		if p := ReadProject(os.DirFS(loop), []string{"requirements.txt"}); len(p.Packages) != 0 || len(p.Open) != 1 {
			t.Errorf("circle: %+v", p)
		}
	}
}
