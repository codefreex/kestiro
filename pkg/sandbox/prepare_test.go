// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

func projectDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func npmPrepare(dir string) PrepareSpec {
	return PrepareSpec{Purpose: PurposeVerify, Image: "node:22", WorkDir: dir, Key: "project-1:lock-1", Hosts: []DownloadHost{{Host: "registry.npmjs.org"}},
		Fetch: "npm ci --ignore-scripts", Build: "npm rebuild", Path: []string{"/work/node_modules/.bin"}, Timeout: time.Minute}
}

func verbs(calls [][]string) string {
	var v []string
	for _, c := range calls {
		switch c[0] {
		case "--version", "info", "image", "images", "inspect":
			continue // read-only questions
		}
		v = append(v, c[0])
	}
	return strings.Join(v, ",")
}

// TestREQ_ENT010_TwoStepRunFlow: packages are installed in a container of
// their own that is then stopped and kept; the proof runs in another one made
// from it, with the network off in both and nothing but the tunnel in the
// first.
func TestREQ_ENT010_TwoStepRunFlow(t *testing.T) {
	d, logPath := fakeDockerRunner(t, "ok", "")
	dir := projectDir(t, map[string]string{"package.json": "{}", "src/app.js": "1", "node_modules/x/index.js": "host copy"})
	p, err := d.Prepare(context.Background(), npmPrepare(dir))
	if err != nil {
		t.Fatal(err)
	}
	if got := verbs(readCalls(t, logPath)); got != "ps,rm,create,cp,cp,cp,start,commit,rm" {
		t.Fatalf("step A did %s", got)
	}
	if p.Info.Reused || p.Info.Base != "node:22@"+fakeDigest || p.Info.InstalledAt.IsZero() {
		t.Fatalf("not recorded: %+v", p.Info)
	}
	res, err := d.Run(context.Background(), Spec{Purpose: PurposeVerify, Cmd: []string{"node", "--test"}, WorkDir: Mount{HostPath: dir}, Prepared: p, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Network != NetworkNone || res.Packages == nil || res.Image != "node:22@"+fakeDigest {
		t.Fatalf("the proof must say where it ran: %+v", res)
	}
	var creates int
	for _, c := range readCalls(t, logPath) {
		if c[0] != "create" {
			continue
		}
		creates++
		for flag, want := range map[string]string{"--network": "none", "--cap-drop": "ALL", "--security-opt": "no-new-privileges", "--user": nobodyUser} {
			if v := argValue(c, flag); len(v) != 1 || v[0] != want {
				t.Errorf("container %d: %s is %v", creates, flag, v)
			}
		}
		for _, bad := range []string{"--mount", "--volume", "-v", "--publish", "--privileged", "--cap-add", "--add-host", "--dns"} {
			if hasArg(c, bad) {
				t.Errorf("container %d uses %s", creates, bad)
			}
		}
	}
	if creates != 2 {
		t.Fatalf("%d containers, want one per step", creates)
	}

	// The same lock file again: nothing is fetched a second time.
	before := len(readCalls(t, logPath))
	p2, err := d.Prepare(context.Background(), npmPrepare(dir))
	if err != nil || !p2.Info.Reused {
		t.Fatalf("not reused: %+v %v", p2, err)
	}
	if v := verbs(readCalls(t, logPath)[before:]); v != "" {
		t.Fatalf("a reused set still did %s", v)
	}
	// A new run that only reuses them still removes what a killed one left.
	before = len(readCalls(t, logPath))
	if p2, err = NewDocker(d.cfg).Prepare(context.Background(), npmPrepare(dir)); err != nil || !p2.Info.Reused {
		t.Fatalf("not reused: %+v %v", p2, err)
	}
	if v := verbs(readCalls(t, logPath)[before:]); v != "ps,rm" {
		t.Fatalf("leftovers of a killed run stay: %q", v)
	}
	// Another lock file, or another project, never shares.
	other := npmPrepare(dir)
	other.Key = "project-2:lock-1"
	p3, err := d.Prepare(context.Background(), other)
	if err != nil || p3.Info.Reused || p3.Info.Key == p.Info.Key {
		t.Fatalf("shared between projects: %+v %v", p3, err)
	}
}

func TestREQ_ENT010_PreparedRunsHaveNoNetworkOption(t *testing.T) {
	_, err := Normalize(Spec{Purpose: PurposeVerify, Cmd: []string{"x"}, Prepared: &Prepared{}, Network: NetworkEgressAllowlist, Egress: []string{"example.com"}})
	if core.CodeOf(err) != core.ExitUsage {
		t.Fatalf("a proof was allowed to have a network: %v", err)
	}
}

func TestPrepareReportsWhyItFailed(t *testing.T) {
	d, logPath := fakeDockerRunner(t, "badinstall", "")
	dir := projectDir(t, map[string]string{"package.json": "{}"})
	_, err := d.Prepare(context.Background(), npmPrepare(dir))
	var pe *PrepareError
	if !errors.As(err, &pe) {
		t.Fatalf("got %v", err)
	}
	if pe.ExitCode != 1 || !strings.Contains(pe.Output, "ELSPROBLEMS") || strings.Join(pe.BlockedHosts(), ",") != "nodejs.org" {
		t.Fatalf("%+v", pe)
	}
	if v := verbs(readCalls(t, logPath)); strings.Contains(v, "commit") || !strings.HasSuffix(v, "rm") {
		t.Fatalf("a failed install was kept or its container left: %s", v)
	}
}

// gVisor keeps changes to itself unless told otherwise. The saved image would
// then lack the packages and still have the project's files in it, so it is told
// to write through, and an image without the changes is never kept.
func TestREQ_ENT010_GVisorSavesTheInstall(t *testing.T) {
	dir := projectDir(t, map[string]string{"package.json": "{}"})
	for rt, want := range map[string]int{"runsc": 1, "": 0} {
		d, logPath := fakeDockerRunner(t, "runsc", rt)
		if _, err := d.Prepare(context.Background(), npmPrepare(dir)); err != nil {
			t.Fatalf("%q: %v", rt, err)
		}
		var creates int
		for _, c := range readCalls(t, logPath) {
			if c[0] != "create" {
				continue
			}
			creates++
			if v := argValue(c, "--annotation"); len(v) != want || (want == 1 && v[0] != "dev.gvisor.flag.overlay2=none") {
				t.Errorf("%q: annotations %v", rt, v)
			}
		}
		if creates == 0 {
			t.Errorf("%q: no install container", rt)
		}
	}
	d, logPath := fakeDockerRunner(t, "lostwrites", "runsc")
	_, err := d.Prepare(context.Background(), npmPrepare(dir))
	if err == nil || !strings.Contains(err.Error(), "gVisor did not save the installed packages") {
		t.Fatalf("an incomplete image was accepted: %v", err)
	}
	if v := verbs(readCalls(t, logPath)); strings.Contains(v, "commit") || !strings.HasSuffix(v, "rm") {
		t.Fatalf("it was kept, or its container left: %s", v)
	}
}

// Fresh sets (hosted jobs) are never found again and are removed on request.
func TestFreshPackagesAreNotKept(t *testing.T) {
	d, logPath := fakeDockerRunner(t, "ok", "")
	dir := projectDir(t, map[string]string{"package.json": "{}"})
	ps := npmPrepare(dir)
	ps.Fresh = true
	a, err := d.Prepare(context.Background(), ps)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.Prepare(context.Background(), ps)
	if err != nil || b.Info.Reused || a.tag == b.tag {
		t.Fatalf("shared between jobs: %v", err)
	}
	a.Discard(context.Background())
	var removed bool
	for _, c := range readCalls(t, logPath) {
		removed = removed || (c[0] == "image" && c[1] == "rm" && c[len(c)-1] == a.tag)
	}
	if !removed {
		t.Fatal("the set was not removed")
	}
}

func TestSweepRemovesOnlyExpiredContainers(t *testing.T) {
	d, logPath := fakeDockerRunner(t, "ok", "")
	d.sweep(context.Background())
	var rm []string
	for _, c := range readCalls(t, logPath) {
		if c[0] == "rm" {
			rm = append(rm, c[len(c)-1])
		}
	}
	if strings.Join(rm, ",") != "kestiro-old" {
		t.Fatalf("removed %v", rm)
	}
}

func TestPrepareRefusesBadInput(t *testing.T) {
	d, _ := fakeDockerRunner(t, "ok", "")
	dir := t.TempDir()
	for name, change := range map[string]func(*PrepareSpec){
		"no key":              func(p *PrepareSpec) { p.Key = "" },
		"no folder":           func(p *PrepareSpec) { p.WorkDir = "" },
		"option as a package": func(p *PrepareSpec) { p.SystemPackages = []string{"--allow-unauthenticated"} },
		"shell as a package":  func(p *PrepareSpec) { p.SystemPackages = []string{"a;id"} },
		"option as an image":  func(p *PrepareSpec) { p.Image = "--privileged" },
		"credential in env":   func(p *PrepareSpec) { p.Env = map[string]string{"NPM_TOKEN": "x"} },
	} {
		ps := npmPrepare(dir)
		change(&ps)
		if _, err := d.Prepare(context.Background(), ps); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// TestREQ_ENT010_NoRegistriesMeansNoNetwork: a project that needs no
// packages gets a step that can reach nothing at all.
func TestREQ_ENT010_NoRegistriesMeansNoNetwork(t *testing.T) {
	px, err := newDownloadProxy(nil, DownloadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	for _, h := range []string{"registry.npmjs.org", "example.com", "127.0.0.1", "169.254.169.254"} {
		if px.Allowed(h, 443) || px.Allowed(h, 80) {
			t.Errorf("%s can be reached", h)
		}
	}
	d, _ := fakeDockerRunner(t, "ok", "")
	ps := npmPrepare(t.TempDir())
	ps.Hosts = nil
	p, err := d.Prepare(context.Background(), ps)
	if err != nil || len(p.Info.Hosts) != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	// Offline, nothing installed yet: say so, and download nothing.
	ps = npmPrepare(t.TempDir())
	ps.Key, ps.StoredOnly = "never installed", true
	if _, err := d.Prepare(context.Background(), ps); !errors.Is(err, ErrNotStored) {
		t.Fatalf("got %v", err)
	}
}

func TestPodmanIsRecognized(t *testing.T) {
	d, logPath := fakeDockerRunner(t, "podman", "")
	if err := d.Available(context.Background()); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"node:22": "docker.io/library/node:22", "team/app:1": "docker.io/team/app:1",
		"mcr.microsoft.com/dotnet/sdk:9.0": "mcr.microsoft.com/dotnet/sdk:9.0", "localhost/x:1": "localhost/x:1"} {
		if got := d.imageRef(in); got != want {
			t.Errorf("%s became %s", in, got)
		}
	}
	if _, err := d.Run(context.Background(), Spec{Purpose: PurposeVerify, Image: "busybox", Cmd: []string{"true"}, Timeout: 20 * time.Second}); err != nil {
		t.Fatal(err)
	}
	for _, c := range readCalls(t, logPath) {
		if c[0] == "run" && (hasArg(c, "--init") || !hasArg(c, "docker.io/library/busybox")) {
			t.Fatalf("not a Podman command line: %v", c)
		}
	}
}

func TestTarProject(t *testing.T) {
	dir := projectDir(t, map[string]string{"a.txt": "a", "sub/run.sh": "#!/bin/sh\r\necho hi\r\n", "node_modules/p/i.js": "x", "sub/.venv/bin/python": "x"})
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	links := os.Symlink(outside, filepath.Join(dir, "leak.txt")) == nil && os.Symlink("a.txt", filepath.Join(dir, "ok.txt")) == nil
	pr, pw := io.Pipe()
	var sent []string
	go func() {
		tw := tar.NewWriter(pw)
		err := tarProject(tw, dir, &sent)
		if err == nil {
			err = tw.Close()
		}
		pw.CloseWithError(err)
	}()
	got := map[string]*tar.Header{}
	body := map[string]string{}
	tr := tar.NewReader(pr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		got[h.Name], body[h.Name] = h, string(b)
		if h.Uid != guestNobody || h.Gid != guestNobody {
			t.Errorf("%s belongs to %d", h.Name, h.Uid)
		}
	}
	for _, bad := range []string{"work/node_modules/p/i.js", "work/sub/.venv/bin/python", "work/leak.txt"} {
		if got[bad] != nil {
			t.Errorf("%s was copied", bad)
		}
	}
	if links && (got["work/ok.txt"] == nil || got["work/ok.txt"].Linkname != "a.txt") {
		t.Error("a link inside the project was lost")
	}
	if runtime.GOOS == "windows" {
		if h := got["work/sub/run.sh"]; h.Mode&0o111 == 0 || strings.Contains(body["work/sub/run.sh"], "\r") {
			t.Errorf("a script from Windows cannot start: mode %o, %q", h.Mode, body["work/sub/run.sh"])
		}
	}
	want := 2
	if links {
		want = 3
	}
	if len(sent) != want {
		t.Fatalf("reported %v", sent)
	}
}

// .NET does not start for a user whose listed home folder is missing, so the
// container user gets one. Everyone else in the image stays as they are.
func TestContainerUserHasAHome(t *testing.T) {
	const mine = "nobody:x:65534:65534:nobody:/kestiro/home:/bin/sh\n"
	for _, c := range []struct{ old, want string }{
		{"root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\napp:x:1654:1654::/home/app:/bin/sh\n",
			"root:x:0:0:root:/root:/bin/bash\n" + mine + "app:x:1654:1654::/home/app:/bin/sh\n"},
		{"root:x:0:0:root:/root:/bin/sh\nnfs:x:65534:65534::/x:/bin/false\nnobody:x:99:99::/:/bin/false", "root:x:0:0:root:/root:/bin/sh\n" + mine},
		{"", mine},
	} {
		if got := string(userList([]byte(c.old))); got != c.want {
			t.Errorf("%q\ngot  %q\nwant %q", c.old, got, c.want)
		}
	}
}
