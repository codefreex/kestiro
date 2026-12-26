// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Regression tests for defects found in review.

// TestREQ_ENT010_ImageCannotInjectDockerOptions: the image name sits on the
// docker command line before the command, so a name like "--privileged"
// would turn off the isolation. Such names are refused before docker runs.
func TestREQ_ENT010_ImageCannotInjectDockerOptions(t *testing.T) {
	pinned := "busybox@sha256:" + strings.Repeat("a", 64)
	tests := []struct {
		name    string
		purpose Purpose
		image   string
		code    int // 0 = accepted
	}{
		{"plain", PurposeVerify, "busybox", 0},
		{"tag", PurposeVerify, "busybox:1.36.1", 0},
		{"registry with port", PurposeVerify, "localhost:5000/team/app:1.0", 0},
		{"full path", PurposeVerify, "docker.io/library/busybox:1.36.1", 0},
		{"pinned", PurposeExploit, pinned, 0},
		{"tag and digest", PurposeExploit, "ghcr.io/org/img:1@sha256:" + strings.Repeat("0", 64), 0},
		{"privileged option", PurposeVerify, "--privileged", core.ExitUsage},
		{"volume option", PurposeVerify, "-v=/:/host", core.ExitUsage},
		{"option after name", PurposeVerify, "busybox --privileged", core.ExitUsage},
		{"newline", PurposeVerify, "busybox\n--privileged", core.ExitUsage},
		{"empty digest", PurposeExploit, "busybox@sha256:", core.ExitUsage},
		{"short digest", PurposeExploit, "busybox@sha256:abc", core.ExitUsage},
		{"exploit by tag", PurposeExploit, "busybox:latest", core.ExitRefused},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Normalize(Spec{Purpose: tc.purpose, Image: tc.image, Cmd: []string{"true"}})
			if tc.code == 0 {
				if err != nil {
					t.Fatalf("valid image refused: %v", err)
				}
				return
			}
			if core.CodeOf(err) != tc.code {
				t.Fatalf("got %v (code %d), want code %d", err, core.CodeOf(err), tc.code)
			}
		})
	}

	// End to end: docker is never asked to run with an option as the image.
	d, logPath := fakeDockerRunner(t, "ok", "")
	if _, err := d.Run(context.Background(), Spec{Purpose: PurposeVerify, Image: "--privileged", Cmd: []string{"busybox", "sh"}}); err == nil {
		t.Fatal("an option was accepted as the image")
	}
	if b, err := os.ReadFile(logPath); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "run\x1f") || strings.HasPrefix(line, "pull\x1f") {
				t.Fatalf("docker was called with the bad image: %q", line)
			}
		}
	}
}

// TestEgressWildcardNeverMatchesIPLiteral: a wildcard such as "*.0.1" used
// to match "127.0.0.1", and because the host was an IP literal the internal
// address check was then skipped, opening the host's loopback.
func TestEgressWildcardNeverMatchesIPLiteral(t *testing.T) {
	px, err := NewEgressProxy([]string{"*.0.1", "*.1:8080", "10.0.0.5:9000", "*.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		host      string
		port      int
		allowed   bool
		literally bool
	}{
		{"127.0.0.1", 80, false, false},
		{"127.0.0.1", 8080, false, false},
		{"10.0.0.1", 8080, false, false},
		{"::1", 8080, false, false},
		{"10.0.0.5", 9000, true, true}, // an exact rule naming the IP
		{"10.0.0.5", 9001, false, false},
		{"api.example.com", 443, true, false},
		{"1.2.3.4.example.com", 443, true, false}, // a domain name: still checked when resolved
	}
	for _, tc := range tests {
		if got := px.Allowed(tc.host, tc.port); got != tc.allowed {
			t.Errorf("Allowed(%s, %d) = %v, want %v", tc.host, tc.port, got, tc.allowed)
		}
		if got := px.allowedLiterally(tc.host, tc.port); got != tc.literally {
			t.Errorf("allowedLiterally(%s, %d) = %v, want %v", tc.host, tc.port, got, tc.literally)
		}
	}
	// The dial itself refuses loopback unless an exact rule names it.
	if c, err := px.dial("127.0.0.1", 9); err == nil {
		c.Close()
		t.Fatal("dial reached loopback without an exact rule")
	}
}

// TestDockerProbeDoesNotCacheCallerCancel: a caller that gives up early must
// not leave "Docker did not answer" cached for the next caller.
func TestDockerProbeDoesNotCacheCallerCancel(t *testing.T) {
	d, _ := fakeDockerRunner(t, "ok", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.Available(ctx); err == nil {
		t.Fatal("a cancelled check reported Docker as available")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	if err := d.Available(ctx2); err != nil {
		t.Fatalf("the cancelled check was cached: %v", err)
	}
}

// TestBindMountKeepsUnusualPaths: --volume split host paths on ":", so a
// read-only project folder named "a:b" could not be mounted. --mount fields
// are CSV, and the source is quoted when it contains a comma or quote.
func TestBindMountKeepsUnusualPaths(t *testing.T) {
	tests := []struct {
		src  string
		ro   bool
		want []string
	}{
		{"/src", true, []string{"type=bind", "source=/src", "target=/work", "readonly"}},
		{"/home/u/a:b", false, []string{"type=bind", "source=/home/u/a:b", "target=/work"}},
		{`/home/u/a,b"c`, true, []string{"type=bind", `source=/home/u/a,b"c`, "target=/work", "readonly"}},
		{`C:\Users\me\My Project`, true, []string{"type=bind", `source=C:\Users\me\My Project`, "target=/work", "readonly"}},
	}
	for _, tc := range tests {
		v := bindMount(tc.src, GuestWorkDir, tc.ro)
		fields, err := csv.NewReader(strings.NewReader(v)).Read()
		if err != nil {
			t.Fatalf("%q is not valid CSV: %v", v, err)
		}
		if strings.Join(fields, "|") != strings.Join(tc.want, "|") {
			t.Fatalf("bindMount(%q) fields %q, want %q", tc.src, fields, tc.want)
		}
	}
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("this computer cannot create symbolic links here: %v", err)
	}
}

// TestCopyTreeFollowsLinkedRoot: when the project folder itself is a link,
// the copy and the job image used to come out empty.
func TestCopyTreeFollowsLinkedRoot(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "src", "main.go"), []byte("package main"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	symlinkOrSkip(t, real, link)

	dst := filepath.Join(t.TempDir(), "copy")
	if err := copyTree(link, dst); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "src", "main.go")); err != nil || string(b) != "package main" {
		t.Fatalf("copy of a linked project folder is missing files: %v", err)
	}

	var img bytes.Buffer
	if err := WriteJobImage(&img, GuestJob{Cmd: []string{"true"}}, link); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := ReadJobImage(&img, out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "src", "main.go")); err != nil {
		t.Fatalf("job image of a linked project folder is missing files: %v", err)
	}
}

// TestJobImageRefusesWritingThroughLinks: each link passes the plain-text
// check, but together they lead out of the work folder; a later entry must
// not be written there.
func TestJobImageRefusesWritingThroughLinks(t *testing.T) {
	probe := t.TempDir()
	symlinkOrSkip(t, "x", filepath.Join(probe, "l"))

	jobJSON := []byte(fmt.Sprintf(`{"version":%d,"cmd":["true"]}`, JobVersion))
	type entry struct {
		name, link, body string
		typ              byte
	}
	tests := []struct {
		name    string
		entries []entry
		escaped string // path relative to the parent of dst that must not exist
	}{
		{
			name: "chained links",
			entries: []entry{
				{name: "work/a/b/", typ: tar.TypeDir},
				{name: "work/c/", typ: tar.TypeDir},
				{name: "work/a/b/s", link: "../../c", typ: tar.TypeSymlink},
				// Text: a/b/s/../../.. = work folder. Real: c/../.. = its parent.
				{name: "work/a/b/x", link: "s/../../..", typ: tar.TypeSymlink},
				{name: "work/a/b/x/escaped.txt", body: "owned", typ: tar.TypeReg},
			},
			escaped: "escaped.txt",
		},
		{
			name: "file over a link",
			entries: []entry{
				{name: "work/a/b/", typ: tar.TypeDir},
				{name: "work/c/", typ: tar.TypeDir},
				{name: "work/a/b/s", link: "../../c", typ: tar.TypeSymlink},
				{name: "work/a/b/f", link: "s/../../../victim.txt", typ: tar.TypeSymlink},
				{name: "work/a/b/f", body: "owned", typ: tar.TypeReg},
			},
			escaped: "victim.txt",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			tw.WriteHeader(&tar.Header{Name: jobEntry, Mode: 0o600, Size: int64(len(jobJSON)), Typeflag: tar.TypeReg})
			tw.Write(jobJSON)
			for _, e := range tc.entries {
				h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o644, Linkname: e.link, Size: int64(len(e.body))}
				if err := tw.WriteHeader(h); err != nil {
					t.Fatal(err)
				}
				if e.body != "" {
					tw.Write([]byte(e.body))
				}
			}
			tw.Close()
			parent := t.TempDir()
			dst := filepath.Join(parent, "work")
			if err := os.Mkdir(dst, 0o700); err != nil {
				t.Fatal(err)
			}
			_, err := ReadJobImage(&buf, dst)
			if _, serr := os.Stat(filepath.Join(parent, tc.escaped)); serr == nil {
				t.Fatalf("ESCAPE: an entry was written outside the work folder (err=%v)", err)
			}
			if err == nil || !strings.Contains(err.Error(), "link") && !strings.Contains(err.Error(), "escapes") {
				t.Fatalf("the job image was not refused for its links: %v", err)
			}
		})
	}
}
