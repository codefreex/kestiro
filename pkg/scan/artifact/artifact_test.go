// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

type entry struct {
	name string
	body []byte
	mode int64
	typ  byte
	link string
}

func tarBytes(t *testing.T, es []entry, gz bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w *tar.Writer
	var g *gzip.Writer
	if gz {
		g = gzip.NewWriter(&buf)
		w = tar.NewWriter(g)
	} else {
		w = tar.NewWriter(&buf)
	}
	for _, e := range es {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		h := &tar.Header{Name: e.name, Mode: mode, Size: int64(len(e.body)), Typeflag: typ, Linkname: e.link, Format: tar.FormatGNU}
		if typ != tar.TypeReg {
			h.Size = 0
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			w.Write(e.body)
		}
	}
	w.Close()
	if g != nil {
		g.Close()
	}
	return buf.Bytes()
}

func write(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func rules(r *Report) string {
	var s []string
	for _, f := range r.Findings {
		s = append(s, strings.TrimPrefix(f.RuleID, "artifact/")+"@"+f.Location.File)
	}
	return strings.Join(s, " ")
}

func TestREQ_WP3_ArtifactScanNpmPackage(t *testing.T) {
	elf, err := os.ReadFile(filepath.Join("..", "..", "binary", "triage", "testdata", "elf-weak.bin"))
	if err != nil {
		t.Fatal(err)
	}
	pkg := tarBytes(t, []entry{
		{name: "package/package.json", body: []byte(`{"name":"left-pad-x","scripts":{"postinstall":"node collect.js"}}`)},
		{name: "package/index.js", body: []byte("module.exports = 1\n")},
		{name: "package/bin/helper", body: elf, mode: 0o4755},
		{name: "../../etc/cron.d/evil", body: []byte("x")},
		{name: "/abs/path", body: []byte("x")},
		{name: "package/link", typ: tar.TypeSymlink, link: "/etc/passwd"},
	}, true)
	dest := filepath.Join(t.TempDir(), "out")
	rep, err := Extract(context.Background(), write(t, "left-pad-x-1.0.0.tgz", pkg), dest, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Type != TypeNPM || rep.Files != 3 || len(rep.SHA256) != 64 {
		t.Fatalf("report: %+v", rep)
	}
	got := rules(rep)
	for _, want := range []string{"npm-install-script@package/package.json", "setuid-file@package/bin/helper", "prebuilt-program@package/bin/helper"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if len(rep.Skipped) != 3 {
		t.Errorf("skipped: %v", rep.Skipped)
	}
	// Nothing escaped the folder, and the setuid bit is gone.
	if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "etc")); err == nil {
		t.Fatal("an entry escaped the extraction folder")
	}
	fi, err := os.Stat(filepath.Join(dest, "package", "bin", "helper"))
	if err != nil || fi.Mode()&os.ModeSetuid != 0 {
		t.Fatalf("helper: %v %v", fi, err)
	}
	if _, err := os.Lstat(filepath.Join(dest, "package", "link")); err == nil {
		t.Fatal("a link was written")
	}
	for _, f := range rep.Findings {
		if f.Label != "lead" {
			t.Errorf("artifact findings start as leads: %+v", f)
		}
	}
}

func TestArtifact_WheelPthAndZipSafety(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, body string) {
		w, _ := zw.Create(name)
		w.Write([]byte(body))
	}
	add("evil_pkg/__init__.py", "")
	add("evil_pkg-1.0.dist-info/METADATA", "Name: evil_pkg\n")
	add("zzz_evil.pth", "import os; os.system('curl x')\n")
	add("../outside.txt", "x")
	zw.Close()
	rep, err := Extract(context.Background(), write(t, "evil_pkg-1.0-py3-none-any.whl", buf.Bytes()), filepath.Join(t.TempDir(), "w"), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Type != TypeWheel || !strings.Contains(rules(rep), "python-pth-code@zzz_evil.pth") || len(rep.Skipped) != 1 {
		t.Fatalf("wheel: %+v %s", rep, rules(rep))
	}
}

func TestArtifact_ContainerImageLayers(t *testing.T) {
	layer1 := tarBytes(t, []entry{
		{name: "etc/passwd", body: []byte("root:x:0:0::/root:/bin/sh\n")},
		{name: "usr/bin/su", body: []byte("not really a program"), mode: 0o4755},
		{name: "opt/app/config.yaml", body: []byte("debug: true\n"), mode: 0o666},
		{name: "opt/app/old.txt", body: []byte("gone")},
	}, false)
	layer2 := tarBytes(t, []entry{{name: "opt/app/.wh.old.txt"}, {name: "opt/app/main.py", body: []byte("print(1)\n")}}, true)
	img := tarBytes(t, []entry{
		{name: "manifest.json", body: []byte(`[{"Config":"cfg.json","RepoTags":["app:1"],"Layers":["l1/layer.tar","l2/layer.tar"]}]`)},
		{name: "cfg.json", body: []byte(`{}`)},
		{name: "l1/layer.tar", body: layer1},
		{name: "l2/layer.tar", body: layer2},
	}, false)
	dest := filepath.Join(t.TempDir(), "img")
	rep, err := Extract(context.Background(), write(t, "app.tar", img), dest, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Type != TypeImage || rep.Layers != 2 {
		t.Fatalf("image: %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(dest, "rootfs", "opt", "app", "old.txt")); err == nil {
		t.Error("the whiteout did not remove old.txt")
	}
	if _, err := os.Stat(filepath.Join(dest, "rootfs", "opt", "app", "main.py")); err != nil {
		t.Error("the second layer's file is missing")
	}
	got := rules(rep)
	if !strings.Contains(got, "setuid-file@rootfs/usr/bin/su") || !strings.Contains(got, "world-writable@rootfs/opt/app/config.yaml") || strings.Contains(got, "prebuilt-program") {
		t.Fatalf("image findings: %s", got)
	}
}

func TestArtifact_Limits(t *testing.T) {
	big := tarBytes(t, []entry{{name: "zeros.bin", body: make([]byte, 3<<20)}}, true)
	_, err := Extract(context.Background(), write(t, "bomb.tgz", big), filepath.Join(t.TempDir(), "b"), Limits{MaxTotal: 1 << 20})
	if err == nil || !strings.Contains(err.Error(), "more than 1 MB") {
		t.Fatalf("total cap: %v", err)
	}
	many := make([]entry, 30)
	for i := range many {
		many[i] = entry{name: "f" + strings.Repeat("x", i), body: []byte("a")}
	}
	if _, err := Extract(context.Background(), write(t, "many.tar", tarBytes(t, many, false)), filepath.Join(t.TempDir(), "m"), Limits{MaxEntries: 10}); err == nil {
		t.Fatal("entry cap not enforced")
	}
	if _, err := Extract(context.Background(), write(t, "notes.txt", []byte("plain text, not an archive")), filepath.Join(t.TempDir(), "n"), Limits{}); err != ErrUnknownType {
		t.Fatalf("text file: %v", err)
	}
}

// TestREQ_DET018_ImageLayoutOfToday reads an image as builders write it now:
// an index that points to an index, records about the build beside the
// image, layers packed with zstd, and folders that a layer replaces.
func TestREQ_DET018_ImageLayoutOfToday(t *testing.T) {
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	files := []entry{}
	blob := func(b []byte) string {
		h := sha256.Sum256(b)
		d := hex.EncodeToString(h[:])
		files = append(files, entry{name: "blobs/sha256/" + d, body: b})
		return "sha256:" + d
	}
	l1 := blob(enc.EncodeAll(tarBytes(t, []entry{
		{name: "lib/apk/db/installed", body: []byte("P:musl\nV:1.2.4-r0\n")},
		{name: "opt/app/old.txt", body: []byte("gone")},
		{name: "opt/app/sub/older.txt", body: []byte("gone")},
		{name: "etc/config", body: []byte("replaced by a link")},
	}, false), nil))
	l2 := blob(tarBytes(t, []entry{
		{name: "opt/app/new.txt", body: []byte("new")},
		{name: "opt/app/.wh..wh..opq"},
		{name: "etc/config", typ: tar.TypeSymlink, link: "/opt/app/new.txt"},
	}, true))
	const img, idx = "application/vnd.oci.image.manifest.v1+json", "application/vnd.oci.image.index.v1+json"
	other := blob([]byte(`{"layers":[]}`))
	m := blob(fmt.Appendf(nil, `{"mediaType":%q,"layers":[{"digest":%q},{"digest":%q},{"digest":"sha256:../../../../etc/passwd"}]}`, img, l1, l2))
	record := blob([]byte(`{"layers":[{"digest":"sha256:00000000000000000000000000000000"}]}`))
	inner := blob(fmt.Appendf(nil, `{"mediaType":%q,"manifests":[{"digest":%q,"platform":{"os":"unknown","architecture":"unknown"}},{"digest":%q,"platform":{"os":"linux","architecture":"arm64"}},{"digest":%q,"platform":{"os":"linux","architecture":"amd64"}}]}`, idx, record, other, m))
	files = append(files, entry{name: "oci-layout", body: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		entry{name: "index.json", body: fmt.Appendf(nil, `{"schemaVersion":2,"manifests":[{"mediaType":%q,"digest":%q}]}`, idx, inner)})
	dest := filepath.Join(t.TempDir(), "img")
	rep, err := Extract(context.Background(), write(t, "app.tar", tarBytes(t, files, false)), dest, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Type != TypeImage || rep.Layers != 2 {
		t.Fatalf("image: %+v", rep)
	}
	for name, want := range map[string]bool{"lib/apk/db/installed": true, "opt/app/new.txt": true, "opt/app/old.txt": false, "opt/app/sub/older.txt": false, "etc/config": false} {
		if _, err := os.Lstat(filepath.Join(dest, "rootfs", filepath.FromSlash(name))); (err == nil) != want {
			t.Errorf("%s is there: %v, want %v", name, err == nil, want)
		}
	}
}
