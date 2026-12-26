// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ext4

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// image reads an image back, following only what is written in it.
type image struct {
	t        *testing.T
	b        []byte
	perGroup uint32
}

func readImage(t *testing.T, path string) *image {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if le.Uint16(b[1024+56:]) != 0xEF53 || int64(le.Uint32(b[1024+4:]))*blockSize != int64(len(b)) {
		t.Fatal("no valid superblock")
	}
	return &image{t: t, b: b, perGroup: le.Uint32(b[1024+40:])}
}

func (m *image) inode(n uint32) []byte {
	g, i := (n-1)/m.perGroup, (n-1)%m.perGroup
	table := le.Uint32(m.b[blockSize+g*descSize+8:])
	at := int64(table)*blockSize + int64(i)*inodeSize
	return m.b[at : at+inodeSize]
}

func (m *image) content(ino []byte) []byte {
	size := int64(le.Uint32(ino[4:])) | int64(le.Uint32(ino[108:]))<<32
	if le.Uint32(ino[32:])&flagExtents == 0 {
		return ino[40 : 40+size]
	}
	out := make([]byte, (size+blockSize-1)/blockSize*blockSize)
	var walk func(b []byte)
	walk = func(b []byte) {
		if le.Uint16(b) != extentMagic {
			m.t.Fatal("no extent header")
		}
		for i := range int(le.Uint16(b[2:])) {
			e := b[12+12*i:]
			if le.Uint16(b[6:]) > 0 {
				walk(m.b[int64(le.Uint32(e[4:]))*blockSize:])
				continue
			}
			n, from := int64(le.Uint16(e[4:]))*blockSize, int64(le.Uint32(e[8:]))*blockSize
			copy(out[int64(le.Uint32(e))*blockSize:], m.b[from:from+n])
		}
	}
	walk(ino[40:])
	return out[:size]
}

func (m *image) dir(ino []byte) map[string]uint32 {
	list := map[string]uint32{}
	b := m.content(ino)
	for at := 0; at < len(b); {
		n, size := le.Uint32(b[at:]), int(le.Uint16(b[at+4:]))
		list[string(b[at+8:at+8+int(b[at+6])])] = n
		at += size
	}
	return list
}

func (m *image) find(name string) []byte {
	ino := m.inode(rootIno)
	for _, p := range parts(name) {
		n, ok := m.dir(ino)[p]
		if !ok {
			return nil
		}
		ino = m.inode(n)
	}
	return ino
}

type entry struct {
	h    tar.Header
	body []byte
}

func tarOf(t *testing.T, list []entry) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range list {
		h := e.h
		h.Size = int64(len(e.body))
		if h.Format = tar.FormatPAX; h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &b
}

func build(t *testing.T, opt Options, fill func(w *Writer) error) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "disk.ext4")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := NewWriter(f, opt)
	if err := fill(w); err != nil {
		t.Fatal(err)
	}
	size, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := f.Stat(); st.Size() != size {
		t.Fatalf("the file has %d bytes, the image %d", st.Size(), size)
	}
	return p
}

// fsck runs the real checker when there is one (every Linux system has it).
func fsck(t *testing.T, p string) {
	t.Helper()
	bin, err := exec.LookPath("e2fsck")
	if err != nil {
		if _, err := os.Stat("/sbin/e2fsck"); err != nil {
			t.Log("e2fsck is not installed: the image was only read back")
			return
		}
		bin = "/sbin/e2fsck"
	}
	out, err := exec.Command(bin, "-fn", p).CombinedOutput()
	text := string(out)
	// The only thing it may miss is the folder for rescued files.
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "", strings.HasPrefix(l, "e2fsck "), strings.HasPrefix(l, "Pass "), strings.HasPrefix(l, "/lost+found not found"),
			strings.Contains(l, " files (") && strings.HasSuffix(l, " blocks"), strings.HasSuffix(l, "WARNING: Filesystem still has errors **********"):
		default:
			t.Errorf("e2fsck: %s", l)
		}
	}
	if t.Failed() {
		t.Fatalf("%v\n%s", err, text)
	}
}

func TestImageHoldsWhatTheTarHolds(t *testing.T) {
	when := time.Unix(1_700_000_000, 123_456_789)
	rnd := rand.New(rand.NewSource(1)) //nolint:gosec // test data
	big := make([]byte, 3<<20+17)
	rnd.Read(big)
	long := strings.Repeat("d/", 40) + "end"
	list := []entry{
		{h: tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: when}},
		{h: tar.Header{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o750, Uid: 70000, Gid: 65534, ModTime: when}},
		{h: tar.Header{Name: "etc/passwd", Mode: 0o644, ModTime: when}, body: []byte("root:x:0:0\n")},
		{h: tar.Header{Name: "/bin/tool", Mode: 0o4755, Uid: 1, Gid: 2, ModTime: when}, body: big},
		{h: tar.Header{Name: "bin/again", Typeflag: tar.TypeLink, Linkname: "bin/tool"}},
		{h: tar.Header{Name: "empty", Mode: 0o600}},
		{h: tar.Header{Name: "short", Typeflag: tar.TypeSymlink, Linkname: "etc/passwd"}},
		{h: tar.Header{Name: "long", Typeflag: tar.TypeSymlink, Linkname: long}},
		{h: tar.Header{Name: "dev/null", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}},
		{h: tar.Header{Name: "../../outside", Mode: 0o644}, body: []byte("still inside")},
		{h: tar.Header{Name: "twice", Mode: 0o644}, body: []byte("old old old")},
		{h: tar.Header{Name: "twice", Mode: 0o644}, body: []byte("new")},
		{h: tar.Header{Name: "secret/agent", Mode: 0o755}, body: []byte("not wanted")},
	}
	for i := range 3000 { // several blocks of names
		list = append(list, entry{h: tar.Header{Name: fmt.Sprintf("many/a-rather-long-file-name-%05d.js", i), Mode: 0o644}, body: []byte{byte(i)}})
	}
	p := build(t, Options{Label: "kestiro"}, func(w *Writer) error {
		if err := w.AddTar(tarOf(t, list), func(h *tar.Header) bool { return !strings.HasPrefix(h.Name, "secret/") }); err != nil {
			return err
		}
		return w.Mkdir("work", 0o755, 65534, 65534)
	})
	fsck(t, p)
	m := readImage(t, p)
	for _, c := range []struct {
		name, want string
		mode       uint16
		uid, links uint32
	}{
		{"etc/passwd", "root:x:0:0\n", modeReg | 0o644, 0, 1},
		{"bin/tool", string(big), modeReg | 0o4755, 1, 2},
		{"bin/again", string(big), modeReg | 0o4755, 1, 2},
		{"empty", "", modeReg | 0o600, 0, 1},
		{"short", "etc/passwd", modeLink | 0o777, 0, 1},
		{"long", long, modeLink | 0o777, 0, 1},
		{"outside", "still inside", modeReg | 0o644, 0, 1},
		{"twice", "new", modeReg | 0o644, 0, 1},
		{"many/a-rather-long-file-name-02999.js", string([]byte{2999 % 256}), modeReg | 0o644, 0, 1},
	} {
		ino := m.find(c.name)
		if ino == nil {
			t.Errorf("%s is missing", c.name)
			continue
		}
		if got := string(m.content(ino)); got != c.want {
			t.Errorf("%s holds %d other bytes", c.name, len(got))
		}
		if mode, uid, links := le.Uint16(ino), uint32(le.Uint16(ino[2:])), uint32(le.Uint16(ino[26:])); mode != c.mode || uid != c.uid || links != c.links {
			t.Errorf("%s: mode %o owner %d names %d", c.name, mode, uid, links)
		}
	}
	etc := m.find("etc")
	if le.Uint16(etc) != modeDir|0o750 || uint32(le.Uint16(etc[2:]))|uint32(le.Uint16(etc[120:]))<<16 != 70000 {
		t.Error("the owner or mode of a folder is wrong")
	}
	if sec, ns := le.Uint32(etc[16:]), le.Uint32(etc[136:])>>2; int64(sec) != when.Unix() || int(ns) != when.Nanosecond() {
		t.Errorf("time %d.%d", sec, ns)
	}
	if w := m.find("work"); w == nil || le.Uint16(w[2:]) != 65534 {
		t.Error("the added folder is wrong")
	}
	for _, gone := range []string{"dev/null", "secret", "secret/agent"} {
		if m.find(gone) != nil {
			t.Errorf("%s is in the image", gone)
		}
	}
}

func TestImageRefusesNonsense(t *testing.T) {
	for _, c := range []struct {
		name string
		list []entry
		opt  Options
		big  bool
	}{
		{name: "a file inside a link", list: []entry{{h: tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc"}}, {h: tar.Header{Name: "l/passwd"}, body: []byte("x")}}},
		{name: "a second name for nothing", list: []entry{{h: tar.Header{Name: "a", Typeflag: tar.TypeLink, Linkname: "b"}}}},
		{name: "a second name for a folder", list: []entry{{h: tar.Header{Name: "b/", Typeflag: tar.TypeDir}}, {h: tar.Header{Name: "a", Typeflag: tar.TypeLink, Linkname: "b"}}}},
		{name: "a name that is too long", list: []entry{{h: tar.Header{Name: strings.Repeat("n", 256)}}}},
		{name: "too much data", list: []entry{{h: tar.Header{Name: "a"}, body: make([]byte, 2<<20)}}, opt: Options{MaxSize: 1 << 20}, big: true},
		{name: "too many files", list: []entry{{h: tar.Header{Name: "a/b/c"}}, {h: tar.Header{Name: "a/b/d"}}}, opt: Options{MaxFiles: 3}, big: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, err := os.Create(filepath.Join(t.TempDir(), "x"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			err = NewWriter(f, c.opt).AddTar(tarOf(t, c.list), nil)
			if err == nil || errors.Is(err, ErrTooBig) != c.big {
				t.Fatalf("got %v", err)
			}
		})
	}
	// A stream that stops in the middle of a file.
	f, err := os.Create(filepath.Join(t.TempDir(), "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := tarOf(t, []entry{{h: tar.Header{Name: "a"}, body: make([]byte, 100_000)}}).Bytes()
	if err := NewWriter(f, Options{}).AddTar(bytes.NewReader(b[:60_000]), nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v", err)
	}
}

// An empty disk is mostly free space and takes almost no room.
func TestEmptyDisk(t *testing.T) {
	p := build(t, Options{Size: 700 << 20, FreeFiles: 50_000}, func(*Writer) error { return nil })
	fsck(t, p)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sb := make([]byte, 1024)
	if _, err := f.ReadAt(sb, 1024); err != nil {
		t.Fatal(err)
	}
	if blocks, free := le.Uint32(sb[4:]), le.Uint32(sb[12:]); blocks != 700<<20/blockSize || free < blocks*97/100 {
		t.Fatalf("%d of %d blocks are free", free, blocks)
	}
	if free := le.Uint32(sb[16:]); free < 50_000 {
		t.Fatalf("room for %d files", free)
	}
}

// Files of more than 512 MB need a second level of extents.
func TestLongExtentLists(t *testing.T) {
	n := &node{mode: modeReg, extents: nil}
	for i := range uint32(1000) {
		n.extents = append(n.extents, extent{file: i * maxExtentLen, start: 1000 + i*maxExtentLen, n: maxExtentLen})
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := NewWriter(f, Options{})
	if err := w.describe(n); err != nil {
		t.Fatal(err)
	}
	if len(n.leaves) != 3 {
		t.Fatalf("%d leaves", len(n.leaves))
	}
	ino := n.inode()
	if le.Uint16(ino[40+6:]) != 1 || le.Uint16(ino[40+2:]) != 3 || le.Uint32(ino[40+12+12*2:]) != 680*maxExtentLen {
		t.Fatal("the index is wrong")
	}
	leaf := make([]byte, blockSize)
	if _, err := f.ReadAt(leaf, int64(n.leaves[2])*blockSize); err != nil {
		t.Fatal(err)
	}
	if le.Uint16(leaf[2:]) != 320 || le.Uint32(leaf[12+12*319:]) != 999*maxExtentLen {
		t.Fatal("the last leaf is wrong")
	}
}
