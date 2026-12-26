// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package job

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The project's files win over what installing the packages left in the same
// place, and nothing is ever written through a link that was left there.
func TestProjectReplacesWhatTheInstallLeft(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	for name, to := range map[string]string{"linked.txt": victim, "folder": outside} {
		if err := os.Symlink(to, filepath.Join(work, name)); err != nil {
			t.Skipf("this computer does not let me make links: %v", err)
		}
	}
	for _, dir := range []string{"was-a-folder/x", "node_modules/pkg"} {
		if err := os.MkdirAll(filepath.Join(work, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(work, "old.txt"), []byte("a longer old text"), 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Unix(1_600_000_000, 0)
	var b bytes.Buffer
	n, err := Write(&b, Job{Cmd: []string{"true"}}, func(tw *tar.Writer) error {
		for _, h := range []tar.Header{
			{Name: "work/", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "work/linked.txt", Typeflag: tar.TypeReg},
			{Name: "work/folder/", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "work/folder/victim", Typeflag: tar.TypeReg},
			{Name: "work/was-a-folder", Typeflag: tar.TypeReg},
			{Name: "work/old.txt", Typeflag: tar.TypeReg},
			{Name: "work/new/deep/file", Typeflag: tar.TypeReg},
		} {
			h.ModTime = when
			if h.Typeflag == tar.TypeReg {
				h.Mode, h.Size = 0o644, 3
			}
			if err := tw.WriteHeader(&h); err != nil {
				return err
			}
			if h.Size > 0 {
				if _, err := tw.Write([]byte("new")); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil || n != int64(b.Len()) || n%BlockAlign != 0 {
		t.Fatal(n, b.Len(), err)
	}
	if _, err := Read(&b, func(Job) (Place, error) { return Place{Dir: work, UID: -1, GID: -1}, nil }); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"linked.txt", "folder/victim", "was-a-folder", "old.txt", "new/deep/file"} {
		p := filepath.Join(work, filepath.FromSlash(name))
		got, err := os.ReadFile(p)
		if err != nil || string(got) != "new" {
			t.Errorf("%s: %q %v", name, got, err)
		}
		if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() || !st.ModTime().Equal(when) {
			t.Errorf("%s is not the project's file with its time: %v", name, err)
		}
	}
	if got, _ := os.ReadFile(victim); string(got) != "safe" {
		t.Fatalf("ESCAPE: a file outside now holds %q", got)
	}
	if _, err := os.Stat(filepath.Join(work, "node_modules", "pkg")); err != nil {
		t.Error("the installed packages are gone")
	}
}

func TestReadRefusesAnotherVersion(t *testing.T) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	doc := []byte(`{"version":1,"cmd":["true"]}`)
	_ = tw.WriteHeader(&tar.Header{Name: Entry, Mode: 0o600, Size: int64(len(doc)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(doc)
	_ = tw.Close()
	if _, err := Read(&b, func(Job) (Place, error) { t.Fatal("used"); return Place{}, nil }); err == nil {
		t.Fatal("accepted")
	}
}

// A list of commands is read back whole, cut at the end when it is too long,
// and never read half: the machine that writes it is not trusted.
func TestReportOfRunningCommands(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const at = 3 * BlockAlign
	if err := f.Truncate(at + ReportSize); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadReport(f, at); ok {
		t.Fatal("a list was read from an empty disk")
	}
	want := []string{"sh -c \"x\"", "node server.js \xff"}
	if err := WriteReport(f, at, want); err != nil {
		t.Fatal(err)
	}
	if got, ok := ReadReport(f, at); !ok || len(got) != 2 || got[0] != want[0] {
		t.Fatalf("%q %v", got, ok)
	}
	if err := WriteReport(f, at, nil); err != nil {
		t.Fatal(err)
	}
	if got, ok := ReadReport(f, at); !ok || len(got) != 0 {
		t.Fatalf("%q %v", got, ok)
	}
	many := []string{"the busiest"}
	for range 1000 {
		many = append(many, strings.Repeat("a", 2000))
	}
	if err := WriteReport(f, at, many); err != nil {
		t.Fatal(err)
	}
	got, ok := ReadReport(f, at)
	if st, _ := f.Stat(); !ok || len(got) < 20 || got[0] != many[0] || st.Size() != at+ReportSize {
		t.Fatalf("%d commands, %v, %d bytes", len(got), ok, st.Size())
	}
	for _, bad := range []struct {
		off  int64
		what string
	}{{at + 100, "x"}, {at + 8, "\xff\xff\xff\xff"}, {at, "?"}} {
		if err := WriteReport(f, at, many); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte(bad.what), bad.off); err != nil {
			t.Fatal(err)
		}
		if got, ok := ReadReport(f, at); ok || len(got) > 0 {
			t.Errorf("a damaged list was read (%d)", bad.off)
		}
	}
}
