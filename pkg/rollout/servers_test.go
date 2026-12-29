// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The mv of three systems. Each one is the real mv behind the options that the
// system has.
const (
	// macOS and BSD: no -T, and a link to a folder is followed.
	bsdMv = `for a; do case $a in -*[!fhinv-]*) echo "mv: illegal option" >&2; echo "usage: mv [-f | -i | -n] [-hv] source target" >&2; exit 64;; esac; done
case $1 in -*h*) shift; exec "$REAL" -fT "$@";; esac
exec "$REAL" "$@"`
	// The same without -h.
	oldMv = `for a; do case $a in -*[!finv-]*) echo "mv: illegal option" >&2; echo "usage: mv [-f | -i | -n] [-v] source target" >&2; exit 64;; esac; done
exec "$REAL" "$@"`
	// The one of this computer.
	anyMv   = `exec "$REAL" "$@"`
	linuxMv = `case $1 in -*h*) echo "mv: invalid option -- 'h'" >&2; exit 1;; esac
exec "$REAL" "$@"`
)

// server is a stand-in for a server: a folder with a release that is live, and
// only these programs.
type server struct {
	t        *testing.T
	sh       string
	env      []string
	bin, app string // paths as the shell writes them
}

func newServer(t *testing.T, mv string, programs ...string) *server {
	t.Helper()
	s := &server{t: t, env: os.Environ()}
	var err error
	if s.sh, err = exec.LookPath("sh"); err != nil {
		t.Skip("there is no shell on this computer")
	}
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		// The links of Git's own programs, which need no special rights.
		s.env = append(s.env, "MSYS=winsymlinks:sys")
		dir = strings.TrimSpace(s.run(`cygpath -u "$1"`, dir))
	}
	s.bin, s.app = dir+"/bin", dir+"/shop"
	if !folderName.MatchString(s.app) {
		t.Skipf("%s cannot be the folder of an app", s.app)
	}
	s.run(`set -e; mkdir -p "$1" "$2/releases/v1"; echo v1 > "$2/releases/v1/mode"; ln -s releases/v1 "$2/current"`, s.bin, s.app)
	for _, p := range append([]string{"sh", "mktemp", "mkdir", "ln", "readlink", "rm", "tar", "gzip", "cat", "mv"}, programs...) {
		real := strings.TrimSpace(s.run(`command -v "$1"`, p))
		text := `exec "$REAL" "$@"`
		if p == "mv" {
			text = mv
			if mv != anyMv && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
				t.Skip("the stand-ins need the mv of Linux")
			}
		}
		s.run(`printf '#!/bin/sh\nREAL=%s\n%s\n' "$2" "$3" > "$1" && chmod +x "$1"`, s.bin+"/"+p, real, text)
	}
	return s
}

func (s *server) run(script string, args ...string) string {
	s.t.Helper()
	cmd := exec.Command(s.sh, append([]string{"-c", script, "sh"}, args...)...)
	cmd.Env = s.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		s.t.Fatalf("%s: %v %s", script, err, out)
	}
	return string(out)
}

// servers is a target whose ssh runs the command here, with the programs of
// the stand-in only. Like a login shell that is csh, it stops at a "!" before
// anything but a space, and at more than one line.
func (s *server) servers(release string) *Servers {
	src := s.t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "mode"), []byte(release+"\n"), 0o600); err != nil {
		s.t.Fatal(err)
	}
	for _, e := range s.env[len(os.Environ()):] {
		k, v, _ := strings.Cut(e, "=")
		s.t.Setenv(k, v)
	}
	return &Servers{Hosts: []string{"web1"}, Folder: s.app, Source: src, Release: release,
		SSH: []string{s.sh, "-c", `PATH=$0; export PATH; for a; do :; done
case $a in *![!\ ]*|*"
"*) echo "csh: Event not found, or unmatched quote" >&2; exit 1;; esac; eval "$a"`, s.bin}}
}

// state is what is live, and every name in the folders of the app.
func (s *server) state() string {
	return s.run(`cd "$1"; readlink current; cat current/mode; ls -A . releases releases/v1`, s.app)
}

func TestREQ_FIX011_TheLinkIsReplacedInOneStepOnEverySystem(t *testing.T) {
	for _, c := range []struct {
		name, mv string
		programs []string
	}{
		{"this computer", anyMv, []string{"perl"}},
		{"linux", linuxMv, nil},
		{"bsd", bsdMv, nil},
		{"old mac with perl", oldMv, []string{"perl"}},
		{"old bsd with python", oldMv, []string{"python3"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, p := range c.programs {
				if out, err := exec.Command(p, "--version").Output(); err != nil || len(out) == 0 {
					t.Skipf("%s is not on this computer", p)
				}
				if p == "python3" && runtime.GOOS == "windows" {
					t.Skip("Python on Windows does not know the links of the shell")
				}
			}
			srv := newServer(t, c.mv, c.programs...)
			before := srv.state()
			s := srv.servers("v2")
			ctx := context.Background()
			if old, next, err := s.Versions(ctx); err != nil || old != "v1" || next != "v2" {
				t.Fatal(old, next, err)
			}
			if now := srv.state(); now != before {
				t.Fatalf("looking at the server changed it:\n%s\nbefore:\n%s", now, before)
			}
			if err := s.Start(ctx); err != nil {
				t.Fatal(err)
			}
			if err := s.Shift(ctx, 100); err != nil {
				t.Fatal(err)
			}
			if got := srv.state(); !strings.HasPrefix(got, "releases/v2\nv2\n") || strings.Contains(got, ".current-") {
				t.Fatalf("the new release is not live:\n%s", got)
			}
			if err := s.Back(ctx); err != nil {
				t.Fatal(err)
			}
			if got := srv.state(); !strings.HasPrefix(got, "releases/v1\nv1\n") || strings.Contains(got, ".current-") {
				t.Fatalf("the old release is not live again:\n%s", got)
			}
			// What is no link is never replaced or moved into.
			srv.run(`cd "$1"; rm current; mkdir current; echo own > current/mode`, srv.app)
			if err := s.point(ctx, "web1", "v2"); err == nil || !strings.Contains(err.Error(), "is not a link") {
				t.Fatal(err)
			}
			if got := srv.run(`cd "$1"; ls -A . current`, srv.app); got != ".:\ncurrent\nreleases\n\ncurrent:\nmode\n" {
				t.Fatalf("a folder of the user was changed: %q", got)
			}
		})
	}
}

// Without any program that can do it, nothing on the server changes.
func TestREQ_FIX011_AServerThatCannotReplaceTheLinkIsLeftAlone(t *testing.T) {
	srv := newServer(t, oldMv)
	before := srv.state()
	s := srv.servers("v2")
	var rec Record
	err := Run(context.Background(), s, Options{}, &rec)
	if err == nil || !strings.Contains(err.Error(), "Install perl or python3") {
		t.Fatal(err)
	}
	if now := srv.state(); now != before {
		t.Fatalf("the server changed:\n%s\nbefore:\n%s", now, before)
	}
}
