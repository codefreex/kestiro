// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Servers puts a new release on a group of servers, one part of them after
// the other. Each server keeps its releases in folders, and a link named
// "current" points to the one that is live:
//
//	/srv/app/releases/2026-12-25-101500/
//	/srv/app/current -> releases/2026-12-25-101500
//
// Kestiro uses the ssh program and its settings, so it needs no key of its
// own. A server named "local" is this machine.
type Servers struct {
	Hosts   []string
	Folder  string // on the servers, for example /srv/app
	Source  string // folder or .tar.gz with the new release
	Release string // name of the new release; default: the time
	Restart string // command that makes the app use the new release
	Verify  string // command that must succeed on a server after the change
	URL     string // address of the app on one server, with {host}

	// SSH is the program and its arguments; default "ssh".
	SSH []string

	before map[string]string // host -> release before
	moved  int               // servers with the new release
}

var (
	hostName    = regexp.MustCompile(`^([A-Za-z0-9._-]+@)?[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?$`)
	folderName  = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	releaseName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$`)
)

// Name implements Target.
func (s *Servers) Name() string {
	if len(s.Hosts) == 1 {
		return "server " + s.Hosts[0]
	}
	return strconv.Itoa(len(s.Hosts)) + " servers"
}

func (s *Servers) sh(ctx context.Context, host, script string, in io.Reader) (string, error) {
	var cmd *exec.Cmd
	if host == "local" {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-c", script)
	} else {
		args := s.SSH
		if len(args) == 0 {
			args = []string{"ssh"}
		}
		args = append(append([]string{}, args...), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10")
		if h, port, ok := strings.Cut(host, ":"); ok {
			host = h
			args = append(args, "-p", port)
		}
		cmd = exec.CommandContext(ctx, args[0], append(args[1:], "--", host, "sh -c "+quote(script))...)
	}
	cmd.Stdin = in
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("%s: %s", host, lastLine(errOut.String()+"\n"+out.String(), err))
	}
	return strings.TrimSpace(out.String()), nil
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Versions implements Target.
func (s *Servers) Versions(ctx context.Context) (string, string, error) {
	if len(s.Hosts) == 0 {
		return "", "", errors.New("name the servers")
	}
	for _, h := range s.Hosts {
		if h != "local" && !hostName.MatchString(h) {
			return "", "", fmt.Errorf("%q is not a server name", h)
		}
	}
	if !folderName.MatchString(s.Folder) || path.Clean(s.Folder) != strings.TrimSuffix(s.Folder, "/") || strings.Count(s.Folder, "/") < 2 && len(s.Folder) < 4 {
		return "", "", fmt.Errorf("%q is not a full folder path on the servers", s.Folder)
	}
	s.Folder = path.Clean(s.Folder)
	if s.Release == "" {
		s.Release = time.Now().UTC().Format("2006-01-02-150405")
	}
	if !releaseName.MatchString(s.Release) {
		return "", "", fmt.Errorf("%q cannot be the name of a release", s.Release)
	}
	s.before = map[string]string{}
	for _, h := range s.Hosts {
		out, err := s.sh(ctx, h, "readlink "+quote(s.Folder+"/current")+" || echo none", nil)
		if err != nil {
			return "", "", err
		}
		rel, ok := strings.CutPrefix(strings.TrimPrefix(out, s.Folder+"/"), "releases/")
		if !ok || !releaseName.MatchString(rel) {
			return "", "", fmt.Errorf("%s: %s/current does not point to a folder in %s/releases, so there is no release to go back to. Set that up once by hand, then Kestiro can do the next ones", h, s.Folder, s.Folder)
		}
		if out, err = s.sh(ctx, h, trySwap(s.Folder), nil); err != nil {
			return "", "", err
		}
		if out != "yes" {
			return "", "", fmt.Errorf("%s: no program on this server can replace the link %s/current in one step, and without that the app would be gone for a moment. Install perl or python3 on it, then try again", h, s.Folder)
		}
		s.before[h] = rel
	}
	return s.before[s.Hosts[0]], s.Release, nil
}

// Remember implements Target: the release that each server had.
func (s *Servers) Remember() map[string]string {
	m := map[string]string{"release": s.Release}
	for h, r := range s.before {
		m["on "+h] = r
	}
	return m
}

// Recall implements Target. Back then looks at every server.
func (s *Servers) Recall(m map[string]string) {
	s.Release, s.moved, s.before = m["release"], len(s.Hosts), map[string]string{}
	for _, h := range s.Hosts {
		s.before[h] = m["on "+h]
	}
}

// Shares implements Target: whole servers only.
func (s *Servers) Shares(want []int) []int {
	n := len(s.Hosts)
	var out []int
	last := 0
	for _, p := range want {
		k := max(1, (p*n+99)/100)
		if p >= 100 {
			k = n
		}
		if k > last {
			out, last = append(out, 100*k/n), k
		}
	}
	return out
}

// Start implements Target: the release is copied to every server, and nothing
// uses it yet.
func (s *Servers) Start(ctx context.Context) error {
	dir := s.Folder + "/releases/" + s.Release
	for _, h := range s.Hosts {
		b, err := s.pack()
		if err != nil {
			return err
		}
		script := "set -e; test ! -e " + quote(dir) + " || { echo the release is already there >&2; exit 1; }; mkdir -p " + quote(dir+".new") +
			" && tar -xzf - -C " + quote(dir+".new") + " && mv " + quote(dir+".new") + " " + quote(dir)
		_, err = s.sh(ctx, h, script, b)
		_ = b.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// pack gives the release as .tar.gz.
// windowsMode gives a file the permissions it needs on a Linux server. Windows
// keeps none: every file looks open to all, and no program can be started.
func windowsMode(p string, fi fs.FileInfo) int64 {
	if !fi.Mode().IsRegular() {
		return 0o755
	}
	f, err := os.Open(p)
	if err != nil {
		return 0o644 // the copy fails with this error
	}
	defer f.Close()
	head := make([]byte, 4)
	n, _ := io.ReadFull(f, head)
	if h := string(head[:n]); strings.HasPrefix(h, "#!") || h == "\x7fELF" {
		return 0o755
	}
	return 0o644
}

func (s *Servers) pack() (io.ReadCloser, error) {
	fi, err := os.Stat(s.Source)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return os.Open(s.Source)
	}
	r, w := io.Pipe()
	go func() {
		z := gzip.NewWriter(w)
		t := tar.NewWriter(z)
		err := filepath.WalkDir(s.Source, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(s.Source, p)
			if err != nil || rel == "." {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			link := ""
			switch {
			case fi.Mode()&fs.ModeSymlink != 0:
				if link, err = os.Readlink(p); err != nil {
					return err
				}
			case !fi.Mode().IsRegular() && !fi.IsDir():
				return nil
			}
			h, err := tar.FileInfoHeader(fi, filepath.ToSlash(link))
			if err != nil {
				return err
			}
			h.Name = filepath.ToSlash(rel)
			if runtime.GOOS == "windows" {
				h.Mode = windowsMode(p, fi)
			}
			h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
			if fi.IsDir() {
				h.Name += "/"
			}
			if err := t.WriteHeader(h); err != nil || !fi.Mode().IsRegular() {
				return err
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = io.Copy(t, f)
			return err
		})
		w.CloseWithError(errors.Join(err, t.Close(), z.Close()))
	}()
	return r, nil
}

// swapLink is a shell function that puts the link $1 in the place of the link
// $2 in one step. A plain "mv" would move $1 into the folder that $2 points
// to. Linux has "mv -T" against that, some BSD systems and versions of macOS
// have "mv -h", and older ones have neither. An mv that does not know an
// option changes nothing. It is one line, and every "!" has a space after it,
// because the login shell of the server reads it first, and csh stops at both.
const swapLink = `swap() { [ -h "$2" ] || { echo "$2 is not a link" >&2; return 1; }; ` +
	`why=$(mv -fT "$1" "$2" 2>&1) && return 0; ` +
	`mv -fh "$1" "$2" 2>/dev/null && return 0; ` +
	`if command -v perl >/dev/null 2>&1; then why=$(perl -e 'rename($ARGV[0], $ARGV[1]) or die "$ARGV[1]: $! \n"' "$1" "$2" 2>&1) && return 0; ` +
	`elif command -v python3 >/dev/null 2>&1; then why=$(python3 -c 'import os, sys; os.rename(sys.argv[1], sys.argv[2])' "$1" "$2" 2>&1) && return 0; fi; ` +
	`printf '%s\n' "$why" >&2; return 1; }; `

// trySwap says "yes" when swapLink works on a server. It tries it in a
// temporary folder, so nothing of the app is touched.
func trySwap(folder string) string {
	return swapLink + `t=$(mktemp -d 2>/dev/null) || t=$(mktemp -d ` + quote(folder+"/.kestiro.XXXXXX") + `) || exit 1; ` +
		`mkdir "$t/a" "$t/b" && ln -s a "$t/live" && ln -s b "$t/next" && swap "$t/next" "$t/live" 2>/dev/null && [ "$(readlink "$t/live")" = b ] && r=yes || r=no; ` +
		`rm -rf "$t"; echo $r`
}

// point makes a release the live one on a server. The link changes in one
// step, so there is no moment without a release.
func (s *Servers) point(ctx context.Context, host, release string) error {
	next := quote(s.Folder + "/.current-" + release)
	script := swapLink + "set -e; test -d " + quote(s.Folder+"/releases/"+release) + "; ln -sfn " + quote("releases/"+release) + " " + next + "; swap " + next + " " + quote(s.Folder+"/current") + " || { rm -f " + next + "; exit 1; }"
	if s.Restart != "" {
		script += "; cd " + quote(s.Folder+"/current") + "; " + s.Restart
	}
	_, err := s.sh(ctx, host, script, nil)
	return err
}

// Shift implements Target.
func (s *Servers) Shift(ctx context.Context, percent int) error {
	n := max(1, (percent*len(s.Hosts)+99)/100)
	for s.moved < min(n, len(s.Hosts)) {
		h := s.Hosts[s.moved]
		s.moved++ // first: a change that breaks off must be taken back as well
		if err := s.point(ctx, h, s.Release); err != nil {
			return err
		}
	}
	return nil
}

// Healthy implements Target.
func (s *Servers) Healthy(ctx context.Context) error {
	if s.Verify == "" {
		return nil
	}
	for _, h := range s.Hosts[:s.moved] {
		if _, err := s.sh(ctx, h, "cd "+quote(s.Folder+"/current")+" && { "+s.Verify+"\n}", nil); err != nil {
			return fmt.Errorf("the check on the server failed: %w", err)
		}
	}
	return nil
}

func (s *Servers) address(host string) *Address {
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	if _, h, ok := strings.Cut(host, "@"); ok {
		host = h
	}
	if host == "local" {
		host = "127.0.0.1"
	}
	return &Address{URL: strings.TrimRight(strings.ReplaceAll(s.URL, "{host}", host), "/")}
}

// Reach implements Target: the newest changed server and one that still has
// the old release.
func (s *Servers) Reach(context.Context) (old, new *Address, err error) {
	if s.URL == "" || s.moved == 0 {
		return nil, nil, nil
	}
	if s.moved < len(s.Hosts) {
		old = s.address(s.Hosts[s.moved])
	}
	return old, s.address(s.Hosts[s.moved-1]), nil
}

// Back implements Target.
func (s *Servers) Back(ctx context.Context) error {
	var errs []error
	for _, h := range s.Hosts[:s.moved] {
		rel := s.before[h]
		if rel == "" {
			errs = append(errs, fmt.Errorf("%s: the release before is not known", h))
			continue
		}
		if err := s.point(ctx, h, rel); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
