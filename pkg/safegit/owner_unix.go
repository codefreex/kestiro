// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build unix

package safegit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// clockSlack is how far a file system's clock may be behind the computer's.
const clockSlack = 2 * time.Second

// giveBack returns a function that gives what a Git command adds to the
// project's Git folder to the owner of that folder. Virtual machines need root,
// and without this a person could not delete the branch of a fix that root made
// in their project. For anybody but root, and in root's own project, it does
// nothing.
func giveBack(ctx context.Context, dir string) func() {
	if os.Geteuid() != 0 {
		return func() {}
	}
	out, err := command(ctx, dir, "rev-parse", "--git-common-dir").Output()
	top := strings.TrimSuffix(string(out), "\n")
	if err != nil || top == "" {
		return func() {}
	}
	if !filepath.IsAbs(top) {
		top = filepath.Join(dir, top)
	}
	since := time.Now().Add(-clockSlack)
	return func() { giveNew(top, since) }
}

// giveNew gives every file and folder in top that belongs to root and was
// written after since to the owner of top. The owner can change that folder
// meanwhile, so everything is opened without following links, and looked at and
// changed through the same open file.
func giveNew(top string, since time.Time) {
	fd, err := unix.Open(top, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid == 0 {
		unix.Close(fd)
		return
	}
	g := giver{uid: int(st.Uid), gid: int(st.Gid), since: since}
	g.folder(fd, "")
}

type giver struct {
	uid, gid int
	since    time.Time
}

// folder looks through an open folder and closes it.
func (g giver) folder(fd int, rel string) {
	d := os.NewFile(uintptr(fd), rel)
	defer d.Close()
	names, _ := d.Readdirnames(-1)
	for _, name := range names {
		var st unix.Stat_t
		if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			continue
		}
		at := rel + "/" + name
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			// Submodules have Git folders of their own, and Kestiro leaves them
			// alone.
			if at == "/modules" {
				continue
			}
			// A folder with objects has no folders inside, so nothing is new in
			// one that did not change. There can be very many objects.
			if ok, _ := filepath.Match("/objects/??", at); ok && !g.fresh(&st) {
				continue
			}
			if sub, ok := g.open(fd, name, unix.O_DIRECTORY); ok {
				g.give(sub)
				g.folder(sub, at)
			}
		case unix.S_IFREG:
			if st.Uid != 0 || !g.fresh(&st) {
				continue
			}
			if f, ok := g.open(fd, name, 0); ok {
				g.give(f)
				unix.Close(f)
			}
		}
	}
}

func (g giver) open(fd int, name string, flags int) (int, bool) {
	f, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC|flags, 0)
	return f, err == nil
}

// give changes the owner of one open file or folder. A file with a second name
// could be one from outside that the owner of the folder linked here.
func (g giver) give(fd int) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || !g.fresh(&st) {
		return
	}
	if kind := st.Mode & unix.S_IFMT; kind != unix.S_IFDIR && (kind != unix.S_IFREG || st.Nlink != 1) {
		return
	}
	_ = unix.Fchown(fd, g.uid, g.gid)
}

// fresh says whether the content was written after the command began. Only
// root can change that time of a file of root.
func (g giver) fresh(st *unix.Stat_t) bool {
	return time.Unix(st.Mtim.Unix()).After(g.since)
}
