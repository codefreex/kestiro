// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build linux

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// lockFile waits until this process is the only one that holds path, which is
// made when it is missing. The lock ends with the process at the latest.
func lockFile(ctx context.Context, path string) (unlock func(), err error) {
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			return nil, err
		}
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil && sameFile(f, path) {
			return func() { f.Close() }, nil
		}
		f.Close()
		if err != nil && !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// sameFile is false when the last holder removed the file it had locked.
func sameFile(f *os.File, path string) bool {
	a, err := f.Stat()
	if err != nil {
		return false
	}
	b, err := os.Lstat(path)
	return err == nil && os.SameFile(a, b)
}

// privateDir makes a folder that only this user can enter, and refuses one
// that somebody else made.
func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if s, ok := st.Sys().(*syscall.Stat_t); !st.IsDir() || !ok || int(s.Uid) != os.Geteuid() || st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must be a folder that only root can open", dir)
	}
	return nil
}

// freeSpace is what is left for a normal program on the disk that holds dir.
func freeSpace(dir string) (int64, bool) {
	var st unix.Statfs_t
	if unix.Statfs(dir, &st) != nil {
		return 0, false
	}
	return int64(st.Bavail) * st.Bsize, true //nolint:gosec // far below the limit
}

// guardScript removes a machine when Kestiro ends without doing so, for
// example because it was killed. It notices that by the end of its input.
const guardScript = `read -r said
[ "$said" = done ] && exit 0
n=0
while [ $n -lt 100 ]; do
  if [ -d "$1" ]; then
    echo 1 > "$1/cgroup.kill" || kill -9 $(cat "$1/cgroup.procs")
    rmdir "$1" && break
  elif [ $n -gt 20 ]; then
    break
  fi
  sleep 0.1
  n=$((n + 1))
done 2>/dev/null
rm -rf -- "$2"
`

// startGuard watches over one machine. The returned function says that
// Kestiro has cleaned up itself.
func startGuard(cgroup, dir string) (func(), error) {
	cmd := exec.Command("/bin/sh", "-c", guardScript, "kestiro-guard", cgroup, dir)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	// Its own session: what ends Kestiro from a terminal must not end it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return func() {
		_, _ = io.WriteString(in, "done\n")
		in.Close()
		_ = cmd.Wait()
	}, nil
}
