// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build linux

package guest

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/codefreex/kestiro/pkg/sandbox/guest/group"
	"github.com/codefreex/kestiro/pkg/sandbox/guest/job"
)

// The disks of the machine, in the order in which the host attaches them.
const (
	rootDevice    = "/dev/vda" // the image, read-only
	jobDevice     = "/dev/vdb" // the job and the project, read-only
	resultDevice  = "/dev/vdc" // where the result goes
	scratchDevice = "/dev/vdd" // an empty disk for everything this run writes
)

const (
	cgroupRoot     = "/sys/fs/cgroup"
	jobCgroup      = "/sys/fs/cgroup/job"
	workFolder     = "/work"
	defaultPath    = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	defaultTimeout = 10 * time.Minute
	defaultOutput  = 1 << 20
	watchEvery     = 100 * time.Millisecond
	reportEvery    = time.Second
	reportLine     = 2048 // of one command
	noGain         = unix.MS_NOSUID | unix.MS_NODEV
)

// runInit is PID 1 inside the microVM. It never returns normally: it
// reports through the result device and reboots, which ends the VM.
func runInit() int {
	res := runJob()
	if err := writeResult(res); err != nil {
		fmt.Fprintf(os.Stderr, "kestiro-guest: write result: %v\n", err)
	}
	// No sync: what is left to write belongs to the disk that is thrown away.
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_RESTART)
	select {} // the VM ends on reboot
}

func runJob() job.Result {
	fail := func(format string, a ...any) job.Result {
		return job.Result{ExitCode: -1, Error: fmt.Sprintf(format, a...)}
	}
	if err := mount("devtmpfs", "/dev", "devtmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "mode=0755"); err != nil {
		return fail("prepare guest: %v", err)
	}
	dev, err := os.Open(jobDevice)
	if err != nil {
		return fail("open job device: %v", err)
	}
	var disk *os.File // the scratch disk, for its free space
	j, err := job.Read(bufio.NewReaderSize(dev, 1<<20), func(j job.Job) (job.Place, error) {
		var err error
		disk, err = enterRoot(j)
		return job.Place{Dir: workFolder, UID: j.UID, GID: j.GID}, err
	})
	dev.Close()
	if err != nil {
		return fail("read job: %v", err)
	}
	if len(j.Cmd) == 0 {
		return fail("job has no command")
	}
	if j.ReadOnly {
		// A folder of the overlay has to become a mount of its own first.
		if err := unix.Mount(workFolder, workFolder, "", unix.MS_BIND, ""); err != nil {
			return fail("make work folder read-only: %v", err)
		}
		if err := unix.Mount("", workFolder, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY|noGain, ""); err != nil {
			return fail("make work folder read-only: %v", err)
		}
	}
	cg, err := setupCgroup(j)
	if err != nil {
		return fail("set limits: %v", err)
	}
	defer cg.Close()

	env := append([]string{defaultPath}, j.Env...)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if j.EgressVsockPort != 0 {
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(j.ProxyPort))
		if err != nil {
			return fail("start local proxy: %v", err)
		}
		go Forward(ctx, ln, func() (net.Conn, error) { return dialVsock(unix.VMADDR_CID_HOST, j.EgressVsockPort) })
	}
	return execute(j, env, cg, newDiskWatch(disk, j.DiskLimit), fail)
}

// enterRoot puts the machine's file system together and moves into it: the
// image, which cannot be changed, and over it a layer on the scratch disk
// that takes every change. It returns an open folder of the scratch disk.
func enterRoot(j job.Job) (*os.File, error) {
	for _, dir := range []string{"/image", "/scratch", "/root"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if err := mount(rootDevice, "/image", "ext4", noGain|unix.MS_RDONLY, ""); err != nil {
		return nil, err
	}
	if err := mount(scratchDevice, "/scratch", "ext4", noGain|unix.MS_NOATIME, ""); err != nil {
		return nil, err
	}
	disk, err := os.Open("/scratch")
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{"/scratch/changes", "/scratch/work", "/scratch/project"} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			return nil, err
		}
	}
	if err := mount("overlay", "/root", "overlay", noGain, "lowerdir=/image,upperdir=/scratch/changes,workdir=/scratch/work"); err != nil {
		return nil, err
	}
	project, err := unix.OpenTree(unix.AT_FDCWD, "/scratch/project", unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("open project folder: %w", err)
	}
	defer unix.Close(project)
	// From here on every path is one of the new root, so that a link in the
	// image cannot send a mount somewhere else.
	if err := unix.Chdir("/root"); err != nil {
		return nil, err
	}
	if err := unix.Mount(".", "/", "", unix.MS_MOVE, ""); err != nil {
		return nil, fmt.Errorf("move to the new root: %w", err)
	}
	if err := unix.Chroot("."); err != nil {
		return nil, fmt.Errorf("enter the new root: %w", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return nil, err
	}
	fresh, err := folders("/proc", "/sys", "/dev", "/tmp", "/etc", workFolder)
	if err != nil {
		return nil, err
	}
	if err := systemMounts(); err != nil {
		return nil, err
	}
	if err := names(); err != nil {
		return nil, err
	}
	switch {
	case j.ReadOnlyRoot:
		// The project gets a folder of its own on the scratch disk, and the
		// rest cannot be written to at all.
		if err := unix.MoveMount(project, "", unix.AT_FDCWD, workFolder, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
			return nil, fmt.Errorf("mount %s: %w", workFolder, err)
		}
		if err := os.Lchown(workFolder, j.UID, j.GID); err != nil {
			return nil, err
		}
		if err := unix.Mount("", "/", "", unix.MS_REMOUNT|unix.MS_RDONLY|noGain, ""); err != nil {
			return nil, fmt.Errorf("make the file system read-only: %w", err)
		}
	case fresh[workFolder]:
		if err := os.Lchown(workFolder, j.UID, j.GID); err != nil {
			return nil, err
		}
	}
	return disk, loopbackUp()
}

// folders makes sure that these are real folders, not links and not files.
// It says which ones are new.
func folders(list ...string) (map[string]bool, error) {
	fresh := map[string]bool{}
	for _, dir := range list {
		if st, err := os.Lstat(dir); err == nil && st.IsDir() {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			return nil, err
		}
		if err := os.Mkdir(dir, 0o755); err != nil {
			return nil, err
		}
		fresh[dir] = true
	}
	return fresh, nil
}

func mount(src, dst, kind string, flags uintptr, data string) error {
	if err := unix.Mount(src, dst, kind, flags, data); err != nil {
		if errors.Is(err, unix.ENODEV) {
			return fmt.Errorf("the guest kernel has no %s support", kind)
		}
		return fmt.Errorf("mount %s: %w", dst, err)
	}
	return nil
}

func systemMounts() error {
	const quiet = noGain | unix.MS_NOEXEC
	for _, m := range []struct {
		src, dst, kind string
		flags          uintptr
		data           string
	}{
		{"proc", "/proc", "proc", quiet, "hidepid=2"},
		{"sysfs", "/sys", "sysfs", quiet | unix.MS_RDONLY, ""},
		{"devtmpfs", "/dev", "devtmpfs", unix.MS_NOSUID | unix.MS_NOEXEC, "mode=0755"},
		{"devpts", "/dev/pts", "devpts", unix.MS_NOSUID | unix.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"},
		{"shm", "/dev/shm", "tmpfs", quiet, "mode=1777,size=64m"},
		{"tmpfs", "/tmp", "tmpfs", quiet, "mode=1777,size=256m"},
		{"cgroup2", cgroupRoot, "cgroup2", quiet, ""},
	} {
		if strings.HasPrefix(m.dst, "/dev/") {
			if err := os.Mkdir(m.dst, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
		}
		if err := mount(m.src, m.dst, m.kind, m.flags, m.data); err != nil {
			return err
		}
	}
	// What programs expect next to the devices.
	for name, to := range map[string]string{"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1",
		"stderr": "/proc/self/fd/2", "ptmx": "pts/ptmx"} {
		_ = os.Remove("/dev/" + name)
		if err := os.Symlink(to, "/dev/"+name); err != nil {
			return err
		}
	}
	// The kernel's own notes and the raw memory are nobody's business, and
	// they are not there in a container either.
	for _, name := range []string{"kmsg", "mem", "kmem", "port"} {
		if err := os.Remove("/dev/" + name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for file, value := range map[string]string{"dmesg_restrict": "1", "kptr_restrict": "2"} {
		_ = os.WriteFile("/proc/sys/kernel/"+file, []byte(value), 0) // not in every kernel
	}
	return nil
}

const hostName = "kestiro"

// names lets programs find this machine under its usual names. A container
// engine fills these files in when it starts a container; in an image they
// are empty.
func names() error {
	if err := unix.Sethostname([]byte(hostName)); err != nil {
		return fmt.Errorf("name the machine: %w", err)
	}
	for file, text := range map[string]string{
		"/etc/hosts":       "127.0.0.1\tlocalhost " + hostName + "\n::1\tlocalhost ip6-localhost ip6-loopback\n",
		"/etc/hostname":    hostName + "\n",
		"/etc/resolv.conf": "",
	} {
		if st, err := os.Lstat(file); err == nil && (!st.Mode().IsRegular() || st.Size() > 0) {
			continue
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil { //nolint:gosec // every user reads it
			return err
		}
	}
	return nil
}

// execute runs the command and waits for its end or for a limit.
func execute(j job.Job, env []string, cg *os.File, disk *diskWatch, fail func(string, ...any) job.Result) job.Result {
	limit := j.OutputLimit
	if limit <= 0 {
		limit = defaultOutput
	}
	stdout, stderr := &capped{n: limit}, &capped{n: limit}
	// The first process of a virtual machine starts without a PATH, and
	// exec.Command looks the program up in this process's own PATH.
	if err := os.Setenv("PATH", lastPath(env)); err != nil {
		return fail("prepare the command: %v", err)
	}
	if err := setRlimits(j.Files); err != nil {
		return fail("prepare the command: %v", err)
	}
	cmd := exec.Command(j.Cmd[0], j.Cmd[1:]...) //nolint:gosec // running it is the job
	cmd.Dir = j.WorkDir
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if len(j.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(j.Stdin)
	}
	cmd.WaitDelay = 3 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: uint32(j.UID), Gid: uint32(j.GID), Groups: []uint32{uint32(j.GID)}}, //nolint:gosec // set by the host
		Setsid:      true,
		UseCgroupFD: true,
		CgroupFD:    int(cg.Fd()),
		Pdeathsig:   syscall.SIGKILL,
	}
	// A new process gets this flag from the thread that starts it: whatever
	// the image holds, no program can gain rights.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fail("prepare the command: %v", err)
	}
	ready := sinceBoot()
	if err := cmd.Start(); err != nil {
		return job.Result{ExitCode: 127, Stderr: []byte(err.Error() + "\n"), ReadyMS: ready}
	}
	kill := func() { group.Kill(jobCgroup) }
	// Whatever the command leaves running ends with it, as in a container.
	go reap(cmd.Process.Pid, kill)
	if j.ReportAt > 0 {
		ended := make(chan struct{})
		defer close(ended)
		go report(j.ReportAt, ended)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timeout := time.Duration(j.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	look := time.NewTicker(watchEvery)
	defer look.Stop()
	res := job.Result{ReadyMS: ready}
	for running := true; running; {
		select {
		case <-done:
			running = false
		case <-timer.C:
			if res.LimitHit == "" {
				res.TimedOut, res.LimitHit = true, "time"
			}
			kill()
		case <-look.C:
			if res.LimitHit == "" && disk.full() {
				res.LimitHit = "disk"
				kill()
			}
		}
	}
	res.ExitCode = -1
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			res.ExitCode = 128 + int(ws.Signal())
		}
	}
	res.Stdout, res.Stderr = stdout.buf, stderr.buf
	res.Truncated = stdout.truncated || stderr.truncated
	if eventCount(filepath.Join(jobCgroup, "memory.events"), "oom_kill") > 0 {
		res.OOMKilled = true
		if res.LimitHit == "" {
			res.LimitHit = "memory"
		}
	}
	// A command that filled the disk may have ended by itself.
	if res.LimitHit == "" && disk.full() {
		res.LimitHit = "disk"
	}
	if res.LimitHit == "" && eventCount(filepath.Join(jobCgroup, "pids.events"), "max") > 0 {
		res.LimitHit = "pids"
	}
	return res
}

// reap collects every process that ends without a parent, as the first
// process of a system has to. The command itself is left for its own Wait;
// ended is called when it is over.
func reap(command int, ended func()) {
	over := false
	for {
		var si unix.Siginfo
		err := unix.Waitid(unix.P_ALL, 0, &si, unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return // nothing left to wait for
		}
		// On 64-bit Linux the process number follows three numbers and a gap.
		pid := int(*(*int32)(unsafe.Add(unsafe.Pointer(&si), 16)))
		if pid == command {
			if !over {
				over = true
				ended()
			}
			time.Sleep(time.Millisecond)
			continue
		}
		_, _ = unix.Wait4(pid, nil, unix.WNOHANG, nil)
	}
}

// report writes the running commands to the result device every second. The
// computer cannot see into the machine and looks for misuse there.
func report(at int64, ended <-chan struct{}) {
	f, err := os.OpenFile(resultDevice, os.O_WRONLY|os.O_SYNC, 0)
	if err != nil {
		return
	}
	defer f.Close()
	last := ""
	for {
		if now := commands(); strings.Join(now, "\n") != last {
			last = strings.Join(now, "\n")
			_ = job.WriteReport(f, at, now)
		}
		select {
		case <-ended:
			return
		case <-time.After(reportEvery):
		}
	}
}

// commands lists the command lines of the job, the busiest first: the list is
// cut, and what is worth looking at must not hide behind idle processes.
func commands() []string {
	b, err := os.ReadFile(filepath.Join(jobCgroup, "cgroup.procs"))
	if err != nil {
		return nil
	}
	type proc struct {
		line string
		used int64
	}
	var all []proc
	for _, pid := range strings.Fields(string(b)) {
		line := commandLine("/proc/" + pid + "/cmdline")
		if line == "" {
			continue // it has just ended
		}
		all = append(all, proc{line, cpuTicks("/proc/" + pid + "/stat")})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].used > all[j].used })
	out := make([]string, len(all))
	for i, p := range all {
		out[i] = p.line
	}
	return out
}

func commandLine(file string) string {
	f, err := os.Open(file)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, reportLine)
	n, _ := io.ReadFull(f, b)
	return strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(string(b[:n]), "\x00", " "), "?"))
}

// cpuTicks is the processor time a process has used, from /proc/<pid>/stat.
func cpuTicks(file string) int64 {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0
	}
	// The second field is a name that may hold anything, in brackets.
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) < 13 {
		return 0
	}
	user, _ := strconv.ParseInt(f[11], 10, 64)
	system, _ := strconv.ParseInt(f[12], 10, 64)
	return user + system
}

// diskWatch notices when the command has written more than it may.
type diskWatch struct {
	dir   *os.File
	limit int64
	base  int64
}

func newDiskWatch(dir *os.File, limit int64) *diskWatch {
	d := &diskWatch{dir: dir, limit: limit}
	d.base, _ = d.used()
	return d
}

// used is how many bytes are taken, and whether hardly anything is left.
func (d *diskWatch) used() (int64, bool) {
	var st unix.Statfs_t
	if d.dir == nil || unix.Fstatfs(int(d.dir.Fd()), &st) != nil {
		return 0, false
	}
	return int64(st.Blocks-st.Bfree) * st.Bsize, st.Bavail < 64 || st.Ffree < 8 //nolint:gosec // sizes of our own disk
}

func (d *diskWatch) full() bool {
	n, last := d.used()
	return last || d.limit > 0 && n-d.base > d.limit
}

func setRlimits(files int) error {
	if files <= 0 {
		files = 1024
	}
	// Through package syscall, so that Go gives the new limit to children.
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: uint64(files), Max: uint64(files)}); err != nil {
		return err
	}
	return syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
}

func sinceBoot() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 0
	}
	return ts.Nano() / 1e6
}

func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

func setupCgroup(j job.Job) (*os.File, error) {
	if err := os.WriteFile(filepath.Join(cgroupRoot, "cgroup.subtree_control"), []byte("+memory +pids +cpu"), 0); err != nil {
		return nil, err
	}
	if err := os.Mkdir(jobCgroup, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	w := func(name, val string) error {
		return os.WriteFile(filepath.Join(jobCgroup, name), []byte(val), 0)
	}
	if j.MemoryBytes > 0 {
		if err := w("memory.max", strconv.FormatInt(j.MemoryBytes, 10)); err != nil {
			return nil, err
		}
		_ = w("memory.swap.max", "0")
	}
	if j.Pids > 0 {
		if err := w("pids.max", strconv.Itoa(j.Pids)); err != nil {
			return nil, err
		}
	}
	if j.CPUs > 0 {
		if err := w("cpu.max", fmt.Sprintf("%d 100000", int64(j.CPUs*100000))); err != nil {
			return nil, err
		}
	}
	return os.Open(jobCgroup)
}

func eventCount(file, key string) int64 {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == key {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			return n
		}
	}
	return 0
}

func writeResult(res job.Result) error {
	f, err := os.OpenFile(resultDevice, os.O_WRONLY|os.O_SYNC, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := job.WriteResult(f, res); err != nil {
		return err
	}
	return f.Sync()
}

type capped struct {
	n         int
	buf       []byte
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.n - len(c.buf)
	if room < len(p) {
		c.truncated = true
		if room > 0 {
			c.buf = append(c.buf, p[:room]...)
		}
		return len(p), nil
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}

// vsockConn adapts a connected AF_VSOCK socket to net.Conn (net.FileConn
// does not support the vsock family).
type vsockConn struct {
	*os.File
	fd int
}

type vsockAddr struct{ cid, port uint32 }

func (a vsockAddr) Network() string { return "vsock" }
func (a vsockAddr) String() string  { return fmt.Sprintf("vsock:%d:%d", a.cid, a.port) }

func (c *vsockConn) LocalAddr() net.Addr  { return vsockAddr{} }
func (c *vsockConn) RemoteAddr() net.Addr { return vsockAddr{cid: unix.VMADDR_CID_HOST} }
func (c *vsockConn) CloseWrite() error    { return unix.Shutdown(c.fd, unix.SHUT_WR) }

func dialVsock(cid, port uint32) (net.Conn, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("vsock socket: %w", err)
	}
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: cid, Port: port}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("vsock connect: %w", err)
	}
	return &vsockConn{File: os.NewFile(uintptr(fd), "vsock"), fd: fd}, nil
}
