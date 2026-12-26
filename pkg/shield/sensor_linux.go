// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

//go:build linux

package shield

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The Linux sensor uses eBPF programs (sensor_bpf_linux.go). Where the
// kernel is too old or does not allow them, it uses the older interfaces in
// this file: process events from the netlink process connector (exec and
// user ID changes, with full command lines read from /proc), the kernel TCP
// table for new outbound connections, and inotify on sensitive files.

const (
	netlinkConnector   = 11
	cnIdxProc          = 1
	cnValProc          = 1
	procCnMcastListen  = 1
	procCnMcastIgnore  = 2
	procEventExec      = 0x00000002
	procEventUID       = 0x00000004
	cnMsgLen           = 20
	procEventHeaderLen = 16
)

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func kernelVersion() (int, int, string) {
	rel := readTrim("/proc/sys/kernel/osrelease")
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0, rel
	}
	maj, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	return maj, minor, rel
}

// capEff reads the effective capability mask of this process.
func capEff() uint64 {
	for _, l := range strings.Split(readTrim("/proc/self/status"), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return n
		}
	}
	return 0
}

// CheckSensor reports what the sensor can do on this host.
func CheckSensor() SensorStatus {
	maj, minor, rel := kernelVersion()
	st := SensorStatus{OS: "linux", Kernel: rel}
	caps := capEff()
	const capNetAdmin, capSysAdmin, capPerfmon, capBPF = 12, 21, 38, 39
	st.Elevated = os.Geteuid() == 0 || caps&(1<<capNetAdmin) != 0
	_, err := os.Stat("/sys/kernel/btf/vmlinux")
	st.BTF = err == nil
	st.EBPF = (maj > 5 || maj == 5 && minor >= 8) && (caps&(1<<capBPF) != 0 && caps&(1<<capPerfmon) != 0 || caps&(1<<capSysAdmin) != 0)
	if st.EBPF {
		// Only trying tells whether the kernel's own settings allow it.
		if b, err := openBPF(); err != nil {
			st.EBPF, st.Reason = false, err.Error()
		} else {
			b.Close()
		}
	}
	if maj < 4 || maj == 4 && minor < 14 {
		st.Missing = append(st.Missing, "kernel 4.14 or newer")
	}
	if !st.Elevated {
		st.Missing = append(st.Missing, "root (or the CAP_NET_ADMIN capability) to receive process events")
	}
	if !seesEveryProcess() {
		st.Missing = append(st.Missing, "the process list of the whole computer (run it on the computer itself, or start its container with --pid=host)")
	}
	st.Collectors = []string{"process starts and user ID changes (kernel process events)",
		"new outbound connections (kernel TCP tables, read every second)", "sensitive file opens (inotify)"}
	if caps&(1<<capSysAdmin) != 0 {
		st.Collectors[2] = "sensitive file opens and who opened them (fanotify)"
	}
	if st.EBPF {
		st.Collectors = []string{"process starts, new root rights and shells fed by a remote computer (eBPF)", "new outbound connections (eBPF)",
			"attempts to leave a container (eBPF)", "sensitive file opens and who opened them (fanotify)"}
	}
	st.Supported = len(st.Missing) == 0
	switch {
	case st.Supported && st.EBPF:
		st.Message = "The host sensor can run here with eBPF."
	case st.Supported:
		st.Message = "The host sensor can run here without eBPF. It then misses connections of containers that end within a second and some attempts to leave a container."
	default:
		st.Message = "The host sensor cannot run here yet: it needs " + strings.Join(st.Missing, " and ") + "."
	}
	return st
}

// seesEveryProcess is false in a container with a process list of its own.
// The kernel names processes by their number on the computer, so there the
// sensor could not tell who did something, and would take sudo for an attack.
func seesEveryProcess() bool {
	const first = 0xEFFFFFFC // PROC_PID_INIT_INO: the kernel's own number for the first list
	var st unix.Stat_t
	return unix.Stat("/proc/self/ns/pid", &st) != nil || st.Ino == first
}

type procInfo struct {
	ppid, uid, euid, suid int
	comm, exe             string
	args                  []string
}

// rights returns 0 for a process that has root rights or can take them back
// at any time, and its user otherwise.
func (p procInfo) rights() int {
	if p.uid == 0 || p.suid == 0 {
		return 0
	}
	return p.euid
}

// readSmall reads the start of a file under /proc. It asks the kernel
// directly, because the sensor does this for every program that starts.
func readSmall(path string, buf []byte) []byte {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	n, err := unix.Read(fd, buf)
	if err != nil || n < 0 {
		return nil
	}
	return buf[:n]
}

func readLink(path string) string {
	var room [256]byte
	if n, err := unix.Readlink(path, room[:]); err == nil && n < len(room) {
		return string(room[:n])
	}
	s, _ := os.Readlink(path)
	return s
}

// readStatus reads the name, parent and user of a process.
func readStatus(pid int) (procInfo, bool) {
	var room [1024]byte // the lines it needs come first
	var pi procInfo
	b := readSmall("/proc/"+strconv.Itoa(pid)+"/status", room[:])
	for len(b) > 0 {
		var l []byte
		l, b, _ = bytes.Cut(b, []byte{'\n'})
		k, v, _ := bytes.Cut(l, []byte{':'})
		switch string(k) {
		case "Name":
			pi.comm = string(bytes.TrimSpace(v))
		case "PPid":
			pi.ppid, _ = strconv.Atoi(string(bytes.TrimSpace(v)))
		case "Uid":
			if f := bytes.Fields(v); len(f) >= 3 {
				pi.uid, _ = strconv.Atoi(string(f[0]))
				pi.euid, _ = strconv.Atoi(string(f[1]))
				pi.suid, _ = strconv.Atoi(string(f[2]))
			}
			return pi, true
		}
	}
	return pi, false
}

func readProc(pid int) (procInfo, bool) {
	pi, ok := readStatus(pid)
	if !ok {
		return pi, false
	}
	base := "/proc/" + strconv.Itoa(pid)
	pi.args = readArgs(base)
	pi.exe, _ = os.Readlink(base + "/exe")
	return pi, true
}

func readArgs(base string) []string {
	var room [4096]byte
	var out []string
	for a := range bytes.SplitSeq(readSmall(base+"/cmdline", room[:]), []byte{0}) {
		if len(a) > 0 {
			out = append(out, string(a))
		}
	}
	return out
}

// A container's group is named after the container. The group of the
// container engine itself (docker.service, containerd.service) has no such
// name.
var reContainer = regexp.MustCompile(`(?:docker|containerd|crio|libpod)[-/:][0-9a-f]{12,}|kubepods|/lxc[./]`)

// inContainer reports whether a process runs in a container. Its own view of
// the file system proves nothing: many ordinary services have one.
func inContainer(pid int) bool {
	base := "/proc/" + strconv.Itoa(pid)
	var room [1024]byte
	if reContainer.Match(readSmall(base+"/cgroup", room[:])) {
		return true
	}
	a, err1 := os.Readlink(base + "/ns/pid")
	b, err2 := os.Readlink("/proc/1/ns/pid")
	return err1 == nil && err2 == nil && a != b
}

// RunSensor watches the host until ctx ends, sending each observation to sink.
func RunSensor(ctx context.Context, sink func(HostEvent)) error {
	st := CheckSensor()
	if !st.Supported {
		return errors.New(st.Message)
	}
	watchPrograms(ctx)
	if st.EBPF {
		b, err := openBPF()
		if err == nil {
			defer b.Close()
			return runCollectors(ctx, sink, b.watch, watchOpens)
		}
	}
	return runCollectors(ctx, sink, watchProcEvents, watchConnections, watchOpens)
}

func watchProcEvents(ctx context.Context, sink func(HostEvent)) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkConnector)
	if err != nil {
		return fmt.Errorf("open process event socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: cnIdxProc, Pid: uint32(os.Getpid())}); err != nil {
		return fmt.Errorf("subscribe to process events: %w", err)
	}
	send := func(op uint32) error {
		buf := make([]byte, syscall.NLMSG_HDRLEN+cnMsgLen+4)
		ne := binary.NativeEndian
		ne.PutUint32(buf[0:], uint32(len(buf)))
		ne.PutUint16(buf[4:], syscall.NLMSG_DONE)
		ne.PutUint32(buf[12:], uint32(os.Getpid()))
		cn := buf[syscall.NLMSG_HDRLEN:]
		ne.PutUint32(cn[0:], cnIdxProc)
		ne.PutUint32(cn[4:], cnValProc)
		ne.PutUint16(cn[16:], 4)
		ne.PutUint32(cn[cnMsgLen:], op)
		return syscall.Sendto(fd, buf, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
	}
	if err := send(procCnMcastListen); err != nil {
		return fmt.Errorf("start process events: %w", err)
	}
	defer send(procCnMcastIgnore) //nolint:errcheck
	tv := syscall.Timeval{Sec: 1}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	buf := make([]byte, 1<<16)
	ne := binary.NativeEndian
	for ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, syscall.ENOBUFS) {
				// A burst of process starts overflowed the socket buffer: some
				// events were lost, but the sensor must keep watching.
				continue
			}
			return fmt.Errorf("read process events: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			d := m.Data
			if len(d) < cnMsgLen+procEventHeaderLen+8 {
				continue
			}
			ev := d[cnMsgLen:]
			what := ne.Uint32(ev[0:])
			body := ev[procEventHeaderLen:]
			switch what {
			case procEventExec:
				tgid := int(ne.Uint32(body[4:]))
				pi, ok := readProc(tgid)
				if !ok {
					continue
				}
				parent, _ := readStatus(pi.ppid)
				e := HostEvent{Kind: HostExec, Time: time.Now().UTC(), PID: tgid, PPID: pi.ppid, UID: pi.uid,
					EUID: pi.euid, Comm: pi.comm, Exe: pi.exe, Args: pi.args, ParentComm: parent.comm,
					InContainer: inContainer(tgid)}
				if shells[strings.ToLower(e.Comm)] {
					e.Remote, e.Terminal = shellInput(tgid)
				}
				rememberProgram(ranProgram{HostEvent: e})
				sink(e)
			case procEventUID:
				if len(body) < 16 {
					continue
				}
				tgid := int(ne.Uint32(body[4:]))
				ruid := int(ne.Uint32(body[8:]))
				euid := int(ne.Uint32(body[12:]))
				pi, _ := readProc(tgid)
				if ruid == 0 || euid != 0 {
					continue // no more rights than before
				}
				e := HostEvent{Kind: HostUIDChange, Time: time.Now().UTC(), PID: tgid, PPID: pi.ppid, UID: ruid,
					EUID: euid, Comm: pi.comm, Exe: pi.exe, Args: pi.args, InContainer: inContainer(tgid), seen: pi.exe != ""}
				e.Allowed = givesRoot(&e)
				if !e.seen {
					readOpened()
					e.Allowed = peekOpened(tgid).raises
				}
				unknownSetuid(&e)
				sink(e)
			}
		}
	}
	return nil
}

// watchConnections reads the kernel's TCP tables every second: that of this
// computer, and that of every container. Connections that ended since are
// still listed for a minute, so short ones count too.
func watchConnections(ctx context.Context, sink func(HostEvent)) error {
	type conn struct{ net, local, remote string }
	seen := map[conn]bool{}
	first := true
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		now := map[conn]bool{}
		for net, pid := range networks() {
			var all []TCPSocket
			for _, p := range []string{"tcp", "tcp6"} {
				f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/net/" + p)
				if err != nil {
					continue
				}
				socks, _ := ParseProcNetTCP(f)
				f.Close()
				all = append(all, socks...)
			}
			for _, s := range OutboundConnections(all) {
				c := conn{net, s.Local.String(), s.Remote.String()}
				now[c] = true
				if !seen[c] && !first {
					sink(HostEvent{Kind: HostConnect, Time: time.Now().UTC(), UID: s.UID, EUID: s.UID, Remote: s.Remote.String(), InContainer: inContainer(pid)})
				}
			}
		}
		seen, first = now, false
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// networks returns every separate network of this computer, with the lowest
// process ID that uses it.
func networks() map[string]int {
	out := map[string]int{}
	d, err := os.Open("/proc")
	if err != nil {
		return out
	}
	defer d.Close()
	names, _ := d.Readdirnames(-1)
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		net := readLink("/proc/" + n + "/ns/net")
		if old, ok := out[net]; net != "" && (!ok || pid < old) {
			out[net] = pid
		}
	}
	return out
}

// sensitivePaths are watched for opens. Globs are expanded at start.
var sensitivePaths = []string{"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/root/.ssh/id_*",
	"/root/.aws/credentials", "/home/*/.aws/credentials", "/etc/kubernetes/admin.conf"}

func watchFiles(ctx context.Context, sink func(HostEvent)) error {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return fmt.Errorf("start file watch: %w", err)
	}
	defer syscall.Close(fd)
	watches := map[int32]string{}
	for _, g := range sensitivePaths {
		ms, _ := filepath.Glob(g)
		for _, m := range ms {
			wd, err := syscall.InotifyAddWatch(fd, m, syscall.IN_OPEN)
			if err == nil {
				watches[int32(wd)] = m
			}
		}
	}
	if len(watches) == 0 {
		<-ctx.Done()
		return nil
	}
	last := map[string]time.Time{}
	buf := make([]byte, 4096)
	for ctx.Err() == nil {
		n, err := syscall.Read(fd, buf)
		if err != nil || n <= 0 {
			if err != nil && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EINTR) {
				return fmt.Errorf("read file watch: %w", err)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(500 * time.Millisecond):
			}
			continue
		}
		for off := 0; off+syscall.SizeofInotifyEvent <= n; {
			ie := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[off]))
			p := watches[ie.Wd]
			off += syscall.SizeofInotifyEvent + int(ie.Len)
			if p == "" || time.Since(last[p]) < time.Minute {
				continue
			}
			last[p] = time.Now()
			sink(HostEvent{Kind: HostFileAccess, Time: time.Now().UTC(), Path: p})
		}
	}
	return nil
}
